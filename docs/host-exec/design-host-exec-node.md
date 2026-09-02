# Z6M Witness-Generator Node — Initial Design

**Status:** superseded by [`design-z6m-as-built.md`](design-z6m-as-built.md) — kept as the record of the initial decisions · **Date:** 2026-08-19 · **Flag:** `HOST_EXEC` (CMake `ZILK_HOST_EXEC`)

A node built off zilk_core that follows mainnet under a consensus client, keeps full state
and trie in a local embedded DB, and emits an MFBD execution witness for every block it
executes. Proving stays where it is; this replaces the `debug_executionWitness` dependency
on a third-party EL with a first-party producer.

**Unit-level implementation plans:** [`impl/`](impl/) — one document per unit with data
structures, algorithms, invariants and tests, plus [`impl/15-integration.md`](impl/15-integration.md)
for how they compose, the four cross-unit seams, and the build order.

---

## 1. Scope

In scope:

- A `HOST_EXEC` execution path where every `DirectState` read is served from a host DB
  instead of a pre-loaded witness blob, and every read is recorded.
- Witness assembly: the recorded read set becomes a `FlatBundle`/MFBD, byte-identical in
  shape to what `json_witness_to_flat_bundle` produces today.
- A host DB holding plain-key accounts + storage, a code store, and a hash-keyed trie
  node store; snapshot-exportable against a canonical block number.
- A node binary: Engine API over an authenticated port for a CL (Lighthouse), a public
  JSON-RPC port serving `debug_executionWitness`, and an optional block source that pulls
  from another EL over HTTP/WS.

Out of scope: p2p, block building, transaction pool, receipts/log indices beyond what the
Engine API and witness serving need, historical (pre-window) witness serving.

## 2. Decisions taken

| Decision | Choice | Consequence |
|---|---|---|
| Service layer | C++ native, `zilk_core/node/` | No new heavy deps; a small POSIX-socket HTTP/1.1 server, `nlohmann/json` (already vendored), HMAC-SHA256 built on the existing `precompile::sha256_run`. Silkworm's `rpc/` is a layering reference only — it is boost::asio + coroutines + gRPC. |
| Embedded DB | libmdbx | Single-file mmap B+tree, MVCC read snapshots, zero-copy reads into POD `Account`/`Slot`, `mdbx_env_copy` for a compacted hot backup. Same engine Erigon and Reth use. |
| Node store keying | Hash-keyed, block-tagged GC | `find_node_rlp(hash)` unchanged, so GridMPT needs no path plumbing; witness node_store is hash-keyed already so export is a pass-through. Reorg unwind becomes free (immutable nodes; only the root pointer moves). Cost: garbage accumulates and needs a GC. |
| Target chain | Mainnet from day one | Forces sizing, dump-import and GC to be solved up front. See §7 for the numbers. |

Assumption carried through the document: **one block per `DirectState` instance**. The node
always takes the full `check_root` path, never `check_root_new_block`; the multi-block
journal machinery is used only to identify the write set.

## 3. System overview

```
                    ┌──────────────────────────────────────────────┐
   Lighthouse  ───► │ :8551 auth JSON-RPC (JWT HS256)              │
   (engine_*)       │   engine_newPayloadV*  engine_forkchoiceUpd* │
                    ├──────────────────────────────────────────────┤
   prover/CI   ───► │ :8545 public JSON-RPC                        │
   (debug_*)        │   debug_executionWitness  eth_* (minimal)    │
                    └──────────────────┬───────────────────────────┘
                                       │
                       ┌───────────────▼────────────────┐
   other EL   ───────► │  BlockPipeline (single writer) │
   (ws newHeads +      │   decode → execute → check_root│
    http getBlock)     │   → witness → commit           │
                       └───────────────┬────────────────┘
                     ┌─────────────────┼──────────────────┐
                     ▼                 ▼                  ▼
          DirectState #HOST_EXEC   GridMPT<true>     WitnessRecorder
                     │                 │                  │
                     └────────►  HostDb (mdbx)  ◄─────────┘
                        accounts │ storage │ code │ nodes │ headers │ meta
                                       │
                                       ▼
                        snapshot export/import (.z6s flat file)
```

Threading: one writer thread owns the block pipeline and the sole mdbx write transaction.
RPC handler threads take mdbx read transactions, which are MVCC snapshots and never block
the writer. `debug_executionWitness` for the head block is served from a cache the pipeline
fills as a byproduct of execution; older in-window blocks are re-executed on a reader
snapshot by an RPC worker.

## 4. The `HOST_EXEC` execution path

### 4.1 Where the flag lands

`HOST_EXEC` is compile-time and gates code that must never reach the guest: it adds members
to `DirectState`, adds recording to the read paths, and changes two branches in `check_root`.
`zilk_core` builds twice — once for the guest (flag off, layout and hot paths untouched) and
once for `z6m_node` (flag on). CI must build and test both; the guest ELF must be
byte-identical before and after this work lands, and that is the acceptance test for
"the flag does not leak".

### 4.2 Read path: every miss becomes a DB lookup

Every EVM-visible read already funnels through one of six `DirectState` entry points, and
every one of them bottoms out in `lookup_account_` / `observe_account_`
(`zilk_core/core/state_zz/direct_state.hpp`). Under the flag, the MPHF blob map is empty and
`materialize_absent_account_` (`direct_state.cpp:327`) grows a third case:

```cpp
Account* DirectState::materialize_absent_account_(const evmc::address& addr) const {
#ifdef HOST_EXEC
    if (db_ != nullptr) {
        if (auto row = db_->get_account(addr)) {         // ← DB lookup, recorded
            Account rec = row->to_pod(addr);
            rec.deleted = false;
            rec.rlp_into_cache(row->storage_root);       // stamp the PRE-block leaf RLP
            recorder_->note_account(addr, rec);
            db_resident_.insert(addr);
            return &created_accounts_.emplace(addr, rec).first->second;
        }
        recorder_->note_absent_account(addr);            // proven-absent read
    }
#endif
    Account fresh{}; /* ... deleted = true, as today ... */
}
```

Three properties fall out of doing it here rather than at each call site:

- `read_code`, `read_storage`, `has_storage`, `get_balance`, `get_nonce` and the mutating
  accessors all inherit DB backing with no changes of their own.
- The existing "materialize on total miss" rule already guarantees every address the EVM
  touches leaves a record, so the recorder sees every account read for free.
- `rlp_into_cache` at load time puts the **pre-block** account leaf RLP into `acc_rlp_buf`
  — exactly what `sanitize()` does for blob accounts. `set_account_from_diff` only clears
  `acc_rlp_sroot_off` and leaves the buffer intact (`direct_state.cpp:337-353`), so the
  pre-image survives execution. This is what makes §4.3 cheap.

Storage and code reads follow the same shape: a slot miss in `read_storage`
(`direct_state.cpp:299`) queries `HostDb::get_storage(addr, key)`, records it, and seeds
`overflow_slots_[addr][key]` with the pre-block value plus a parallel entry in a new
`db_initial_slots_[addr][key]`. Code is loaded on the first `read_code` for an account whose
`code_hash != kEmptyHash` and recorded by hash.

### 4.3 The pre-value problem — the one real design issue

`check_root` (`zilk_core/dev/state_transition.cpp:424`) walks a merge of two sorted sequences:
blob accounts from `addr_hashes()`, which carry an *initial* leaf RLP and inline `Slot`s
holding `{key, initial, current}`; and `created_accounts()`, which carry no initial at all
because they are, by construction, new. Under `HOST_EXEC` every account is in the created
set, including accounts that already exist in the trie — and GridMPT rejects an update whose
`initial_value()` disagrees with the leaf it finds (`grid_mpt.cpp:305`, *"Pre value mismatch
in existing leaf"*).

The fix is to make the created branch initial-aware, which is possible precisely because
§4.2 already stamped the pre-values:

```cpp
} else {                                        // created / DB-resident branch
    auto& node = acc_updates.emplace_back(std::bit_cast<bytes32>(it_created_hashes->addr_hash));
#ifdef HOST_EXEC
    if (db_resident_.contains(addr)) {
        node.ext_initial = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
        readonly = !pa->modified;               // read-only proof, same as the blob path
    }
#endif
    ++it_created_hashes;
}
```

and, in the per-account slot loop, to iterate the union of `overflow_slots_[addr]` and
`db_initial_slots_[addr]`, emitting `self_initial_len` from the DB initial where one exists
instead of treating every slot as an insert.

One companion change: `set_storage_slot` (`direct_state.cpp:391`) erases a slot from
`overflow_slots_` when a zero is written, on the reasoning that overlay slots have no
pre-image to delete. Under `HOST_EXEC` a DB-resident slot with a non-zero initial must
instead keep an entry with `current = 0` so `check_root` emits the leaf deletion. Gate that
on `db_initial_slots_` membership.

With those three edits the entire root-check, storage-trie and account-trie machinery runs
unmodified, and — critically — it runs *the same code the guest runs*.

`check_root` currently lives on `StateTransition`. Lift it and `check_root_new_block` into a
free function or a small `RootChecker` in a shared header so `z6m_node` and the envelope
runner call one implementation. A second copy of this logic would silently diverge from the
guest and destroy the argument in §5.2.

### 4.4 Trie reads and writes

`GridMPT` reaches the node store through exactly one method, `DirectState::find_node_rlp`
(inline in `direct_state.hpp`), called from three sites: `init_from_root`
(`grid_mpt.cpp:393`), the extension-child path (`grid_mpt.cpp:207`) and `unfold_slot`
(`fold_unfold.hpp:568`). Under the flag it falls through to `HostDb::get_node(hash)` and
records the `(hash, rlp)` pair. Nothing else in GridMPT changes on the read side.

Node **writes** have one site too. `fold_line` (`fold_unfold.hpp:189`) re-encodes a modified
line and, when the encoding is ≥ 32 bytes, hashes it:

```cpp
const auto& encoded = encode_line(grid_line);
if (encoded.size() >= 32) {
    hash = keccak_bytes(encoded);
#ifdef HOST_EXEC
    if (node_sink_) node_sink_->put(hash, encoded);        // ← node write set
    if (node_sink_) node_sink_->unlink(old_child_hash_at(parent, slot));
#endif
    node_ref = ByteView{hash.bytes, 32};
}
```
plus the final root at `grid_mpt.cpp:387`. Sub-32-byte nodes are embedded in their parent and
correctly never enter the store. Storage tries fold through the same function, so both the
account trie and every per-account storage trie are covered by one hook.

### 4.5 Write set and commit

Every mutation already funnels through `DirectState` (`add_to_balance` from the rule sets,
`apply_state_diff`, `destruct_dead_among`), and each of those calls `journal_address_changed`
/ `journal_slot_changed` — currently only when `multi_block_` is set. Under `HOST_EXEC` the
journal is always on. At commit time the write set is:

- accounts: `changed_addresses_journal()`, each resolved through `read_account`;
- storage: `changed_storage_journal()`, `(addr, key) → current`;
- code: `created_code_` entries, keyed by code hash;
- nodes: the `node_sink_` set from §4.4, plus the new state root;
- header, canonical hash, and the new head in `meta`.

All of it lands in one mdbx write transaction together with the block number, so the DB is
never observable mid-block. If `check_root` fails, the transaction is aborted and the payload
is answered `INVALID` — nothing is written.

**Undo:** the pre-value of every key in the write set is already in the recorder, because
writing a key requires reading it. So the undo journal for a reorg is a projection of the
witness read set — write it to an `undo` table keyed by block number, retained for the same
window as the witness cache. Trie unwind is free: hash-keyed nodes are immutable and nothing
in the window is deleted, so restoring the previous root restores the previous trie.

## 5. Witness generation

### 5.1 What is recorded

```cpp
struct WitnessRecorder {
    struct AccRec {
        Account pre;                                  // pre-block POD, acc_rlp_buf stamped
        std::vector<std::pair<bytes32, bytes32>> slots;  // slot key → pre-block value
        bool present;                                 // false ⇒ omit from the bundle
    };
    FlatHashMap<address, AccRec>  accounts;
    FlatHashMap<bytes32, Bytes>   codes;   // code_hash → code
    FlatHashMap<bytes32, Bytes>   nodes;   // node_hash → RLP, pre-block trie reads only
    std::vector<BlockHeader>      ancestors;
};
```

Accounts read but *absent* from the DB are recorded as `present = false` and **omitted** from
the bundle. Including them as zero-valued records would make `check_root` emit a leaf for a
non-existent account and produce a wrong root; omitting them makes the guest materialize the
same `deleted = true` record the host did. (This is the known "pure omission" gap in
`docs/flat_witness_bundle.md` §2.3.2 — it is a property of the format, not something this
path introduces.)

`nodes` records only nodes fetched from the DB. A node created during the block is folded
into its parent as a hash and never unfolded again within the same block, so DB node reads
are exactly the pre-block nodes — no filtering needed.

### 5.2 Why the recorded set is exactly what the guest needs

The claim that matters: *the witness is complete by construction, not by inspection.*

1. The guest reads accounts, slots and code only through `DirectState`. The host serves those
   same reads from the DB and records each one. Same execution, same reads.
2. The guest's trie work is `check_root` driving `GridMPT<true>` from `prev_root` over a
   sorted update array. Under §4.3 the host runs *the same function over the same update
   array from the same root* — the only difference is where `find_node_rlp` gets its bytes.
   A deterministic algorithm over identical inputs unfolds an identical node set.

   The load-bearing clause is **the same update array**, and it holds for a reason worth stating
   rather than assuming: the guest's account set *is* the host's observed set, because the
   bundle is built from the host's read set. That equality is a property of how the witness is
   produced, not of the trie. Feed the guest a witness produced by *something else* — a
   third-party `debug_executionWitness`, say — and the update arrays differ, the traversals
   diverge, and the node sets stop matching — so a third-party witness is not a valid pre-state
   source for testing this path.

   Measured against a real mainnet block, this premise holds: block 25773447 (574 transactions,
   10 of them EIP-7702) replays through the host path from an Erigon witness and computes the
   header's exact state root.

   Getting there exposed one genuine correctness bug in the host path's update-set construction:
   a slot read as **absent** and never written was being emitted as a trie update with neither an
   initial nor a current value, and GridMPT inserts a leaf carrying that empty value on the
   divergence path — reshaping the trie. Absent reads must simply be left out, which is the same
   conclusion `docs/flat_witness_bundle.md` §2.3.2 already records for absent account reads.
3. Therefore the host's DB node read set is exactly the guest's node requirement, and the
   host's account/slot/code read set is exactly the guest's.

The one thing that would break this is a second implementation of `check_root` for the host
path. Hence the refactor note in §4.3.

### 5.3 Assembly reuses what exists

`json_witness_to_flat_bundle.cpp` already contains the whole assembly sequence: code-store
`MphfBuilder<32>` → `DirectState::build_blob_from_accounts` → node-store `MphfBuilder<32>` →
`build_flat_bundle` → MFBD envelope. Factor lines 250–412 of that file into
`zilk_core/core/types_zz/bundle_assembler.{hpp,cpp}`:

```cpp
std::vector<uint8_t> assemble_mfbd(const WitnessRecorder&,
                                   ByteView block_rlp,
                                   std::span<const BlockHeader> ancestors,
                                   std::string_view network);
```

`build_blob_from_accounts` sets `slot.initial = slot.current = value` from the pairs it is
given (`direct_state_builder.cpp:52-57`), which is exactly right for a pre-state. The CLI
converter then becomes a thin caller of the same function, so both producers stay in sync.

### 5.4 Self-verification

`--verify-witness` runs the freshly assembled MFBD back through the ordinary envelope path
(`StateTransition::run`) in-process and asserts the resulting post-state root equals the
header's. This is the guest's exact code path over the guest's exact input, so a pass means
the witness proves. It roughly doubles per-block execution cost, so: default on until the
node has followed the tip cleanly for a sustained run, then default off with a
`--verify-every N` sampling mode.

## 6. Host DB

### 6.1 Tables

| Table | Key | Value | Notes |
|---|---|---|---|
| `accounts` | `addr[20]` | nonce, balance, code_hash, storage_root | Plain-keyed. Preimages free — this is why our witnesses can carry `keys` that geth's cannot (see the warning in `prover/common/src/fetcher.rs`). |
| `storage` | `addr[20] ‖ slot[32]` | value `[32]`, trimmed | Plain-keyed, `MDBX_DUPSORT` off; prefix iteration gives an account's whole storage. |
| `code` | `code_hash[32]` | bytecode | Content-addressed, never deleted. |
| `nodes` | `node_hash[0..8]` | `refcount:u32 ‖ rlp` | The trie. Truncated key per §7.4, `MDBX_DUPSORT` for the ~12%-likely single collision, full hash recovered by `keccak(rlp)`. §6.3. |
| `headers` | `block_num:u64 BE` | header RLP | Last N kept for BLOCKHASH and witness ancestors. |
| `canonical` | `block_num:u64 BE` | `block_hash[32]` | |
| `undo` | `block_num:u64 BE` | serialized pre-images | Reorg unwind, retained for the window. |
| `witness` | `block_num:u64 BE` | MFBD bytes | Byproduct cache for `debug_executionWitness`. |
| `meta` | string | value | chain_id, head/safe/finalized, state_root, schema version, snapshot provenance. |

### 6.2 mdbx configuration

- `map_size` 2 TB against a ~485 GB provisioned footprint (§7.3); mdbx grows lazily within it, so the excess costs address space only.
- Writer: one long-lived thread, one write txn per block, `MDBX_SAFE_NOSYNC` between blocks
  with a periodic explicit sync — a crash costs re-execution of a few blocks, which the undo
  journal and canonical head make recoverable.
- Readers: MVCC snapshots. Long RPC reads pin an old snapshot and hold back page reuse;
  cap reader txn lifetime and count.
- Zero-copy: values are pointers into the map, valid for the txn. `Account` is a 256-byte POD
  and `Slot` 96 bytes, so account/slot reads are a bounded memcpy and node reads can hand
  the RLP straight to GridMPT without a copy.

### 6.3 Node store GC

Hash-keying buys a free reorg unwind and a zero-change GridMPT read path; the bill is
garbage. Design:

- **Refcount on link/unlink.** `fold_line` knows both the node it just wrote (link, `++ref`
  or insert with `ref = 1`) and the old child hash it is overwriting in the parent (unlink,
  `--ref`). Both sets are per-block and small — thousands of entries.
- **Deferred sweep.** A node reaching `ref == 0` is not deleted; it is appended to
  `gc_candidates[block]`. A background sweeper deletes candidates from block `B` once
  `head - B > retention` (default 512 blocks ≈ 1.7 h), and skips any whose refcount has since
  gone back above zero. The retention window is the same one that bounds reorg unwind and
  historical witness serving, so there is a single tunable.
- **Known leak.** Structural rewrites — cascade delete, branch→extension absorption,
  extension merging — drop whole subtrees whose interior nodes GridMPT never visits, so their
  refcounts are never decremented. Those nodes leak. This is a space bug, never a correctness
  bug: a leaked node is unreachable and simply occupies pages.
- **Periodic compaction = export + reimport.** §8's export walks the live trie from the head
  root, so a full export/reimport cycle is by definition garbage-free. Run it monthly, or when
  `db_size / live_estimate` crosses a threshold. This makes GC and the snapshot requirement
  the same machinery rather than two systems.

Ordering note: an unlinked-then-relinked hash is the reason for the "skip if refcount
recovered" check. Two accounts with identical storage tries genuinely share nodes on mainnet.

### 6.3.0 Measured state size

Counted off the live node at block 25799471 with `dump_state_full --dry-run` (9m18s):
**412,159,798 accounts**, **1,636,726,425 storage slots**, 87,562,699 addresses with code
holding 41.6 GB of bytecode before dedup.

§7's working figures of 330 M accounts and 1.3 B slots were both about 25% low, so every size
derived from them is too: the node store projects to **~2.85 B nodes / ~630 GB**, not ~360 GB.
See docs/host-exec/impl/09 for the derivation and what it changes.

### 6.3.2 Measured: the storage class dominates everything else

Following the chain from the imported mainnet state ran at **7 blocks per minute**. Mainnet
produces 5, so a catch-up gains 2 a minute — an 8,000-block gap would take ~50 hours, and at the
tip 8.5 s a block leaves almost no margin against 12 s slots.

It is not compute. Measured while catching up:

| | |
|---|---|
| z6m_node CPU | **8.8%** |
| `/mnt/Nodes_Nuc` utilisation | **92.6%** |
| random read IOPS | **4,216** |
| read throughput | 16.8 MB/s |
| RAM / database | 62 GB / 968 GB |

The database lived on a **Samsung 870 QVO** — a QLC SATA SSD, which is close to the worst case
for sustained random reads — while a Crucial P3 NVMe sat idle with 2.7 TB free. With 62 GB of RAM
against a 968 GB store the page cache cannot absorb the working set, so essentially every trie
read is a device read, and the device was saturated at ~4.2k IOPS.

Two things follow, and the second is the more general one:

- **Put the state on NVMe.** An NVMe of this class does one to two orders of magnitude more random
  read IOPS than a QLC SATA drive. Nothing in the code changes.
- **Path-keying helps the writes more than these reads.** A fold writes a root-to-leaf path whose
  keys share a prefix, which is genuinely clustered (§6.3.1). The *reads* are scattered by
  construction: the accounts and slots a block touches are spread across the keyspace by keccak,
  and only the shallow, hot levels of the trie are shared between them. So the read amplification
  a full-state node pays is a property of the Merkle-Patricia trie, not of the key layout, and it
  is paid in IOPS against whatever device holds the store.

Worth stating plainly because it was invisible until the node ran against real state: every
earlier measurement in this document was taken against a witness-fed store small enough to sit in
page cache.

### 6.3.3 Measured: 99x write amplification, and where it went

The storage class (§6.3.2) was only half the story. Measured over 49,400 executed
mainnet blocks:

| | per block |
|---|---|
| bytes written | **187.6 MB** |
| bytes read | 137.7 MB |
| logical trie data | ~7,600 nodes x ~250 B = **~1.9 MB** |
| amplification | **~99x** |

The reference point that made this legible is Erigon on the same disk with the same
`--prune.mode=minimal`: it sustains **20.1 MB/s** of writes and keeps up with the
chain, while z6m wrote **13.7 MB/s** and fell behind at 4.80 blocks/min against
5.60 produced. Fewer bytes, and still too slow. So neither the device nor the
write volume was the ceiling — the *pattern* was: 42,431 small scattered writes a
second against Erigon's fewer, larger, more sequential ones.

Three sources, addressed in order of size:

**Copy-on-write against unsorted keys.** mdbx allocates a new page for every
modification and rewrites the whole ancestor chain up to the root. A block's nodes
arrive grouped by account, which is random in key order, so each one pays the full
depth. Sorted writes share ancestors and amortise it. The write set is already in
memory before commit, so this costs nothing — but the sort must be **stable**,
because the sink dedups by hash rather than position and the last write to a
repeated position is the one that counts.

**Two tables per node.** The hash-keyed row cost a read-modify-write (`node_link`:
cursor seek, delete, put) purely to maintain a refcount. It is now gone from the
block path, replaced by the node undo journal that §17.8 showed was the real
requirement.

**Tree depth.** 16 KB pages instead of 4 KB give a shallower B-tree, so fewer
ancestor pages are rewritten per modification. Set at creation via `--page-size`.

The general lesson is that a per-block cost invisible at witness scale — where the
store fits in page cache — becomes the binding constraint at full state, and the
honest way to find it was to compare against a client that already works on the
same hardware.

### 6.3.1 Measured churn, and what it implies

Eight consecutive mainnet blocks, instrumented through the fold's sink:

| | nodes written | refs replaced | net |
|---|---|---|---|
| per block (mean of 8) | 7,622 | 7,086 | **+536** |

**93% of what a block writes is replacing something it also unlinks.** At ~220 B/row:

| | per block | per day | per year |
|---|---|---|---|
| nothing reclaimed | 1.68 MB | 12.1 GB | **4.4 TB** |
| every unlink reclaimed | 118 KB | 0.85 GB | **310 GB** |

So the refcount scheme is not optional — it is the difference between 4.4 TB/year and 310 GB/year.
But the same numbers expose a cost GC cannot touch: **14x write amplification.** Persisting 536
nodes of genuinely new state costs 7,622 row inserts at random hash positions plus 7,086 later
deletions. Under a B+tree that is page splits scattered across the whole keyspace, then the
reverse.

The deeper problem is structural, not quantitative: **in a hash-keyed store, reachability is not a
local property.** Whether a node is still referenced from the current root cannot be decided
without walking the trie. Refcounting is an approximation of that walk, and by design it
approximates *low* — §2.4's leak means some unreachable nodes keep a positive count forever. There
is no local fix; only a periodic walk (§2.6) recovers exactness.

Path-keying removes both at once: one row per live trie position, updated in place. 7,622
in-place updates at stable, clustered keys; no garbage, no refcount, no sweeper, no compaction.
That is the same conclusion geth reached moving from hashdb to pathdb.

§7.3 listed path-keying as worth "roughly 55 GB" and deferred it. That undersold it — the saving
is not the live bytes, it is the write amplification and the entire GC apparatus. On this evidence
it should be scheduled rather than deferred.

## 7. Sizing — mainnet from day one

Node counts below come from the standard random-trie result, evaluated numerically rather
than estimated: for uniformly random 32-byte keys over a 16-ary compressed trie, the
Poissonised model gives **0.36 branch nodes per leaf**, and that ratio is scale-free — a trie
of 5 slots and a trie of 100 000 slots both sit at 0.32–0.37, so the fragmentation of storage
into ~70 M separate tries does not change the count. The same model gives the branch-node RLP
size distribution directly (mostly `c=2`/`c=3` near the leaf frontier, a thin band of near-full
branches above it).

### 7.1 Nothing in the state trie is ever embedded

A node is inlined into its parent only when its RLP is under 32 bytes. In a **32-byte-key**
trie that never happens: `encode_leaf` (`trie_zz/rlp_sw.hpp:165`) emits
`list[hp_path, value]`, and the hex-prefix path for a remainder of *L* nibbles alone occupies
`floor(L/2)+1` bytes. Leaves sit at depth ≈ log₁₆(n), so the remainder is ~56–62 nibbles and
the path string alone is 32–33 bytes before the value is added.

Embedded nodes are a real phenomenon, but they belong to the **transaction and receipt tries**,
whose keys are RLP-encoded integers 1–3 bytes long. They do not occur in the account or storage
tries. All 1.3 B storage leaves are therefore stored rows, not free riders on their parents.

### 7.2 Where the bytes are

Per-row cost is `key + value + meta + 8` (mdbx leaf-node header) over a 0.80 page fill.

| | rows | RLP | 32 B key | 8 B key |
|---|---|---|---|---|
| account-trie branches | 119 M | 141 B | 30 GB | 25 GB |
| account-trie leaves | 330 M | 112 B | 68 GB | 58 GB |
| storage-trie branches | 436 M | 147 B | 113 GB | 96 GB |
| storage-trie leaves | 1.30 B | 45 B | 155 GB | 116 GB |
| **node store** | **2.18 B** | | **362 GB** | **297 GB** |
| accounts (flat) | 330 M | — | 22 GB | |
| storage (flat, plain `addr‖slot`) | 1.30 B | — | 120 GB | |
| code (~3 M distinct × ~4 KB) | 3 M | — | 15 GB | |
| **live total** | | | **520 GB** | |

**Corrections to an earlier draft of this section.** Two errors, in opposite directions, which
happened to partly cancel: branch nodes were sized at 250 B when the weighted average is
141–147 B, and storage leaves were written off as "mostly embedded", which §7.1 shows is
wrong. The second dominates. The node store is **~360 GB, not ~190 GB**, and the honest
baseline is **~520 GB live / ~730 GB provisioned**, worse than first stated.

### 7.3 Four reductions, in order of value

| | change | saving | cost |
|---|---|---|---|
| 1 | **8-byte node keys.** Key the `nodes` table on `hash[0..8]`, recover the full hash by rehashing the value. | **−66 GB** | one keccak (~200 ns) per node read; DUPSORT for collisions |
| 2 | **DUPSORT flat storage** — `addr → (slot, value)` instead of `addr‖slot → value`. | **−30 GB** | none |
| 3 | **Drop `born_block`** from the node row; the GC candidate list already carries the block. | **−22 GB** | none |
| 4 | **Account leaves as plain-key stubs** — store `addr[20]`, rebuild the leaf RLP from the flat account row. | **−38 GB** | one flat lookup + keccak + re-encode per account-leaf unfold |
| 5 | Storage leaves as plain-slot stubs (33 B vs 45 B RLP). | −20 GB | same, but marginal — a storage leaf is barely larger than its own preimage |

Together: **~346 GB live, ~485 GB provisioned.** Budget a 1 TB NVMe either way; the headroom
is what GC latency and the retention windows buy.

### 7.4 Why the 8-byte key is the right first move

It is not a workaround bolted on — it is the format's own design applied one layer down. The
witness node store is already keyed by `hash_key8` (`direct_state.hpp`), the first 8 bytes of
the node hash, with the full 32-byte key carried in the body by `FlatKv`
(`types_zz/flat_kv.hpp`: `[hash:32][payload]`) and fingerprint collisions resolved through a
sidecar (`docs/flat_witness_bundle.md` §2.3.1). Keying the host DB the same way means the host
store and the witness store agree on what a node key is, and the collision-handling design is
already specified and tested.

In the host DB we can go one better and *not* store the remaining 24 bytes at all:
`keccak(value) == full hash` is the check, so a rehash on read both recovers the key and
verifies integrity. Collision risk over 2.18 B rows is `n²/2⁶⁵ ≈ 0.13` expected colliding
pairs — about a **12 % chance that a single pair exists anywhere in the store**. Not
negligible, so it must be handled: `MDBX_DUPSORT` on the truncated key, disambiguated by the
rehash. It cannot be ignored.

Secondary benefit, arguably larger than the space: B-tree fanout. Internal pages hold ~256
entries at an 8-byte key against ~102 at 32 bytes, which removes a level from a 2.18 B-row
tree — one fewer random read per cold node lookup, on the hottest path in the system.

### 7.5 What this does not fix

The 1.3 B storage leaves are 45 % of the node rows and resist every trick above, because a
storage leaf's RLP (~45 B) is barely bigger than the plain slot key (32 B) that would replace
it. The lever that does work on them is **path-keying with DUPSORT on the owner** — key
`addr_hash → (path, plain_slot)` — which stores the owner once per account instead of per node
and drops the leaf row to ~43 B, worth roughly 55 GB. That is the option deferred in §2, and
this is the number it is worth. Worth revisiting once the store is real and measurable rather
than modelled.

## 8. Snapshot, export, import

### 8.1 The `.z6s` format

One flat file, mmap-able, sections sorted so an importer can bulk-load without sorting:

```
header  : magic "Z6SN" | version | chain_id | block_number | block_hash
          | state_root | timestamp | section_table[] | metadata blob
accounts: sorted by addr[20]          — addr, nonce, balance, code_hash, storage_root
storage : sorted by addr[20]‖slot[32] — value
code    : sorted by code_hash[32]     — bytecode
nodes   : sorted by node_hash[32]     — rlp        (optional; omitted ⇒ rebuild on import)
headers : ascending block_number      — header RLP (last 256 + the anchor)
```

Because the header carries `block_number`, `block_hash` and `state_root`, a snapshot is
self-describing and verifiable: import recomputes the root and refuses to start if it
disagrees. The metadata blob follows the pattern Erigon's `dump_state` uses for its
`.meta.json` sidecar (`cmd/integration/commands/dump_state.go:186-216`) — chain, block, hash,
root, producer version, generation time.

Export takes an mdbx read snapshot, so it runs while the node keeps following the chain, and
the file is consistent as of one block number. Omitting the `nodes` section produces a much
smaller file at the cost of a trie rebuild on import; include it for node-to-node cloning,
omit it for archival.

### 8.2 Import and bulk trie build

Importing flat sections is a sorted `MDBX_APPEND` bulk load — sequential, disk-bandwidth
bound. The trie build is the interesting half, and it is where hash-keying costs us:

1. External-sort accounts by `keccak(addr)` and storage by `(keccak(addr), keccak(slot))`.
   ~1.3 B storage records is the dominant cost, roughly 120 GB through a 2-pass merge sort.
2. Stream in hashed order. Because storage is sorted by `keccak(addr)` first, each account's
   slots arrive contiguously and immediately before that account's own leaf: build the storage
   trie with `silkworm::trie::HashBuilder`, take `storage_root`, emit the account leaf. One
   pass builds every trie.
3. `HashBuilder` emits nodes bottom-up; write `(hash, rlp)` pairs to flat spill files, then
   external-sort **by hash** and bulk-load with `MDBX_APPEND`. Skipping this sort and writing
   ~2.2 B rows in random (truncated-)hash order into a B+tree would be pathological write
   amplification — this step is not optional.
4. Verify the computed root against the snapshot header's `state_root`. Refuse on mismatch.

Rough budget: sorts ~1.5 h, keccak over ~3.8 B nodes and leaves ~20–30 min on 16 cores, bulk
loads ~40 min at 500 MB/s over ~350 GB. Call it **3–5 hours** for a mainnet cold start,
dominated by I/O.

### 8.3 Getting mainnet state out of Erigon — findings

- `cmd/integration/commands/dump_state.go` exists but dumps only
  `address, balance_wei, nonce, has_code` as TSV — not enough on its own. What it does give us
  is a working pattern: `tx.Debug().RangeLatest(kv.AccountsDomain, …)` at the tip,
  `tx.RangeAsOf(…, txNum, …)` for a historical block, plus the `.meta.json` sidecar.
- The same iteration works verbatim for `kv.StorageDomain` and `kv.CodeDomain`
  (`db/kv/tables.go:719-722`). All three are **plain-keyed**, so address and slot preimages
  come out for free — the thing geth's `debug_executionWitness` cannot provide.
- `kv.CommitmentDomain` holds Erigon's own `BranchData` encoding
  (`execution/commitment/commitment.go:633`) keyed by nibble prefix, **not** hash-keyed RLP MPT
  nodes. The trie cannot be lifted verbatim. **We rebuild it locally per §8.2 and verify
  against the header's state root.** This is the main finding of the Erigon investigation.
- Deliverable: a small patch adding `dump_state_full` to `cmd/integration` that writes the
  `.z6s` accounts/storage/code sections directly. Roughly a day's work against existing
  iterators; we control the format on both ends.
- Worth knowing: `rpc/jsonrpc/debug_execution_witness.go` contains `RecordingState`, a
  read/write-recording state wrapper that is a close analogue of §4–5. Its
  `ExecutionWitnessResult{state, codes, keys, headers}` is the wire shape our RPC should mirror.

## 9. Node service layer

### 9.1 HTTP + JSON-RPC

A ~600-line HTTP/1.1 server over POSIX sockets with a fixed worker pool: request line +
headers, `Content-Length` bodies, keep-alive, no chunked request bodies, no TLS (bind to
localhost; put a proxy in front if it ever needs to leave the host). `nlohmann/json` for
parsing, a method table mapping name → handler, and JSON-RPC 2.0 error objects. Silkworm's
`rpc/json_rpc/request_handler.cpp` and `specification.json` are useful as a shape and
error-code reference; none of the code transfers, since it is coroutine- and gRPC-shaped.

JWT (HS256) for the auth port: parse `Authorization: Bearer`, base64url-decode, HMAC-SHA256
over `header.payload` using the shared secret, constant-time compare, enforce the `iat` skew
window the Engine API spec requires. HMAC needs only SHA-256, which
`silkworm::precompile::sha256_run` already provides — no new dependency.

### 9.2 Engine API

The EL never builds blocks, which shrinks the surface considerably:

| Method | Behaviour |
|---|---|
| `engine_newPayloadV1..V4` (V5 when it lands) | Convert payload → `silkworm::Block`, run the pipeline, return `VALID` / `INVALID` (+ `latestValidHash`, `validationError`) / `SYNCING`. |
| `engine_forkchoiceUpdatedV1..V3` | Move head/safe/finalized in `meta`; unwind via the undo journal if head moves backwards. With `payloadAttributes` present, return `{payloadStatus, payloadId: null}` — we do not build. |
| `engine_getPayloadV*` | Unsupported method error. |
| `engine_getPayloadBodiesByHashV1` / `ByRangeV1` | Serve from `headers` + stored block bodies. |
| `engine_exchangeCapabilities`, `engine_getClientVersionV1` | Static. |

`silkworm/rpc/commands/engine_api.hpp` is the method-list reference;
`silkworm/rpc/engine/validation.cpp` is worth reading for the payload-validation ordering the
spec demands, which is easy to get subtly wrong.

Fixed starting point: the node begins at the block its snapshot names and only accepts a
payload whose parent it has. Anything else answers `SYNCING`, which is the correct Engine API
signal and is exactly what Lighthouse expects while an EL catches up.

### 9.3 Public API

- `debug_executionWitness(blockNrOrHash[, mode])` — geth/Erigon-compatible
  `{state, codes, keys, headers}` by default; `mode: "mfbd"` returns the assembled bundle as
  hex, which is what the prover actually wants and skips a JSON round trip. Head and recent
  blocks come from the `witness` cache; older in-window blocks are re-executed on a reader
  snapshot; out-of-window returns an error naming the retained range.
- `eth_chainId`, `eth_syncing`, `eth_blockNumber`, `eth_getBlockByNumber`,
  `eth_getBlockByHash`, `web3_clientVersion`, `net_version` — the minimum Lighthouse and the
  prover's fetcher need.

### 9.4 Optional EL block source

`--el-http <url>` polls `eth_blockNumber` and pulls `debug_getRawBlock` / `eth_getBlockByNumber`;
`--el-ws <url>` subscribes to `newHeads` and pulls bodies over HTTP. This drives the chain
with no CL at all — the fastest way to backfill or to reproduce a specific range in CI. WS
needs a client handshake plus RFC 6455 framing (~300 lines, no library) and can land after
the HTTP path; the two share the fetch and decode code.

## 10. Files

New:

```
zilk_core/node/host_db.{hpp,cpp}          mdbx wrapper, tables, txn helpers
zilk_core/node/host_db_gc.{hpp,cpp}       refcount, candidates, sweeper
zilk_core/node/witness_recorder.{hpp,cpp} read-set capture
zilk_core/node/block_pipeline.{hpp,cpp}   decode → execute → check_root → witness → commit
zilk_core/node/http_server.{hpp,cpp}      sockets, worker pool, keep-alive
zilk_core/node/jwt.{hpp,cpp}              HS256 over precompile::sha256_run
zilk_core/node/json_rpc.{hpp,cpp}         dispatch, error objects
zilk_core/node/engine_api.{hpp,cpp}
zilk_core/node/eth_api.{hpp,cpp}
zilk_core/node/debug_api.{hpp,cpp}        debug_executionWitness
zilk_core/node/el_fetch.{hpp,cpp}         http + ws block source
zilk_core/node/snapshot.{hpp,cpp}         .z6s read/write, bulk trie build
zilk_core/node/main.cpp                   z6m_node binary
zilk_core/core/types_zz/bundle_assembler.{hpp,cpp}   extracted MFBD assembly
third_party/libmdbx/                      vendored
```

Modified:

```
zilk_core/core/state_zz/direct_state.hpp   db_, recorder_, db_resident_, db_initial_slots_
zilk_core/core/state_zz/direct_state.cpp   materialize_absent_account_, read_storage,
                                           read_code, set_storage_slot, revive_if_deleted_slow
zilk_core/core/trie_zz/mpt.hpp             node_sink_ member
zilk_core/core/trie_zz/fold_unfold.hpp     link/unlink hook in fold_line
zilk_core/core/trie_zz/grid_mpt.cpp        root write hook
zilk_core/dev/state_transition.{hpp,cpp}   lift check_root out; initial-aware created branch
zilk_core/dev/cli/json_witness_to_flat_bundle.cpp   call the extracted assembler
CMakeLists.txt / cmake                     ZILK_HOST_EXEC option, dual build, mdbx
```

## 11. Milestones

| # | Deliverable | Proves |
|---|---|---|
| 1 | `HostDb` + `.z6s` writer/reader + bulk trie build, driven by a fixture-sized state | Import verifies against a known state root. |
| 2 | `HOST_EXEC` read path + initial-aware `check_root`, run over EEST fixtures loaded into the DB instead of a blob | Every existing fixture reaches the same root through the DB path as through the blob path. |
| 3 | `WitnessRecorder` + extracted assembler + `--verify-witness` | Generated MFBDs replay to the correct post-state root through the unmodified guest code path. |
| 4 | Write set, commit, undo, node GC | A chain of blocks advances the DB; unwind and replay reproduce the same roots. |
| 5 | HTTP + JSON-RPC + JWT + `debug_executionWitness` | The prover's fetcher points at `z6m_node` instead of geth and proves identically. |
| 6 | Engine API + Lighthouse | Follows a live chain. |
| 7 | `--el-http` / `--el-ws` | Backfill without a CL. |
| 8 | Erigon `dump_state_full` patch + mainnet import + tip-following | The real thing. |

Milestones 1–3 are the load-bearing ones; they are also the ones that can be validated
entirely against existing fixtures with no network involved. [`impl/15-integration.md`](impl/15-integration.md) §15.3 refines this into a 12-step build
order and departs from it twice, with reasons: the `check_root` extraction is split out and
goes first, and the snapshot pipeline moves later because a thirty-line test helper can load
a fixture pre-state into `HostDb` until it exists. **Cross-check for milestone 3:**
for a block where a third-party `debug_executionWitness` is available, assert our node set is
a superset of theirs and that both bundles produce the same root — Erigon's
`rpc/jsonrpc/witness_parity.go` (`CompareWitnessNodeSets`) does exactly this comparison and is
a ready-made reference for the report shape.

## 12. Risks

1. **Flag leakage into the guest.** Mitigated by dual builds in CI and a byte-identical guest
   ELF check. This is the single most important guardrail.
2. **A divergent second `check_root`.** Would silently break the completeness argument in
   §5.2 while every test still passes. Mitigated by extracting one shared implementation and
   by `--verify-witness` in CI.
3. **Node store growth.** Refcounting leaks on structural rewrites (§6.3). Mitigated by
   periodic export/reimport compaction; needs a size metric and an alert, not just a plan.
4. **Mainnet cold start.** A 2–4 hour import that fails at hour 3 on a root mismatch is a bad
   loop. Make the importer resumable per section and testable against a Sepolia-sized dump
   first, even though mainnet is the target.
5. **Selfdestruct + storage revival.** `revive_if_deleted_slow` erases `overflow_slots_`;
   under `HOST_EXEC` the DB-initial slots must survive that so deletions still reach the trie.
   Largely a pre-Cancun concern given EIP-6780, but it needs a test.
6. **mdbx long-reader stalls.** A slow `debug_executionWitness` re-execution pins a snapshot
   and holds back page reuse in front of the writer. Cap reader lifetime and count.
7. **Engine API validation ordering.** Easy to return the wrong status for the right reason.
   Read `silkworm/rpc/engine/validation.cpp` before writing it, and test against Lighthouse
   rather than against our own reading of the spec.

## 13. Open questions

- Retention window default: 512 blocks bounds reorg unwind, witness serving and GC together.
  Is that the right single knob, or should witness retention be longer than unwind retention?
- Do we need block bodies stored at all beyond `engine_getPayloadBodiesBy*`? Dropping them
  saves meaningful space.
- Should `debug_executionWitness` default to the geth-compatible JSON shape or to `mfbd`?
  Compatibility argues for the former, everything the prover actually does argues for the latter.
- Is `zilk_core/node/` the right home, or should the node live outside `zilk_core` so the
  guest-facing library keeps a clean dependency boundary from mdbx and sockets?
