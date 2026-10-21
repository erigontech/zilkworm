# 19. State checkpoint and diff: the `.z6s` v2 container, ranges with proofs, EIP-7928 diffs, the API

Implements `docs/host-exec/design-state-checkpoint-format.md` (2026-10-21). What a z6m
store hands to another z6m, another client or a prover, and what it takes back: a
checkpoint of the state at a block, a diff of the state over a block range, and the
HTTP routes that serve both from a running node. Where the implementation departs
from the draft, this unit is the record.

Files: `zilk_core/node/z6s.{hpp,cpp}` (container), `checkpoint.{hpp,cpp}` (ranges,
export, import), `bal.{hpp,cpp}` (EIP-7928 lists, diff files), `state_diff.{hpp,cpp}`
(the shared apply path), `diff_api.{hpp,cpp}` + `http_server.{hpp,cpp}` (the routes),
`cli/export.cpp`, `cli/import.cpp`, `cli/diff.cpp`. Tests: `z6s_test.cpp`,
`checkpoint_test.cpp`, `bal_test.cpp`, `checkpoint_api_test.cpp`, `http_server_test.cpp`.

## 19.1 The container

One file, sections with checksums, a header that names what the sections are claimed
against. Integers little-endian.

```
+0     magic[4]            "Z6SN" checkpoint | "Z6SD" diff
+4     u32 version         2
+8     u32 flags           bit 0 unproven ranges, bit 1 no preimages
+12    u64 chain_id
+20    u64 block_number    the checkpoint block, or a diff's to_block
+28    u64 from_block      0 for a checkpoint; a diff covers (from, to]
+36    u64 timestamp       the block's
+44    block_hash[32]
+76    state_root[32]      at block_number
+108   u64 meta_off | u32 meta_len     metadata JSON, written last
+120   u32 n_sections
+124   SectionEntry[16]    {kind[4], u64 off, u64 len, u64 count, sha256[32]}
+1088  section bodies, each 8-byte aligned; then the metadata
```

The writer streams: a section is opened, records appended and hashed as they go (an
incremental SHA-256 lives in `z6s.cpp`; the evmone one-shot cannot hash a 100 GB
section), closed with its count; the table and header are patched at `close()`,
which also fsyncs. A writer destroyed without `close()` removes its file: a file that
never closed is not a container. The reader maps the file, parses and bounds-checks the
header and table on `open()`, and verifies a section's SHA-256 only when asked
(`verify`, `verify_all`): hashing 100 GB is a decision, not a side effect of reading
a header. `RecordCursor` walks `len:u32 ‖ bytes` framed records; `put_record` writes
one. The v1 layout in impl/09 §9.1 had the offsets wrong by eight bytes (three u64s
after the first twelve bytes end at +36, not +28); this table is the one the code
implements.

Section kinds: `ACCT`, `STOR`, `CODE`, `HDRS` keep impl/09's v1 records (plain key
order); v2 adds `ACCR` (account ranges), `STRR` (storage ranges), `PREA`
(`keccak(addr)[32] ‖ addr[20]`, sorted), `PRES` (`keccak(slot)[32] ‖ slot[32]`, sorted,
deduplicated), `BAL ` and `BALX` (§19.3).

## 19.2 The checkpoint

### Ranges

A range is what a snap peer sends, re-framed as one container record so that a range
served over HTTP and a range read from a file are the same bytes:

```
ACCR   u32 n ‖ n × { key[32] ‖ u16 len ‖ account_rlp }
       ‖ u16 n_proof ‖ n_proof × { u16 len ‖ node_rlp } ‖ u8 complete
STRR   owner[32] ‖ u32 n ‖ n × { key[32] ‖ u8 len ‖ value_rlp }
       ‖ u16 n_proof ‖ n_proof × { u16 len ‖ node_rlp } ‖ u8 complete
```

Leaves ascend by key (keccak of the address or slot); `rlp` is the leaf's value item
(the account list; `rlp(zeroless value)` for a slot, one byte for small values). The
proof is the rows on the path from the root to the first leaf and to the last one,
deduplicated, root first; `complete` says the range reached the trie's end.

**Ranges come from the trie, not from the flat tables.** The leaves of a path-keyed
trie (unit 17) in path order are in keccak order, which is what makes "the range
starting at hash h" a descent and not a sort of 426 M rows -- and it is what lets the
HTTP route answer `from=<h>` at random. `read_range` descends with a `filter` flag that
tracks whether the path so far equals the prefix of `from` (children below `from`'s
nibble are skipped; a leaf is emitted iff key ≥ from), then walks subtrees in order until
`max_bytes` of leaves (32 + 2 + rlp bytes each, snap's 512 KB by default). Every row is
read through `get_node_row_raw` and its fingerprint checked against the parent's
reference (node_key.hpp); a stub row is read again through `get_node_at` so the proof
carries the leaf RLP a verifier will hash, and the stub's payload hands the export its
preimage for free. The extent region is transparent. Leaves a branch holds inline
(RLP < 32 bytes: a keccak prefix collision of 9-10 nibbles with a one-byte value,
~283 k of them in mainnet storage, §18.6) are walked like rows and cost no read.

A row the walk cannot resolve -- missing, a fingerprint that contradicts the parent, a
stub whose flat row is gone, a node that does not decode -- ends the range with
`complete = 0` and `stopped_at = "<why> at <owner>/<nibble path>"`. Not an error: the
export records the owner in `incomplete`, resumes at the first key above the
unreachable prefix, and the trie is exported as it is. The four storage tries with
flipped owner bytes (§18.3) land here, which is the correct behaviour for a proven
export: the file says what the trie says.

Cost: one point read per row on the path to the first leaf (plus the flat row behind
each stub), then one point read per row of the subtrees walked, forward-adjacent pages
in a path-major table; memory O(depth) plus the range. `export_checkpoint` resets the
transaction's scratch arena after each range (synthesized stub leaves live there).

### What the verifier checks

Two checks, one cheap and one complete. `check_range(range, root, allow_unproven)` is
O(depth): the leaves are strictly ascending, `proof[0]` keccaks to `root`, and following
the first and the last leaf's key down from `proof[0]` every reference resolves to a
proof node with that keccak (embedded children followed in place) and ends at a leaf
whose value equals the boundary leaf's `rlp`. It says nothing about the interior; the
HTTP consumer uses it because it costs no reconstruction.

`verify_range(range, root, from)` is the snap-style reconstruction. `follow()` traces
both boundary paths and collects the sibling references left of the first path and
right of the last one (a 32-byte hash, or an embedded node's RLP, copied out); those
references plus every leaf of the range are sorted by nibble path and rebuilt
bottom-up with the core trie's `BranchNode` / `ExtensionNode` / `LeafNode` and their
RLP encoders (child reference = the RLP when under 32 bytes, else its keccak: the MPT
rule), and the root's keccak must equal `root`. That proves the leaves are exactly the
trie's leaves in [first, last]: a dropped, altered or invented interior leaf changes the
root. With `complete` set, a walk of the proof trie right of the last leaf must find
nothing; with `from` given, the interval [from, first) must be empty, and an empty
complete range proves nothing exists at or above `from`. To make the absence claims
provable the walker's proof also carries the rows it read while descending along
`from`. A whole-trie range needs no proof beyond its leaves. What a single range still
cannot prove is that the producer's `from` values chain (one range's `from` is the
previous one's last key + 1) when the producer lies, and that the trie ends when no
range says `complete`: the importer checks the chaining itself, refuses a range after
one marked complete, and keeps the recomputed root as the final word.

### Export

`z6m_export --db <path> [--extent-dir D] --checkpoint <file> [--range-bytes n]
[--max-account-ranges n] [--only-owner <addr>]... [--no-preimages]`. One read
transaction; the head header's hash and state root must equal the meta's. Sections in
order: `ACCR` (pages from key 0), `STRR` (owner ids 1 .. next_owner_id − 1 through the
owners index, each walked against its account's storage root; an owner known by hash
only is walked unchecked), `CODE` (hashes from the account leaves, sorted; a missing
code refuses the export), `PREA` (account stub payloads, the owners index as fallback,
the remainder counted as `addr_no_preimage`), `PRES` (storage stub payloads; leaves
without a stub resolved by hashing the contract's flat slots; remainder
`slot_no_preimage`), `HDRS` (the 257-header window ending at the head). The two
preimage sections go through the external sorter (128 MiB buffers, `<out>.tmp`) because
they come after `CODE` and `PRES` needs global order with deduplication. A bounded run
(`--max-account-ranges`, `--only-owner`) is marked `"bounded": true` in the metadata and
the importer refuses it.

### Import

`z6m_import --db <new path> --checkpoint <file> [--tmp <dir>] [--sort-buffer-mb n]
[--require-proofs]` opens the store with storage stubs on (the importer can only write
stubs into a store opened that way) and:

1. opens the container (a diff's magic, a bounded file, a file without preimages, an
   unknown chain, a non-empty store are refused), verifies every section's SHA-256,
   checks the `PREA`/`PRES` record sizes -- nothing is written before all of this;
2. `HDRS` → headers, canonical index, hash → number; the anchor must match the header;
3. `CODE` → `keccak(code)` must equal the key;
4. `STRR` **before** `ACCR` (the design had it the other way; storage roots are known
   only from account leaves): per owner, the address by binary search in `PREA`, an
   owner id, `verify_range` with `from` chained from the previous range against the root
   its own proof claims (all ranges of one owner must claim the same), slots by
   galloping lookup in `PRES`, stubs through the bulk trie builder; the computed storage
   root is kept per owner;
5. `ACCR` → `verify_range` against the header's `state_root`, the address from `PREA`,
   the account leaf decoded to a flat row; the binding of storage to accounts happens
   here: the computed storage root must equal the leaf's `storage_root`, an owner with
   rows but no account, an account with a non-empty root but no `STRR`, or a mismatch
   sets `root_ok = false`;
6. `root_ok` = storage bound and computed root == header's; on failure the report is
   returned with no flat rows and no head, as `import_dump` does;
7. the flat load from the sorters in key order, then meta (head, hash, root, chain,
   schema 3). With `--extent-dir <d> [--extent-k n]` the account-trie rows at depth ≥ k
   go to an `ExtentRegion::Builder` as the trie is built (the same route and fill as
   `z6m_dbcopy --extent-dir`, mirrored rather than shared), the region is sealed before
   the meta is written and `extent_k` / `extent_seq` are stamped; the store must then be
   reopened with `--extent-dir`. A failed import leaves the region files behind and a
   retry into the same directory is refused until it is wiped.

Not checked: that every account's code hash has a `CODE` entry.

## 19.3 The diff

A `Z6SD` file for (from, to]: `BALX` (one collapsed EIP-7928 `BlockAccessList`, unframed
SSZ), `BAL` when `--per-block` (framed `u64 block ‖ SSZ`, one per block), `CODE` (new
bytecodes, v1 layout), `HDRS` (from+1 .. to). The header's `block_number` is `to`,
`from_block` is `from`, the root is the one at `to`; the root at `from` travels in the
metadata (the header has no slot for it: same trust as the header, not checksummed).

### SSZ, as implemented

Faithful to EIP-7928: fixed fields inline, variable fields as 4-byte offsets, a list of
variable items as an offset table (first offset 4n) then the items, lists of fixed
items packed. `StorageChange` 34 B (`u16 index ‖ value[32]`), `SlotChanges` `slot[32] ‖
off(=36) ‖ changes`, `BalanceChange` 18 B (`u16 ‖ u128`), `NonceChange` 10 B,
`CodeChange` `u16 ‖ off(=6) ‖ code`, `AccountChanges` `address[20] ‖ 5 offsets` then the
five parts. The strict decoder refuses any offset that is not monotonic or in bounds,
lists out of order or with duplicates, indices not ascending, counts over the EIP's
bounds (`MAX_ACCOUNTS` 300 k, `MAX_SLOTS` 300 k, `MAX_TXS` 30 k, `MAX_CODE_SIZE`
24,576, one code change). A hand-laid 136-byte fixture (one account, one slot change,
one balance change) is the test's anchor.

These are the EIP's *draft SSZ* containers. The EIP as it stands (Last Call, deadline
2026-11-01) carries the list as RLP -- `BlockAccessIndex = uint32`, `Balance = uint256`,
no `MAX_*` bounds (the size is bounded by `block_gas_limit // ITEM_COST`, `ITEM_COST`
2000) -- and the header's `block_access_list_hash` is `keccak256(rlp.encode(list))`
(`0x1dcc4de8…` for an empty list). Both forms are implemented over the same in-memory
list: `encode_ssz` / `decode_ssz` and `hash_tree_root` for the store's own rows and the
API, `encode_rlp` / `rlp_hash` for the header's form (the u16 index and u128 balance
widen into RLP integers without a change of bytes; a balance over u128 cannot be
recorded at all, see below). `hash_tree_root` merkleizes per the SSZ spec: basic fields
one little-endian chunk each, a Container the merkleization of its field roots (six
fields padded to eight), a List padded with zero subtrees to its bound's depth and mixed
with its length -- `MAX_ACCOUNTS` and `MAX_SLOTS` depth 19, `MAX_TXS` 15,
`ByteList[MAX_CODE_SIZE]` 10 (768 chunks), `MAX_CODE_CHANGES` 0. The empty list's root
is `mix_in_length(zero_hash[19], 0)`; `bal_recorder_test` recomputes it, and a
two-account list with every field populated, from primitives written in the test (a
full tree of materialized zero leaves).

A collapsed list over 2,048 mainnet blocks has millions of keys and outgrows
`MAX_ACCOUNTS` / `MAX_SLOTS` by design, so `read_diff` decodes `BALX` with
`decode_ssz_collapsed` (bounds lifted, offsets still 32-bit: one list under 4 GiB).

### Conventions of the collapsed form

Index 0 everywhere. A live account carries exactly one `BalanceChange` and one
`NonceChange` (so a decoder without a database rebuilds the row); `code_changes` only
when the code hash changed (new bytecode, or empty code for an account that ended
without), otherwise the row's code hash is the all-zero sentinel "keep the receiver's",
resolved by `apply_diff_set` from the pre-state. A deletion is an `AccountChanges` with
no changes of any kind; its slots are not listed, the deletion implies them. A cleared
slot is a `StorageChange` with a zero value. Keys touched but left as found are
dropped. `storage_reads` is always empty. The per-block form renders a deletion as
balance 0, nonce 0, empty code, slots zeroed.

### Post-values from a journal of pre-values

The undo journal records what a block changed and the value *before*; a BAL carries
the value *after*. One backward walk from the head to `from + 1` keeps, per key, the
pre-value of the most recent entry seen: at block n the post-value of a key is that
(the next later entry's pre-value) or the current database value when nothing later
touched it. The same walk yields the per-block lists and `block_access_list(n)`; blocks
in (to, head] are walked for their pre-values only. Memory: one entry per distinct key
in (from, head].

### The recorded list

A block the node executes has its list recorded as it runs (`bal_recorder.hpp`,
`bal::BlockRecorder`), and `block_access_list(n)` serves that row when there is one
(`ListSource::kStored`), the journal-derived list otherwise (`kJournal`: an imported
block, a block from before the table, an older store). Two observers see the block:

- the `WitnessRecorder` sees every account and slot execution loads from the database,
  once per block on first use (`DirectState::materialize_absent_account_` and
  `read_storage` are the only entry points). That is the EIP's accessed set: every
  address, present or absent, and every slot read;
- the recorder is the `ExecutionProcessor`'s `AccessObserver` (core, additive: a
  pointer and four calls). It is handed every `StateDiff` the block applies, tagged
  with its `block_access_index` -- 0 for the block-start system calls, i + 1 for
  transaction i (whether executed or applied from a capture: `apply_state_diff` is the
  one funnel), n + 1 for the block-end system calls -- *before* the diff lands, and
  compares each field with the state as of just before: a balance a transaction moved
  and moved back is no change; a slot written with the value it held is a read, and
  does not remove an earlier change of that slot (the EIP's rule). The post-value is
  what the diff carries, i.e. what the transaction left. The withdrawals do not travel
  as a diff (`MergeRuleSet::finalize` adds them to the state directly), so
  `on_finalized` walks the block's withdrawals at n + 1: every recipient is accessed,
  an amount is a balance change to what the state then holds. Two events at one
  (address, field, index) keep the later one (the EIP-7002 contract's block-end diff
  and a withdrawal to its address both land at n + 1).

The hot path appends to four vectors. `build()` sorts by address, slot and index and
takes `storage_reads` = the witness's slots of the account minus the slots with a
change in the block, plus the no-op writes; then the row is encoded (SSZ and RLP) and
hashed. That work runs on a thread of its own, started once the serial pass is done
(where the witness overlap starts, and for the same reason: both recorders' account
sets are complete then, and the fold writes only the witness recorder's node map) and
joined after the root check, before the write set's reads can note into the recorder;
`Outcome::Micros::bal` is its duration, which is not a stretch of the engine thread
unless no thread could be made (then it runs inline, inside `prefetch`). The row goes
into the write set (`BlockWriteSet::bal`) and `commit_block` stores it. Per-block cost
on mainnet: the row work (build, SSZ, RLP, keccak) is 2.0 ms at p50 and 3.3 ms at p90 on
its own thread beside the fold, over 120 live blocks at a 29.8 M gas median; the commit
thread then writes six 32 KB chunks. Its effect on the commit wait is the quiet-disk A/B
in §19.6 (`--no-bal` against the default).

**The `bal` table.** The row is `"BAL" ‖ version(1) ‖ hash(32) ‖ SSZ`; version 1's hash
is `rlp_hash`, the EIP's `block_access_list_hash` (one keccak over ~180 KB of RLP on a
mainnet block). The SSZ `hash_tree_root` is not stored: it costs ~0.5-1 M sha256 per
mainnet block and nothing checks it; `stored_bal_htr(n)` computes it from the row's SSZ
on demand. (The first rows written had no prefix and held the SSZ root; they still
read, as version 0, and `stored_bal_hash` computes the RLP keccak for them.) Stored in
32 KB chunks under `number(8) ‖ chunk(2)` as the undo journal is, and for the same
reason: a ~180 KB value as one row wants a run of ~45 contiguous pages from the free
list, which is what made large commits slow. Opened like the other optional tables
(`dbi_opt`: an older read-only store has none and every read answers "no row"). Pruned
where the undo journal is (`commit_block` drops `number - retention`), deleted by
`unwind_to` for every block it undoes (a reorg's new branch writes its own rows as it
executes). `stored_bal_hash(n)` reads the 32 bytes without decoding. `z6m_diff export
--per-block` writes the stored SSZ for a block that has a row and the journal-derived
list for the others; the metadata counts both. `Config::record_bal` (default on) turns
the recording off.

**What is faithful now, per block.** The accessed addresses (every account execution
loaded, changed or not, absent or not); `storage_reads` (slots loaded and never
changed, no-op writes included, sorted, in one list only); the per-transaction indices
with the EIP's numbering; the post-values of every change as the transaction left them;
balance changes that net to zero dropped; withdrawals at n + 1 with zero amounts as
accesses. The stored row round-trips through the strict decoder and equals
`block_access_list(n)`.

### Conformance gaps, stated

The stored hash is the header's form (`rlp_hash`, keccak of the RLP); the SSZ
`hash_tree_root` is the store's own and can never match a header. What could still
make `rlp_hash` differ, where the recording follows what evmone loads rather than what
the EIP enumerates:

- **EIP-2930 access-list entries** appear even when nothing touched them (evmone's
  `transition` calls `access_account` / `access_storage` on every entry to warm it,
  and `access_account` looks the account up through the view before anything else);
  the EIP says they must not be included automatically;
- **the coinbase** appears in every transaction's reach, fee or not (EIP-3651 warms it
  the same way); the EIP includes it "when accessed (e.g., during fee accounting)";
- **precompiles** do appear when called, as the EIP wants: the same `access_account`
  loads the account before it decides the address is a precompile;
- **system contracts** appear whenever the revision has them, code or not: the
  block-start call reads the account's code to decide whether to run it (on this
  chain's test rig the beacon-roots address shows up with empty lists; on mainnet it
  has code and changes at index 0, which the EIP wants);
- **pre-Cancun SELFDESTRUCT** and **EIP-158 touched-empty deletions** come as
  `deleted_accounts`: the address and a balance to zero are recorded, the destroyed
  contract's slots (the EIP lists them as reads) are not enumerable from the diff;
- `--preload` / `--preload-storage` reads materialize through the serial state before
  the pass and count as accesses;
- the SSZ's **u16 index and u128 balance** against the EIP's u32 and u256: a balance
  over u128 fails `build()`, and the block gets no row (the journal stands in).

Before Amsterdam no other producer exists to cross-check against; the Rig's blocks in
`bal_recorder_test` are the reference. `MAX_CODE_SIZE` is EIP-170's.

### Apply

`apply_diff(HostDb&, prefix)` (the `.dacct/.dstor` form) and `bal::apply_diff(HostDb&,
file)` both read into a `DiffSet` and call `apply_diff_set`, which is the old apply
body from its refusal check on: chain id, head == `from_block`, root == the root at
`from`, then the fold, the flat rows, the root at `to` recomputed and compared. One
fold path, two decoders. `z6m_diff export ... --z6s <file> [--per-block]` writes the
file (with `--out` the prefix form as well); `z6m_diff apply --in <path>` recognises a
`Z6SD` file by its magic.

## 19.4 The API

On the diff port beside `/witness/<n>` (impl/16). The query string is part of the
target; parsed in-house (first `?`, then `&`, `=`; h32 values 0x-prefixed or bare,
right-aligned; numbers decimal or hex); every bad value is a 400 with a JSON error,
never a throw. `GetReply` gained a status code (200/400/404/416/501/503) with a
one-line change to the server.

| route | reply |
|---|---|
| `GET /checkpoint[?pin=1]` | JSON `{chain_id, block, block_hash, state_root, pinned, pinned_block, lease_seconds, range_bytes, retention_from, head}` |
| `GET /checkpoint/accounts?from=<h32>` | `u64 block ‖ state_root[32] ‖ ACCR record` |
| `GET /checkpoint/storage?account=<h32>&from=<h32>` | `u64 block ‖ state_root[32] ‖ STRR record` (expected root = the flat row's `storage_root`) |
| `GET /checkpoint/code?hash=<h32>` | the bytecode, or 404 |
| `GET /checkpoint/preimages?kind=addr&from=<h32>&limit=<n>` | `u64 block ‖ state_root[32] ‖ u64 0 ‖ next_key[32] ‖ u8 complete ‖ u32 n ‖ n × (keccak[32] ‖ addr[20]) ‖ u32 no_preimage` |
| `GET /checkpoint/preimages?kind=slot&account=<h32>&from=<h32>&limit=<n>` | the same envelope with `n × (keccak[32] ‖ slot[32])` |
| `GET /checkpoint/preimages?kind=owner&from=<id>&limit=<n>` | the by-id listing of the owners index: `u64 block ‖ state_root[32] ‖ u64 next_id ‖ u8 complete ‖ u32 n ‖ n × (keccak[32] ‖ addr[20])` |
| `GET /diff?from=N&to=M` | `u64 from ‖ u64 to ‖ from_root[32] ‖ to_root[32] ‖ SSZ BALX`; 416 below retention or above the head; 400 when wider than the RPC's `max_range` |
| `GET /diff/block/<n>` | that block's SSZ list; 416 outside retention |

**The pin.** mdbx read transactions here are thread-bound (no `MDBX_NOSTICKYTHREADS`)
and the server has four workers, so the pinned reader cannot be a member they share. A
dedicated pin thread, started on the first range request, owns the transaction; range
handlers post a job to it and wait. The first job (or `?pin=1`) pins: the transaction
plus the meta it saw; every job renews `last_used`; the thread drops the transaction
after an idle lease (`pin_lease`, 120 s) or an age cap (`pin_max_age`, 2 h), after which
the next request pins at the current head. The envelope's block is how a client sees
that its pull crossed a re-pin. The lease is short on purpose: a pinned reader never
blocks the writer (MVCC) but stops mdbx reclaiming freed pages, and §18.6 measured what
that costs this store (349 → 432 GB on disk under the audits' readers). After every job
the transaction's scratch arena is reset, or a 45 k-range pull would carry the whole
account table in synthesized stub leaves.

**Preimages over HTTP.** `kind=addr` and `kind=slot` page a trie's stubs in keccak
order with `preimage_walk.cpp`: the same filtered in-order descent as `read_range`, one
row read per node, no proofs and no leaf synthesis (a stub's payload is the preimage; its
keccak is checked against the row's position). Leaves without a stub (embedded, or full
rows on a store that never stubbed them) are skipped and counted in the trailing
`no_preimage`, so a page is the whole truth exactly when that count is zero. `next` is
the successor of the last leaf visited, so paging terminates on any store; an
unresolvable row ends the page with `complete = 0` and a log line. `kind=owner` keeps
the by-id listing.

## 19.5 Tests

- `z6s_test`: FIPS vectors one-shot and streamed in odd pieces; a container round trip
  with a 3 MB record, an empty section, alignment, metadata; a flipped byte fails
  exactly its section; a truncated file fails to open; an unclosed writer leaves no
  file; a frame that overruns its body.
- `checkpoint_test`: record round trips (embedded-sized values, empty range,
  truncation/trailing/flag rejections); `read_range` on a 300-account store with a
  400-slot contract and a contract whose two slots share 10 keccak nibbles (found by a
  cached birthday search, so two leaves are really embedded): pages ascend, equal the
  sorted key set, every page's proof passes; `check_range`'s accept/reject matrix
  including the pinned interior-leaf limitation; a full export → import round trip with
  4 KB ranges, a 16 KB sort buffer and 64-row batches (spills and rotation run): root,
  meta, flat rows, code and raw trie rows identical, stub reads verified; a bounded file
  refused; a flipped byte fails before any write; a diff file and junk refused.
- `bal_recorder_test`: `hash_tree_root` of the empty list and of a two-account list
  against primitives written from the spec (and one level more or less is a different
  root); the RLP form's empty-list hash and a hand-laid 40-byte list; a stored row's
  layout; a Rig running withdrawals-only, two transfers plus a withdrawal, a contract
  deployed (SSTORE, nonce, code) and called in the same block, and called again in the
  next: addresses, indices, post-values against the database, the slot in
  `storage_changes` in the block that wrote it and in `storage_reads` in the one that
  only read it, the row's round trip, its stored hash (`rlp_hash`) and its on-demand
  SSZ root; the journal fallback after the row is deleted (index 0, no reads);
  `unwind_to` deleting rows (nothing stands in above the head); the rows pruned with
  the journal; a forkchoice reorg leaving the new branch's row at the height; a
  3-chunk row through the chunked table, replaced by a shorter one, then deleted.
- `bal_test`: the 136-byte fixture, the decoder's rejection matrix; two store round
  trips -- a world-based one (import at 1000, four committed blocks with a hot
  contract, fresh contracts with code, deletions with storage, slot clears: file ==
  `collect_diff`, keys == what differs between the worlds, per-block lists decode under
  EIP bounds and equal `block_access_list(n)`, apply lands on the independent root,
  `to < head` gives block-`to` values not the head's, diffs applied out of order are
  refused) and a pipeline one (a Rig executing real blocks with withdrawals and
  transfers; rows equal a reference node stopped at the same block).
- `checkpoint_test` also: `verify_range` on every page of every trie with and without `from`;
  the reconstruction's rejection matrix (dropped, altered and invented interior leaves, a
  dropped last leaf with `complete` set, leaves moved across the boundary, a too-early
  `from`, empty-range absence, the whole trie with and without a proof, the embedded-leaf
  contract); the import with `extent_dir` reopened through the region (every key read
  back, no account row below k in nodes_p, the WAL empty).
- `checkpoint_api_test` also: `kind=addr` and `kind=slot` pages cover every key exactly
  once in keccak order with small limits; empty complete pages past the end; a full-leaf
  account counted in `no_preimage`; `kind=owner`; the 400 matrix.
- `bal_recorder_test`: the hash tree root against primitives written from the SSZ spec;
  the RLP form and the empty list's keccak; a Rig executing withdrawals, transfers, a
  contract deployment and calls, with the stored list's indices, reads and post-values
  checked per transaction; rows deleted on unwind and pruned with retention; a reorg
  replacing a row; the journal fallback for a block without a row.
- `checkpoint_api_test`: every route's fields and envelope on a 40-account store with
  committed blocks; paging covers every account once and ends complete; code 404;
  preimage paging; `/diff` decodes and names the movers; the refusal matrix; the lease
  renewed by use, surviving a commit, dropped after idle, re-pinned at the new head;
  twenty concurrent range requests on one pin.

## 19.6 Measured (2026-10-21, the live schema-3 store, block 26,239,899)

**A bounded export** read-only beside the running node (`--max-account-ranges 5
--only-owner` USDT, `0x1a2a1c93…` (a damaged trie, §18.3) and `0x958c4118…` (embedded
leaves)), 512 KB ranges:

| | |
|---|---|
| account ranges | 5 ranges, 24,481 accounts |
| storage | 3 owners, 38,704,173 slots, 3,554 ranges |
| file | 4.32 GB |
| wall / CPU | 6 min 55 s / 44 % of one core (the walk is read-bound) |
| peak RSS | 5.8 GB (mapped pages count; the sorters hold 2 × 128 MiB) |
| incomplete | 2 owners, both real |

The two stops: `0x1a2a1c93…` at `2e1f38`, "row missing" -- the position the flipped owner
byte of §18.3 makes unreachable; and USDT (`0xdac17f…`) at `d56624ba`, "row hash
contradicts its parent" -- **a ninth flipped byte, not previously known**: the row's
RLP (a leaf holding a max allowance) keccaks to exactly the reference its parent holds,
`eac7252ef477792b…`, while the stored fingerprint reads `eac7252ef477712b`: byte 7,
0x79 → 0x71, bit 3 cleared, the same signature as every other flip. The schema-2
checkpoint copy from nuc-t holds the same wrong 32-byte hash over the same correct
payload (`/mnt/nodes_legion/z6m-tools/rowat2`), so it is in the production lineage,
not a conversion artefact. The audit could not see it (the leaf pairs with its slot);
the walk did, because a walk checks every row against its parent. Repaired the same day
(§18.3: the row is a stub; its fingerprint was rewritten to `eac7252ef477792b` with the
node stopped and verified). Until then a read of that position failed its fingerprint
check, and a block touching that slot would have been answered INVALID under
`--no-hash-nodes`.

**The API** on the restarted node, first calls after a cold pin (one range each,
`curl` on the loopback):

| route | bytes | time |
|---|---|---|
| `/checkpoint` | 330 | < 1 ms |
| `/checkpoint/accounts?from=0` | 529,399 | 1.28 s |
| `/checkpoint/storage?account=<USDT>&from=0` | 518,260 | 1.51 s |
| `/checkpoint/code?hash=<USDT code>` | 11,075 | 0.3 ms |
| `/diff?from=head−50&to=head` (collapsed) | 2,501,686 | 2.95 s |
| `/diff/block/<head>` | 140,035 | 13 ms |
| `/diff?from=1&to=2` | 416, `{"error":"from is below the retention window: earliest 26239442"}` | |
| `/checkpoint/accounts?from=zz` | 400, `{"error":"from: expected a 32-byte hex key"}` | |

**After the gaps were closed** (same store, the node restarted on the new binary, first
calls):

| route | bytes | time |
|---|---|---|
| `/checkpoint/preimages?kind=addr&from=0&limit=1000` | 52,089 (1,000 records, ascending, `no_preimage` 0) | 2.7 ms |
| `/checkpoint/preimages?kind=slot&account=<USDT>&from=0&limit=1000` | 64,089 (1,000 records, `no_preimage` 0) | 4.3 ms |
| `/diff/block/<head>` (the recorded list, with reads and indices) | 188,740 | 0.2 ms |

A preimage page is two orders cheaper than a range of the same leaf count: one row
read per node and no flat-row reads. The recorded per-block list is ~30 % larger than
the journal-derived one it replaced (reads and per-transaction entries).

**The recorder's cost, A/B on the same evening** (`--no-bal` then the default, 120 live
blocks each, the audit's reader gone for the second run and for the last half of the
first; p50 ms):

| | recorder off | recorder on |
|---|---|---|
| commit wait | 185 | 223 |
| put loop (`commit_block`) | 126 | 139 |
| mdbx commit | 53 | 55 |
| row work on its own thread (`us.bal`) | - | 2.0 |
| pipeline | 149 | 151 |

So the recorder adds ~2 ms of off-thread work and ~13 ms to the put loop (six 32 KB
chunks and the journal-side prune), ~40 ms to the commit wait at p50. Both runs sit far
above the morning's 90 ms quiet-disk control with the same flags minus the recorder;
the difference is not isolated here. The leading candidate is the page cache: the
audit's pass over 2.27 B rows and its 11 GB mapped slot file had just evicted the
node's working set, and the put loop copy-on-writes pages the prefetch no longer finds
warm. A rerun after a few hours of steady running is what settles it.

A cold 512 KB range costs about 1.3 s: ~7,000 leaves, each a stub whose flat row is
read to rebuild the leaf RLP, on a page cache the node's own working set owns. The
envelope's block (`u64` first) was the pinned head, 26,239,954, two blocks past the
`/checkpoint` reply that preceded it, which is the re-pin the envelope exists to show.
A full checkpoint of mainnet at this rate (591 M account rows, 2.27 B storage rows)
is on the order of a day of walking and ~280 GB; it was not run.
