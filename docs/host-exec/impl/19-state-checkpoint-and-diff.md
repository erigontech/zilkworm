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

Code hashes go through a third sorter (32-byte records, deduplicated on the merge, the
code read inside the merge callback) rather than a vector: one per contract account, tens
of millions on mainnet. With `--checkpoint-dir <dir> [--chunk-bytes n]` every section is
a `SectionOut` over its own `z6s::Writer`, recreated per chunk: the rotation check
(`bytes_written + record + 4 KiB slack > chunk_bytes`) runs before a write and never on
an empty chunk, each closed file is re-read for its SHA-256 (the writer patches the
header last, so the hash cannot stream), logged as `{"export":"chunk",...}` and listed
in `manifest.json` (design §2) with its record count, bytes and first/last key or owner;
`CODE` assembles `hash ‖ len ‖ code` into one record so one call carries the key, `PREA`
and `PRES` write from inside the merge callbacks with a captured failure, `HDRS` never
rotates. The sort spill is `<dir>.tmp`, a sibling. `ExportReport::files` counts the
files (1 for a single file), `bytes` sums them. `--at-boundary n` opens the read
transaction only at a head that is a multiple of `n` -- the node writes its diff files
for `(k·n, (k+1)·n]`, so a published checkpoint must sit on a boundary for the chain to
start at it -- polling every 250 ms (a head is held ~12 s) up to
`ExportOptions::at_boundary_wait_s` (4 h; then `kNotFound`), with one
`{"export":"waiting for boundary",...}` line.

**The parallel storage walk** (`--storage-threads n`, `ExportOptions::storage_threads`; 0
= half the cores capped at 8, 1 = the single-threaded walk). One thread walking the
storage tries is bound by the latency of its dependent reads, not by the NVMe (§19.6), so
N worker threads walk the owners in parallel. *The snapshot rule:* inside the same
attempt that opens the main read transaction (the `at_boundary` loop), every worker
begins its own read transaction on its own thread (mdbx binds a transaction to the thread
that began it, so the pool runs begin/read/abort on the worker; a start barrier
sequences the phases) and reports the head and the mdbx txnid it sees; unless all N+1
agree -- the same head, the same txnid, on the boundary when one is asked for -- every
transaction is dropped and the attempt repeats after 250 ms (one `{"export":"snapshot
moved while opening the workers; retrying"}` line). That check is the correctness
guarantee; the workers' transactions then stay pinned through the account section.
*Blocks:* the work unit is the owner; ids are handed out in blocks of
`storage_block_ids` (4,096) from a counter, and a worker walks its block in id order
with exactly the single thread's per-owner logic (`StorageWalker::walk_owner`: the
`--only-owner` filter, gone and empty-root accounts skipped, the `from` chain, the
unresolvable-row stop and `key_after_prefix` resume, the missing-preimage resolution
through `storage_of`), on its own transaction (`reset_scratch` per range), so an owner's
ranges stay contiguous. *Writer order:* a block's output is a stream of entries (`tag ‖
len ‖ owner ‖ first ‖ last ‖ range record`, or a stop entry with the owner id and the
reason); the main thread is the writer, consuming blocks strictly in index order through
a reorder buffer (`StorageBlocks`) into the one `SectionOut`, which also emits the
`storage walk stopped` lines and `incomplete` entries in id order; a worker may claim
block k only while k < next-to-write + 2N, so a fast worker cannot run away from a slow
block (USDT alone is one owner). *Spill rule:* a block past `storage_spill_bytes`
(64 MiB) in memory continues in `<tmp>/blk-<k>.strr`, which the writer streams back and
deletes with the block; in-flight memory is thus at most 2N × 64 MiB. *PRES:* each worker
owns its own `ExternalSorter` (128 MiB each) for the slot preimages; after its last block
it merges that sorter into `<tmp>/pres-run-<i>.bin`, and the section is one k-way heap
merge over the N runs (`merge_sorted_runs`) with the existing dedup by slot hash --
the same ascending stream the single sorter yields, since equal keys carry equal
payloads. Counters (`owners`, `slots`, `storage_ranges`, `proof_nodes`,
`slot_no_preimage`) accumulate per worker and are summed; any error in a worker or the
writer sets an abort flag every wait wakes on, the first error is the export's, and the
pool joins before the function returns. The phase logs `{"export":"storage
walk","threads":N,"owners":M}` first and the usual `{"export":"storage",...}` line last;
`options.storage_threads` is in the metadata. With `storage_threads` 1 nothing of this
runs: the main thread walks the ids itself through the same `walk_owner`, and the test
("the parallel storage walk writes the same bytes as one thread") holds the STRR and PRES
section bodies of 1 and 4 threads byte-identical, single file and 16 KiB chunks alike,
spills included, and the `incomplete` report identical over a deleted storage row.

**Accounts from the flat table** (`--accounts-from-flat`,
`ExportOptions::accounts_from_flat`). The walk reads the account trie under one pinned
mdbx read transaction, but the rows at depth ≥ `extent_k` (5) live in the extent region
(impl/18 §18.5, `extent_store.hpp`), which the node patches in place under a seqlock: no
MVCC, so beside a running node the walk's parents (depth < 5, from the snapshot)
contradict the region's current rows. The full export of 2026-10-22/23 stopped 148,058
of its 153,254 account ranges with "row hash contradicts its parent at
accounts/<exactly 5 nibbles>" (the walker's `read_row` check) and its account chunks
were incomplete; the storage tries, wholly in `nodes_p`, walked fine. With the flag the
account section comes from the flat `accounts` table instead: `for_each_account`
pushes `keccak(addr) ‖ addr ‖ nonce ‖ balance ‖ code_hash ‖ storage_root` (156 B) into
an external sorter keyed by the keccak (~92 GB of spill for mainnet's 591 M rows, beside
the output), and the merge rebuilds every leaf with `synth_account_leaf` -- the function
a stub read rebuilds it with, so the bytes are the trie's own (`AccountRow` carries the
storage root: one pass, no join) -- cuts ranges at `range_bytes` as the walker does (a
full range is held until the next leaf or the end of the stream says whether it is the
last; `complete` only on the last; an empty table gives one empty complete range),
writes the preimage from the same record (`addr_no_preimage` is 0 by construction) and
the code hash into their sorters, and logs `{"export":"accounts from flat",...}`. The
ranges carry no proof: the header carries `kFlagUnproven` from `Writer::open` on
(every chunk file's header, the storage files' included, must equal file 0's), the
metadata's `options.accounts_from_flat` is true, and the importer -- `allow_unproven =
!require_proofs && (flags & kFlagUnproven)`, per range `proof.empty() ? check_range :
verify_range` -- runs `check_range` on each account range (ascending keys, nothing
more) and `verify_range` on the storage ranges, which keep their proofs and are still
reconstructed; the recomputed account root against the header's is the only proof for
the accounts. `z6m_import`'s default (`require_proofs` false) accepts the file;
`require_proofs` refuses it at the first account range ("range carries no proof").
Without the flag, an export of a store opened with an extent region logs
`{"export":"warning",...}` before the walk.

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

The importer reads through a `Source` -- the header, the metadata object, the readers
and, per section kind, the bodies in file order -- opened either from one file
(`open_single`, today's checks, plus a refusal of a file whose metadata carries `chunk`)
or from a directory (`open_dir`, `--checkpoint-dir`). `open_dir` checks the cheap things
first: `format` is `z6s-chunks/1`, `meta.bounded` is false, all six kinds are listed,
indices are contiguous from 0 and every `path` equals `<stem>-NNNN.z6s` (which is also
the path-escape check), every file exists at the listed size; then per file it opens the
reader (the fd is closed once mapped, so ~150 mappings hold no descriptors while the
sorters merge), requires the header fields equal to the first file's, exactly one section
of the listed kind with the listed count, chunk metadata matching, and
`Reader::verify_file`, one pass over the mapping in 1 MiB steps feeding the whole-file
and the section digest together; `PREA`/`PRES` files' first and last records must be
the manifest's `first_key`/`last_key` (lookups are routed by them, so a tampered manifest
cannot misroute), account files must ascend (`last_key(i) < first_key(i+1)`), storage
owner fields are diagnostic only (owner-id order is not keccak order). Lookups go
through `MultiSorted`, a `SortedSection` per file with a cached file index that advances
with an ascending key stream and restarts by a search over the last keys when a key falls
back (`find_any` is that search plus a binary search); the range loops read a
`ChunkCursor`, a `RecordCursor` that moves to the next body when one ends cleanly, with
the owner machine, `from`, the trie and `finish_owner` outside it so a file boundary is
invisible to the gap check; rejection lines carry `"file":N`. Single-file mode is the
one-body case of both, so the loops are the same code. Logged on open:
`{"import":"chunks","files":N,"bytes":N}`.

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

**What `read_diff` checks of the headers** (beyond the section checksums, the CODE
keccaks and the metadata's `to` root). `HDRS` must be exactly from+1 .. to, and it must
be the chain the container header names: keccak of the last header's RLP equals the
header's `block_hash` (the file's claim about which block it ends at is the block it
carries, not a free field), the last header's `state_root` equals the header's
`state_root` (the root the fold is checked against is the one that block committed to),
and every header's `parent_hash` is the hash of the one before it (the from+1 .. to
headers are one chain, so the first header's `parent_hash` names the base block). That
first `parent_hash` is handed on as `DiffSet::from_block_hash`, and `apply_diff_set`
refuses (`kBadPayload`, after the head-number check and before the root check) unless the
store's `head_hash` is it: a store at block N of another chain -- a fork, a header that
differs only in its timestamp -- has the number, and can have the root, but not the
hash. The prefix form (`.dhdrs`) carries no chain and leaves the field unset; the check
is on the `Z6SD` path, which is what `z6m_diff apply` and `z6m_reconcile` use. Each
refusal logs the block and both hashes.

### Saved as the node runs

`z6m_node --save-diff <dir>` (`diff_saver.hpp`) keeps a trail of these files: for every
boundary `b` that is a multiple of `--save-diff-every` (default 1000), the collapsed diff
of (b - every, b] as `dir/diff-<from>-<to>.z6s` (decimal, unpadded), written by
`write_diff` on a thread of its own once the head is `--save-diff-lag` (default 96)
blocks past `b` -- `after_commit` only enqueues; the worker takes its own read
transaction per file, writes to a `.tmp` name and renames. A file is only as canonical
as the lag makes it: a reorg deeper than the lag can unwind a block the file ends at,
and when the head re-crosses that boundary the worker rewrites the file (the name is the
range; a file whose header's block hash is the canonical hash of `to` is left alone).
The range comes from the undo journal, pruned at head - retention, so the node refuses
to start unless `--retention >= every + lag + 64`; a range the journal does not cover
anyway -- blocks landed by a range apply write no undo, and a boundary that was pruned
before the worker got to it (the node starts with the newest boundary only, no backfill)
-- is skipped with a `{"diff_saver":"skipped","why":"journal gap",...}` line, every
other outcome with a `written` or `failed` line; the counts appear in the node's status
and shutdown lines. `run-z6m-node.sh` turns it on with `SAVE_DIFF_DIR`, which also
raises retention to `RETENTION` (default 1200).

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
| `GET /diff/block/<n>` | that block's stored SSZ list; 416 outside retention or when no row was recorded (pre-Glamsterdam) |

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
account table in synthesized stub leaves. The pinned reader has the walk's hazard
(§19.2, "Accounts from the flat table") for the account ranges that reach the extent
region: the rows at depth ≥ `extent_k` are patched in place beside the pin, so a deep
page's rows can contradict the parents the pin saw; not addressed in this round.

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
  Chunked: the same store exported as 16 KiB chunks of 4 KiB ranges round-trips through
  its manifest (accounts, storage and slot preimages each across several files, the
  400-slot contract straddling two storage files, preimage and account files in key
  order, every file a one-section container with the first file's header and the
  manifest's size, count and whole-file SHA-256, `files`/`bytes` as reported, the
  directory holding nothing else, the tmp sibling gone, a second export into the
  directory refused) and imports to the identical store (`expect_identical`, shared
  with the single-file round trip); a sha256 altered in the manifest and a byte flipped
  in the middle of `storage-0001.z6s` are each refused with the head at 0 and no header
  written; a removed middle file is refused before any write; a bounded chunk directory
  is refused; the single-file importer refuses a lone `accounts-0000.z6s`. `at_boundary`:
  a head on the boundary exports at once, one off it with a zero wait fails `kNotFound`
  and leaves no file.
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
checkpoint copy from the bench host holds the same wrong 32-byte hash over the same correct
payload (`<tools-dir>/rowat2`), so it is in the production lineage,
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
chunks and the journal-side prune), ~40 ms to the commit wait at p50. The 185 ms of the
recorder-off run is the day's ordinary figure for this configuration, not an anomaly:
the morning's 90 ms was the first 120-block window of the same binary and flags, and
over all 1,410 blocks of that run the commit wait's p50 was 167 ms. The recorder's cost
is the delta between the two runs, nothing more.

A cold 512 KB range costs about 1.3 s: ~7,000 leaves, each a stub whose flat row is
read to rebuild the leaf RLP, on a page cache the node's own working set owns. The
envelope's block (`u64` first) was the pinned head, 26,239,954, two blocks past the
`/checkpoint` reply that preceded it, which is the re-pin the envelope exists to show.
A full checkpoint of mainnet at this rate (591 M account rows, 2.27 B storage rows)
is on the order of a day of walking and ~280 GB; it was not run.

**Finding (2026-10-22/23): the full export's account walk beside the running node.**
Run read-only with `--extent-dir` against the live store, `--checkpoint-dir`, 512 KB
ranges. The account walk produced 366,552,293 leaves in 153,254 ranges, 20 chunk files,
38 GB, in about 8.5 h at the cold rate (~12 k leaves/s) before it was stopped --
and 148,058 of the 153,254 ranges had ended with "row hash contradicts its parent at
accounts/<exactly 5 nibbles>", the position where the walk crosses from the `nodes_p`
crown (the pinned snapshot) into the extent region (patched in place, the node's current
rows): every such range stopped at its first region row, and the account chunks were
incomplete. The storage tries, wholly in `nodes_p`, walked without a stop. The fix is
`--accounts-from-flat` (§19.2): the account section from the flat table, keccak-sorted,
unproven, the importer's recomputed root its check; the storage ranges keep their
proofs.

**The storage walk, one thread (2026-10-23, the same store, beside the running node).**
The STRR phase of the full export (owner ids in order, each a handful of dependent cold
page reads) ran at 14 % of one core, 33 MB/s from the NVMe with IO pressure under 10 %,
~1,700 small owners/s and ~5 MB/s of STRR output -- about 6 h for mainnet's owners. The
big tries walk at 90-125 k slots/s: USDC, 18.2 M slots, 205 s with `--read-ahead`;
WETH, 7.2 M slots, 58 s without. Readahead is no lever (the reads are dependent, not
sequential; measured, no gain); one thread simply cannot issue reads fast enough for
the drive, which has headroom. Hence `--storage-threads` (§19.2).

parallel: <to be measured>

## 19.7 Reconcile

`z6m_reconcile` (library `reconcile.hpp`) brings a store to the head a directory of
diff files reaches, from a checkpoint when the store does not exist yet:

```
z6m_reconcile --db <store> [--checkpoint-dir <dir> | --checkpoint <file>] --diffs <dir>
              [--extent-dir <dir> --extent-k 5] [--tmp <dir>] [--sort-buffer-mb N]
              [--to <block>] [--dry-run] [--beacon <url>] [--warm-threads N]
              [--stub-storage-leaves] [--dirty-pages <n>]
```

**The store.** Opened exclusively (`HostDb::Options::exclusive`, mdbx's
`MDBX_EXCLUSIVE`: the open fails with `MDBX_BUSY` if any other process has the
environment open, and keeps every other process out while this one holds it) and with
the hash-keyed node write off. `z6m_diff apply` opens the same way. When the `--db` file
does not exist and a checkpoint is given, it is built first with `import_checkpoint`
(opened as `z6m_import` opens it: storage stubs on, no extent region on the handle, the
region built in bulk by the importer when `--extent-dir` is given), then released and
reopened with `--extent-dir` for the applies. The file's absence is what decides, not the
meta: a store with a region cannot be opened to read its meta without the region, and a
fresh store opened with one gets its `extent_k` stamped on open, which the importer's
bulk build must not find. An existing file is opened as given; a head of 0 is fatal
(remove the file and give a checkpoint). The resulting store has no hash-keyed node
rows, like any imported one: the node runs it with `--no-hash-nodes` from its first open.
New storage leaves are written as stubs in the run that imports the checkpoint and with
`--stub-storage-leaves` otherwise, as the node's flag of the same name.

**The chaining rule.** `--diffs` is scanned for `diff-<from>-<to>.z6s` (decimal); each
file's container header is read (no body is read or verified at this point) and must
agree with its name. Sorted by `from`, the files ending at or below the head are dropped;
the first remaining must start at the head and each next one where the previous ends. A
second file from the same base (a re-export) is skipped, not a gap. With `--to` the chain
must end at a file whose `to` is exactly that block (a `--to` at or below the head is
nothing to do). A gap anywhere in that chain -- before `--to`, or before the last file
without it -- refuses the run before anything is applied: one line,
`{"reconcile":"gap","head","expected_from","found"}` (`found` 0 when no file follows),
exit 2. Nothing chains first and then stops; the plan is all or nothing, so a store is
never left at a block the operator did not ask for because a later file was missing.

**The run.** `--dry-run` prints the plan (`{"reconcile":"plan","head",...,"files":[{file,
from, to, block_hash, state_root}]}`) and exits 0, building nothing: on a store that does
not exist the plan starts at the checkpoint's own header block. Otherwise each file goes
through `bal::apply_diff` -- `read_diff`'s checks (§19.3) and `apply_diff_set`'s refusals,
one transaction per file -- with a line per file,
`{"reconcile":"applied","from","to","block_hash","state_root","accounts","slots","nodes","seconds"}`,
and `{"reconcile":"done","head","block_hash","state_root","files","seconds"}` at the end.
Exit 0 on success (also when there was nothing to do), 1 when the import, the open or an
apply failed (`{"reconcile":"failed","error",...}`; the store stays at the last good
block, since each apply is one transaction), 2 on a gap.

**The beacon comparison.** With `--beacon http://host:port`, after the last apply the
head block's slot is found as `cl_fetch` finds it (`BeaconSource::slot_for_block`: an
estimate from the CL's head corrected downward, empty slots stepped over) over
`GET /eth/v1/beacon/blinded_blocks/{slot}` -- the blinded block carries the execution
payload *header*, which a consensus client keeps for every block it retains, where
`/eth/v2/beacon/blocks` would have it rebuild a pruned payload from its execution client
-- and the header's `block_hash` and `state_root` are compared with the store's:
`{"reconcile":"beacon","ok":bool,"block","slot","block_hash":{store,beacon},"state_root":{store,beacon}}`,
or `"ok":false` with an `error` when the CL could not answer. It never changes the exit
code: the applies already proved every root; this says whether the chain they prove is
the one the consensus client follows, and the operator reads it. No TLS (http_client.hpp):
a remote CL goes behind a local terminator.

**`z6m_diff info --in <file>`** prints a checkpoint's or diff's container header and
section table as one JSON line (`kind`, `chain_id`, `from_block`, `block_number`,
`block_hash`, `state_root`, `timestamp`, `flags`, `sections:[{kind,count,len}]`) without
reading or checking the bodies. `z6m_diff apply` gained `--extent-dir` (a store with a
region is opened the way it was written; the trie writes route through the region on
their own) and the exclusive open.

**Tests** (`reconcile_test`): the chain rule over a sorted list (a duplicate base and an
overlap are not gaps, a real gap is, `--to` with no file ending there, a head inside a
file's range, everything below the head, `--to` already reached); a world imported at
1000 with storage stubs, exported as a single-file checkpoint, advanced twelve blocks with
chained headers and written as three four-block diff files: a dry run on a store that
does not exist plans three files and creates nothing; the run imports and applies all
three and the store's head, hash and root are the source's, the flat state is the final
world's and the trie verifies; a second run applies nothing; a run to `--to 1004`, then
`--to 1010` (no file ends there) refused, the middle file removed refused with
`expected_from` 1004 / `found` 1008 and nothing applied, the file restored and the run
reaching 1012; `read_diff` on the first file patched behind its checksum -- a flipped
byte (the checksum refuses it first), the last header's base fee changed with the
section's SHA-256 repaired (its hash is no longer the file's `block_hash`), a middle
header's `parent_hash` changed (the chain breaks), the last header's `state_root` changed
with the file's `block_hash` made to match (the root check) -- each refused with
`kBadSnapshot`; and `apply_diff` onto a store at the same block with the same root under
a header differing only in its timestamp refused with `kBadPayload` and nothing written,
while the same `DiffSet` with `from_block_hash` unset applies (the number and root alone
would have passed: that is the check's whole point).
