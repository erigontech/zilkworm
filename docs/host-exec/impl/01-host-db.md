# 01 — `HostDb`: mdbx, tables, transactions

`zilk_core/node/host_db.{hpp,cpp}` · depends on 00 · consumed by 03, 04, 06, 08, 09

The only unit that knows mdbx exists. Everything above it sees §0.2.

## 1.1 Table layout

| DBI | Flags | Key | Value |
|---|---|---|---|
| `accounts` | — | `addr[20]` | `AccountRow` encoded (§0.1), 4–105 B |
| `storage` | `DUPSORT`, `DUPFIXED`(no) | `addr[20]` | `slot[32] ‖ value[1..32]` |
| `code` | — | `code_hash[32]` | bytecode |
| `nodes` | `DUPSORT` | `hash[0..8]` | `refcount:u32 ‖ rlp` — unit 02 |
| `headers` | `INTEGERKEY` | `block_num:u64` | header RLP |
| `canonical` | `INTEGERKEY` | `block_num:u64` | `block_hash[32]` |
| `undo` | `INTEGERKEY` | `block_num:u64` | `UndoRecord` encoded — unit 08 §8.6 |
| `witness` | `INTEGERKEY` | `block_num:u64` | MFBD bytes |
| `gc` | `INTEGERKEY, DUPSORT` | `block_num:u64` | `hash[0..8]` candidates — unit 02 |
| `meta` | — | ASCII name | value |

`storage` uses `DUPSORT` with the address as the key and `slot‖value` as the datum. mdbx stores
the 20-byte key once per account rather than once per slot, which is the −30 GB in design §7.3.
Duplicates are ordered by the raw datum bytes, and since the slot is the 32-byte prefix, that is
exactly slot order — so a cursor over one address walks its storage sorted, which unit 09's
export needs.

`headers` / `canonical` / `undo` / `witness` / `gc` use `MDBX_INTEGERKEY` with a native
`uint64_t`. Everything else compares lexicographically, which for fixed-width byte keys is what
we want.

## 1.2 Encoding rules

Storage values are **zero-trimmed** on write and zero-padded on read; a slot set to zero is a
row deletion, never a row of zeros. `AccountRow` uses the presence bitmap from §0.1, so an EOA
with nonce 3 and a 6-byte balance stores 1 + 1 + 6 = 8 bytes instead of 104.

Two invariants the encoder must enforce, because violating either silently corrupts state:

- **I-1** `decode(encode(x)) == x` for every `AccountRow`, including nonce 0 / balance 0 (which
  must still round-trip as a *present, zero* account, distinct from absent).
- **I-2** A trimmed storage value never has a leading zero byte, so encoding is canonical and
  two writes of the same value produce byte-identical rows. Without this the node store and the
  flat state can disagree about whether a block changed anything.

## 1.3 Transactions

```cpp
ReadTxn  begin_read()  const;   // MDBX_TXN_RDONLY, from the reader table
WriteTxn begin_write();         // serialised by mdbx's single-writer lock
```

The pipeline holds one `WriteTxn` for the duration of a block and commits once. RPC threads take
`ReadTxn`s freely; each is an MVCC snapshot pinned at the last commit.

**Reader lifetime is a real hazard.** A reader pinned for minutes holds back page reuse and the
map grows against the writer. Mitigations, all in this unit:

- `Options::max_readers` (default 128) and `Options::reader_max_age` (default 30 s).
- A watchdog on the writer thread calls `mdbx_reader_check()` before each block and logs any
  reader older than `reader_max_age` with the RPC method that opened it.
- `ReadTxn` carries the method name for exactly that log line.

`MDBX_SAFE_NOSYNC` between blocks with an explicit `mdbx_env_sync()` every `sync_every` blocks
(default 64) or on a clean shutdown. A crash loses at most `sync_every` blocks; recovery is unit
08 §8.7 re-executing from `meta.head`.

## 1.4 `commit_block`

```
commit_block(WriteTxn& w, const BlockWriteSet& s):
    assert s.number == meta.head + 1                       # I-3
    for (addr, row) in s.accounts:
        row ? put(accounts, addr, encode(row)) : del(accounts, addr)
    for (addr, slot, val) in s.storage:
        val == 0 ? del_dup(storage, addr, slot) : put_dup(storage, addr, slot‖trim(val))
    for (h, bytes) in s.code:      put_if_absent(code, h, bytes)     # content-addressed
    node_store_apply(w, s.nodes_put, s.nodes_unlink)                 # unit 02
    put(headers,   s.number, rlp(s.header))
    put(canonical, s.number, s.block_hash)
    put(undo,      s.number, encode(s.undo))
    put(witness,   s.number, s.witness)
    prune_windows(w, s.number)                # headers/undo/witness beyond retention
    put(meta, "head", s.number); put(meta, "head_hash", s.block_hash)
    put(meta, "state_root", s.state_root)
```

Ordering inside the transaction does not matter for correctness — mdbx commits atomically — but
`meta.head` is written last so a reader that somehow observes a torn state sees the *old* head
and simply serves stale data rather than inconsistent data.

**I-3** `s.number == meta.head + 1`. The pipeline is responsible for unwinding first if the CL
moved the head backwards; `commit_block` refuses rather than papering over it.

**I-4** `code` is insert-only. A `put` over an existing code hash is a keccak collision and must
`return kDbCorrupt`, not overwrite.

## 1.5 `unwind_to`

```
unwind_to(WriteTxn& w, BlockNum target):
    require target >= meta.head - retention        else kNotFound  (too deep, resync)
    for n from meta.head down to target+1:
        u = decode(get(undo, n))                   else kNotFound
        for (addr, pre) in u.accounts:  pre ? put(accounts, addr, pre) : del(accounts, addr)
        for (addr, slot, pre) in u.storage: pre ? put_dup(...) : del_dup(...)
        del(headers, n); del(canonical, n); del(undo, n); del(witness, n)
        # nodes are NOT touched: hash-keyed nodes are immutable, and the block's
        # writes become unreferenced garbage that unit 02 sweeps on its own schedule.
    put(meta, "head", target)
    put(meta, "state_root", get(headers, target).state_root)
```

Not deleting nodes on unwind is the design's stated payoff for hash-keying, and it is also what
makes unwind O(changed keys) rather than O(trie). The cost is that a deep reorg leaves the
orphaned branch's nodes in the store until the sweeper reaches them; unit 02 §2.5 covers the
refcount bookkeeping that makes that safe.

## 1.6 Sizing and options

```cpp
struct Options {
    uint64_t map_size      = 2ull << 40;   // 2 TB address space, lazily backed
    uint32_t max_readers   = 128;
    uint32_t sync_every    = 64;           // blocks
    uint32_t retention     = 512;          // blocks: undo + witness + headers + GC delay
    uint32_t page_size     = 4096;
    bool     read_ahead    = false;        // true only for unit 09's full scans
};
```

`read_ahead` matters: a full-domain scan wants it on, and app-level random reads want it off or
they thrash — the same reasoning Erigon's `dump_state` documents at
`cmd/integration/commands/dump_state.go:113`.

## 1.7 Failure modes

| Condition | Response |
|---|---|
| `MDBX_MAP_FULL` | `kMapFull`; the pipeline stops accepting payloads and answers `SYNCING`. Never partially commit. |
| `MDBX_TXN_FULL` (dirty pages) | Raise `Options::max_dirty` — a single block's write set is bounded, so this means a bad `retention` prune batch. Prune incrementally. |
| Corrupt page / `MDBX_CORRUPTED` | `kDbCorrupt`, refuse to continue, point at unit 09 reimport. |
| Process crash mid-block | mdbx rolls the transaction back; `meta.head` is the last committed block. |

## 1.8 Tests

- **unit** — `AccountRow` round-trip incl. zero-nonce/zero-balance and the EOA/contract bitmap
  paths (I-1); storage trim/pad canonicality (I-2); `code` double-put rejection (I-4).
- **integration** — open a temp env, commit 100 synthetic blocks, `unwind_to` an arbitrary
  earlier block, re-commit a different chain, assert flat state matches an independently
  computed expectation. This is the test that pins §1.5.
- **integration** — kill -9 mid-commit under `SAFE_NOSYNC`, reopen, assert `meta.head` is a
  clean block boundary and the flat state matches that block.
- **stress** — 200 concurrent readers against a committing writer for 10 000 blocks; assert no
  reader observes a partial write set and the map does not grow monotonically.
