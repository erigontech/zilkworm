# Write-coalescing meter (node/write_coalescing.hpp)

Question: how much of a block's database writes would a node committing the trie only every K blocks still do? A trie position
(owner, path) block N rewrites was often rewritten by N-1..N-7 (top of the account trie, hot storage tries); a K-block batch
writes each once. The meter counts both parts per landed block. Off unless `--coalesce-meter on`.

## Per-block members

| member | meaning |
|---|---|
| `nodes` | distinct trie positions written (`BlockWriteSet::nodes_put`, one mdbx row each) |
| `new8`, `new32` | of those, positions none of the previous 8 / 32 blocks wrote |
| `age[a-1]` | positions last written exactly `a` blocks ago (a = 1..32); `nodes - sum(age) = new32`, `new8 = nodes - sum(age[0..7])` |
| `acct_*`, `slot_*` | the same for flat account rows and storage rows |
| `unlink` | `nodes_unlink.size()`; not metered (a hash, not a position) |
| `dirty_kb`, `retired_kb` | pages mdbx says the commit dirtied / replaced (`mdbx_txn_info`, read before the commit); excludes early spills, freelist and meta pages |
| `hist` | preceding blocks the meter saw (0..32); `new8` over-counts below 8 and `new32` below 32: use windows with `hist == 32` (a restart, reorg, failed commit or gap resets it) |

## Reading it

- `1 - sum(new8)/sum(nodes)` over consecutive blocks is the saving of merging each write with the 8 blocks before it: the best a K = 8 batch could do.
- A batch commits at a fixed block, so its i-th block merges only with the i before it: quote `CoalesceReport::batched_writes(K) / K` per block, from the age histogram.
- Rows are not bytes (scattered positions, about a page each): `dirty_kb x share` estimates what a K-batch would dirty.

## `RecencyTable`

- Open addressing, linear probing, one 64-bit slot per key: high 40 bits of the key hash (identity) + low 24 bits of the last
  block written; age = difference; 0 = empty; the home slot comes from the same 40 bits, so a rebuild needs no key.
- Equal 40 bits are one key: a false match has probability entries / 2^40 (~1e-6 share error).
- One probe per row beats a merge against 32 sets (~10 ms per 30k positions). Entries older than the window stay until a rebuild
  (keeps live ones, resizes to half full). Memory 8 MB to begin with, 64 MB at most. Cost ~1 ms per block (24k positions, 2k accounts, 3k slots); a rebuild every few dozen blocks ~15 ms.
- Not thread-safe: `begin_block(n)` once, then `touch()` per key.

## Where it runs

- `observe()` runs on the commit thread after the block landed, only for blocks the database holds; nothing is added to tip
  latency. The next block's VALID line carries the report (`"block"` names it).
- Back to back (catch-up), the next `execute()` waits for the commit thread and the meter's ms is in that wait
  (`us.parts.commit_wait`, not `prev_commit`). With the commit on the background thread its ~1 ms is off the reply; a per-block commit makes it part of the block.
- A block that does not follow the last (reorg, replay) restarts the window; a gap leaves `hist` 0. Nothing throws into the caller.
