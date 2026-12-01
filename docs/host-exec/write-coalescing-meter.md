# Write-coalescing meter (node/write_coalescing.hpp)

Question: how much of a block's database writes would a node that commits the trie only every K blocks still have to do?
z6m commits every block; the path-keyed trie node table is most of what a block dirties, and a position (owner, path)
that block N rewrites was very often rewritten by N-1 .. N-7 (the top of the account trie, hot contracts' storage tries).
A K-block batch writes each such position once. What remains is the cold tail. The meter counts both parts per landed
block. Off unless `--coalesce-meter on`.

## Per-block members

| member | meaning |
|---|---|
| `nodes` | distinct trie positions the block wrote (`BlockWriteSet::nodes_put`, one mdbx row each) |
| `new8`, `new32` | of those, positions none of the previous 8 / 32 blocks wrote |
| `age[a-1]` | positions whose previous write was exactly `a` blocks ago (a = 1..32); `nodes - sum(age) = new32`, `new8 = nodes - sum(age[0..7])` |
| `acct_*`, `slot_*` | the same for flat account rows and storage rows |
| `unlink` | `BlockWriteSet::nodes_unlink.size()`; not metered (a hash of a gone node, not a position; `commit_block` acts on it only with the hash-keyed table on) |
| `dirty_kb`, `retired_kb` | bytes of pages mdbx says the commit dirtied / replaced (`mdbx_txn_info`, read before the commit): the measured baseline. Excludes pages spilled early, the freelist and meta pages |
| `hist` | blocks immediately before this one the meter saw (0..32). `new8` over-counts below 8 and `new32` below 32: use windows with `hist == 32` (a restart, reorg, failed commit or gap starts it over) |

## Reading it

- `sum(new8)/sum(nodes)` over consecutive blocks is the share of node-row writes left if each is merged with a write of
  the same position in the 8 blocks before it; `1 - share` is the saving. That is the best a K = 8 batch could do.
- A batch commits at a fixed block, so its i-th block merges only with the i blocks before it in the batch. The number to
  quote is `CoalesceReport::batched_writes(K) / K` per block, from the age histogram.
- Rows are not bytes: positions are scattered, so a row is about a page; `dirty_kb x share` estimates what a K-batch would
  dirty (the leaf page of a key is not visible to the meter).

## How (`RecencyTable`)

- Open addressing, linear probing, one 64-bit slot per key: high 40 bits of the key's hash (identity) and low 24 bits of the
  block number last written; age is the difference; 0 is empty; the home slot comes from the same 40 bits, so a rebuild
  needs no key.
- Equal 40 bits are one key: a new key is taken for an old one with probability entries / 2^40 (about 1 in 10^6 at a million
  entries; about one position per hundred mainnet blocks, share error ~1e-6).
- One probe per row beats a merge against 32 sets (~10 ms for 30k positions). Entries older than the window stay until the
  next rebuild (they answer "not in the window"); a rebuild keeps live ones and resizes to half full. Memory is bounded (8 MB
  for the node table to begin with, 64 MB at most). Cost: ~1 ms for 24k positions, 2k accounts, 3k slots; a rebuild every
  few dozen blocks ~15 ms.
- Not thread-safe; `begin_block(n)` once, then `touch()` per key.

## Where it runs

- `observe()` runs on the commit thread after the block landed: it counts only blocks the database holds and adds nothing to
  payload latency at the tip. The next block's VALID line carries the report (`BlockPipeline::execute` reads it after
  joining the commit; `"block"` says which).
- With blocks back to back (catch-up) the next `execute()` waits for the commit thread and the meter's ms is part of that
  wait (`us.parts.commit_wait`; `prev_commit` is not). With `--sync-commit` the meter's ~1 ms comes before VALID and the line
  carries the block's own report.
- A block that does not follow the last (reorg, replay) starts the window over; a gap leaves the history with `hist` 0.
  Nothing here throws into the caller.
