# --catchup-commit-batch

Catch-up blocks execute back to back on an in-memory overlay (`CatchupBatch`, `node/catchup_batch.hpp`) of the
not-yet-committed blocks' writes. The overlay lands in batches of N blocks (or at a memory bound) on a flush thread.

## Threads

| thread | role |
|---|---|
| engine | `append()` once per valid block (after `execute()` released its readers): moves the write set to `pending`, copies rows into the overlay maps, wakes the flush on a trigger |
| flush (`flush_loop_`) | started with the batch (never in no-commit mode); commits `pending` in chunks of 64 blocks, one write transaction per chunk, `HostDb::commit_block` per block in order (the per-block commit's calls, fewer transaction boundaries) |
| witness (`witness_loop_`) | started when the batch has a witness store; persists each staged witness in block order at staging pace (a deep batch must not evict a staged witness before it persists) |

## Overlay

- Read by the next block's readers (serial pass, speculative workers, folds, key prefetch, pool round) through
  `begin_read_overlay` (`host_db.hpp`). Write transactions, diff/unwind paths and RPC readers read the database only.
- Sharded maps, per-shard mutex, `shared_ptr` values: a reader copies under the lock or sees a step older/newer state.
- A landed chunk leaves `pending`; its rows stay in the maps until the engine thread reclaims them between blocks
  (`reclaim()`): a reader whose snapshot predates the landing still needs them.

## Failure and crash

- A flush failure aborts its transaction (database as before) and abandons the batch: overlay and `pending` dropped,
  caches invalidated, head back to the database's, staged witnesses erased (`WitnessStore::erase` tombstones the log).
  Catch-up re-executes the lost blocks.
- `commit_block` writes the meta head in the block's own transaction, so a crash leaves a prefix; restart is at the last
  landed chunk's head and the rest comes from the consensus client.
- A witness persisted for a block the database does not hold yet is the same hole the per-block path has, bounded to a
  block or two.

## No-commit mode (`--catchup-commit-batch 0`)

- Every block joins the overlay; nothing is ever committed (no flush thread, `sync()` is a no-op, the destructor drops
  `pending`). The store refuses writes (`Options::never_commit`, `kDbNoWrite`).
- No side channel is written: no witness store, no cache-persist dump, no diff file (`--save-diff` skips with a journal
  gap).
- The pool's timing path is kept: `append` stamps the last-commit time and fires `after_commit`, as a landing would
  (`on_append`).
- Use: A/B of identical payloads without a rewind (kill, swap images, rerun). The node says so loudly at startup.

## Caps

- Explicit N: the cap is only the append trigger; the flush lags freely and its transaction overlaps the next blocks.
  The byte bound (`over_mem_bound`) bounds the overlay.
- Auto shape (bare line, `auto`, or `--catchup-commit-mem-gb auto` alone): the block cap is a promise at every block
  start (`over_block_cap` / `flush_to_cap`): a crash replays at most `kAutoBatchBlocks`. The memory bound follows the
  machine (`memory_budget.hpp`).
- The byte bound waits only until the overlay is under the bound (`flush_to_bound`), never for the whole backlog:
  waiting for the backlog on the engine thread held `EngineApi::mu_` and stalled every newPayload for minutes.
- A parked catch-up loop calls `arm_flush()` (arm the drain, do not wait): the drain's failure stands in `err_` for
  `take_error()`.

## Flag resolution (`resolve_catchup_commit`)

| command line | batch | bound |
|---|---|---|
| bare | auto cap | auto |
| `--catchup-commit-mem-gb auto` only | auto cap | auto |
| explicit batch | its value (0 no-commit, 1 per-block, N batches) | fixed unless `auto` |
| `--verify-account-trie`, batch defaulted | 1 (demoted; the cross-check needs the database's root under every block) | off |

`CatchupCommitChoice::batch_auto` is true when the node chose the shape (no batch flag, or `auto` given).
