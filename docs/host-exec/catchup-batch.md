# --catchup-commit-batch

Catch-up blocks run back to back on an in-memory overlay (`CatchupBatch`, `node/catchup_batch.hpp`) of the uncommitted blocks'
writes; the overlay lands in batches of N blocks (or at a memory bound) on a flush thread.

| thread | role |
|---|---|
| engine | `append()` per valid block (after `execute()` released its readers): moves the write set to `pending`, copies rows into the overlay maps, wakes the flush on a trigger |
| flush (`flush_loop_`) | commits `pending` in chunks of 64 blocks: one write transaction per chunk, `HostDb::commit_block` per block in order. Not started in no-commit mode |
| witness (`witness_loop_`) | with a witness store: persists staged witnesses in block order at staging pace |

## Overlay

- Read by the next block's readers (serial, spec workers, folds, prefetch, pool) via `begin_read_overlay` (`host_db.hpp`);
  write transactions, diff/unwind and RPC readers read the database only.
- Sharded maps, per-shard mutex, `shared_ptr` values.
- A landed chunk leaves `pending`; its rows stay until the engine thread's `reclaim()` between blocks (an older reader snapshot needs them).
- Two generations per shard: appends go to `cur`, reads ask `cur`, then `old`, then the database.
  `reclaim()`: nothing pending or in flight -> drop both; else drop `old` once `blocks_landed >= old_mark` (blocks appended when it
  froze), then freeze `cur` as the new `old`. Rows held (cur+old, blocks) <= 2 x (peak unlanded blocks) + one chunk, at any lag (tested).
- Snapshot rule: a block's snapshot opens after `reclaim()` returns, so it sees every landed commit; the pool's older round may
  read a stale database row, but its speculation is discarded and its flat fills are epoch-guarded (`reclaim` runs `bump_epoch` under `mu_` after the landed check, before each drop).
- `AccountState::wiped` (a delete cleared the slots) stops a slot read falling through to an older generation or the database.

## Failure and crash

- A flush failure aborts its transaction and abandons the batch: overlay and `pending` dropped, caches invalidated, head back
  to the database's, staged witnesses erased (`WitnessStore::erase`). Catch-up re-executes the lost blocks.
- The meta head is written in each block's own transaction: a crash leaves a prefix; restart is at the last landed chunk's head.
- A witness persisted for a block the database does not hold yet is the per-block path's hole too, bounded to a block or two.

## No-commit mode (`--catchup-commit-batch 0`)

- Every block joins the overlay, nothing is committed (no flush thread, `sync()` no-op, the destructor drops `pending`);
  the store refuses writes (`Options::never_commit`, `kDbNoWrite`).
- No side channel: no witness store, cache-persist dump or diff file (`--save-diff` skips with a journal gap).
- `append` stamps the last-commit time and fires `after_commit` as a landing would (`on_append`).
- For A/B of identical payloads without a rewind. The node says so loudly at startup.

## Caps

- Explicit N: the cap is only the append trigger; the flush lags freely and `over_mem_bound` bounds the overlay.
- Auto (bare line, `auto`, or `--catchup-commit-mem-gb auto` alone): the block cap holds at every block start
  (`over_block_cap` / `flush_to_cap`), so a crash replays at most `kAutoBatchBlocks`; the memory bound follows the machine (`memory_budget.hpp`).
- The byte bound waits only until the overlay is under it (`flush_to_bound`), never for the whole backlog (that held
  `EngineApi::mu_` and stalled every newPayload for minutes).
- A parked catch-up loop calls `arm_flush()` (arm, do not wait); a drain failure stands in `err_` for `take_error()`.

## Flag resolution (`resolve_catchup_commit`)

| command line | batch | bound |
|---|---|---|
| bare, or `--catchup-commit-mem-gb auto` only | auto cap | auto |
| explicit batch | its value (0 no-commit, 1 per-block, N batches) | fixed unless `auto` |
| `--verify-account-trie`, batch defaulted | 1 (the cross-check needs the database's root under every block) | off |

`CatchupCommitChoice::batch_auto`: the node chose the shape (no batch flag, or `auto`).
