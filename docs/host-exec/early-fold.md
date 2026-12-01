# --early-storage-fold (default on; off where its prerequisites are off)

An account's storage fold starts once its last writing transaction is applied, on a fold thread, so the check after the serial pass folds only the late accounts.

| piece | where |
|---|---|
| tap | `ExecutionProcessor::apply_state_diff` tells `AppliedObserver::on_applied(index, diff)` after each applied diff (txs, block-start and block-end calls) |
| plan | `EarlyFolds` (node/early_fold.cpp): `pred_last[A]` = last tx whose published first capture writes A's storage; `unknown` = last tx with no capture yet |
| start | after tx t: A is written, `max(pred_last[A], unknown) <= t`, not tainted -> `FoldSlots::capture` (engine thread), queue to a fold thread |
| copy | `FoldSlots`: the written keys with pre-value and value (journal x db_initial x overflow); fold thread reads nothing of the live state |
| fold | `fold_rows` = `fold_account` over a copy; `EarlyFoldWorker` = one thread's snapshot (`open_early_backend`: the block's node cache, read with `NodeCache::get_locked` while the warming threads insert) |
| take | `DeferredFolds::finish`: `claim` per task (none / ready / running), non-early tasks run on the pool, `take` waits for running ones; merged as a worker's fold in walk order |

Invalidation (a started fold is void, the check folds the account as before):
- a later applied diff writes A's storage, gives A code, or deletes A (`late`, never an error)
- the fold ends unclean (missing node, stale position)
- the block's writes-only condition changed between the start and the check (`early` is not offered then)

The block's folds end before it is freed (`EarlyFolds::end` drains): they read its node cache. Fold threads stay off the engine's CPU and its SMT siblings.

Preconditions (else `early_fold_mode` 2): `--parallel-folds`, reuse table (a block of >= 4 txs), writes-only fold, host-backed state, forking sink.

Safe because:
- every storage write reaches `DirectState` through `apply_state_diff` -> `set_storage_slot`; the tap sees each one, so A unchanged after the copy <=> no diff wrote it
- a wrong prediction costs a fold's CPU, not a wrong root: `late` / `redone` count it
- the fold thread holds only its copy, its own read snapshot and a fork of the sink; the sink is joined on the engine thread in walk order

Meters (`us.parts`, only with the flag on): `early_fold_mode`, `_started`, `_used`, `_redone` (= started - used), `_late`, `_hook_us` (engine thread in the tap, `_snap_us` of it copying), `_work_us` (fold wall of used folds), `_wait_us` (check waiting for a running fold), `_writers` (accounts with storage writes in the loop), `_unknown` / `_unknown_begin` (txs with no published capture at the loop's end / begin), `_pf_skip` (slot jobs the prefetch left out: their account's early fold has read the paths).

Tests: `[early-fold]` (flat_cache_test: flag on/off pair, `first_write` hook makes every later write unpredicted, wrong-root probe), `[root-writes-only]` (chain_replay_test: random blocks, early folds from `FoldSlots` vs the serial fold, row for row).
