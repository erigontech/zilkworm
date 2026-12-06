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

Meters (`us.parts`, only with the flag on): `early_fold_mode`, `_started`, `_used`, `_redone` (= started - used), `_late`, `_hook_us` (engine thread in the tap, `_snap_us` of it copying), `_work_us` (fold wall of used folds), `_wait_us` (check waiting for a running fold), `_writers` (accounts with storage writes in the loop), `_unknown` / `_unknown_begin` (txs with no published capture at the loop's end / begin), `_pf_skip` (slot jobs the prefetch left out; with `--fold-warm` on, only whose fold is done).

## --fold-warm <on|off|random> (default off)

The 32-wide prefetch of the written keys' paths (`root_writes_only`) leaves an account's slot jobs out when `EarlyFolds::covers` says its early fold was started and not voided -- whether or not the fold has read them. The fold thread that has not reached them then faults the paths one at a time.

With the flag on, `EarlyFolds::fold_done` replaces `covers` at that skip: the whole fold is `kDone` and, when `--fold-parts` split it, every part is `kDone`. A fold queued, running or stolen, or a split with a part still queued, has its written slots warmed 32 wide like any account's. The reads go into the block's node cache exactly as the prefetch's do (shard-locked inserts, `try_emplace`: a path the fold has read already is a no-op); no new cache, no output effect.

- `fold_warm` (the block's arm), `us.parts fold_warm_slots` (the slots it warmed that the flag off would have skipped). `early_fold_pf_skip` then counts only done folds' slots.
- Not covered: a fold `kDone` unclean (a missing node) is skipped; the check's redo reads what the fold read.

Tests: `[early-fold][fold-warm]` in flat_cache_test: a settled fold's slots skipped and a delayed fold's warmed, whole and as parts, off/on identical root/header/witness/BAL.

## --fold-parts <on|off|random> (default off)

A fold of >= 64 written slots (`kFoldPartsMinSlots`, pre-root not empty) runs as parts: one per first nibble of keccak(key) with an update.

| step | who |
|---|---|
| split (`FoldSlots::split`, one keccak a row) -> parts to the queue front, largest first | first fold thread to pop the account |
| `EarlyFoldWorker::run_part`: fold the part's rows over the whole pre-root | fold threads |
| `take_parts`: steal each queued part and run it here (`EarlyFoldWorker` over the engine's backend), then wait for the running ones | engine thread |
| `combine_parts`: root = pre-root with each part's slot; rows; counters | engine thread |

Equal to the serial fold because:
- run n's walk in the serial fold = the part's walk (a run reads/writes only lines below its slot of the root; positions are offsets).
- the serial seek from run n into run n+1 has lcp 0, so it is a function of run n: the part makes it (`GridMPT::set_part_mark`, any key of another nibble), then `NodeSink::mark()`. Last part: no seek.
- rows: before mark (`RunSink` -> fork), part after part; after mark (closing loop, held in order), last part first; then the root, once, if a part changed it.
- deletes: children only leave the root; final children >= 2 -> >= 2 all along -> no fold collapsed the root. Final < 2, a part whose own root collapsed, a part slot other than its own moved, an unclean part (missing node, hash fallback, stale position) -> nothing used, the check folds the account serially.
- counters: path checks and hits are the parts' sums less (parts - 1) (each part read and folded the root once).

Meters: `fold_parts` (the block's arm), `fold_parts_n` (parts of the folds taken), `fold_parts_engine` (of them run by the engine thread). Tests: `[fold-parts]` (fold_parts_test.cpp: random tries 3..3000 slots, changes/inserts/deletes/absence claims, serial vs parted root, rows and unlinks in order, counters, node set read), `[early-fold][fold]` pipeline pair in flat_cache_test.

Tests: `[early-fold]` (flat_cache_test: flag on/off pair, `first_write` hook makes every later write unpredicted, wrong-root probe), `[root-writes-only]` (chain_replay_test: random blocks, early folds from `FoldSlots` vs the serial fold, row for row).
