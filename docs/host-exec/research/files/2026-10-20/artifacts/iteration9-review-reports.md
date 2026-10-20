# Iteration 9's two reviews (workflow `wf_ec51eaed-ec5`, 2026-10-20)

Verbatim, from the workflow journal. What each found, and what was done about it, is in the
header of commit `5878dc05` and in speed-loop.md row 53. The design panel that preceded them
(three proposals + a judge) is summarised in row 53's change column; its job was to pick the
one experiment worth a restart, and it picked narrowing the warm drain during the speculative
barrier -- the wait that 25-34 % of blocks are made of.



---

## review:ab — the experiment as pre-registered

## Lens result: the A/B as pre-registered cannot answer the question. Six breaks, ranked.

Verified against the working tree at `36492fed` (both commits), the live node's flags (`/proc/2541022/cmdline`), and the scorer `/home/somnath/Documents/code/ethnode/window-ab.py`.

---

**1. The log does not say which arm a block ran — and the scorer already knows it.** `block_pipeline.cpp:1782` computes `warm_barrier` into a function-local and drops it. There is no `warm_barrier` member in `Outcome::Micros` (`block_pipeline.hpp:139-167` adds only the `commit_*` set) and none in the parts object (`engine_api.cpp:1408-1413`, `:1482-1492`). `grep -rn warm_barrier` across the tree hits only Config, CLI, and that local — nothing publishes it. `window-ab.py:63-68` reads `p(r,"warm_barrier")` and prints its own fallback: *"warm_barrier: NOT IN THE LOG — the arms cannot be verified after the fact."* The arm is then only reconstructible as `block & 32`, which silently assumes both flags held for the whole window and cannot distinguish "capped" from "cap asked for but did not bind".
**Fix:** one `uint8_t warm_barrier{0}` in `Micros`, set at `block_pipeline.cpp:1786` to the limit actually applied (`warm_queue->limit()` after `set_cap`, i.e. `min(warm_barrier_width, warm_width)`, 0 off), emitted after `warm_width` at `engine_api.cpp:1491` and appended to the `before` vector in `warm_queue_test.cpp`'s VALID-line ordering test.

**2. All three pre-registered revert guards are the treatment's own cost; there is no independent tripwire, and the end-to-end figure is filed under "should not move".** `pf_join` is not downstream of the drain — it *is* the drain's arrival: `out.us.pf_join = us_between(t_pf, t_pfj)` (`block_pipeline.cpp:2371`) with `t_pfj` stamped right after `prewarm_launcher_.join()` (`:2282`), and `out.prefetch_ms`/`us.prefetch` cover the same join (`:2367`, `:2370`). `warm_tail` is `last_warm − last_exec` (`warm_queue.hpp:170`), which the cap inflates *by construction* — it is the definition of "warming deferred past the last transaction", and on the OFF arm it sits near 0 (iteration 8: 4.1 ms) because the drain ends just after the last exec. `io_stall` = `prefetch_ms > 100 || prewarm_ms > 150` (`engine_api.cpp:238`), i.e. one term is the wait the cap shortens and the other is the stretch that receives the deferred work. So the decision rule "spec_last_ms falls, guarded by pf_join +20% / warm_tail p90 >110 / any io_stall rise" reverts the change on the arm where it works: deferring 3/4 of a ~112 ms barrier's warming into the post-barrier window moves pf_join from ~4 ms to tens of ms and flips blocks to `io_stall_prefetch` even when `exec_ms` improves. Meanwhile `TOTAL exec_ms` — the only quantity the loop actually cares about — is printed under "WHAT ELSE MOVED (sanity: these should not)".
**Fix:** decide on gas-matched `exec_ms` (and `us.pipeline`) p50/p90, arm vs arm in this window; keep pf_join/warm_tail/io_stall as *budgeted diagnostics* ("pf_join p90 may rise to X if exec_ms p50 falls by Y"); add a genuinely independent tripwire the change cannot move by definition — `majflt.serial`, `us.exec`, `ser_reexec`, `db_slot_ms` (the serial pass losing the drive to the deferred drain) and `io_stall_commit`.

**3. Bit 5 is not parity — it is 32 consecutive ON blocks then 32 OFF, the same order as the drive's slow states.** `ab_mode_on(mode 2, n, 32)` (`block_pipeline.hpp:67`) is true for `n mod 64 ∈ [32,63]`. The tail study in memory puts the QLC slow state at ~63 s recurring every ~7 min, i.e. tens of consecutive blocks, and the onset is burst-correlated. `window-ab.py:3-6` justifies the parity split as "both arms see the same hour" — true at hour scale, false at the scale that decides an IO change. A 320-block window gives ~10 arm boundaries, so arm and drive state are confounded.
**Fix:** alternate on a low bit so ON/OFF interleave block by block and adjacent blocks pair against the slow state. Bit 0 is the only free one at runtime (deployed flags are `--warm-shared on --spec-schedule chains --respec on --parallel-account-fold on --witness-overlap off`, so bits 0-4 are unsplit), but `--warm-shared alternate` reserves it and the two cannot coexist — `warm_barrier` requires `shared_warm` (`block_pipeline.cpp:1782`), so on the same bit the ON arm becomes a subset of odd blocks and the OFF arm contains blocks with *no shared queue at all*. That combination must be a hard CLI error, not the current silence (`z6m_node.cpp:725` sets `warm_shared = warm_alternate = true`, so the `!warm_shared` warnings at `:884` cannot see it). Keep bit 5 documented as the run-granularity option and require the scorer to stratify by `io_stall_prefetch`/`io_stall_commit` if it is used.

**4. An invalid control is silent: a cap at or above `--warm-width` makes the ON arm byte-identical to the OFF arm.** `limit()` is `min(cap, width_)` (`warm_queue.hpp:388-393`), so with the deployed `--warm-width 32`, `--warm-barrier-width 32` (or 40, or 64) narrows nothing; `--warm-barrier-width` is validated only against `kMaxThreads` (`z6m_node.cpp:739-741`) and the three new warnings (`:884-892`) miss this direction. The window then reads as "no effect" with no way to tell a null result from a no-op.
**Fix:** warn (or refuse) at startup when `warm_barrier != 0 && warm_barrier_width >= warm_width`; the effective-limit field from #1 makes it visible after the fact too.

**5. `spec_busy_ms` "MUST BE FLAT" is a time integral the treatment legitimately lowers, so it rejects a working change.** It is `ms(busy)` over `SpecSlot::busy` (`block_pipeline.cpp:2316-2328`) — wall time the workers spent inside their transactions, which is exactly what frees up when competing reads are removed. It is not a work-invariance control.
**Fix:** treat only *rises* as evidence of a second variable; use the true invariance controls for the parity claim — `gas`, `txs`, `us.spec_chains`, `us.spec_left_out`, `warm_jobs`, `warm_distinct`, `prefetched`, `reuse_*` — and print the ones `window-ab.py` omits (`spec_chains`, `warm_distinct`, `prefetched`).

**6. Chunk size is a real second variable and it is nowhere in the log.** `take()` divides the queue by the live limit (`warm_queue.hpp:308` → `:401-403`), so during the barrier the ON arm takes `remaining/(2·min(cap,width))` where the OFF arm takes `remaining/(2·width)`: at cap 8 / width 32 that is 4× larger chunks, saturating at `kMaxChunk` 4× sooner — fewer mutex round-trips and longer contiguous per-thread read runs. The design reason is sound (splitting among 32 while 2 drain is worse), and the new `chunk_for` test pins it, but a measured win cannot be attributed to "fewer threads on the drive" alone, and nothing in the line lets you separate the two.
**Fix:** the effective-limit field from #1 gives the chunk divisor; if you want the variable itself, count takes and publish `warm_distinct / takes` as a mean chunk size.

---

## What I checked and found sound (so the parent does not re-walk it)

- **Cap scoping is airtight.** `warm_queue` is a `std::optional<WarmQueue>` inside `BlockHeld` (`block_pipeline.cpp:762`), and `BlockHeld` is `make_unique`d per `execute()` (`:791`); `cap_` defaults to 0, is written only at `:1786` and `:2016`, both from this block's `block.header.number`. Deferring teardown to the reaper destroys it, never reuses it. A later block's queue cannot read an earlier block's cap. The re-run path (`:2172-2177`) cancels and joins the old drain rather than re-emplacing on a live one.
- **The cap spans 100% of the judged interval.** It is set at `:1786`, before the launcher spawns any drainer (`:1996`), and lifted at `:2016` after the barrier loop, whose exits are `exec_done >= spawned` or `spec_tx_done >= need`; with the deployed defaults `exec_start_frac 1.0` / `exec_start_cap_ms 0` (`block_pipeline.hpp:597,599`, not overridden in the live cmdline) both mean every worker has run, so the lift lands at or after the last transaction — i.e. after the event `spec_last_ms` measures. `t_launch1` (`:2329`) is before the spawn, so the ON arm is treated for the whole measurement.
- **Off-arm queue logic is identical to HEAD~2**, walked: `publish` (`:225-226`, `lim == width_` under cap 0), `take`'s `if (holding) --active_` vs the old `if (holding && width_ != 0)` — `holding` is now `counted`, which `take` sets only when `lim != 0`, so the two agree in both the width!=0 and width==0 cases; the `break` predicate, the chunk divisor, `release`'s early-out and `drain`'s `place.held = counted` all reduce to the old forms with `cap_ == 0`. The `counted` plumbing also fixes a real pre-existing bug for `width_ == 0` (release decremented a place take never gave).
- **Off-arm deviations are two gratuitous `set_cap(0)` calls**, not zero: `:1786` (store 0 into a fresh queue, no waiters — negligible) and `:2016`, which is guarded by `if (warm_queue)` rather than `if (warm_barrier)`, so the control arm takes the queue's mutex and `notify_all()`s up to `W+helpers` drainers at the instant the barrier opens. The 5 ms backstop already re-wakes those threads, so the cost is small — but it is a cost only the control pays, and the fix is one word: `if (warm_barrier) warm_queue->set_cap(0);` plus `if (warm_barrier)` at `:1786`.
- **Bit 5 is otherwise unclaimed**: the only `ab_mode_on` call sites are fold bit 3, overlap bit 4, warm_barrier bit 5 (`:2266`, `:2411`, `:1783`); warm-shared/`spec-schedule`/respec use bits 0/1/2 inline (`:1771`, `:1658`, `:243`). With the deployed flags none of bits 0-4 alternates, so today there is no two-features-on-related-bits confound — that risk is latent, not live, and is entirely the `--warm-shared alternate` case in #3.
- **Commit 2's cross-thread hand-over is race-free**: `sync()` joins the commit thread (`:1144`), and `read_commit_phases` is only ever called after it (`:2650`, and same-thread at `:2762`), so the 8 relaxed stores cannot be seen half-written. `publish_witness_settle` skipped on a failed commit leaves the previous block's set, which is consistent with `last_commit_ms_` being stale on that path too. `engine_fork_test.cpp` pins the key order, the six-figure sum against `ms.prev_commit`, `commit_persist > 0`, and `io_stall`'s consistency with its three new terms.
- **`warm_peak` cannot be used to identify the arm**: it is the peak over the whole block (`block_pipeline.cpp:1666-1678`), and the post-barrier drain reaches the full width on both arms.
- **The window is not comparable to iteration 8's absolutes.** Both commits add per-block work common to the arms (7 clock reads + 8 relaxed stores per commit; 9 fields snprintf'd per VALID line), so the `~1,084 worker-ms` reference must be re-derived from this window's OFF arm, not from `iteration51-window.txt`. Same for turning `--coalesce-meter` on in the same restart.
- **Scorer gaps** (`window-ab.py`): no `us.parts.warm_mode == 1` filter, so blocks that ran no shared queue (`spawned == 0`, or `W > pool_threads_->size()`, `:1771`) dilute both arms; no fallback filter (a re-run block's warm figures are the second run's); and `q()` at `:25` returns the same element for p90 and p99 when n < 100, so per-arm p99s are only real above ~200 blocks per arm.
- I did not build or run the tests: a `-j 6` compile against the live node is exactly the page-cache churn that invalidated windows before (memory, "Measurement lesson"), and nothing here turns on a compile. `warm_queue_test.cpp`'s three new cases cover the limit semantics, a cap set before the drain, and a cap set *and handed back* under a running drain (including a throw round and a second drain on the same queue, with the backstop stretched to 3 s so a missed `notify_all` hangs instead of passing late) — good coverage of the queue. Nothing covers the pipeline wiring: no test that a block sets and clears the cap, that the off arm never calls `set_cap`, or that the line carries the arm.


---

## review:concurrency — WarmQueue's place accounting

## Lens: WarmQueue's place accounting, adversarially

**Verdict:** I could not break it in the field. One real defect survived — a latent double `--active_` in `drain()`'s `Place` — which I reproduced by injecting the throw it needs, and whose cost is not a stall but a node-wide hang. Everything else the lens named held, with evidence below. Tree left clean (`git diff` empty for both files; `build-host/zilkworm.tests` rebuilt from the committed sources and `[warm][queue]` green: 19 cases, 269 assertions).

### F1 — `warm_queue.hpp:361` `place.held` is stale across a throw from `take()`: the place is given up twice and `active_` underflows

`zilk_core/node/warm_queue.hpp:361` (`while (take(chunk, place.held, &counted)) {`), with `:287` (`if (holding) --active_;`), `:353-359` (`Place`), `:364` (`place.held = counted;`).

Interleaving. Thread A's previous `take()` returned true with `counted == true`, so `place.held == true`. A calls `take()` again. `take()` sets `*counted = false` (`:282`) and then `--active_` (`:287`) — **A holds nothing from that line onward**. If the call now throws (`out.push_back` at `:310` allocating, or `unique_lock`/`cv_.wait_for` throwing `system_error`), control leaves `drain()` without ever reaching `place.held = counted` at `:364`. `~Place` runs with `held` still `true` → `release(true)` → a **second** `--active_` for a place already returned → `active_` wraps to `0xFFFFFFFF`.

Then every later `take()` on that queue evaluates `active_ < lim` false forever: the backstop wakes it, it finds the places still counted full of nobody, and sleeps again.

Reproduced. With a temporary `throw` placed immediately after `:287` (and a temporary `active_` accessor — both reverted): after the throw `active_ == 0`, and after the guard's release `active_ == 0xFFFFFFFF`; a `drain()` started on that same queue did not make a single warm call in 700 ms with `backstop` at 3 s.

What a leak actually costs (the lens asked, and the header's comment at `:326` undersells it). It is not "the next drain waits on a house that is full of nobody" for one queue's life — it is that `execute()` never returns. The drain join at `block_pipeline.cpp:2282` (`prewarm_launcher_.join()`) has no timeout, and on the success path nothing sets `spec_cancel` before it: the only setters are `rerun_without_reuse` (`:2175`, which returns before `:2282`) and `~LauncherGuard` (`:1693`, which runs only as the frame unwinds). The drainers' only way out is `take() == false`, which a corrupt `active_` makes unreachable. `execute()` runs on the `engine_newPayload` handler (`engine_api.cpp:1234`), so the node stops answering the engine, polling every 5 ms.

Fix — read the report before the loop consumes the answer, at `:361`:

```cpp
for (;;) {
    // take() has given the last place back before it looks for the next, so from its first line the caller holds
    // nothing -- including if the call then throws. Reading the report before the loop looks at the answer is what
    // stops the guard giving up a second thread's place: counted is false on every way out that counted none.
    const bool got = take(chunk, place.held, &counted);
    place.held = counted;
    if (!got) break;
    for (const PathJob& j : chunk) { ... }
}
```

`place.held = false` at `:372` becomes redundant (harmless). Reachability in production today: thin, and I want to be exact about it — `chunk.reserve(kMaxChunk)` at `:351` and `n <= kMaxChunk` mean `out.push_back` cannot allocate, so the only thrower is the mutex/cv. This is a one-line hardening fix whose absence is only survivable because of a `reserve()` three lines away in a different function.

### F2 — nothing names a corrupt `active_`; the two asserts that would are cheap and cannot fire legitimately

`warm_queue.hpp:287` and `:334`. There is no check anywhere that a thread gives back a place it was given. `assert(!holding || active_ > 0)` before `:287` and `assert(active_ <= drainers_)` after `:315` catch F1's underflow at the offending thread. (`assert(active_ <= lim)` is the tempting one and is wrong: a lowered cap legitimately leaves `active_ > lim` while the holders finish their chunks.) Related footgun: `release(bool counted = true)` at `:328` defaults the one argument that must come from the `take()` report to the value that decrements.

### What I tried and could not break

- **Take after the cap moved.** `lim` is read at `:294` under `mu_` and used for both the admission test (`:296`) and `chunk_for(q_.size(), lim)` (`:308`) with no unlock in between, so a thread can never divide the queue by a limit other than the one that admitted it. `set_cap()` stores under `mu_` (`:263`), so no `take()` sees a cap it was not notified of.
- **Leave via `release()`/throw with the cap changed under it.** `release()` decrements on `counted`, never on `limit()` (`:328-341`); a thread that took under the barrier's squeeze and leaves after the width came back gives back exactly what it was given. Correct as written.
- **Missed wake when the cap is RAISED.** `set_cap()` notify-alls unconditionally (`:266`). Stress: 300 rounds of 8 drainers, `width ∈ {0,1,2,4}`, cap dropped once to 1-3 and lifted once back, at random moments mid-drain, `backstop = 3 s`, 1.5 s round bound — 300/300 ended, `active_ == 0` every round, every path warmed once. Nothing waited out the backstop.
- **Missed wake when the queue empties.** The `take()` that returns false on empty-and-done notifies all (`:301`), and `release()` distinguishes one/none/all (`:334-336`). No strand in any run.
- **`publish()`'s clamp using a different limit than `take()`.** Both read `limit()` under `mu_`. The clamp cannot under-wake a *place* waiter, because a thread parked in `take()` has already given its place up at `:287` — so `lim - active_` counts the places genuinely free to sleepers. Stress: 120 rounds with a live producer publishing bursts while a second thread hammered the cap between 0 and the squeeze, 240 paths/round, 1.5 s bound against a 3 s backstop — all paths warmed, none late.
- **Lost/doubled `++/--active_`.** F1 is the doubled decrement, and only that. The rest is balanced: one `--active_` per call at `:287`, one `++active_` per true return at `:315`, `counted` mirrors it, `release()` honours it. A 150-round fuzz (8 drainers, 2 threads flipping the cap every ≤300 µs, random width) never leaked a place (`active_ == 0` after every round, 600 assertions).
- **Cancel while holding a place.** `take()`'s `cancelled()` return at `:290` sits *after* the `:287` decrement, so the place is gone; drain's inner `return n` (`:366`) goes through `~Place`. That return notifies nobody, but no thread can park after the flag is visible (the flag is checked at the top of every iteration, under the lock), and both setters wake (`:2176`, `:1694`). Verified at the cap: 8 drainers parked on a cap of 1, stop plus `wake()`, all gone in well under the 3 s backstop.
- **Deadlock via the cap.** No warm call happens under `mu_`, and the cap-setter never waits on a place, so `set_cap()` cannot block behind a drainer that is waiting on the setter. The barrier cap is set at `block_pipeline.cpp:1786` before the launcher exists (`:1996`) and lifted at `:2016`, the only path from the set on every way out short of a throw, which unwinds the queue with the block. `held` is per block and `emplace` rebuilds the queue, so a cap cannot survive into the next block.
- **`producer_done()` count vs. `producers_`.** Matches exactly in both schedules: `spawned = claimers` vs. `runs = t < claimers`, and non-empty buckets vs. `!assign[t].empty()`; the `Publishing` guard is constructed before the `try` at `:1863`, so `if (!rt) return` and every throw still report. A short count would hang `:2282`; I found no such path.
- **`chunk_for`'s `2 * lim` overflow** (`:402`) with a gigantic cap: unreachable — the CLI clamps `--warm-barrier-width` to `kMaxThreads` (256, `z6m_node.cpp:741,179`). Only a harness setting `Config` directly could hit it. Not filed.

Scratch experiment files: `/tmp/wq_review/warm_queue.hpp`, `/tmp/wq_review/warm_queue_test.cpp` (the pre-experiment copies I restored from).

---

## What was done with them (the operator's disposition, commit `5878dc05`)

The fixer agent that was supposed to apply these died of `API Error: Connection refused` with five
files modified and nothing committed, so the findings were re-checked against the code by hand
rather than taken from its account. Both reports held up.

**Applied as filed.** The arm field (`warm_barrier` in `Outcome::Micros`, published after
`warm_width`) -- and taken further than filed: it is `warm_queue->limit()`, what the queue actually
ran at, not the cap the flags asked for, which is the only way a window can tell a drain that was
narrowed from one that was asked to be and was not. The startup warning for a cap at or above
`--warm-width`. The hard CLI refusal of `--warm-shared alternate` with `--warm-barrier alternate`.
The re-judgement (gas-matched `exec_ms`/`us.pipeline` decide; `pf_join`, `warm_tail` and `io_stall`
become a budget stated before the run, because the change moves them by definition; `majflt.serial`,
`us.exec`, `db_slot`, `ser_reexec`, `io_stall_commit` are the tripwires it cannot move), and the
`spec_busy_ms` correction -- a fall there is the change working, so only a rise is a question.
The two asserts on `active_`, and `release()` losing its default argument.

**Applied as a different fix.** F1, the double `--active_`. The filed fix reads the report before the
loop consumes it (`const bool got = take(...); place.held = counted; if (!got) break;`), which closes
the window this loop can fall through. What shipped instead moves the flag itself: `take()` takes
`bool* place`, the caller's own record, and writes it under the same lock that moves `active_`, so no
caller can hold an answer older or newer than the accounting it describes. Same defect, and the shape
that stops the *next* caller making it rather than this loop's. F1's cost was restated in the review
and is the reason it was worth the restart's worth of attention: not a stalled drain but
`prewarm_launcher_.join()` with no timeout, which is the engine handler not returning.

**Dropped, with the reason.** The review's suggestion to keep bit 5 as a documented run-granularity
option -- kept in the code (a high mask still works) but not in the help text, which then went stale
and said "bit 5" after the constant moved; caught by reading `--help` rather than by a test. Nothing
else was dropped.

**Found after both reviews, by the operator.** The two CLI guards were verified against the real
binary, and the first attempt at that was a false pass: `z6m_node` without `--jwt-secret` prints the
usage banner and exits **2**, the refusal's own exit code. Re-run with a throwaway `--db` and a real
secret, and both guards behave. The lesson is in ops-log.md: when the exit code is the assertion,
print the output.
