# The VALID line's fields

One line per payload answered VALID, printed by the engine's newPayload
handler (`zilk_core/node/engine_api.cpp`, `sys_println("{\"newPayload\":...")`),
as JSON on the node's stdout. This is the field glossary: what each member
says. The code keeps one line per field; the long explanations live here.

`--log-detail <on|off>` (BlockPipeline::Config::log_detail, default **on**)
shapes the line:

- **on** (the default; what the production start scripts run, and what the
  live analysis reads): the full line, every member below.
- **off**: the short line -- the headline members, the cache hit/miss and
  reuse totals, the `us` top-level stretches and `majflt`. Everything under
  "detail" is left out.

The members are printed in the order they appear here. `us`, `majflt` and
`io` come last so that nothing before them moves when a member is added.

Determinism: everything not stripped by `dettest/fingerprint.py`
(`STRIP_EXACT` / `STRIP_PREFIX` / `TIMING_SUFFIX`) goes into the run's
`misc_sha256`. Timings are stripped; `io_stall_prefetch`, `io_stall_prewarm`
and `io_stall_commit` are the only survivors -- they are 0/1 classifiers,
compared across runs.

## Headline members (both shapes)

| member | meaning |
|---|---|
| `newPayload` | always `"VALID"` (the other verdicts have their own, shorter lines) |
| `block` | the block's number |
| `arrival_lag_ms` | the payload's arrival against the block's own timestamp: what the CL and the network took to get it here (wall clock; execution is timed separately) |
| `exec_ms` | from the payload's arrival to the VALID reply, cut to whole milliseconds -- the payload latency; `us.payload` is the same in microseconds |
| `sax` | 1 when this payload's request was parsed by the single-pass SAX parse (`--payload-sax` on, and a body shape it read whole; `EngineApi::payloads_sax_fast()` counts them), 0 the DOM parse -- the flag off, or a shape the pass gave up on (a batch, another method, no method, a repeated key, a value where a string should be) |
| `scan` | present (1) only when this payload's request was read by the newPayload scanner (`--payload-scan` on; `EngineApi::payloads_scan_fast()` counts them); then `sax` is 0. Absent: the scanner was off or gave up (any shape but the CL's, a transaction not `0x` + an even number of hex digits) and the SAX/DOM parse ran |
| `scan` (0) | under `--payload-scan random` the line has `scan` 0 or 1 on every block: 1 = this request's draw was the scanner and it took the body, 0 = the draw was the parse, or the scanner gave up (a body outside its shape). Absent without `random` when not scanned |
| `pin_fb` | 0 or 1, under `--engine-pin-first-byte random` only: the request's arm from a counter hash, 1 = the worker pinned itself to `--engine-cpu` at the first body byte. The pin's cost is `cl_us.pin` |
| `prewake` | present with `--prewake on` (always 1) or `random` (0/1): the request woke the idle per-block threads at its first body bytes, before the body was read. Absent when the flag is off. After a 1: `prewake_woken` (threads nudged), `prewake_wake_us` (first byte -> wake, what the server spent before waking), `prewake_lead_us` (wake -> this handler's entry, the lead the wake had before anything of the payload ran) |
| `gas` | the block's gas used |
| `txs` | the block's transaction count |
| `witness_bytes` | the size of the block's witness (MFBD), before the log encodes it |

## Cache and reuse totals (both shapes)

| member | meaning |
|---|---|
| `code_cache.hits` / `code_cache.misses` | the shared code-analysis cache during the block, all threads; absent when it saw no traffic |
| `cache_hits` / `cache_misses` | the per-block node cache the block ran against |
| `shared_hits` / `shared_misses` | the cross-block shared node cache (the warming threads' reads) |
| `reuse` | the speculative pass's captures (ReuseTable), when one was used: `ready` captures available to the serial pass, `fallback` 1 when a check failed and the block was re-run without the table, `valid` checks that held, `conflict` failed ones (re-executed), `mismatch` shadow mode's count of held captures whose result differed from the real execution's -- a check bug, it must be 0, `applied` diffs applied; `top` the most frequent failed observations and `first_mismatch` the first, when there were any |

## io_stall (detail)

The slow-block classifier the window scripts used to derive themselves
(prefetch > 100 ms or prewarm > 150 ms, from the `us` stretches at the same
strict thresholds), printed so the windows stop re-deriving it. 1 = stalled,
0 = clean.

| member | meaning |
|---|---|
| `io_stall` | the OR of the two it always was; a window's revert guard compares it across runs, so it means exactly what it meant before |
| `io_stall_prefetch` | the prefetch stretch went over 100 ms |
| `io_stall_prewarm` | the prewarm stretch went over 150 ms |
| `io_stall_commit` | the third kind of slow block, which is neither of those: this block's `sync()` waited on the commit of the one before it, because that thread was still writing its witness to the witness volume (BlockPipeline::settle_witness, whose figure is `commit_persist`). It is not prefetch or prewarm and has never shown in `io_stall`, which is why it has a name of its own and why the other one still means only what it meant before |

## The per-mechanism figures (detail)

| member | meaning |
|---|---|
| `prefetched` | trie positions the prefetch touched |
| `prewarm_keys` | trie paths the speculative pass produced |
| `cap_us` | the serial-pass release cap asked for this block (`--exec-start-cap-us`, or the one `--exec-start-cap-us-choices` drew), counted from the start of the speculation stage, so read `us.spec_setup` beside it. Absent when neither flag is given, and on a block that is not speculated. Under `--exec-start-cap random\|adapt`: the level drawn or learned |
| `cap_arm`, `cap_level`, `cap_bucket` | `--exec-start-cap random\|adapt\|adapt-ab` only, on speculated blocks: the arm (1 random, 2 adapt or adapt-ab's adapt arm, 0 adapt-ab's fixed arm), the level's index (0..3, i.e. 750/1000/1500/2000 us; absent on adapt-ab's fixed arm) and the block's header-gasUsed bucket (0..7, log-spaced over 8..64 Mi gas) |
| `io_w` | the width `--io-width-choices` drew for this block (a hash of its number, own salt): the most prefetch readers and warm threads that took work; the rest idled. Absent without the flag. Read `us.parts` `warm_width` for the warming's and `warm_peak` for the paths warmed at once |
| `ws` | `--warm-stream` (on or random, speculated block): `arm` 0/1 (own salt); `pub` paths a worker queued inside its runs (every 32 keys, <= 4096 a run, and at a race cancel), `fl` those flushes, `cap` runs that reached 4096, `ring` the pass's own-run keys the stream thread took off the ring (to the read-only queue; `--warm-reads now` only), `drop` keys dropped at a full ring (2048). Absent without the flag |
| `late_sweep` | 0 or 1: the block's `--respec-late-sweep random` draw (a hash of its number, independent of the cap's). Present only under `random`, on blocks that are speculated; the sweep runs only with the race and `--respec` |
| `respec_plan_early` | 0 or 1: the block's `--respec-plan-begin-early` arm (on: 1; random: a hash of its number, own salt). Present with the flag on or random; 1: the plan's set-up ran in the spec barrier's wait, so `respec_begin_us` is off the engine thread's path (a plan that then could not run is undone) |
| `sweep_in_wait` | 0 or 1: the block's `--sweep-in-wait` arm (on: 1; random: a hash of its number, own salt). Present with the flag on or random, on blocks with the re-speculation; 1: the plan's set-up and the published first captures' preparing (`VersionMap::prepare`) ran in the spec barrier's wait, so the plan's sweep only applies them (its predicted and queued sets are the ones without the flag) |

| `read_memo` | 0 or 1: the block's `--read-memo random` draw. Present only under `random` |
| `memo_hits`, `memo_puts` | `--read-memo`: the engine backend's reads the block memo answered (counted in its cache hits too); the entries the workers put. Present when either is non-zero |
| `flat_main` (detail) | `[acc, slot, code, acc_us, slot_us, code_us]`: the engine backend's cache hits (memo hits included) and their time |
| `srace` | 0 or 1: the block's `--spec-race-serial random` draw (hash of its number). Present only under `random`, on speculated blocks |
| `fold_parts` | 0 or 1: the block's `--fold-parts` arm (on: 1; random: a hash of its number), present with the early folds running and the flag on or random; followed by `fold_parts_n` (parts of the early folds taken) and `fold_parts_engine` (of them, run by the engine thread). docs/host-exec/early-fold.md |
| `fold_warm` | 0 or 1: the block's `--fold-warm` arm (on: 1; random: a hash of its number, independent of the others'), present with the early folds running and the flag on or random; 1: the trie-path prefetch left a covered account's written slots out only once its fold (every part too) was done, and warmed a started-but-not-done fold's slots like any other account's. Followed by `us.parts` `fold_warm_slots` |
| `warm_yield` | 0 or 1: the block's `--warm-yield` arm (on: 1; random: a hash of its number, independent of the others'), present on a speculated block (the shared warming ran) with the flag on or random; 1: from the prefetch stage's start until its join the warming took no new path (each warm thread finished the path in hand and returned), so the payload's prefetch reads were not issued behind warm reads. Followed by `us.parts` `warm_yield_us` / `warm_yield_jobs` / `warm_yield_bypass` |
| `warm_reads` | 0 or 1: the block's `--warm-reads` arm when the flag is late or random (random: a hash of its number, independent of the others'), on a speculated block; 1: the read-only keys' paths were left in their queue and warmed after the reply, before --root-writes-only's after-reply check. Followed by `us.parts` `warm_ro_keys` / `warm_wr_keys` / `warm_ro_mf` / `warm_wr_mf`, and by the previous block's `warm_late_keys` / `warm_late_us` |
| `rebase_acct` | 0 or 1: the block's `--rebase-acct` arm (on: 1; random: a hash of its number), present with the flag on or random: the account path's DB-answered probes are kept in flat per-block stores instead of the nested containers. |
| `map3_async` | 0 or 1: the block's `--map3-async random` draw (a hash of its number, independent of the others'). Present only under `random`, on blocks with `--respec-rounds 3` and the re-speculation; 1: the third round's map was filled on a task of the rounds' pool |
| `fed_defer` | 0 or 1: the block's `--fed-defer random` draw (a hash of its number, independent of the others'). Present only under `random`, on blocks with `--respec-rounds 3` and the re-speculation; 1: the fed hook's twice-updated supersede was applied by the third round's reader |
| `fixed_off` | 0 or 1: the block's `--fixed-off-path random` draw. Present only under `random`; 1: commit on the parked worker, recorders swapped and freed by the reaper |
| `job_gas` | 0 or 1: the block's `--respec-job-gas random` draw (a hash of its number, independent of the others'). Present only under `random`, on speculated blocks; 1: the second captures were admitted on the gas the first capture used, 0: on the gas the transaction declares |
| `certain` | 0 or 1: the block's `--p4-certain` arm (on: 1; random: a hash of its number, independent of the others'). Present with the flag on or random and a front pass, i.e. with `--front-overlap`; 1: the block's certain keys (its transactions' senders, `to`s and their code, access lists and EIP-7702 targets, nothing for a transaction the pool pre-executed) were handed to a pool of readers beside execution. Followed by `us.parts` `certain_n` / `certain_hit` / `certain_us` |
| `scout` | 0 or 1: the block's `--spec-scout` arm (random: a hash of its number, independent of the others'; auto: the arm of the EWMA of the faulting reads' us per fault -- on at >= 1000, off below 500, each held >= 32 blocks; us.parts `scout_ewma_us`). Present with the flag random or auto. 1: chains with a transaction the pool did not pre-execute ran first on a non-blocking backend (flat misses queued to the certain readers, placeholders answered); a run that saw a placeholder was discarded and run again |
| `code_ra` | 0 or 1: the block's `--code-readahead` arm (on: 1; random: a hash of its number, independent of the others'). Present with the flag on or random; 1: `HostDb::get_code` advised the pages of every code value that crosses one (`MADV_WILLNEED`) before it returned the view. Followed by `us.parts` `code_ra_n` / `code_ra_pages` |
| `extent_prefault` | 0, 1 or 2: the block's `--extent-prefault` arm (off 0, on 1, slots 2; random: a hash of its number, own salt). Present with the flag off, slots or random (on is the default and prints nothing); the read advice every region lookup applied before its binary search: 1 = one `MADV_WILLNEED` over the whole extent, 2 = the header page and the slot table, 0 = nothing. `--extent-map-random on` (restart-level) makes a fault read one page instead of the kernel's 128 KiB around it. The arm is set after the wait that joins the previous block's commit and held until the next block sets its own, so the block's after-reply commit and late warm follow it. Followed by `us.parts` `ext_lookups` / `ext_willneed_kib` |
| `overcap` | 0 or 1: the block's `--overcap-chains` arm (on: 1; random: a hash of its number, independent of the others'). Present with the flag on or random, on speculated blocks; 1: a sender chain whose declared gas sums over the cap was admitted with its gas clamped to the cap on one fresh worker, which stopped the chain once its gas used passed the cap (a valid block never trips it). Followed by `us.parts` `overcap_chains` / `overcap_txs_run` |
| `chain_warm` | 0 or 1: the block's `--chain-warm` arm (on: 1; random: a hash of its number, own salt). Present with the flag on or random, on speculated blocks; 1: each later tx (pos >= 1) of a chain with >= 2 txs, every later tx declaring >= `--chain-warm-min-gas` and gas limits summing >= `--chain-warm-chain-gas`, also ran warm-only on an idle worker (no chain left to claim): pre-block state, sender nonce = the tx's, balance raised to the max cost if short; no capture published, only flat-cache fills of db reads. Followed by `us.parts` `chain_warm_txs` / `chain_warm_reads` / `chain_warm_us` |
| `nocap_ahead` | 0 or 1: the block's `--nocap-ahead` arm (on: 1; random: a hash of its number, own salt). Present with the flag on or random, on blocks with a reuse table; 1: a transaction with no capture (a call, gas limit >= `--nocap-ahead-min-gas`) is walked ahead of the serial pass, one call frame per job (nocap_ahead.hpp) |
| `nocap_adapt` | 0 or 1: the block's `--nocap-ahead-adapt` arm (on: 1; random: a hash of its number, own salt). Present with that flag on or random, on blocks whose `nocap_ahead` is 1; 1: which transactions are walked is learned per kind (recipient + selector), 0: the gas-limit rule. With random the kinds are learned on the blocks of both arms |
| `pcache` | 0 or 1: the block's `--precompile-cache` arm (on: 1; random: a hash of its number, own salt; 0 on a re-run). Present with the flag on or random; 1: precompile calls priced >= `--precompile-cache-min-gas` are answered from a process-wide cache by exact input (16 shards, a per-process keyed hash, FIFO; core/crypto/precompile_cache.hpp) |
| `pool_senders` | 0 or 1: the block's `--pool-senders` arm (on: 1; random: a hash of its number, own salt). Present with the flag on or random and a front pass; 1: a block transaction the txpool held took the sender the pool recovered when it admitted it (the hash is keccak of the transaction's own bytes) instead of a second ecrecover. Followed by `us.parts` `pool_sender_hits` / `pool_sender_bad` |
| `srace_n`, `srace_ser`, `srace_wkr`, `srace_tie`, `srace_drop`, `srace_ser_us`, `srace_wkr_us` | `--spec-race-serial` on for the block: captures being made that the pass raced instead of waiting; won by the pass (worker cancelled) / by the worker's publish / tie (pass's run ended first and is used, the worker published before the cancel); worker runs that saw the cancel (by line time); pass run time in races it won / lost (us). A lost race's time is what the pass would have waited |
| `pa` | 0 or 1: the block's `--pass-ahead random` draw (hash of its number). Present only under `random`, on speculated blocks |
| `pa_walks`, `pa_ran`, `pa_kept`, `pa_gas`, `pa_late`, `pa_behind`, `pa_held`, `pa_failed`, `pa_us` | `--pass-ahead` armed (serial race + re-speculation): walkers started at a race; captures they made on the version map; txs left because the best capture held on the map / was over the job gas (3 M); runs the pass overtook; times the pass overtook the walker (it skips 8 txs and goes on); the pass's check of a taken ahead capture held / failed; walker wall time (us) |
| `wn` | 0 or 1: the block's `--walker-never random` draw (hash of its number). Present only under `random`, on speculated blocks |
| `wn_run`, `wn_held`, `wn_failed`, `wn_late`, `wn_redo`, `wn_us`, `wn_gas` | `--walker-never` armed (re-speculation): the never-queued txs run in order on the version map from the plan on, no gas cap: captures published; the pass's check held / failed (failed: the first capture's path follows); runs the pass took first (aborted at its arrival); published captures taken back and run again because the pass's feed made them stale; walker wall time (us); gas of the published captures (budget 30 M/blk) |
| `spec_left` | speculated transactions not yet run when the serial execution was released (0 = it waited for all of them) |
| `witness_code_fallback` | the witness the run assembled had a code entry whose bytes did not hash to its key, and the block was re-run without reuse for it (one per block; set next to `reuse.fallback`, which the same fallback sets) |
| `node_cache` | what the per-block node cache holds after the block |
| `shared_entries` / `shared_bytes` | what the shared node cache holds after the block |
| `shared_evict` | entries the shared node cache evicted for room while the block ran |
| `shared_owner_evict` | nodes one storage owner lost for its per-owner cap during the block (`--cache-owner-cap`) |
| `shared_wt` | blocks written into the cross-block caches at VALID, over the process's life (`--cache-write-through`) |
| `shared_targeted` | targeted unwinds the caches took, over the process's life (`--cache-targeted-unwind`) |
| `shared_load` | the startup reload of the shared node cache (`--cache-persist`), the same figures every VALID line while the flag is on: after a restart the loop reads these to see that the run began warm (kept near the entries the last shutdown dumped) and how much of the cold-start tax the load paid for. `kept`/`seen`/`bytes` what it took, `ms` the load's own time, `dump_ms` the previous shutdown's dump replayed, `discarded` 1 when it was thrown away (a head mismatch) |
| `pool_hits` / `pool_warmed` | transactions served from the node's txpool (stamp_block) and of them pre-warmed ones; the pool's included transactions leave it once the block is VALID. What the pre-execution cost the block is `poolsplit`, below |
| `db` | database reads execution issued: `accounts`/`slots`/`codes`, unique keys (DirectState dedups). With the flat cache on, the reads it answered are not database reads: only the misses count, and so does their time -- `us.parts.db_account`/`db_slot`/`db_code` are the waits of these reads and of nothing else, which is what lets `db_account`/`db.accounts` be read as the drive's latency. What the cache answered is `flat_cache.serial`'s counts, and the (short) time those took is in `exec` alone, beside the execution they blocked |
| `coalesce` | the write-coalescing meter (write_coalescing.hpp): what share of this node's row writes a commit every K blocks would save. Its "block" is the last whose commit has landed, the previous one while the commit runs in the background; absent until one has |
| `warmrec` | `--warm-record` (warm_recorder.hpp), both `--log-detail` shapes, absent when off. Rewarm: `pct` = `done`/`of` planned keys, `mib` their est bytes (4 KiB a key, code by size), `mf` the rewarm threads' major faults, `ms` start to the last planned key (0 until done). Since the previous VALID line: `rd` store reads (flat-cache misses, all threads), `rec` of them recorded keys in the plan, `warm` of those already claimed by the rewarm. `keys` recorded now, `drop` notes dropped (recorder behind). The nodes rider (`--cache-persist <dir>/nodes`, which `--warm-record` sets by default) is never dumped in no-commit mode (`--catchup-commit-batch 0`) |
| `wsn` | `--warm-snap-io direct` or `random` only: `buffered` or `direct`, the write path the last warm-record snapshot actually used, on the block after it and the 10 that follow (`kWarmSnapIoSpan`); the snapshot log line carries the same `io` with its `seq`, `bytes` and `ms`. A direct write that fails (open, write or sync) retries that snapshot buffered, the first retry logs `warmrec snap_io_fallback` once, and `wsfb` counts the retries. Absent with `buffered` (the default) and before the first snapshot |
| `fill` | `--fill-warm on` (fill_warm.hpp), `--log-detail` only, absent when off: `mib` code bytes the fill thread has read into the page cache since start (page-rounded), `codes` code values read, `paused` 1 while it waits on a payload/pool round, the headroom gate (`memory.max - memory.current < --fill-warm-free-gib`, default 3; without a numeric limit or a readable memory.current the host's MemAvailable decides, and with neither readable the gate is open), a hot cgroup `io.pressure` `some avg10` (`--fill-warm-psi`, default 5, 0 off) or the 2 s quiet window after a payload. `throttled_ms` the rate cap's sleep since start (`--fill-warm-mibps`, default 8 MiB/s, 0 off; a token bucket with a one-second burst, so a pause earns one second of credit, not a free run of the table, and an interrupted wait carries its remainder); `budget_left_mib` what remains of `--fill-warm-max-gib` (default 2 GiB, 0 unbounded; the ranked codes spend it first, the table tail only while it remains; the budget is per process start - the page cache is gone at a restart anyway - while `fill.cursor` keeps only the table walk's position). `paused` also 1 when neither io.pressure source is readable (no blind reads). Order: the warm record's code keys, then the codes execution read since start by count, then the code table from `<warm-record dir>/fill.cursor` |
| `pressure` | `--mem-pressure-adapt on` (mem_pressure.hpp): `on` 1 while, over the last 8 blocks, memory.events high+max fired at >= 2 a block, or the file cache refaulted >= 128 pages a block and over 3x the container's own EWMA baseline (`rf_base`, pages a block, ~1 h; lost on restart); only with a numeric memory.max. `blocks`/`blocks_on` blocks read / of them under pressure, `entered` times it switched on. Without `--log-detail` the figures come a block late (read off the engine thread). Absent with the flag off |
| `absent` | the absence filter (`--absent-filter`, absence_filter.hpp): `probes` flat-cache misses it was asked about, `hit` of them answered "absent" (the mdbx read skipped; in verify mode the read ran anyway and the answer was checked), `bad` verify false negatives -- an "absent" that mdbx contradicted with a row; 0 is the gate, and each one logs a loud `absent_filter_false_negative` line. `gib` the bits' size, `state` `scan<N>` (the build scan's percent), `ready`, or `off`. Cumulative counters: a block's own figures are the delta against the previous line. A block that got an "absent" answer and then fails a check is run again from the database before the verdict, with the filter bypassed for that run. Absent with the flag off (the default) |

## cl_us (both shapes): the CL side's legs

The request's own legs outside the payload timer (`cl_stamps.hpp`): the HTTP server
stamps the first three, the Engine API the rest. The lab sees the CL's round trip; `payload` is only its middle, so the gap the scorers compare (`np_ms - payload_ms`) is
`read` + `jwt` + `parse` + the note tail + `reply` + the CL's own send and read.

| member | stretch |
|---|---|
| `read` | the bearer check passed to the body complete: the body recvs after auth (with `--engine-pin-first-byte` the worker's pin is inside it) |
| `pin` | `--engine-pin-first-byte`: the worker's get/setaffinity to `--engine-cpu` at the first body byte, inside `read`; the pipeline then takes no pin of its own (`us.parts ent_pin_us`/`exit_pin_us` are 0 for the block) |
| `jwt` | the request's first byte to the bearer check passed: the header recv and parse plus the JWT check; on a port without a secret, the header time |
| `parse` | the same as `us.parse`: the handler's entry to the payload's arrival |
| `dispatch` | the payload's arrival to the pipeline's entry (the decode, the engine lock, the head check, the pool's stamp): inside `payload`, 0 without --log-detail |
| `reply` | the previous request's reply on this worker: result ready to the reply fully written (the response's build, the header, the write). This line prints before its own reply is written, so its own leg is the next line's. With `--note-after-reply` the line is the note worker's and prints after its own reply; the engine marks its block before it answers, so the leg still lands on the next request's line |
| `reply_block` | the block whose reply `reply` times: `block` - 1 on a sequential CL; any other value means the leg is another request's. A JSON-RPC batch answers one reply for several lines: the leg is that reply, attributed to the batch's last block, and the batch's earlier lines carry the previous request's |
| `total` | the request's first byte to this line's print: `read` + `jwt` + `parse` + `payload` + the note tail. `total` + `reply` is the server-side round trip |

## us (both shapes): the pipeline's stretches

The pipeline's stretches in microseconds. The sixteen up to `teardown` do
not overlap: `pipeline` = their sum + `untimed`, the code no timer covers
(signed: a negative one means two overlap). Each is one stretch of
execute() with its own start and end; a remainder that does not stay near
zero is code that still needs a timer. On a block that fell back the
stretches are the re-run's and `pipeline` covers both runs, so `untimed` is
mostly the first one. Two members run parallel to the engine thread and are
in none of the sums: `front` (--front-overlap's pass) and `hdr` when the
pass ran the header check beside the senders.

| member | stretch |
|---|---|
| `sync` | joining the last commit; reading the head (`refresh_head`, in parts, is inside it) |
| `setup` | the read snapshot; resetting the recorder and the node sink (which frees the last block's); DbHostBackend and DirectState |
| `ancestors` | the ancestors for BLOCKHASH and the root check's prev-root lookup (from the ancestor cache when it has them) |
| `senders` | sender recovery on every core before execution; with --front-overlap on, the engine thread's wait for what of the front pass was still running |
| `front` | --front-overlap: the pass the payload dispatched at arrival (its decode, transaction hash and sender recovery), from dispatch to its last sender. Parallel to the engine thread -- in none of the sums; 0 with the flag off |
| `hdr` | the speculation's header check: beside the senders' wait with --front-overlap on, inline where the pass plans otherwise. Parallel in the first case, a stretch inside `prewarm` in the second; in none of the sums |
| `pool_note` | the pool's sender bookkeeping before the speculative pass |
| `prewarm` | limits, the chains' plan, reuse table; creating the launcher thread; waiting for the workers |
| `exec` | the serial execution |
| `prefetch` | the trie-path prefetch beside the serial pass (its parts: `pf_*`) |
| `cache_merge` | merging what the threads read into the per-block node cache |
| `root` | the state root check (its fold; `majflt.fold` is its faults) |
| `writeset` | collecting the write set |
| `undo_proj` | projecting the undo journal |
| `bal` | the block access list's row (bal_recorder.hpp): build + SSZ + RLP + keccak. Not a stretch of the engine thread: it runs on a thread of its own beside the prefetch and the fold, started once the serial pass is done and joined after the root check; only when no thread could be made does it run on the engine thread, inside `prefetch`. 0 when not recorded (pre-Amsterdam, `--no-bal`) |
| `body_enc` | the body RLP |
| `witness` | the witness's assembly (its parts: `wit_*`) |
| `tail` | releasing the snapshot; the head and the staged witness; starting the commit thread |
| `teardown` | what runs after the tail, up to the return: the destructors of what the block held (the reuse table, the node cache, the state, ...), which took ~4 ms and had no timer of their own. A block answered VALID hands them to the reaper (reaper.hpp) instead, so what is left here is the hand-over; on a block the reaper could not take (it was behind, or Config::reap_teardown is off) it is all of them |
| `pipeline` | all of execute(), from sync() to the last destructor |
| `untimed` | what no stretch covers (signed: a negative one means two overlap) |

The engine's own stretches around the pipeline, from points already in
scope:

| member | meaning |
|---|---|
| `payload` | the top-level `exec_ms` in microseconds, from the payload's arrival |
| `parse` | what came before the arrival (the request's read and parse) |
| `decode` | up to the pool's stamp: the decode and the engine lock |
| `note` | the rest of the payload once the decode and the pipeline are taken out (the pool's stamp) |
| `probe` | what the fault samples cost, inside the stretches around them |
| `reap` | the time the reaper thread took over the last block it had finished when this one began (the previous block's objects, which a block answered VALID no longer frees before it returns, so `teardown` is only the hand-over) |
| `reap_inline` | 1 if this block's own had to be freed there and then because the reaper was still busy with two blocks' worth (that block's `teardown` is then the old cost) |

`probe`, `reap` and `reap_inline` are not in the sum.

## us.parts (detail)

Splits `sync`, `setup`, `prewarm`, `exec` (waits on database reads),
`prefetch`, `witness` and `tail`; none of them is added to the sum.

### The commit hand-over

`commit_wait` and `refresh_head` are pieces of `sync`, each inside it.

The `commit_*` members that follow are no stretch of this block either:
they are the previous block's commit thread's own phases, read from the
atomics that thread left (last_commit_phases_), for the same reason the old
`prev_commit` total was read there: the commit of the block being answered
is still running when its VALID goes back, so what execute() can report is
the one that has finished. The first six are the commit itself, end to end
(their sum is the old `prev_commit` figure); the last two are outside it,
which is the point of the whole set: the phases are stamped as soon as the
database holds the block, and the witness is written to the log after that,
so the synchronous ~8 MB write to the witness volume has never appeared in
any figure -- it spends its time in the next block's `commit_wait`.

| member | phase |
|---|---|
| `commit_begin_write` | db_.begin_write(): waiting for the node's one writer |
| `commit_block` | db_.commit_block(): the write set put into the transaction |
| `commit_txn` | the transaction's commit: mdbx handing its pages over, and with --coalesce-meter the two txn_info loads taken just before it |
| `commit_shared` | shared_nodes_.apply: the trie nodes the block dirtied |
| `commit_flat` | ancestor_cache_.advance and flat_cache_.apply |
| `commit_after` | Config::after_commit |
| `commit_persist` | witness_store_->persist: the block's witness appended to the active segment, whose sync_file_range asks for WAIT_AFTER -- so this is the drive's time, and not a copy's |
| `commit_flush` | witness_store_->flush, the whole resident set dumped at once. Always 0 as the node runs: the incremental log the pipeline builds never reports a dump due, so only a store in dump mode (witness_store.hpp) ever spends time here |
| `commit_majflt` | the committing thread's own major faults over its commit (begin_write to after_commit) -- the background commit thread's, the engine thread's own with --sync-commit, the flush thread's in batch mode: the page reads the write and the caches took, which `majflt.total` is closed before |
| `commit_bytes` | the block's dirty bytes (mdbx `txn_space_dirty`, the two txn_info loads `commit_txn` names -- taken with the flag off too now); in batch mode the landing chunk's, over its whole commit |

### The steady point (top level, when it ran)

`commit_syncs` and `commit_sync_us` are top-level members, not `parts`: the
parts order is the contract above, and a sync rides a commit that would
otherwise look like any other. Both are printed only when the commit behind
this block made a steady point (`mdbx_env_sync`, `--mdbx-sync-every` N or
the extent checkpoint's own durability sync, host_db.cpp `Txn::commit`);
absent otherwise, so a run without syncs logs exactly the lines it always
did. In batched catch-up the chunk's transaction carries the figures the
same way (LandedPhases::syncs/sync_us).

| member | meaning |
| --- | --- |
| `commit_syncs` | how many steady points that commit made (0 or 1) |
| `commit_sync_us` | what the sync took (an fdatasync of the store's dirty pages, on the committing thread) |
| `commit_sync_fails` | the store's failed steady syncs as that commit left them (0 = healthy). Printed only once one has failed, so a run without sync failures logs exactly the lines it always did. It is read off the store, not off the commit, so a block that made no sync of its own still reports a streak another committing thread's failure opened |

A failed steady sync is final: it is logged to stderr (`mdbx_sync_failed`, with the region WAL's size),
and from `kSyncFailRefuseAfter` (1) on `Txn::commit` refuses write commits (kDbIo) until restart (a retried
fdatasync can report success after a writeback error). The first failed sync (commit, open, close) also
writes `<store file>.SYNC_FAILED` beside the store file (e.g. `mdbx.dat.SYNC_FAILED`; per store file, so
one store's marker never blocks another); a writable open refuses (kDbCorrupt) while it exists -- verify
the store (state-root check), delete the marker; read-only and never-commit opens ignore it. Close then
syncs and checkpoints nothing, so the WAL
is left for recovery; reads stay answerable. A writable open with an extent region syncs mdbx first, so a
weak head kept after a same-boot crash is steady before recovery redoes past it.

### The speculative pass

`spec_setup`, `launch` and `spec_wait` are pieces of `prewarm`. The pass's
own figures follow, in none of the sums; the only two in milliseconds are
the two named so.

| member | meaning |
|---|---|
| `spec_chains` | the block's sender chains (one per sender with a transaction offered to the pass) |
| `spec_busy_ms` | the time-integral of the number of workers executing, in worker-milliseconds: the sum, over the workers, of the time each spent inside the transactions it was given (an exact sum of intervals, not a sample). Over the workers and spec_last_ms, how full the pass was |
| `spec_last_ms` | from the end of the launcher's creation (where spec_wait begins) to the end of the last transaction any worker ran. With the serial pass released before every worker is done (exec_start_cap_ms, or the race at the cap) it can exceed spec_wait; without them it cannot |
| `spec_left_out` | chains left out of the pass, none of whose transactions has a capture: one whose gas limits together exceed what a worker may be given (with `--overcap-chains` such a chain is admitted instead and not counted), or that no worker had room left for |
| `spec_left_out_over_cap` / `spec_left_out_unclaimed` | the split of `spec_left_out`: chains over a worker's gas cap (left out whole before any claim), and claimable chains no worker had room left for (plan 6 idea 0) |
| `overcap_chains` / `overcap_txs_run` | `--overcap-chains`: the chains admitted with their declared gas over the cap clamped to it (each taken by one fresh worker, charged the cap), and the transactions of them the pass ran. A valid block's gas used stays within the cap, so the stop never trips there; a block it trips on is rejected by the serial pass's gas inclusion rule, whose error returns before these figures are written. In none of the sums |
| `chain_warm_txs` / `chain_warm_reads` / `chain_warm_us` | `--chain-warm`: warm-only runs started (a job is skipped once its real capture published or the serial pass passed it), their reads that reached mdbx (each a flat-cache fill), and their wall summed (us). Runs abort at the launcher's join. In none of the sums |
| `nocap_ahead_txs` / `nocap_ahead_early` / `nocap_ahead_wide` / `nocap_ahead_cut` / `nocap_ahead_skip` / `nocap_ahead_lat_us` / `nocap_ahead_jobs` / `nocap_ahead_drop` / `nocap_ahead_reads` / `nocap_ahead_us` / `nocap_ahead_cpu_us` / `nocap_ahead_stop_us` | `--nocap-ahead` (present with `nocap_ahead`): transactions walked, of them started at the pass's start (the 4 heaviest by gas limit whose capture was not published), walks that went wide (queued `--nocap-ahead-wide-at` call frames: every worker takes them; until then all narrow walks share one worker), walks dropped still narrow after 16 frames, uncaptured transactions not walked because their kind (recipient + selector) is known not to be worth it (`--nocap-ahead-adapt`, default off: its learned stall under 16 read latencies, or in the back-off after a walk that ended of no use), the walkers' database read latency that stall is weighed against (EWMA, us), call frames run, calls or transactions over a cap (8192 jobs/tx, 64 KiB calldata, 8 tx/block) or lost to a failed set-up, the frames' reads that reached mdbx, their wall summed over the threads; the workers' CPU inside walks (nice 19, off the engine's CPU); what the serial pass's end waited for them (a frame is aborted only at a storage, call, keccak or log instruction). Engine flat-cache hit rate for an A/B = `flat_main` hits / (hits + `db` reads) |
| `pcache_hits` / `pcache_hit_gas` / `pcache_stores` | `--precompile-cache` (present with `pcache`): calls answered from the cache, their summed price (gas), results stored; process-wide counters' difference over the block, so spec workers, warmers and the serial pass all count |
| `pool_sender_hits` / `pool_sender_bad` | `--pool-senders`: the block transactions whose sender the front pass took from the txpool (no ecrecover), and the per-64 recomputes that disagreed (a disagreeing sender is replaced by its recovery; 0 expected). In none of the sums |
| `spec_t50_us` / `spec_t90_us` | when half and nine tenths of the speculated transactions had published their capture, from where spec_last_ms is counted; 0 when none were speculated. The shape of the pass's tail: how much an early start of the serial pass could take off it (docs/host-exec/sub20-newpayload.md) |
| `spec_max_chain_txs` / `spec_max_chain_gas` | the heaviest chain a worker could take (the most transactions in one, and the sum of its gas limits); a chain of many small transactions is claimed late and run back to back, and its gas says what its time is bounded by. A chain admitted by `--overcap-chains` counts by the cap it is charged |
| `spec_max_tx_gas` | the heaviest single transaction any worker ran |
| `spec_straggler_ms` | the busiest worker's own time inside its transactions -- the wall time the barrier waits for when one of them is slow |
| `spec_last_index` | the index of the last transaction any worker published (the tail is often the block's last transactions when it is not) |
| `spec_exec_missing` | transactions the serial pass executed because no capture was in the table when it got there |
| `spec_await1_us` | of the serial pass's time, what it spent waiting for a capture that was still being made (--spec-race) within the block's race budget |
| `spec_race_run_n` / `spec_race_run_us` | of the race's waits beside the budgeted ones (--spec-race-reexec-max-gas): those on a capture a worker was making, and their time (never in the budget -- the time is the worker's execution, which the pass would otherwise repeat) |
| `spec_race_queued_n` | waits on a queued capture too heavy to execute at once |
| `spec_race_fallback_n` | waits that ended with no capture (the pass executed the transaction) |
| `spec_race_run_caps` | waits ended by the safety cap (a mark that outlived its worker: a bug) |

All of the race figures are 0 until a mode has the pass wait.

### Database reads and the prefetch

| member | meaning |
|---|---|
| `db_account` / `db_slot` / `db_code` | the part of `exec` spent waiting on database reads, per kind (DirectState dedups, so only the keys the serial pass fetched). Per kind means per `db.accounts`/`db.slots`/`db.codes` too: these are the misses' waits, the same reads those counts count, so dividing one by the other is the drive's latency. The flat cache's answers cost `DbHostBackend` `*_hit_ns`, which are in `exec` and in no `db_*` figure |
| `pf_join` | prefetch: joining the launcher |
| `pf_join_warm` | us from the join's stop to the last worker's chain_warm + drain end (pf_join's warming share; 0 when none ran past the stop) |
| `pf_jobs` | building the job list (a keccak per account and slot) |
| `pf_warm` | warming it |
| `pf_skip` | Config::prefetch_skip_warmed: the paths the prefetch left out because the speculative warming had walked them into the node cache already (0 when off; a path the join's stop left queued is warmed, not skipped; 0 when a throw lost paths) |

### The witness's assembly

`wit_encode` and `wit_assemble` are pieces of `witness`: the genesis and
block RLP, and the assembler.

| member | meaning |
|---|---|
| `wit_nodes_us` | the node store (the trie nodes listed, ordered and hashed into their MPHF store), which the engine thread builds |
| `wit_chain_us` | the helper's whole run (the code store's MPHF, the pre-state blob, the ancestors RLP) |
| `wit_wait_us` | the engine thread blocked on that helper |
| `wit_tail_us` | the envelope, written once |

The node store and the helper's work run side by side, so `wit_nodes_us`
and `wit_chain_us` overlap and their sum says nothing; `wit_assemble` is
the wall time over all of it. In none of the sums.

### The account fold, the deferred witness, the tail

| member | meaning |
|---|---|
| `cache_evict` | the shared node cache's entries evicted for room while the block ran (the clock's second pass over an entry; the flat cache's own count is flat_evictions) |
| `acct_fold_mode` | the account trie's fold on the helper pool (Config::parallel_account_fold; dev/parallel_folds.hpp): 0 off for this block, 1 on and the fold ran on the workers, 2 on and it ran on the engine thread (a block with too few account updates, an account deleted, a root that is not a branch, no --parallel-folds, or a part that failed and was folded again), 3 on and the workers' root was not the block's own, so the serial fold ran (never to be seen on a valid block: the split was wrong; the block is answered by the serial fold all the same) |
| `acct_fold_parts` | the subtries of the root folded by workers (up to 16), 0 when the fold ran on the engine thread |
| `acct_fold_why` | why the account fold ran on the engine thread (AccountFoldWhy: 1 small, 2 no workers, 3 root, 4 deletion, 5 order, 6 part, 7 mismatch), 0 when it ran on workers or was off |
| `acct_fold_dels` | --acct-fold-deletes: account deletes in a fold split on workers (0 when off, none, or not split) |
| `root_pre_us` | 1 of 3 stretches that add up to `us.root`: its start to the call of the check (the receipts join, dump-reads, `make_parallel_folds`, the emplace) |
| `root_check_us` | 2 of 3: the call of the check, entry to return; `us.root - (root_pre_us + root_check_us + root_post_us)` in [0, 2] (truncation) |
| `root_storage_us` | part of `root_check_us`: the storage walk from the check's entry to the start of the account fold (`RootUs::storage`) |
| `root_fold_run_us` / `root_fold_merge_us` | parts of `root_storage_us` (`FoldStats::run_us`/`merge_us`, copied to `RootUs`): the workers' wall time (0 for folds that ran on the engine thread), and the merge, which includes those inline folds. Not in the sum |
| `root_stor_hash_us` / `_prep_us` / `_walk_us` / `_fin_us` / `_post_us` | the five cuts of `root_storage_us` (within 5 us of it): the created accounts' hashes and sort; set-up (`reserve`, `DeferredFolds::make`, wiped walks); the walk of the accounts (deferred adds, inline folds); `finish_folds`; the recovered accounts to the span's end |
| `root_stor_sort_us` / `root_stor_ncreated` | the sort inside `root_stor_hash_us`, and the created-account entries it hashed and sorted |
| `root_fold_claim_us` / `root_fold_wait_us` | parts of `root_stor_fin_us` with run and merge: claiming the early folds, and waiting for those still running (`FoldStats::claim_us`/`early_wait_us`) |
| `root_fold_join_us` | part of `root_fold_merge_us`: the folds' sink joins and frees (`FoldStats::join_us`) |
| `root_acct_us` | part of `root_check_us`: the account fold, from after the storage walk: `read_header`, the GridMPT build, the fold (`RootUs::acct`) |
| `root_acct_run_us` / `root_acct_merge_us` | parts of `root_acct_us`: the account fold's workers' wall time and its merge (`FoldStats::acct_run_us`/`acct_merge_us`); 0 when the fold ran on the engine thread. Not in the sum |
| `root_acct_hash_us` / `root_acct_walk_us` | how `root_acct_us` splits (`AcctMeter`, only with --log-detail): the fold's node hashing (each folded node's encoding and its keccak), and its node reads (the position lookup, the cache, the store, and the RLP unfold of what came back). Summed over the threads that folded -- with the account fold on the workers the two add up to more than the wall `root_acct_us` (they are the work, not the wait); with it off (one thread) their sum is within ~10% of it, the rest being `read_header` and the fold's grid bookkeeping |
| `root_acct_nodes` / `root_acct_db_reads` | the node reads behind the two above: nodes touched (one per lookup, the root included) and the ones that missed the prefetch cache and reached the store; both summed over the folding threads |
| `root_acct_paths` / `root_acct_early` | account paths folded after the pass (the account trie's leaf updates, once) and the paths already folded during the pass: 0 today, the early folds are storage-only |
| `root_stor_fold_hash_us` / `root_stor_fold_walk_us` | how the storage folds of `root_stor_walk_us` + `root_stor_fin_us` split (`StorMeter`, only with --log-detail): the nodes' hashing (each folded node's encoding and its keccak) and their reads (the position lookup, the cache, the store, and the RLP unfold), the same buckets as the account fold's. Summed over the threads that folded: the walk's inline folds and the deferred workers' -- with the folds on the workers the two can pass the wall, and sink joins, the early wait and the account leaf encodes are in the wall but not in them |
| `root_stor_fold_nodes` / `root_stor_fold_db_reads` | the node reads behind the two above, summed over the folding threads |
| `root_stor_fold_accounts` / `root_stor_fold_early` | the accounts' storage tries folded after the pass (the walk's inline folds and the deferred folds), and the ones already folded during the pass (the --early-storage-fold results used): 0 without it |
| `root_tail_us` | part of `root_check_us`: the end of the account fold to the check's return; the six members below add up to it exactly. What is left of `root_check_us` is the check's locals' destructors |
| `root_tail_pre_us` | tail: the trie's stats and the `computed_root` store, up to the print |
| `root_tail_print_us` | tail: the `New Root` line (`to_hex` and `sys_println`) |
| `root_tail_absent_us` | tail: the root compare, the fault merge (`TrieFault`), `clear_absent_reads()` |
| `root_tail_rlp_us` | tail: the `rlp_into_cache` loop over the changed accounts (skipped under root-writes-only and on a state's last check; the node's checks are always one or the other, so 0) |
| `root_tail_journal_us` | tail: `clear_change_journal()` (skipped when the journal is retained: always, in the pipeline) |
| `root_tail_recovery_us` | tail: `end_recovery()` to the return |
| `root_post_us` | 3 of 3: the check's return to the stamp of `us.root` |
| `note_pre_us` | the pool's stamp (`us.note`'s start, after the head check) to the call of the pipeline: pool senders and the pre-execution help |
| `note_probe_us` | `take_refault()`: the container's cgroup reads, which run inside `us.note` before the reply's stamp |
| `note_after` | 1 when this block's post-execute note work ran on the note worker, after the reply (`--note-after-reply`); 0 the flag-off path, which runs it before the reply |
| `note_post_us` | the probe and the notes, from execute()'s return (flag off) or the worker's entry (on) |
| `note_pool_us` | the pool's `forget_included` and the settled head |
| `note_line_us` | this line's build and print |
| `note_reply_us` | the reply object's build, before the worker takes the rest (`--note-after-reply` on); 0 off (it runs after the line, inside the unnamed tail) |
| `note_after_us` | the worker's whole wall over the block (`--note-after-reply` on); 0 off |
| `early_fold_mode` | only with `--early-storage-fold`: 1 the block ran with it, 2 asked for and not running (see docs/host-exec/early-fold.md); followed by `early_fold_started`, `_used`, `_redone`, `_late`, `_hook_us`, `_snap_us`, `_work_us`, `_wait_us`, `_writers`, `_unknown`, `_unknown_begin`, `_pf_skip`, and the waits inside `_wait_us`: `_awaited` (takes that found the fold running), `_await_slots` (the largest awaited fold's slots), `_await_work_us` (that fold's own wall), `_await_busy` (fold threads busy at the first wait), `_await_slots_cap` / `_await_slots_nocap` (plan 6 idea 0: of that fold's slots, the writes by captured and by no-capture transactions, a slot written more than once counted per write), and `_parts_unclean` (plan 6 §3: with `--fold-parts`, folds the check had to redo itself -- taken back while still queued behind the parts, or delivered unclean) |
| `fold_warm_slots` | `--fold-warm`: the slots of covered accounts whose early fold had started but was not done (every part, with `--fold-parts`) that the prefetch warmed like any other account's -- the jobs `_pf_skip` would have left out with the flag off. In none of the sums |
| `wit_defer` | 1 when this block's witness was deferred (Config::witness_defer), 0 when it was built before the reply |
| `wit_defer_mode` / `wit_defer_us` / `wit_defer_bytes` | the previous block's, read once sync() joined its commit thread, as commit_* are: 0 not deferred, 1 built and stored, 3 assembly failed (the block stays VALID -- its root was checked -- and has no witness); what the assembly took on that thread; and the witness's size |
| `release` | tail: releasing the snapshot |
| `stage` | tail: the head and the staged witness |
| `commit` | tail: starting the commit thread |
| `rwo` | --root-writes-only: 1 when this block's pre-reply fold ran on the written keys' paths only (the flag on and the witness deferred) |
| `rwo_nodes_before` | the node reads the pre-reply fold made (position-served ones, the workers' included -- the same count out.node_path_hits was, before the read-only walks left it) |
| `rwo_late_us` / `rwo_nodes_after` / `rwo_wit_nodes` / `rwo_root_bad` | the previous block's, read once sync() joined its commit thread, as wit_defer_* are: what the second check -- today's full fold, run on the commit thread for the witness's notes -- took; the node reads it made (position-served); the distinct nodes it noted, the witness's own; and 1 when that check's root was not the block header's (a stale read-only pre-value caught after the reply: logged loudly as root_writes_only_late as it happens) |
| `rwo_ws_us` / `rwo_undo_us` / `rwo_body_us` / `rwo_ws_put` / `rwo_ws_unlink` | what the write set, its undo journal and the body RLP took in that second check, with the rows they collected |
| `warm_late_keys` / `warm_late_us` | the previous block's, as rwo_* are: the read-only paths warmed 32 wide on the pool between the reply and the check above (--warm-reads late: all of them; now: those the join's stop left), and that drain's wall |
| `warm_ro_keys` / `warm_wr_keys` | --warm-reads: the distinct paths of each class in this block's warming, read-only and written; a key a later transaction wrote is in both (a copy per class) and warmed in each |
| `warm_ro_mf` / `warm_wr_mf` | the warming threads' own major faults over each class's pre-reply drain (warm_ro_mf is 0 with late: the read-only class drains after the reply) |
| `crit_samples` / `crit_inflight` | with `--read-meter on` and `--log-detail`: the engine lookups that sampled the store device's `inflight` file (one in sixteen), and those readings as a histogram, comma separated, by bucket: 0, 1-2, 3-4, 5-8, 9-16, 17-32, 33-64, 65+ |
| `xt_pre_us` / `xt_insert_us` / `xt_respec_us` / `xt_rest_us` | exec split (plan 4 1c): exec start to insert_block; insert_block's wall (minus `ser_block` = header/body checks + processor ctor/dtor); early-fold loop end + respec stop/joins; the rest to exec's end |
| `fin_defer_us` | the root check's finish_deferred join (receipts root + bloom), inside `root` |
| `ent_pin_us` / `ent_fault_us` | execute() entry (plan 4 1d): the engine pin's get/setaffinity; the fault samples. With `--engine-pin-first-byte` the server pinned the worker at the request's first body byte: 0 here, the cost in `cl_us.pin` |
| `exit_stats_us` / `exit_pin_us` | after the pipeline's clock stops: the shared/code cache stats dtors; then the guards and the unpin |
| `dbl_n` / `dbl_first_us` / `dbl_second_us` | `--p4-double-read on` (TEMP, default off): serial-pass flat-cache hits, the first read's wall and an immediate second lookup of the same key |
| `certain_n` / `certain_hit` / `certain_us` | `--p4-certain`: the certain-key reads the pool issued (an account's code follow-up counts one), of them the flat cache answered, and the readers' time over the keys, in none of the sums (the readers run beside the engine) |
| `scout_runs` / `scout_keys` / `scout_hit` / `scout_discard` / `scout_budget` / `scout_budget_reads` / `scout_us` / `scout_ewma_us` | `--spec-scout` on the block: scout runs (one per transaction a scouting chain ran on the scout backend), distinct keys queued to the readers, queued keys the chain's real run then read, scout runs discarded (saw a placeholder, or ran after one), the scout runs' wall on the workers, with the rebuild and clean-prefix replay after a discard (in no sum); `scout_budget` the block's `--scout-miss-budget` (0/8/16, random 0/16 by its own salt), `scout_budget_reads` the flat misses read for real under it (synchronous reads, not queued, not placeholders -- a chain with <= budget misses never discards); `scout_ewma_us` the EWMA the block was judged by (acc+slot+code coldmiss `fus` / (h1+2h2+3h3), each block clipped at 2000, 1/8 a block; auto needs --log-detail) |
| `code_ra_n` / `code_ra_pages` | `--code-readahead`: the advises `HostDb::get_code` issued over a code value that crosses a page, and the pages those advises covered (a value inside one page is no advise and no page), in none of the sums |
| `ext_lookups` / `ext_willneed_kib` | `--extent-prefault`: the region lookups between that arm and the block's reply (a retry that re-advises counts once), and the KiB their advises named (64 per lookup with the whole extent; the header and the slot table, ~2 KiB, in slots; 0 in off), in none of the sums |

### The warming (warm_queue.hpp)

The speculative workers' trie-path warming over the whole pass, after
`commit` and before the re-speculation's figures, in none of the sums.

| member | meaning |
|---|---|
| `warm_jobs` | paths the workers published, repeats included (= prewarm_keys) |
| `warm_distinct` | how many of them differ |
| `warm_done` | warm calls made (the distinct ones, from the shared queue) |
| `warm_threads` | threads that made one |
| `warm_max` / `warm_mean` | the busiest thread's time inside warm calls and the mean over the threads that warmed |
| `warm_span` | from the pass's start to the end of the last warm anywhere (the critical path of the warming) |
| `warm_tail` | from the last worker's last transaction to the end of the last warm, 0 if that came first (what the join before the fold can have to wait for) |
| `warm_width` | the width the warming's queue ran with this block: Config::warm_width, lowered by `--io-width-choices` (`io_w`) when that is smaller (0: no queue ran) |
| `warm_peak` | the most paths being warmed at the same moment (each one has a read on the drive at most: the queue depth the warming added) |
| `warm_yield_us` | `--warm-yield`: us summed over the drains the switch ended, each its time in the way (from the switch, or the drain's own start, to its leave): what the join waited for instead of the whole tail |
| `warm_yield_jobs` | `--warm-yield`: paths left unwarmed when the switch was cleared (the queue's rest then; the rest of a chunk a drain stopped in is put back), which no drain walked: the prefetch walks what the reply needs |
| `warm_yield_bypass` | `--warm-yield`: paths warmed after the switch went on (a read already in flight; no warm job the engine waits for exists, so nothing else is let through) |

### The re-speculation (respec.hpp)

`respec_*`, after the warming's and before the serial pass's meter, in none
of the sums. mode 0 = off for this block, 1 = on, 2 = on but not started (a
first capture not published when the serial pass was to start).

| member | meaning |
|---|---|
| `respec_mode` | the mode above (0 off for this block, 1 on, 2 on but not started) |
| `respec_predicted` | transactions whose first capture the version map said would fail its check |
| `respec_queued` | of them, those that were to be run again |
| `respec_run` | second captures made |
| `respec_held` | second captures the serial pass applied (in shadow mode: that held, and were compared with a real execution) |
| `respec_failed` | second captures it checked that failed |
| `respec_missed` | first captures that failed their check though the prediction had not marked them |
| `respec_false` | first captures that held though it had, with no second capture that did |
| `respec_stolen` | queued transactions that no thread had started when the serial pass reached them (it executed them) |
| `respec_late` | second captures that a thread was still making after the serial pass had waited for them (it executed those too) |
| `respec_fed` | executions of the serial pass that it reported to the transactions waiting for them (chain) |
| `respec_dead` | queued transactions that were not run because a writer they read from made no second capture, or the serial pass was past them |
| `respec_unmodelled` | predicted conflicts the version map could not model (the run is left to the serial pass) |
| `respec_gas_out` | predicted conflicts, not unmodelled, kept out of the queue by the gas rule: declared limit over 3 M (`kMaxJobGas`), or with `--respec-job-gas used` the first capture's gas used over 3 M (the plan's and the late sweep's) |
| `respec_gas_in` | jobs queued only because of `--respec-job-gas used`: declared limit over 3 M, first capture used at most 3 M (0 with the default `limit`) |
| `respec_heavy` | second captures that used more than 3 M gas (what the `stop_respec` join can wait for) |
| `respec_stop_us` | the `stop_respec()` join after the serial pass, on the engine thread |
| `respec_map_us` | the plan's whole wall (set-up + sweep) before the serial pass starts, the same quantity with `respec_plan_early` on or off; a cap-released block's early sweep starts earlier, so its plan can hold fewer captures |
| `respec_begin_us` | the plan's set-up (`RespecRun::plan_begin`: the round-two slots, the maps' room, the callbacks) inside `respec_map_us`, wherever it ran; with `respec_plan_early` 1 it ran in the barrier's wait and none of it is on the engine thread's path |
| `respec_wait_us` | the serial pass waiting for second captures that threads were making (kept with the serial meter off, too) |
| `respec_check_us` | its checks of the second captures it was given (the serial meter's: 0 with the meter off) |

The grace (--respec-claim-grace-us), beside `respec_stolen`:
`respec_grace_n` queued transactions the serial pass gave the threads a
moment to claim, `respec_grace_claimed` of which a thread took within it
(the pass waits for the run then, instead of executing the transaction),
`respec_grace_us` the time those waits took (inside `respec_wait_us` as
well -- the waits spend one budget).
The late sweep (--respec-late-sweep), beside `respec_predicted`:
`respec_late_txs` first captures that published after the cap and were
predicted by the sweep kept going -- among them ones the serial pass had
already passed (their versions go into the maps, no job is queued),
`respec_late_queued` of which were queued to be run again, `respec_late_us`
the time the sweeping took beside the pass.

The plan sweep's split (--sweep-meter), beside `respec_map_us`, the plan's
own sweep only (not the late one's): `respec_sw` 1 when the block's sweep
was metered; `respec_sw_pred_us` its time in the read checks
(`VersionMap::predict_body`: the map's lookups and the account and slot
comparisons); `respec_sw_add_us` its time putting the transactions' writes
in the version map (`add_versions`: inside `predict_add` with
--respec-late-sweep, else `map_.add`); `respec_sw_deps_us` the predicted
conflicts' dependency scan (the queue's rule); `respec_sw_jobs_us`
queueing the jobs (`jobs_`, `deps_`, `dep_off_`). All four are spans of
`respec_map_us` after `respec_begin_us`, in none of the sums, and their
sum is at most that wall: the rest of it (the table's marks and counters,
the map3 fill, the loop) they do not cut. Off: 0 and the members are not
printed. The reading costs the sweep about four clock reads a
transaction (~0.03 ms a block), which is why the meter has a flag.

With `sweep_in_wait` 1, beside them: `respec_sw_wait_txs` first captures
whose writes were prepared in the spec barrier's wait (`VersionMap::prepare`),
and `respec_sw_wait_us` the preparing's wall there -- its own span, in
neither the sums nor `respec_map_us`, which then holds the sweep's
applying steps alone.

With the third round (--respec-rounds 3), beside the second's figures (the
serial pass checks a third capture only where the second one failed its
check): `respec_r3` 1 when the block ran one; `respec_r3_predicted` second
captures the twice-updated map says will fail their check (the candidates
it was asked about); `respec_r3_clean` ones it says will hold, which no
third capture was made for -- a later supersede can wake such a candidate
and have it asked again, so a transaction can be counted here and in
r3_queued; `respec_r3_queued` of the predicted, those run again;
`respec_r3_run` third captures made; `respec_r3_held` third captures the
serial pass checked and that held (in shadow mode: that held, and were
compared with a real execution); `respec_r3_applied` third captures applied
(0 in shadow mode, where nothing is); `respec_r3_failed` third captures it
checked that failed; `respec_r3_stolen` candidates nobody had begun when
the serial pass got there (it executed those transactions); `respec_r3_late`
third captures still being made after the serial pass had waited for them;
`respec_r3_missed` second captures that failed although the map had said
they would hold; `respec_r3_skipped` candidates not run for another reason
-- the prediction would not admit them (unmodelled, too much gas), the
state refused the run, the serial pass was past them, or nobody ran them
before the block ended; `respec_r3_wait_us` the serial pass waiting for
third captures (inside wait_us as well: the two rounds' waits spend one
budget); `respec_r3_check_us` its checks of the third captures it was given
(the serial meter's: 0 without it). None of the r3 members is there when
the block ran no third round.

### The serial pass's meter (ser_*)

The last of the parts: where the time of `exec` went, lap by lap, and what
each lap asked of the host backend (ReuseTable::ser, see SerialStats).
Microseconds, and counts where the name says (`*_keys`, `*_first`,
`*_mdbx`, `*_n`). Not part of the sum of stretches. All 0 for a block with
no reuse table (fewer than 4 transactions, no speculation, reuse off) or
with the meter off; on a block that fell back, the first run's, the one
that had the table, as the `reuse` figures are.

| member | lap |
|---|---|
| `ser_block`, `ser_loop` | execute_block, and its transaction loop; the laps tile the loop |
| `ser_validate` | protocol::validate_transaction, which reads the sender |
| `ser_wait` | finding the capture (with the race, waiting for one being made) |
| `ser_acc` / `ser_slot` / `ser_code` | the capture's read-set check: account loop, slot loop, replay of the code reads |
| `ser_rebase` | rebased_diff: the diff copied and moved onto the current balances |
| `ser_slot_note` / `ser_code_copy` | the rebase lap's split (`ser_slot_notes` / `ser_code_copies` the first touches they covered): the recorder's slot notes, and the first-touched code bodies' two copies (the recorder's and the state's intern) |
| `ser_receipt` | the capture's receipt moved into the block's |
| `ser_apply` | apply_state_diff of the diff |
| `ser_drop` | the rebased diff's destruction |
| `ser_reexec` | a transaction whose capture failed its check, executed (with the conflict's bookkeeping) |
| `ser_nocap` | a transaction with no capture, executed |
| `ser_shadow` | shadow mode: executed and compared |
| `ser_nocap_top` | plan 6 idea 0: the block's three costliest no-capture executions (`db` + `evm` with --log-detail, `db` alone without, then `gl`), costliest first, as objects: `i` the transaction's index, `ch` / `pos` its sender chain's transactions and its place in it (0: no chain), `oc` 1 when that chain was over a worker's cap, `gl` / `gu` its gas limit and what it used, `first` the reads that reached the backend in its run, `mdbx` those the database answered, `db` the time inside them (us), `evm` inside transition() (us), `wr` the reads a worker had already made of it when the pass arrived (0 without --log-detail), `pend` 1 a worker had it queued / 2 was running it / 0 nobody, `scout` the `--spec-scout` placeholder keys its scout run queued |

`*_db` is, on a miss, the mdbx call alone: the flat probe, the fill after
it, the cold log and the trie cross-check are in the lap, not in the db
half (on a hit the half is the whole window, probe and cross-check
included). `*_first` the reads that reached the backend (the first touch of an
account, slot or code by the serial state, which holds every key it has
seen), `*_mdbx` those of them the database answered (the flat cache missed
or is off), `*_keys` the keys the checks asked the state for (a failing
check's up to the observation that failed).

`ser_*_db`, `db_*` and `coldmiss` are not comparable with builds before
port1 195bef3e: the miss half is the mdbx call alone now, and `coldmiss`
counts the check's reads through the serial backend.

| member | meaning |
|---|---|
| `ser_marks` / `ser_mark_ns` | the meter's own cost: laps marked, and what one mark costs on this machine in nanoseconds (measured once, when the pipeline is made: a clock read, the probe and the charge). Each lap holds about one mark's worth of it, which is all a lap as short as `wait` or `receipt` is |
| `ser_reexec_<c>_n` / `_us` / `_gas` / `_evm_us`, c = `missed` / `failed2` / `notqueued` / `stolen` | re-execs of a failed capture by round-two class (first match): stolen (the pass took the queued 2nd/3rd run), failed2 (a 2nd capture was checked and failed), missed (not predicted; all when round two is off), notqueued (predicted, nothing to check: never queued, skipped or late); wall, gas, and the time inside `transition()` |
| `ser_reexec_notqueued_never_n` / `_skipped_n` / `_late_n` | --log-detail: the notqueued class split by its second capture's state when the pass gave up waiting -- never queued (predicted, no job), skipped (queued, then dropped), late (a worker was still running it). The three add up to `ser_reexec_notqueued_n` |
| `ser_reexec_l` / `ser_reexec_gap1` / `ser_reexec_r` | why each re-execution happened, counts (M2; the plan's R / L / gap-1 classes, counted only with --log-detail on): L a capture the pass had waited for that published late (the `race_tx_*` set), gap1 the failed observation is the sender's own nonce (the same sender's previous transaction wrote it -- the chain gap item 4's redo chains on), R any other failed check. "none" (no capture to check) is `spec_exec_missing`. A check can fail twice (the second capture, then the first): the class is the first capture's failed observation, the one that sent the transaction to execution |

## majflt (both shapes)

Major page faults (ru_majflt) of the whole process during each stretch of
execute(). The database is read through mmap, so a read that misses the
page cache is one, and so is a page the kernel evicted and mdbx touches
again: they are the cold reads that stall a block. (A swapped-out page or
one of the binary waits for the disk the same way and is counted too.)
Process-wide, so a stretch also holds what other threads fault meanwhile:
the speculative workers' path warming runs beside the serial pass and is
joined in `prefetch`, and the last commit (joined inside `sync`) lands in
`rest`. One fault is one synchronous read, however many pages the kernel
brought in with it.

| member | meaning |
|---|---|
| `total` | all of execute(), closed when the commit thread is about to start: its page reads are not this block's (a block that falls back is closed at its end) |
| `spec` | from the speculative pass's start until the serial pass starts |
| `serial` / `prefetch` / `fold` / `witness` | those stretches' |
| `engine` | the engine thread's own, over all of execute(): the part of `total` that stalls the serial pass and the fold directly, not a worker |
| `rest` | outside the five stretches: setup, ancestors, senders, the write set and the tail |

## io

| member | meaning |
|---|---|
| `rbytes` | storage bytes the process read (`/proc/self/io` read_bytes: faults + readahead) over `majflt.total`'s window; whole object absent without /proc |
## tclass (detail)

Behind `--log-detail` (redesign-r2-io.md §1.7.1). Each thread class's own
major page faults and its off-CPU time over the block: wall minus
`CLOCK_THREAD_CPUTIME_ID`, so the share of the class's wall the class's
threads spent not running. The classes run beside each other, so their
sums are not parts of a whole; a class's own figures are. Where `majflt`
samples the whole process at stage boundaries and so cannot say whose
faults a stretch holds, `tclass` says it: one `getrusage(RUSAGE_THREAD)`
and one clock pair per task boundary, summed into per-class atomics.
Nothing is sampled with the flag off.

A task is one unit of the class's work: a transaction run (first run and
race), a re-speculation capture run, one warming chunk (up to 16 paths),
one fold task. The engine class is the engine thread's whole execute().

| member | meaning |
|---|---|
| `spec_mf` / `spec_off` | the first-run workers' own faults / off-CPU microseconds: the transaction runs that began before the serial pass was released |
| `respec_mf` / `respec_off` | the re-speculation's threads', over their capture runs (round two and three) |
| `race_mf` / `race_off` | the workers' transaction runs begun after the serial pass was released -- the executions that run beside the pass, the ones its waits wait for |
| `warm_mf` / `warm_off` | the warming's, over the chunks the workers drain (the shared queue's) |
| `fold_mf` / `fold_off` | the fold's workers' (the parallel folds' and the account fold's tasks) |
| `engine_off` | the engine thread's own off-CPU time over all of execute(); its faults are `majflt.engine` |

`_mf` counts faults, `_off` is microseconds. A fallback's figures are the
re-run's own (no captures, no race), as `reuse_used`'s are not.

A task's class is fixed when the task **begins**, not when it ends: a run
that began before the serial pass was released is spec even if it is
still running at the release. So the heavy transaction the workers began
during the barrier and the pass waits for is usually spec-classed -- its
faults and off-CPU land in `spec_mf`/`spec_off` -- while `race_tx_*`
carries that transaction's awaited figures (§1.7.2). Summing `race_off`
as "the executions its waits wait for" counts only the runs *begun*
after the release; the runs the waits actually wait for are partly
before it.

## race_tx_* (detail)

Behind `--log-detail` (redesign-r2-io.md §1.7.2). The awaited capture: what
the worker's run of the transaction the serial pass waited for cost. Each
worker writes, into its capture slot, the run's wall time, its thread CPU,
its own major faults, and the run's cold reads as its reading thread's
meter brackets held them -- the reads that reached mdbx for the run and
what they waited, with nothing of the meter inside (the ReadStats windows
carry it, and are not used here). The serial pass reads the slot at each
race wait that gets the capture. The block's line carries the sums over
those waits, and the max of the wall and the database wait.

| member | meaning |
|---|---|
| `race_tx_n` | race waits that ended with a capture (so with figures to read) |
| `race_tx_stamped` | of them, the ones whose transaction the pool had stamped (its sender was the pool's) |
| `race_tx_wall_us` / `race_tx_wall_max_us` | sum / max of the waited-for runs' wall time, in microseconds |
| `race_tx_cpu_us` | sum of the runs' thread CPU time |
| `race_tx_majflt` | sum of the runs' own major faults |
| `race_tx_db_n` | sum of the runs' reads that reached mdbx (accounts, slots, codes) |
| `race_tx_db_us` / `race_tx_db_us_max` | sum / max of what those reads waited, in microseconds |
| `race_tx_start_us` | how long after execute() began the last awaited transaction's worker began its run (microseconds; the run's start is the meter's entry sample, read against the engine class's). 0 when nothing was awaited -- how late the awaited tx starts is the question M2 asks (a late start with high gas argues for trying unseen high-gas transactions first) |
| `race_tx_gas` / `race_tx_gas_used` | the last awaited transaction's gas limit, and what its capture's run used (0 when nothing was awaited) -- the gas side of the same M2 question, read against `race_tx_start_us` |
| `pub_us` | --log-detail: per tx index, its first capture's publish time in us after the workers' launch (`-1`: none published by the pass's end) |
| `reexec_tx` | --log-detail: one object per serial re-execution, in tx order: `i` the transaction index, `c` its `ser_reexec_<c>` class (0 missed / 1 failed2 / 2 notqueued / 3 stolen), `gu` the gas it used, `a` the loop's arrival at it in us after the barrier release, `q` (notqueued only) 1 never / 2 skipped / 3 late, `pa` (`--pass-ahead` armed, walker reached it) 1 kept / 2 over gas / 3 ran / 4 ran, failed the pass's check / 5 run refused / 6 late (`--walker-never`: 7 made / 8 failed the check / 9 late); `--never-meter`'s never rows add `w` why the plan left it no job (1 over the job gas / 2 unmodelled / 3 a writer it waits for has no job / 4 the late sweep after the pass passed it), `ld` the plan's decision to the loop's arrival in us (negative: decided after), `ru` the run's wall in us |
| `race_tx` | --log-detail race / no-capture meter: one object per transaction the serial pass ran with no capture (`c` 0) or waited for (`c` 1), `i` its index, `g` the gas it used (the capture's run's for `c` 1), `cr` / `rus` the mdbx reads and their wait in us of the run that executed it -- by `c`: 0 the serial run's, 1 the awaited worker capture's (not the serial check's, whose reads the worker's fills mostly made hits) -- `st` the worker run's start in us after the launch (`-1`: no run), `wr` the worker's reads when the pass arrived, `ps` 1 when the transaction pool had stamped it, `aw` 1 when the pass waited on it, `us` its own lap (no capture) or wait. Rows tile `ser_nocap_n` + `race_tx_n` (except --spec-race-serial's raced runs) |
| `chain_plan` | --log-detail, respec ran: the plan's predicted-conflict graph (edge w -> i: w in i's prediction deps). `pred` predicted, `unpub` first captures the sweep lacked, `comps`/`members`/`max` components of >= 2, `ucomps`/`umembers` with uncertain-only readers too; `rx_n`/`in_n`/`uin_n` re-exec rows, in a comp, in a ucomp; `rx_us`/`in_us`/`uin_us` by class (row gas x class us/gas); `comp`/`ucomp` member lists |
| `raced_tx` | --log-detail, --spec-race-serial: one object per raced transaction, in tx order: `i` its index, `to` 0 the pass's run was used / 1 the worker's capture won, `sel` 0 the worker was cancelled / 1 a tie (the pass's run ended first) / 2 the worker published, `g` the used run's gas, `st`/`wr`/`us` as `race_tx`'s, `af` the serial loop's time after the row's lap in us (from the next lap's start to the loop's end: how much of the block ran after the race) |

The runs' wall and CPU each lose the meter's measured own cost (the wall
around every read's fault sample, taken out of both alike), so neither
reports the instrument; what stays of it is the meter's clock reads',
about a tenth of a microsecond a read. `wall - cpu`, the off-CPU the
design question needs, is the same with the meter in or out.

Zero with the flag off: nothing is kept in the capture and nothing is read
at the waits. The waits that fell back (the pass executed the transaction)
have no figures; `spec_race_fallback_n` counts them.

## cp_cold_us (detail)

Behind `--log-detail`. The cold-read wall on the engine's critical path,
in microseconds, derived at print time from figures already on the line:
`us.parts.db_account + db_slot + db_code` (the engine thread's own db
waits inside `exec`) plus `race_tx_db_us` (the db share of the awaited
runs' -- the runs the serial pass waited for in the race, `ser_wait`'s
waits). "Awaited" is the race's set, the same one `race_tx_*` covers: a
capture the pass waited for and got (a worker's publish during the wait,
`--spec-race-serial`'s worker win included); the re-speculation's waits
(`respec_wait_us`) are not in it. The check's own reads are not: they run
after `exec`, and `db_*` is the exec stretch's share. This is the number
the plan's item 5 (absence filter) is gated on. Zero when the engine
thread never waited on a read and nothing was awaited.

## flat_miss_absent (detail)

Behind `--log-detail`. The flat-cache misses whose lookup found no row --
the reads an absence filter (plan item 5) would skip, the `B-tree pays a
leaf read to prove absence` share -- by table and by who read:

| member | meaning |
|---|---|
| `flat_miss_absent.acc` / `.slot` | object with `engine` (the engine thread's backend: the serial pass's and the check's misses that found no row), `awaited` (the awaited runs', the `race_tx_*` set), `other` (the block's remaining metered readers: the workers, the re-speculation, the fold's backends), and `total` (all of them; the parts tile it). The gate for item 5 reads `acc`/`slot` against `coldmiss`'s `n` and `cp_cold_us`; the absent reads have no fault split of their own -- the fault side of the gate is `coldmiss`'s `h[]`, the histogram of the reads' own faults |

Counted where the read is: the total in the cold-read histogram's meter
(the flag's gate, so zero with `--log-detail off`), the engine's share in
the serial backend's read stats. A miss that found a row is not here; a
flat-cache `kAbsent` (the cache already knows the row is absent) is a hit
and never reached mdbx.

## coldmiss_static (detail)

`{acc, of_acc, code, of_code}`: of `coldmiss.acc.n` (`of_acc`), the reads of a block tx's sender or `to` (a 2-hash bloom, ~2% false positives); of `coldmiss.code.n` (`of_code`), the codes of such accounts the same thread read cold. Plan 4 item 4 step 0.

## coldmiss (detail)

Behind `--log-detail` (redesign-r2-io.md §1.7.3). The cold reads that
reached mdbx during the block, by table: `accounts`, `storage`, `code`
and `nodes`. Every DbHostBackend of the block -- the workers', the
re-speculation's, the serial pass's, the fold workers' -- brackets each
database call with two clock reads (vDSO, and `us` is the call alone:
the bracket closes before the meter's own work) and takes one
`getrusage(RUSAGE_THREAD)` after it, against the reading thread's
previous sample, which the backend caches between reads; all of the
thread's database reads are metered, so the faults between two samples
are the read in between. A fault between two metered reads -- a flat
cache fill, say -- is the following read's, and without swap nothing
else on the thread faults, so the buckets are exact; the meter's own
measured cost sits beside the histogram and is subtracted wherever a
wait is reported, never inside one. The backends join their four
histograms into the block's totals when their threads are done with
them. The histogram covers the block through the state-root check: the
serial backend joins once, after the check, and its join carries the
exec stretch's reads and the check's own (a backend's histogram is
cumulative, so one join is the whole block's serial side). The late
fold -- `--root-writes-only`'s after-reply second check -- opens its
backend without the histogram: the reply is already sent, so its reads
have no line to land in and are not counted.

| member | meaning |
|---|---|
| `n` | reads that reached mdbx for that table, all threads |
| `us` | what they waited, in microseconds -- the mean is `us`/`n`: the drive's latency under the node's real queue depth (the misses alone, here and in the flat `db_*` members, which are the serial pass's share of the same reads) |
| `fus` | of `us`, the reads that took a major fault (h1..h3); `--spec-scout auto` reads acc+slot+code `fus` / (h1+2h2+3h3) |
| `h` | `[h0,h1,h2,h3]`: reads that took 0, 1, 2, 3-or-more major faults of the reading thread. A 0 is a read that waited without faulting (the page was mapped already, or another thread's read brought it in); 1 is one page; 2-3+ are the leaf plus interior pages, or the storage table's main-tree leaf |

Zero with the flag off: nothing is sampled around any read.

## poolsplit (detail)

Behind `--log-detail` (§1.7.5). The block's transactions split by whether
the txpool had pre-executed them on this head -- the question the txfeed
arming asks: does the pool's warming take the cold reads off the
transactions it saw. The pool stamps one mark per transaction at the
stamp (`stamp_block`/`stamp_hashes`, warmed: `warmed_at == head`), the
pipeline takes them into execute(), and after the launcher has joined the
speculative workers it sums, per class, what their runs cost:

| member | meaning |
|---|---|
| `pool_n` / `np_n` | transactions the pool had pre-executed on this head / the rest; the two sum to `txs` |
| `pool_ran` / `np_ran` | of them, the ones a speculative worker ran (the run meter was written: `wall_ns != 0`). The rest of the class is in `n` and not here: the engine thread ran it (the `--spec-race-serial` race, whose faults are `majflt.serial`'s), `spec_lim` did not admit it, or it sat behind a dropped chain |
| `pool_mf` / `np_mf` | sum over the class's `*_ran` runs of their own major faults (RUSAGE_THREAD of the worker that ran them) |
| `pool_cold_us` / `np_cold_us` | sum over the same runs of what the reads they made that reached mdbx waited, in microseconds -- the same reads coldmiss counts, the per-class share of them |
| `pool_db_n` / `np_db_n` | sum over the same runs of the reads that reached mdbx (flat-cache misses): what is left of the pool's pre-execution once its fills are in |

`*_mf` and `*_cold_us` are sums over `*_ran`: 0 beside `*_ran` 0 is a sum
over no runs, never "not measured". A worker the serial race cancelled
still counts -- it read the pages it read before it stopped, and those
waits were real.

Read `pool_cold_us`/`pool_ran` against `np_cold_us`/`np_ran` (a per-run
mean): a much smaller one for `pool` is the warming paying off. Both
classes' waits together are inside `coldmiss`'s (all threads' reads are
counted there, the speculative workers' included).

Absent without pool data (no txpool on the node, `--log-detail off`, or an
outcome the marks never reached: a side apply, a verdict before the
workers joined), and without a ReuseTable -- reuse off (`--reuse-mode 0`),
Amsterdam, or no speculation -- where the per-transaction run figures
would have nowhere to come from, so the object is not published with
zeros in their place. A fallback re-run carries the first run's split,
like the other first-run figures.

## poolfill (detail)

Behind `--log-detail`. What the txpool pre-execution rounds did to the flat cache since the previous VALID line, per table
(`acc`, `slot`, `code`). A round's reader notes the cache epoch before it reads; a commit moves the epoch, and a fill under an
older one is not taken (unless `--pool-fill-keep on`: then it is, for a key the commits since did not write).

| member | meaning |
|---|---|
| `land` | fills taken (epoch current) |
| `drop` | fills dropped by the epoch check (epoch moved or 0; with the flag off, every fill past a move) |
| `kept` | `--pool-fill-keep`: taken although the epoch moved (no commit since wrote the key; code bodies always) |
| `rej` | `--pool-fill-keep`: refused although the flag is on (key written since, a move with no write record: unwind, bind, batch bump) |
| `held` | not taken: the key was already held |
| `hit` | pool-filled entries a block's reader found held, once each (the mdbx reads the pool saved); a commit that rewrites the entry clears the mark |

`land + kept` is what the pool put in; `hit / (land + kept)` how much of it a block used. `drop / (land + drop + kept + rej)` is the
share the epoch check lost. The reads the pool-pre-executed transactions still sent to mdbx are `poolsplit.pool_db_n`.

## refault (detail)

Behind `--log-detail` (redesign-r2-io.md §1.7.4). The container's own
cgroup counters, read once after the reply (the engine API reads
`/sys/fs/cgroup/<proc/self/cgroup's path>/memory.stat`, `io.pressure` and
`memory.pressure`)
and emitted as the deltas against the previous block's reading. This is
the eviction and pressure the node's own page-cache use puts on it -- the
meter the `io_stall` 0/1 classifiers stood in for.

The window is the previous *reading*, not the previous block: the reading
is taken on the newPayload path only, so executions that reach the store
between two flagged blocks -- a side or catch-up apply, a payload the CL
re-sent -- fall inside the next delta, and a line's delta can cover more
than one applied block. (A read failure leaves the previous reading
standing, so the next valid delta spans the gap too.) Fine for a
head-following run; do not sum these per block.

| member | meaning |
|---|---|
| `workingset_refault_file` | pages read back that this cgroup had had evicted (the share of the block's reads that were its own cache's doing) |
| `pgsteal` | pages reclaimed from this cgroup (0 while its `memory.max` is not reached) |
| `file` | the change in the cgroup's file cache, in bytes, as `memory.stat` reports it (signed: a block that writes more than it reads shrinks it; the neighbours here are pages) |
| `pgmajfault` | the cgroup's major faults over the block (all threads', `majflt.total` included) |
| `io_some_us` | the `some` stall microseconds of `io.pressure` over the block |
| `io_full_us` | the `full` stall microseconds of `io.pressure` -- all non-idle threads were stalled at once |
| `mem_some_us` / `mem_full_us` | the `some` / `full` stall microseconds of `memory.pressure` -- the cgroup's own task stalls under memory pressure (v2 files: 0 on a v1 host). Always 0 before plan 4 (the delta was never assigned); after it, near 0 on a container capped with `memory.max` only: page-cache reclaim shows in `pgsteal`/`pgscan`, not here |
| `rios` / `rbytes` | `io.stat` reads and read bytes, summed over devices |
| `run_delay_us` | schedstat run-queue wait (`/proc/self/task/<tid>/schedstat` field 2) summed over the engine thread and the pool + respec workers; the same block-to-block window |

Nothing when a file cannot be read (no cgroup, no `io.pressure` leaves
`io_some_us` 0), and nothing on the first block: no previous reading to
delta against.

## fa (detail)

Behind `--log-detail` (plan 4 item 7, plan 5 idea 0): what the block's faults held. The
cgroup files (`memory.stat`, `memory.pressure`, `io.stat`) are opened once and
pread at the outermost `execute()`'s start and end -- a fallback re-run inside
it stays in the same window -- so the deltas are the block's own; the
worker pools' schedstat is read once per block and deltaed against the previous
block's reading. The directory resolves as `/proc/self/cgroup`'s path under
`/sys/fs/cgroup`, else the v1 memory controller; with neither, the cgroup
members are absent (never the host root). The `dev` object reads the store
device's `/sys/dev/block/<maj:min>/stat` (`proc_diskstats(5)`) at the same two
moments; the device comes from the store file's `st_dev`, and a partition
resolves to its parent disk (partitions report no flush counters). Where
`/sys/dev/block` is absent (some containers, tmpfs), `dev` is absent, never an
error. Absent with the flag off; `rq_us` is 0 on the first block and on a block
whose worker set changed (no previous reading; the new set's reading seeds the
next block's delta).

| member | meaning |
|---|---|
| `rq_us` | the block's worker-pool threads' run-queue wait: schedstat field 2 summed over the one pool (speculation, prefetch and the warming share it), deltaed per thread across the block |
| `rios` / `rmib` | the cgroup's `io.stat` read I/O operations and read bytes, MiB (all devices) |
| `off_us_per_fault` | the block's reading threads' off-CPU time (`tclass`'s spec+respec+race+warm+fold, the engine's own wait excluded) over `majflt.total`; the waits overlap (concurrent and dependent), so an upper-ish aggregate, not one fault's hold time |
| `kib_per_fault` | the cgroup's `io.stat` read bytes over `majflt.total` -- the read amplification behind one fault |
| `steal` / `scan` | `memory.stat` `pgsteal` / `pgscan` deltas, pages reclaimed |
| `psi_some_us` | the `memory.pressure` `some` stall delta: task stalls (allocation throttling), not page-cache eviction |
| `dev` | the store device's stat deltas over the block (below) |

`dev` object:

| member | meaning |
|---|---|
| `r` | reads completed |
| `r_us` | mean read await: ms spent reading x 1000 / reads, microseconds; 0 without reads |
| `w_mib` | sectors written x 512, MiB |
| `flush` | mean flush time per flush request, milliseconds; 0 without flushes |
| `ep` | 1 when `r_us` >= `--fa-episode-us` (default 1500), else 0: plan 5's episode label |

## mem (detail)

Behind `--log-detail`, read in the same cgroup pass as `refault` (after the
reply). Absolute levels in MiB of the container's cgroup, and the
`memory.events` counters as deltas against the previous reading (0 on the
first block). Present whenever the cgroup is readable, so also on the first
block, where `refault` is absent.

| member | meaning |
|---|---|
| `max_mib` | `memory.max` (-1 = no limit) |
| `cur_mib` | `memory.current` |
| `anon_mib` | `memory.stat` `anon` |
| `file_mib` | `memory.stat` `file` (page cache) |
| `file_mapped_mib` | `memory.stat` `file_mapped` (mmap'd file pages, the store) |
| `pagetables_mib` | `memory.stat` `pagetables` |
| `flat_mib` | the flat cache's accounted bytes (the shared node cache is `shared_bytes`) |
| `high_ev` / `max_ev` / `oom_kill` | `memory.events` `high` / `max` / `oom_kill` over the block |
