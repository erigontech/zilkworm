# Host-exec research — durable file index (2026-10-19)

Produced by the file-sorter pass of 2026-10-19. It inventories the durable local
work scattered between `~/Documents/code`, `~/Documents/code/ethnode` and the two
ephemeral Claude scratchpads under `/tmp`, and records what was copied into
`docs/host-exec/research/files/2026-10-19/` and what was deliberately left in
place. Nothing was moved, edited or deleted at the sources.

Copy rules used: text/script files only, individual cap 2 MB, binaries and
oversize files indexed by path instead; no erigon data, nothing under
`z6m-state`, no node logs over 5 MB. After copying, git-repo internals,
`*.sample` hook templates and `.d` dependency files that slipped through were
purged from the copy (sources untouched).

Result: **1,156 files, 29.07 MB of content** under `DST/`.

Path abbreviations used in the tables:

| abbrev | path |
|---|---|
| `EN` | `/home/somnath/Documents/code/ethnode` |
| `SP1` | `/tmp/claude-1000/-home-somnath-Documents-code/230079e2-f7bf-4fdc-b122-3091cfad9448/scratchpad` (session of Oct 16–19) |
| `SP2` | `/tmp/claude-1000/-home-somnath-Documents-code/dd151684-1230-4689-a3f0-26cda7373537/scratchpad` (session of Oct 12–16) |
| `DST` | `/home/somnath/Documents/code/z6m/docs/host-exec/research/files/2026-10-19` |

> **WARNING — the /tmp scratchpads are ephemeral.** `SP1` and `SP2` vanish on a
> reboot or /tmp cleaner, and they hold the only copies of the measurement
> scripts, A/B results and finding-verifier harnesses indexed below. Everything
> marked **ephemeral /tmp — refresh from session notes** that is small has
> already been copied; the items marked **too large, left in place** have NOT,
> and should be rescued in a future pass (or trimmed) before they vanish.
> Also live-linked: `EN/run-window-iter45.sh` still calls
> `SP2/window3.py` by absolute /tmp path — future window iterations should be
> repointed at the durable copy
> `DST/scratchpad/dd151684/window3.py` (or a new script location), or they will
> break the moment /tmp is wiped.

---

## 1. Architecture artifacts — copied

| original | copied to | description | status |
|---|---|---|---|
| `~/Documents/code/z6m-architecture.html` | `DST/artifacts/` | "z6m — the machine, one glance" — architecture overview HTML (Oct 18) | copied |
| `~/Documents/code/z6m-architecture-detail.html` | `DST/artifacts/` | "z6m — the anatomy of a block" — block-path detail HTML (Oct 19) | copied |

## 2. ethnode window-run scripts — copied

| original | copied to | description | status |
|---|---|---|---|
| `EN/run-window-iter44.sh` | `DST/scripts/` | wait for 8 new VALID payloads past mark 56, then summarize the window via `window3.py` | copied |
| `EN/run-window-iter44b.sh` | `DST/scripts/` | iter44 re-run variant (mark 57) | copied |
| `EN/run-window-iter45.sh` | `DST/scripts/` | iter45 window run (mark 58 = 31067, 320-block window, skip 8) | copied |
| `EN/rpc-bridge.py` | `DST/scripts/` | local TLS terminator + `debug_getRawBlock` translator for a remote EL provider (rebuilds raw block from JSON + raw txs, keccak self-check) | copied |
| `EN/run-witness-selfcheck.sh` | `DST/scripts/` | launcher for the witness self-check loop | copied |
| `EN/witness-selfcheck.py` | `DST/scripts/` | replays every witness z6m serves like the prover guest would; checks post-state root per VALID block (one JSON line per block) | copied |
| `EN/status.sh` | `DST/scripts/` | one-glance EL/CL health via local RPCs | copied |
| `EN/z6m-watchdog.sh` | `DST/scripts/` | alerts on stalled block production, INVALID payload, or failed witness self-check (notify-send + log) | copied |

## 3. ethnode window outputs and marks — copied

| original | copied to | description | status |
|---|---|---|---|
| `EN/logs/iteration44-window.txt` | `DST/windows/` | iter44 window: blocks 26224090–26224409, clean median TOTAL 104 ms, p90 188; 170 IO-stalled blocks | copied |
| `EN/logs/iteration44-baseline.txt` | `DST/windows/` | iter44 baseline (pre-window) comparison | copied |
| `EN/logs/iteration45-window.txt` | `DST/windows/` | iter45 window: blocks 26225131–26225450 after mark 31067, clean median 121 ms, p90 187 | copied |
| `EN/valid_mark46.txt … valid_mark58.txt` (13 files) | `DST/windows/` | "mark NN = <VALID count>" watermarks anchoring each A/B window; mark 58 = 31067 | copied |

## 4. ethnode — other durable files, left in place (durable home, not /tmp)

| original | description | status |
|---|---|---|
| `EN/run-erigon.sh`, `run-erigon-hoodi.sh`, `run-lighthouse*.sh` (3), `run-sentry.sh`, `run-txfeed.sh`, `run-z6m-node.sh`, `run-witness-service.sh`, `mainnet-import.sh`, `mainnet-z6m-snapshot.sh`, `hoodi-*.sh` (4), `stop*.sh` (4) | node/CL/sentry/txfeed lifecycle scripts — stable in `EN`, outside the copy scope | left in place (durable) |
| `EN/README.md`, `*.pid` (7), `equiv.cpp` (empty) | docs, live pid files, stub | left in place (durable) |
| `EN/bin/` (erigon, lighthouse, sentry, z6m-txfeed, mdbx_chk, mdbx_copy, state_transition-selfcheck, …) | 1.7 GB of node binaries | binaries — left in place |
| `EN/data/`, `EN/jwt/` | erigon/Lighthouse data and secrets — explicitly out of scope | excluded |

## 5. ethnode logs — indexed only (large or live)

| original | size | description | status |
|---|---|---|---|
| `EN/logs/lighthouse-z6m.log` | 30.1 GB | live CL beacon log | not copied (live, oversize) |
| `EN/logs/z6m-node-hoodi.log` | 481 MB | hoodi EL log | not copied (oversize) |
| `EN/logs/lighthouse-hoodi.log` | 2.1 GB | hoodi CL log | not copied (oversize) |
| `EN/logs/lighthouse.log` | 59 MB | CL log | not copied (oversize) |
| `EN/logs/z6m-node-mainnet.log` | 67 MB | mainnet EL log — the input every window/AB script greps | not copied (live, oversize) |
| `EN/logs/erigon.log` | 6.3 MB | live erigon log | not copied (live) |
| `EN/logs/erigon-*.log.gz` (3), `erigon-hoodi-*.log.gz` (3) | 13–21 MB each | rotated erigon logs | not copied (oversize) |
| `EN/logs/txfeed.log` | 7.3 MB | txfeed log | not copied (oversize) |
| `EN/logs/witness-selfcheck.log` | 2.7 MB | live self-check JSON lines — input to the AB scripts | not copied (live; regenerate) |
| `EN/logs/rpc-bridge-requests.log`, `sentry.log`, `rpc-bridge.log`, `z6m-watchdog.log`, `mainnet-import.log`, `mainnet-z6m-snapshot.log`, `hoodi-*.log`, `z6m-node-v2..v10.log`, `17-9-absent-baseline.txt` | ≤ 2 MB each | misc operational logs | ephemeral /tmp-free but live — left in place |

## 6. Scratchpad SP1 (230079e2, Oct 16–19) — copied to `DST/scratchpad/230079e2/`

391 files. `window3.py` here is byte-identical to SP2's (the one the iter45
runner calls).

### top-level loose files (21)

| original | copied to | description | status |
|---|---|---|---|
| `SP1/window.py … window5.py` (5) | `scratchpad/230079e2/` | window summarizers; `window3.py` computes per-phase latency percentiles from the node log for a mark range | copied |
| `SP1/ab_f3.py`, `ab_f3_final.txt` | `scratchpad/230079e2/` | F3 (warm-shared alternate) A/B analysis + final numbers | copied |
| `SP1/ab_f56.py`, `ab_f56_900.txt` | `scratchpad/230079e2/` | F5/F6 A/B analysis + 900-block result | copied |
| `SP1/patch1.py … patch4.py` (4) | `scratchpad/230079e2/` | z6m patch generators | copied |
| `SP1/latency.py`, `latency_mainnet.py`, `lat_summary.py` | `scratchpad/230079e2/` | witness-latency probes + summary (also in SP2) | copied |
| `SP1/harness_summary.py`, `phase_summary.py`, `majflt_per_block.py` | `scratchpad/230079e2/` | log summarizers | copied |
| `SP1/diskstats-now.log`, `prod_window_0405_0907.txt` | `scratchpad/230079e2/` | one-shot drive-state sample; production-window 04:05–09:07 summary | copied |

### subdirectories

| original | copied to | description | status |
|---|---|---|---|
| `SP1/diskstats/` (sampler.py) | `scratchpad/230079e2/diskstats/` | 1 Hz read-only `/proc/diskstats` sampler → CSV; ground-truth drive-state labels for every A/B | copied |
| `SP1/qdprobe/` (69 files) | `scratchpad/230079e2/qdprobe/` | queue-depth scaling probe of the state NVMe (4 KiB O_DIRECT reads at qd 1/4/16/64 mid-slot) + `analysis/` (A1-drive, A2-node, S-skeptic s1–s13, SYN) scripts, outputs and CSVs | copied (see §9 for skips) |
| `SP1/iostall/` (28 files) | `scratchpad/230079e2/iostall/` | IO-stall sampler + analyzer (blocks_io.csv, samples.csv, smoke runs real/real2/synthout) | copied (fast.csv skipped, §8) |
| `SP1/loop10/` (14 files) | `scratchpad/230079e2/loop10/` | 11 analysis scripts (io_scout, restart_cost, slowstate, spec_parse, tail_decomp, wit_stats, …) + compact40k.jsonl sample | copied (full6k.jsonl skipped, §8) |
| `SP1/deck/`, `deck-live/`, `deck-v9/` (11 files) | `scratchpad/230079e2/deck*/` | presentation drafts (deck.json + cover/architecture/numbers slides); v9 is latest | copied |
| `SP1/review-scratch/A-reuse-fuzz/` (19 files) | `scratchpad/230079e2/review-scratch/` | block-fuzz + directed fuzz harnesses for the reuse family (block_fuzz*.cpp, gen.hpp, runner.hpp, build scripts) | copied |
| `SP1/patches/` (4 files) | `scratchpad/230079e2/patches/` | F1-teardown / F2-coalesce / F3-warm / F4-serial review patches | copied |
| `SP1/wit26218824/w.mfbd` (21 B) | `scratchpad/230079e2/wit26218824/` | witness mark for block 26218824 | copied |
| `SP1/lab/` (5,850 files on disk) | `scratchpad/230079e2/lab/` (232 files kept) | F-campaign worktrees: fix7/F5-chains(±review), F6-respec(±review, +soundness), fix8/F7-fold(±review), fix9/F8-fork(±review), fix10/F9-codeid(±review), fix11/F11-instr(±review) — `.z6m.patch` patches, `*.summary` results (final_runs, queue2/3, san_asan, san_tsan, mutants, baseline_flake), `NOTES.md` (F8 review: verified facts, findings, flake analysis), harness sources (`harness_spec.cpp`, `engine_fork_review_test.cpp`), ASan/TSan logs, flags/Makefiles; loose: `mkpatch.py`, `coalesce_report.py`, `ser_report.py`, `syncheck2.py`, `build_test.sh` | copied (summaries/patches/scripts only — build trees skipped, §10) |

## 7. Scratchpad SP2 (dd151684, Oct 12–16) — copied to `DST/scratchpad/dd151684/`

739 files.

| original | copied to | description | status |
|---|---|---|---|
| `SP2/*` top level (198 files) | `scratchpad/dd151684/` | bench_apply/serve microbenchmarks (.sh + .log), build1–99.log (build history), chk_*/dbcopy_*/reconf*/mdbx_chk* logs, diag_26193934.{sh,log}, harness.{sh,log}, iostat_nvme.log, hoodi/mainnet witness-latency CSVs, catchup/precopy/rebuild head marks, valid_mark.txt + valid_mark2–45 (45 watermark files), coalesce_run1.txt, window/patch/latency helper .py (dup of SP1 copies) | copied |
| `SP2/review/` (333 files kept) | `scratchpad/dd151684/review/` | D-series review: `findings.json` (212 KB — all findings with severity + failure_scenario), `fix_results.json`, `batch5_results.json`, `diffs/` (A_reuse_evmone, A_reuse_z6m, B_pipeline, C_witness, D_nodecache_engine, E_txpool_engine_cli, F_evmone_vm), `groups/` (D1-reuse … D6-tests-docs.json), `scratch/` — per-finding verifier worktrees (verifier-9 … verifier-58, finding13/24/27/32/37/46/51/56-verifier: C++ differential & fuzz harnesses, run scripts, run outputs; C-witness wstore/asm_diff/mphf_diff; A-reuse fuzz/mut; E-txpool-engine bench/uaf/overload; F-fences-evmvm host-vs-guest fence comparison + notes.txt; completeness-critic) | copied (binaries/git internals/large logs skipped, §8–§10) |
| `SP2/guestcheck/` (5 files) | `scratchpad/dd151684/guestcheck/` | guest stand-in link experiment: Makefile, flags.txt, layering.log, standin_main.cpp, guest-standin.map (1.4 MB linker map) | copied (libs/objects skipped, §9) |
| `SP2/lab/` (10,980 files on disk) | `scratchpad/dd151684/lab/` (203 files kept) | D/E/F campaign worktrees: fix/D1-reuse … D7-reuse-test(±review), fix5/E1-instrument … E5-witness-copies(±review), fix6/F1-teardown … F4-serial(±review) — `.z6m.patch`/`.evmone.patch` patches, notes, helper scripts; loose host-exec differential harness sources (`bp_host_exec.cpp`, `diff_api_host_exec.cpp`, `z6m_node_host_exec.cpp`, `head_engine_api.*`, `http_server_host_exec.cpp`, `main_engine_api_workingcopy.cpp`), `build_store_test.py`, `mkpatch.py`, `syncheck*.py`; `edits/` batch1–6 apply scripts; `bench/` (analysis_bench.cpp + run1–6 results); `sse/` gap analysis; `keyprefetch/`, `nodecache/`, `pool-coverage/`, `mphf/` (mphf.patch), `woverlap/` (overlap.patch, edit_pipeline.py, diffcheck.cpp), `stubs/`, apply_check{,2,3} logs | copied (summaries/patches/scripts only — build trees skipped, §10) |
| `SP2/deck/`, `SP2/iostall/`, `SP2/qdprobe/` | — | byte-identical to SP1's (verified with `diff -rq`) | duplicate — see SP1 copies in §6 |
| `SP2/txsign/` | — | existed but was empty | nothing to copy |

## 8. Too large to copy — ephemeral /tmp — refresh from session notes

Left in place by the 2 MB cap; rescue (or trim) these before the scratchpads
vanish. Sizes as on disk.

| original (relative to scratchpad) | size | what it is |
|---|---|---|
| SP2 `review/scratch/verifier12/lh_tail.log` | 81.9 MB | lighthouse tail used by verifier round 12 |
| SP2 `review/scratch/verifier27/wdir2/witnesses.0.log`, `witnesses.1.log` | 76.0 + 38.0 MB | witness-store corruption-test run logs |
| SP2 `review/scratch/finding13-verifier/lh.tail.log` | 47.7 MB | lighthouse tail, finding 13 |
| SP2 `review/scratch/verifier27/wdir1/witnesses.0.log`, `witnesses.1.log` | 16.0 + 8.0 MB | witness-store run logs |
| SP2 `review/scratch/verifier12-sonnet/lh_tail16.log` | 15.3 MB | lighthouse tail variant |
| SP1 `loop10/full6k.jsonl` | 14.8 MB | full 6k-block parsed event stream (compact40k.jsonl sample is copied) |
| SP1 `iostall/fast.csv` | 9.0 MB | raw fast-path IO trace (sampler.py regenerates) |
| SP2 `w_26198047.mfbd`, `w_old_26197987.mfbd` | 8.6 + 6.9 MB | real served witness bundles |
| SP2 `review/scratch/verifier36/v0…v5_*.mfbd` (6 files) | 8.6 MB each | crafted corrupt-witness fixtures for the mfbd robustness tests |
| SP2 `review/scratch/C-witness/asm_diff/tsan/asm_diff` | 6.1 MB | TSan diff binary |
| SP1 `diskstats/diskstats.csv` | 5.8 MB | 1 Hz drive-state trace backing every A/B label — **most valuable oversize item; trim or gzip in a future pass** |
| SP2 `review/scratch/E-txpool-engine/znode_tail.log` | 5.7 MB | node tail for txpool-engine verifier |
| SP2 `review/scratch/verifier-48/proc_host.ii`, `proc_nohost.ii`, verifier5/processor*.ii (4), verifier11/*.i (7), F-fences-evmvm/processor_noHE.i | 2.1–5.0 MB each | preprocessed translation units (host vs guest diffs) |
| SP2 `review/scratch/C-witness/asm_diff/tsan/{new,old}_asm.o`, `new_builder.o`, D-nodecache/h/t1, verifier15/tail.log, verifier48/linktest/* (4), verifier-45/harness*, verifier-finding5/linklab/* (5), guestcheck/guest-standin, guestcheck/lib/libsilkworm_core.a | 2.2–3.6 MB each | binaries/libraries |
| SP1 `qdprobe/analysis/S-skeptic/blocks_all.json` | 4.1 MB | all parsed probe blocks |
| SP1 `lab/fix9/F8-fork/log_all_tests{,_asan}.txt` | 2.3 MB each | full ctest logs (reports_*.txt summaries are copied) |

## 9. Binaries — left in /tmp (not copied)

Roughly 460 files, all still at their original paths. By area:

| area | count | notable items |
|---|---|---|
| SP2 `review/scratch/**` | ~330 | verifier harness binaries, `.o`/`.a`, run stores, git objects under `verifier-57/sim/{z6m,zevmone}.git` (bare clones), `.pkl` in qdprobe-style analysis |
| SP2 `guestcheck/obj/**`, `guestcheck/lib/` | ~120 | `.o`, `.d` (the .d copies were purged from DST), libevmone.a, libsilkworm_*.a, guest-standin |
| SP1 `qdprobe/analysis/S-skeptic/` | 4 | labels.pkl, recs.pkl, rows_all.pkl, slow2.pkl |
| SP1 `SP2` top level | 3 | `mdbx_chk` (325 KB), `proc_nohost.o`, `w_*.mfbd` (see §8) |
| SP1 `lab/**` | ~10 | test binaries in fix trees |

## 10. Build trees & source snapshots — not copied (regenerable from git)

The `lab/` worktrees embed full source-tree copies and CMake build dirs; only
patches/summaries/scripts were lifted out (§6–§7). Left in /tmp, ~6.4 GB in
SP2 alone:

`lab/fix*/D*|F*/{tree,orig,oldtree,headtree,basetree,emptytree,obj,bin,work,tmp,probe,e2e,bench}`,
`lab/fix5/E*/{objs*,tree,orig,bin,bench,e2e,probe}`,
`lab/{base,base_he,root,verify,verify_main,apply_check*}` (source snapshots),
`lab/mphf/{bench,dumps,prof*,tests}`,
`lab/woverlap/{diff,diff_tsan,tree}`,
`lab/nodecache/{build,test}`, `lab/keyprefetch/{check,tree}`,
`lab/pool-coverage/{orig,tree,__pycache__}` — plus the equivalent subtrees under
SP1's `lab/fix7…fix11/F*`. All of it is derivable from the z6m/evmone git
histories + the copied patches.

## 11. Empty files skipped (72, still at source)

Mostly zero-byte placeholders: `SP2/guestcheck/{build,link-gc,link-nogc}.log`,
`SP2/{gobuild,sentry_build,txfeed_build}.log`, `SP1/diskstats/sampler*.log`,
`SP1/qdprobe/probe.log`, `SP1/lab/fix9/F8-fork/{baseline_flake*.out,final_runs*.out}`,
`review/scratch/verifier-9/gv/*` (24), and similar run-empty outputs.

---

### Rebuild hints

- Window pipeline: `DST/scripts/run-window-iter45.sh` needs
  `window3.py` (copied at `DST/scratchpad/dd151684/window3.py`) and greps
  `EN/logs/z6m-node-mainnet.log`; the mark watermark protocol lives in
  `DST/windows/valid_mark*.txt`.
- A/B labeling: `ab_f3.py`/`ab_f56.py` (DST/scratchpad/230079e2/) read
  `diskstats/diskstats.csv` (too large to copy, §8) for drive-state labels.
- Patches apply against the z6m worktree at the `BASE_HEAD*.txt` commits kept
  beside them in the `lab/fix*/` copies.
