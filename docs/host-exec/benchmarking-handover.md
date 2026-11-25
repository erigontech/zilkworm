# Benchmarking newPayload: the live loop, ethPandaOps' numbers and benchmarkoor (handover, 2026-11-25)

The sub-20 ms work ([sub20-newpayload.md](sub20-newpayload.md)) moves from the laptop to nuc-t. This page covers:
- how the loop measures;
- how to get numbers comparable to the ethPandaOps Lab table;
- what benchmarkoor would take.

## Where things stand

- **host-exec** has everything built so far:
  - libsecp256k1 for sender recovery, ECRECOVER and EIP-7702 authority recovery;
  - the shared code cache fix (zevmone a7263981);
  - `--witness-defer` (B8);
  - `--prefetch-skip-warmed` (B2);
  - the `spec_t50_us` / `spec_t90_us` timers;
  - the loop tools in `tools/loop/`.
- **Both new flags are off by default.** B8 was checked live on the laptop:
  - every block replied before its witness was built;
  - the witness was built 4–22 ms later on the commit thread;
  - 0 `witness_deferred_failed` lines;
  - `statelessInputBytes` serves the full witness.
- **Laptop results so far** (mean ms to VALID, 300 blocks each, ~30 M gas):

  | row | change | mean |
  |---|---|---|
  | 0 | no pool | 94 |
  | 1 | pool fed | 66.5 |
  | 2 | libsecp256k1 | 56.1 |
  | 3 | one prefetch thread (rejected) | 65.1 |
  | 4 | shared code cache off | 63.8 |
  | 5 | `--witness-defer on` (94 blocks) | 53.6 (p50 42) |

  The laptop loop was stopped after row 5: jemalloc and `--prefetch-skip-warmed` are not measured yet.

## The live loop

One change per iteration, measured over 300 live mainnet blocks, after a restart and a 10-minute settle: an hour per
iteration, because a block comes every 12 s. That is too slow for small effects. **Next: a same-blocks replay A/B**
(a fixed range of stored payloads fed through `engine_newPayload` against one store snapshot, with and without the
change, compared block by block), which answers in minutes. The live loop then only confirms a change in production.

### Tools (`tools/loop/`)

| file | what it does |
|---|---|
| `swap-node.sh <binary>` | Stops the node's user unit and starts it again on `<binary>`. It passes these env vars through to `start-node.sh`: `PREFETCH`, `PREWARM`, `SHARED_CODE_CACHE`, `MALLOC_PRELOAD`, `GLIBC_TUNABLES`, `WITNESS_DEFER`, `PREFETCH_SKIP`. `Z6M_LOOP_DIR` sets the node directory, `Z6M_UNIT` the unit name, `Z6M_MEMORY_MAX` the memory cap. |
| `window.sh <label> [n]` | Waits for live VALID lines, then sleeps `$SETTLE` seconds. It records the start line, waits for `n` blocks, and writes `loop/<label>.txt`: the stats, the txfeed line and the txpool line. |
| `stats.py <log> <start-line> [n]` | Prints, over `n` blocks: exec_ms mean/p50/p90/max, the `ms.*` stages, page faults, txs, and pool hits. |
| `micro.py <log> <start1> <start2> [n]` | Prints every `us.*`, `us.parts.*`, `majflt.*` and `reuse.*` counter, as a mean per block, for two windows side by side. This is the micro-step view. |

`start-node.sh` (on the laptop at `/mnt/nodes_legion/z6m-fresh/`) turns each env var into a flag:
- `${WITNESS_DEFER:+--witness-defer on}`
- `${PREFETCH_SKIP:+--prefetch-skip-warmed on}`
- `${SHARED_CODE_CACHE:+--shared-code-cache}`
- `exec env ${MALLOC_PRELOAD:+LD_PRELOAD=…}`

The nuc-t start script needs the same hooks before the loop can drive it.

A typical iteration:

```sh
PREFETCH=16 WITNESS_DEFER=1 tools/loop/swap-node.sh $F/bin/z6m_node.<sha>
SETTLE=600 tools/loop/window.sh iterN-<label> 300
python3 tools/loop/micro.py $F/logs/node.log <prev-start> <this-start> 300
```

Chain several iterations in one script, run as a `systemd-run --user` unit, so they run back to back.

### What the laptop taught

- **Window-to-window variance is large.**
  - Rows 2 and 4 used the same binary and flags except the shared code cache (which does not change speed) and were 7.7 ms apart.
  - Row 4 had more transactions per block (318 vs 304) and 23 % more page faults.
  - A change worth less than ~5 ms needs either several windows, or an A/B inside one window. Some flags already alternate by a bit of the block number: `--witness-overlap alternate`, `--parallel-account-fold alternate`, `--warm-shared alternate`. Giving the new flags an `alternate` mode would make their comparisons exact.
- **A restart empties the flat cache.** Windows that start after a restart compare with each other, but not with a window from a long-running node.
- **The pool must be fed.** On nuc-t the sentry and z6m-txfeed have not run since ~2026-10-29, and `start-s3-node.sh` does not start them. Without them the between-slots pre-execution does nothing. Feeding the pool took the laptop from 94 to 66.5 ms. Start both before measuring anything.
- **The prefetch stage is what loads the fold's trie paths.** With one prefetch thread, the root check doubled. Cut what it re-walks (B2) rather than its threads.
- **nuc-t's `start-s3-node.sh` passes `--shared-code-cache`.** Before a7263981 that cache could keep the analysis of empty or wrong code. It is safe on a build that has the fix. It gave no measurable gain, so dropping it is also fine.

### Moving the loop to nuc-t

1. Build host-exec with `ZILK_HOST_EXEC` (`build-host`). Start the sentry (gRPC 9091, p2p 30304) and z6m-txfeed (`-cl <LH http> -z6m <diff port>`), as in [txpool.md](txpool.md).
2. Add the env-var hooks above to nuc-t's start script, then run row 0 (the current flags) for a baseline on that machine.
3. Run one flag per window: `--witness-defer on`, then `--prefetch-skip-warmed on`, then jemalloc. The remaining ranked changes (B3–B9 and Fable's list) are in sub20-newpayload.md.
4. Add the CL-side measurement below, so every window also reports a number comparable to the Lab table.

## Numbers comparable to ethPandaOps

The [Lab timings page](https://lab.ethpandaops.io/ethereum/execution/timings?range=7days) gives `engine_newPayload` duration per EL client, over 7 days on the EIP-7870 reference nodes.

**How they measure it:**
- A timer on the CL side ("tysm") times every call from request to response and sends it to Xatu (`consensus_engine_api_new_payload`).
- An [rpc-snooper](https://github.com/ethpandaops/rpc-snooper) proxy between CL and EL records the same calls from the EL side (`execution_engine_new_payload`).
- They put the snooper's overhead at a median of 4–5 ms ([investigation](https://investigations.ethpandaops.io/2026-01/snooper-newpayload-overhead)).

**Their table on 2026-11-25** (7 days):

| client | avg (ms) | p50 (ms) | p95 (ms) |
|---|---|---|---|
| nethermind | 18.8 | 15.7 | 44.7 |
| reth | 28.0 | 20.6 | 73.1 |
| ethrex | 42.1 | 35.5 | 89.5 |
| geth | 50.3 | 44.1 | 101.4 |
| erigon | 61.3 | 56.1 | 108.9 |
| besu | 62.3 | 55.2 | 126.3 |

z6m's `exec_ms` runs from the payload's arrival inside the node to the reply. It does not include the HTTP round trip or the CL's JSON encode, so it reads somewhat lower than a CL-side figure.

### Ways to get the CL-side figure

1. **Lighthouse's own request timer (cheapest; it is what tysm-style timing sees).**
   - Restart Lighthouse with `--metrics --metrics-address 127.0.0.1 --metrics-port <p>`.
   - Read the engine request histogram for `new_payload`. Find its exact name with `curl -s 127.0.0.1:<p>/metrics | grep -i new_payload`; it is the execution-layer request-times histogram, labelled by method.
   - Take avg, p50 and p95 over the same 300-block window as `window.sh`.
   - The restart costs a few missed payloads, so do it between windows.
2. **rpc-snooper** as a proxy: `snooper -p <port> --metrics-port <m> http://127.0.0.1:<authrpc>`, with Lighthouse's `--execution-endpoint` pointed at the snooper. This gives the EL-side view the Lab cross-checks with. Subtract ~4–5 ms of proxy overhead before comparing.
3. **Their page itself**, for the reference side. A headless snapshot:
   ```sh
   google-chrome --headless=new --disable-gpu --window-size=1600,4000 --virtual-time-budget=25000 \
     --user-data-dir=$TMP/prof --screenshot=timings.png 'https://lab.ethpandaops.io/ethereum/execution/timings?range=7days'
   google-chrome --headless=new --disable-gpu --virtual-time-budget=25000 --user-data-dir=$TMP/prof2 \
     --dump-dom 'https://lab.ethpandaops.io/ethereum/execution/timings?range=7days' > dom.html
   ```
   The DOM dump has the client table as text. The reference hardware panel (EIP-7870) is collapsed in the snapshot. Read it in a browser before comparing machines: nuc-t is a 285K with 24 cores, the laptop a 265H with 16 threads.

## benchmarkoor

[ethpandaops/benchmarkoor](https://github.com/ethpandaops/benchmarkoor) (GPL-3.0, Go) runs standard test suites against EL clients in Docker containers. It drives them through the Engine API and reports per-test results (Mgas/s, plus CPU, memory and disk from cgroups) to files and a UI. Unlike the live loop, it replays the same payloads every time, so it is repeatable across machines and clients.

### What it supports

- **Client types:** geth, nethermind, besu, erigon, nimbus and reth, each with a `:performance` image. **z6m is not one of them.**
- **Test sources:**
  - EEST benchmark fixtures, from a GitHub release (`tests-benchmark@vX`, `fixtures/blockchain_tests_engine_x`), a URL, Actions artifacts or local directories;
  - git repos, local directories, archives and opcode suites;
  - a `tests.filter` (substring or `regex:`) picks tests.
- **Stateful suites** need a prepared datadir per client: `runner.client.datadirs` with `method` one of `copy`, `overlayfs`, `fuse-overlayfs`, `zfs`, `direct` or `schelk`.
- **Between tests**, the client is rolled back by `rollback_strategy`:
  - `rpc-debug-setHead` (the default);
  - client-specific RPC;
  - `container-recreate`;
  - `container-checkpoint-restore`;
  - `none`.
- **Resource limits** (cpuset, memory, swap off), optional page-cache drops (root), and CPU-frequency settings make runs comparable.

### Getting a reference run (no z6m yet)

```sh
git clone https://github.com/ethpandaops/benchmarkoor && cd benchmarkoor
make build-core
./bin/benchmarkoor run --config examples/configuration/config.stateless.eest.yaml --limit-instance-client=nethermind
make run-ui   # or: make docker-run (UI on 8080, API on 9090; default login admin/changeme)
```

The example config runs only the `bn128` subset by default. Widen `tests.filter` for a full suite. A nethermind or reth run on nuc-t gives a same-hardware reference for any z6m figure.

### What z6m needs before it can run there (open questions)

1. **A client type or a stand-in.**
   - Either add a `z6m` type to benchmarkoor's `pkg/`: default image, command, data dir, readiness check and rollback;
   - or run z6m under another type's slot with `image`, `entrypoint` and `command` overridden. Check what each type assumes: its RPC readiness probe, genesis format and rollback calls.
2. **A Docker image of `z6m_node`.** The host build has no image today.
3. **Genesis and state.**
   - EEST fixtures start from their own genesis. Whether `z6m_node` can boot an arbitrary genesis or chainspec, instead of the mainnet store, has not been checked.
   - Stateful suites need a z6m datadir built for the suite's snapshot.
4. **Rollback.** z6m has no `debug_setHead`, so use `container-recreate` with a copy, overlayfs or zfs datadir, or `none` for single-pass suites.
5. **What it measures.** benchmarkoor is a throughput benchmark on synthetic and stress payloads, while the sub-20 target is about live mainnet blocks. Use it to compare EVM and state-access throughput with other clients. The live loop stays the measure for the target.

A simpler step that fits z6m today: a replay harness over payloads it already has. Lighthouse runs with `--prune-payloads false`, and z6m keeps the blocks it executed. Feeding a fixed range back through `engine_newPayload` against a store snapshot gives the same repeatability, with no Docker or genesis work.
