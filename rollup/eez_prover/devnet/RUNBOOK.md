# EEZ devnet runbook

Local Kurtosis devnet that settled the 30 blob and 5 live outbound batches 2 of 2 with real ZisK and Airbender proofs (`docs/rollup/eez_two_of_two.md`). L1 chain 7331, L2 chain 6290, blob profile. Every key here is a public anvil dev key; nothing in this directory may touch a public chain.

## Contents

| Path | Purpose |
|---|---|
| `env.example` | The one place for machine paths, hosts, ports, keys and timing. Copy to `env` |
| `patches/0001`, `0002` | Composer patches, `git am` onto eez-rollup0 `4c20a5bb` (SNARK proof mode and exchange deadline; signerless quorum members and `EEZ_PROVERS`) |
| `patches/0003` | Multi-slot proof window for a timeless-only rollup (`EEZ_TIMELESS_ONLY=1`); after 0002 |
| `patches/0004` | L1 RPC retries on 429 and 5xx, lagging-head skip (`EEZ_L1_MAX_HEAD_AGE_SECS`), unpinned posts observed while their nonce is pending; after 0003 |
| `patches/0005` | Remote L1 mode without an embedded node (`EEZ_L1_CHAIN=remote`, `EEZ_L1_CHAIN_PATH`, needs `EEZ_TIMELESS_ONLY=1`); after 0004 |
| `patches/0006` | Optional postBatch max fee per gas cap (`EEZ_L1_MAX_FEE_PER_GAS`); after 0005 |
| `patches/0007` | L1 client retries only HTTP 429 and 5xx and returns JSON-RPC replies as received (a batch with one reverted call stays usable); after 0006 |
| `patches/eez-rollup0-main-star-node-env.patch` | `main.star`: `eez.node_env` entries go into the eez-node environment. Base `4c20a5bb` plus 0001 and 0002 |
| `patches/eez-rollup0-local-build.patch` | `Dockerfile` job cap and `kurtosis.yml` `replace:` to the local ethereum-package. Base `4c20a5bb` |
| `patches/ethereum-package-kurtosis-1.15.patch` | Drops `GpuConfig` and `publish_udp` so Kurtosis CLI 1.15.1 accepts the package. Base ethereum-package `199620b2` |
| `args.yaml.tmpl` | Enclave args; rendered by `run_start.sh` from `env` |
| `bundle_shim.py` | `eth_sendBundle` forwarder: sends a bundle's transactions in order to the L1 execution client. The pinned rbuilder builds nothing at slots above 12 s |
| `run_start.sh`, `start_server.sh`, `start_tunnel.sh`, `build.sh`, `register.sh` | Bring-up |
| `traffic.py`, `pace.sh`, `run_slots.sh` | Load and pacing against the Gnosis loop |
| `watch.py`, `report.py`, `negative.py` | Settlement log, per-batch report, `eth_call` negatives |
| `program_job.sh`, `fixtures/` | One program job through the tunnel; a recorded batch of guest program `e7b2144b` |

## Prerequisites

| Item | Version or source |
|---|---|
| Docker, Kurtosis CLI and engine | CLI 1.15.1 works with the ethereum-package patch; CLI 1.23.0 needs no package patch |
| eez-rollup0 | `https://github.com/eez-association/eez-rollup0` at `4c20a5bb`, submodules eez-core-protocol `143d87e`, provers `a1516ec0` |
| ethereum-package | `ethpandaops/ethereum-package` at `199620b2` |
| foundry (`forge`, `cast`) | 1.10.1 (`contracts/README.md`) |
| ZisK | `ziskemu` 1.4.0 and the pin in `docs/rollup/wrapper.md` |
| Guest programs | ZisK ELF `e7b2144b...bb19` (`make z6m_guest_zisk_rollup`), Airbender `.bin` `ea808cc9...` |
| Proving service | `z6m_prove_server` on a GPU machine, job API `POST /v1/program` (`docs/rollup/live_proving.md`). A mock proof producer needs none (`docs/eez/running.md`) |
| Host tools | `eez_input` and `eez_prover_server` (`build.sh`; the server build needs the conan cache, `rollup/eez_prover/README.md`) |

## Bring-up

| # | Step |
|---|---|
| 1 | `cp env.example env`, fill the empty values, `export DEVNET_ENV=$PWD/env` (optional) |
| 2 | Clone eez-rollup0 to `$EEZ_ROLLUP0` and checkout `4c20a5bb`; `git am patches/000*.patch` (0001 to 0007); `git apply patches/eez-rollup0-main-star-node-env.patch patches/eez-rollup0-local-build.patch`. Clone ethereum-package to `$WORK/ep/ethereum-package`, checkout `199620b2`, `git apply patches/ethereum-package-kurtosis-1.15.patch` (the `replace:` in `kurtosis.yml` resolves `../../../ep/ethereum-package` from `$EEZ_ROLLUP0/testing/kurtosis`) |
| 3 | Build the images once, in `$EEZ_ROLLUP0`: `KURTOSIS_ENCLAVE=$ENC bash testing/kurtosis/start.sh <args>`, then tag the node image `eez-node:zilk` (about 25 min cold; `eez-prover-stateful` is not needed). Later starts skip the builds |
| 4 | Create the enclave empty (`kurtosis enclave add --name $ENC`), read its bridge gateway (`ip -4 addr` on the `kt-` bridge network), set `GW` in `env`. The gateway is the previous enclave's plus one |
| 5 | `./build.sh`, set `EEZ_SERVER` |
| 6 | `./start_tunnel.sh &` to reach the proving service |
| 7 | Start the shim on the gateway: `python3 bundle_shim.py $GW $SHIM_PORT $WORK/run/l1_url $LOGS/bundles.jsonl &`, where `l1_url` holds the L1 RPC URL from `kurtosis port print $ENC el-1-reth-lighthouse rpc` once the enclave runs (the shim re-reads it on every bundle) |
| 8 | `./run_start.sh` (renders `args.yaml`, starts the enclave; first settlement after the first epoch) |
| 9 | `./start_server.sh &` (or let `pace.sh` start it); `python3 watch.py $L1_RPC $LOGS/l1_raw.jsonl &` |

Why the shim and a long slot: the composer refuses `proof_time + slack >= L1 slot` and real proofs take 18 to 42 s, so a 12 s slot cannot work. `proof_time + slack` must not be a multiple of the L2 block time, and `MAX_BLOCKS` (a multiple of K, at most the 64-block guest cap) must exceed K. With 2 s L2 blocks the slot is at most 64 s for the full batch cap; at 120 s the start-up backlog never drains.

## Register

`./register.sh` deploys both `ZilkwormProofSystem` contracts (deployer anvil #1, so the addresses in `env` hold on a fresh L1), calls `addProofSystem` for each with the guest-derived vkey, removes the ECDSA signer and sets threshold 2. `./register.sh deploy` and `./register.sh register` run each half. A batch attested at threshold 1 and posted after `setThreshold(2)` is included without a state transition and is re-proved.

## Traffic and pacing against the Gnosis loop

| Step | Command |
|---|---|
| Keys, funding, setters and proxies on both chains | `python3 traffic.py setup`, then `python3 traffic.py fund 1ether` |
| One wave (`out`, `in`, `both`) | `python3 traffic.py wave 1 0 out` |
| Duty-cycle against the loop | `./pace.sh`: waits for proven lag at most 5, starts the server, sends waves, stops the server by PID at lag 9 (13 in any case). `LAG_CMD` in `env` must print the loop's proven lag |
| One wave per 120 s slot | `./run_slots.sh` (`SEQ` sets the order; `none` leaves a timeless slot); stops the server and exits at lag 12 |

The 30 timeless and 5 live outbound batches came from: run 1 (48 s slots, 6 blob), run 3 (60 s slots, 21 blob and 5 outbound, `pace.sh` waves) and run 4 (120 s slots, 3 blob, `run_slots.sh`). Inbound and mixed batches never settled under this pacing.

## Report and negatives

| Step | Command |
|---|---|
| Per-batch table (joins `l1_raw.jsonl` with `eez_events.jsonl`, writes `onchain.jsonl`) | `L2_RPC=$L2_RPC python3 report.py` |
| Negatives as `eth_call` on the state before a settled batch: one proof, other batch's proofs, a flipped byte, other L1 parent (live), other blob | `python3 negative.py $L1_RPC <tx> <other tx> out.json` |

## Teardown

`kurtosis enclave rm -f $ENC` (never `kurtosis clean -a`), stop the server, shim, watcher, tunnel and pacing script by PID, remove `$WORK`.

## Not reproducible from this directory

| Item | Why |
|---|---|
| The recorded timings and the 35 batches | Need the GPU proving service and the original run; `fixtures/` holds one batch with both proofs |
| `eez_prover` build on a clean machine | `rollup/eez_prover/README.md` builds from an offline conan cache |
| Inbound and mixed live batches | Never settled under the pacing needed to keep the Gnosis loop's lag in single digits |
| Run 1 and run 3 slot settings | `args.yaml.tmpl` defaults are run 4; run 3 values are in `env.example`; run 1 used 48 s slots, `proof_time` 43 s, slack 3 s |
