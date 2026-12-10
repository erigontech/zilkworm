# The Gnosis proving stack runs as one container image on a fresh GPU machine

> **Status.** The image runs the node, one prove server with both provers (ZisK range proofs on card 0, Airbender range proofs as 5-block batches joined in-proof on card 1), and the 2 of 2 live loop in test mode with the live config keys. It does not run the tracker, the dashboards, the sentry or the state diff upload. It has never been started with GPUs, a node database or the loop: CI builds it and runs `smoke` without a GPU. The live system runs from `rollup/ops/` ([run.md](run.md)), not from this image.

`ghcr.io/erigontech/zilkworm-gnosis` holds the node, the provers, the live loop and the settlement contracts. One entrypoint, `z6m`, starts the configured processes in order and keeps them running. Lighthouse runs beside it from its upstream image. This runbook takes a fresh machine with two NVIDIA cards and an 800 GB disk to a node at the tip and both provers proving.

| Item | Value |
|---|---|
| Image | `ghcr.io/erigontech/zilkworm-gnosis:<commit sha>`, `:gnosis` (newest build of `som/gnosis-zkrollup`), `:gnosis-v*` (tags). Private package |
| Built by | `.github/workflows/z6m-gnosis-image.yml` from `docker/z6m.Dockerfile` |
| Run files | `docker/gnosis/compose.yaml`, `env.example`, `z6m.example.json`, `first-start.sh` |
| State release | Private `erigontech/z6m-state-gnosis` (`scripts/fetch.sh`, then `z6m_reconcile`) |
| Not in the image | Lighthouse, tracker, dashboards, sentry, state diff upload, ZisK proving keys, node database, JWT secret, settlement key, reuse map |

## The image holds these programs

| Path | Programs | Built from |
|---|---|---|
| `/opt/z6m/bin` | `z6m_node`, `z6m_import`, `z6m_export`, `z6m_reconcile`, `z6m_diff` | CMake, `ZILK_HOST_EXEC=ON ZILK_NODE=ON` |
| `/opt/z6m/bin` | `z6m_rollup`, `z6m_prove_server`, `mfbd_chain` | CMake, `ZILK_ROLLUP_BACKEND=ON` (guest layout) |
| `/opt/z6m/bin` | `z6m_prover_zisk` (resident mode, `inspect` is the proof inspector) | Cargo, `--features gpu,resident`; `ZISK_BUNDLE=bake` only |
| `/opt/zisk/bin` | `cargo-zisk`, `cargo-zisk-dev`, `ziskemu`, proofman setup files; `/opt/zisk/home/zisk` (pilfflonk-js) | ZisK `v1.4.0-alpha` (commit `64a1f166`) via `rollup/scripts/install_zisk_gpu.sh`; `ZISK_BUNDLE=bake` only |
| `/opt/z6m/bin` | `z6m_prover_airbender`, `airbender_l1_calldata`; `/opt/z6m/guest/airbender/z6m_guest.{bin,text}` (rollup guest program, `.bin` sha256 `ea808cc9...056d`); `/opt/z6m/fsv` | Airbender `1132405b`, guest `make z6m_guest Z6M_ROLLUP=ON` checked against `AIRBENDER_GUEST_SHA256`, fsv checked against `prover/docker/fsv.sha256` |
| `/opt/z6m/guest/zisk` | `z6m_guest.elf` (sha256 `e7b2144b...c5bb19`), `keys.json` | Rebuilt from the tree by the image workflow's `guest-repro` job and checked against `ZISK_GUEST_SHA256`; `keys.json` is `docker/z6m/keys-e7b2144b.json` (program VK `0xb97e71d1..`, recurser VK `0xaacb5914..`) |
| `/opt/z6m/src/rollup` | `live/z6m_live.py`, `settle_signer.py`, `settle_poster.py`, `guest/z6m_zisk_guest.sh`, `circuits/aggregations/gnosis.toml`; `/opt/z6m/src/tools/beacon` (the live loop needs it for canonical hashes) | The tree |
| `/opt/foundry/bin` | `cast`, `forge`, `anvil` 1.10.1 | Release tarball, sha256 `577ba554...ad06bc` |
| `/opt/z6m/src/contracts` (`bake` only) | Settlement contracts with `lib/` (`deps.lock`) and both compiler profiles built; solc 0.8.20 and 0.8.38 in `/opt/z6m/share/svm` | `contracts/script/fetch_deps.sh`, `forge build`; the loop deploys its `GnosisRangeVerifierMulti` from here without network for the compiler |
| `/opt/z6m/bin` | `z6m`, `z6m_supervisor.py`, `z6m_health.py`, `z6m-prove`, `z6m-zisk-keys`, `z6m-zisk-bootstrap`, `z6m-smoke` | `docker/z6m/` |

## Roles pick the processes

| Role (`Z6M_ROLE` or `role`) | Processes, in start order |
|---|---|
| `node` | `node` |
| `prover` | `prove` |
| `loop` | `live` (needs `loop.enabled`) |
| `all` | All of the above, plus `txfeed` when enabled |
| A comma list | For example `node,prover` |

| Process | Command | Listens | Waits for |
|---|---|---|---|
| `node` | `z6m_node` with the flags of the running Gnosis node (`--catchup-cl`, `--witness-dump-dir`, `--save-diff ... --retention 1536`, `--stub-storage-leaves`) | authrpc `127.0.0.1:28561`, diff API `127.0.0.1:28572` | State database and JWT present |
| `prove` | `z6m_prove_server --prover zisk:0 --prover airbender:1 --gpu-pool /data/run/gpu-locks --gpus 0,1`, adaptive range batching (min 5), ZisK resident (idle 3600 s), Airbender range guest (max 20 blocks), retention 12 GB and 32 programs: the flags of the live box server (`rollup/ops/box/run_server.sh`). `provers.zisk.enabled` or `provers.airbender.enabled` false drops that prover | `127.0.0.1:18961` | Keys in `/keys` (ZisK), a GPU |
| `live` | `z6m_live.py --config /data/run/live-config.json`: test mode, `legs zisk,airbender`, range 10 aligned to 10, Airbender batches of 5, Sepolia with `settle_reuse`, fee and balance caps (the keys of `rollup/ops/config.example.json`) | none | `node`, `prove` |

## The supervisor restarts one process at a time

| Behaviour | Rule |
|---|---|
| Crash | Only that process restarts, after 5 s, doubling to 300 s; the count resets after 10 minutes up. A prover crash never touches the node |
| Missing input | The process is `blocked` with the reason (no database, no JWT, no keys, no GPU, no poster key, a strict-mode loop without `settle_contract`, a missing reuse map); rechecked every 30 s |
| Stop | SIGTERM to the container: the loop and the prove server stop first, the node last with up to 600 s to flush. Compose gives 15 minutes |
| Cards | ZisK on card 0, Airbender on card 1, one prover per card through the GPU pool (41.6 GB ZisK, 31 to 45 GB Airbender of 48.9 GB). Neither prover is stopped when the other lags: 2 of 2 settlement needs both |
| Logs | `/data/logs/<process>.log` and `supervisor.log`, rotated at 256 MB, 3 kept |
| Health | `z6m health`: exit 0 when every process runs, the node head moved within 120 s, the provers answer `/v1/health` and settlement is not halted. The image's `HEALTHCHECK` runs it every 30 s after 15 minutes |
| User | uid 10001 by default; compose runs it as `Z6M_UID:Z6M_GID` |

## Configuration is one file plus environment overrides

| Source | Example |
|---|---|
| `/config/z6m.json` | `docker/gnosis/z6m.example.json` |
| `Z6M_ROLE` | `node` |
| `Z6M__<section>__<key>` (JSON or text) | `Z6M__loop__settle_max_fee_gwei=0.1`, `Z6M__node__extra_args='["--workers","8"]'` |
| Inspect the result | `docker compose run --rm z6m config` |

Every listener binds 127.0.0.1. With `network_mode: host`, Lighthouse reaches the node's Engine API on `127.0.0.1:28561` and the node reaches Lighthouse's beacon API on `127.0.0.1:25052`. Only Lighthouse's p2p ports (29100 TCP and UDP, 29101 UDP) face the network.

## ZISK_BUNDLE decides whether ZisK ships in the image

`z6m_prover_zisk` links ZisK's SDK crates, which compile `proofman-starks-src` (C++ and CUDA) into the binary; `cargo-zisk` carries the same library. That crate's `Cargo.toml` says `MIT OR Apache-2.0`, its `LICENSE` file is the GNU Affero General Public License version 3. Airbender is `MIT OR Apache-2.0` throughout. This section states facts about what each mode puts where; it is not legal advice.

| | `bake` (default) | `reference` |
|---|---|---|
| ZisK in the image | `cargo-zisk`, `cargo-zisk-dev`, `ziskemu`, setup files, pilfflonk-js, `z6m_prover_zisk` | None: no ZisK binary, source or crate |
| First start | Nothing to build | `z6m zisk-bootstrap` (called by `z6m zisk-keys` or the first prover start): clones `github.com/0xPolygonHermez/zisk` at `v1.4.0-alpha`, checks the commit, builds it with `CUDA_ARCHS` of the cards, then builds `z6m_prover_zisk` from the image's copy of this tree against crates.io's `zisk-sdk 1.4.0-alpha` (`Cargo.lock` checksums) |
| First-start time | 0 | Compiling ZisK and then the prover, plus rustup, crate and git downloads; budget 10 to 20 minutes |
| First-start network | None | GitHub (ZisK, pil2-proofman), crates.io, rustup, npm |
| Toolchain in the image | Runtime only (plus `g++`, `make` for the recurser setup) | CUDA devel, `nvcc`, xPack GCC 15, clang, protobuf, MPI and GMP headers |
| Image size | See "Sizes" | See "Sizes" (CUDA devel base 10.8 GB alone) |
| Volume `/keys` | Keys only (about 35 GB) | Keys plus ZisK source, targets, toolchain and the prover (about 12 GB more) |
| Distributed by whoever pushes or pulls the image | The AGPL-licensed library in compiled form, inside two binaries | Apache-2.0 code of this tree and its build scripts; the AGPL code is fetched from its official source by the machine that runs it |
| Settlement contracts | Built under `/opt/z6m/src/contracts`; `lib/` holds ZisK's verifier sources (`ZiskVerifier.sol` AGPL-3.0); solc 0.8.20 and 0.8.38 (GPL-3.0) | None: the loop needs a built `contracts/` mounted at `/opt/z6m/src/contracts` |
| Not changed by the mode | The running service links the same library either way; the CUDA runtime is under NVIDIA's licence |

## The disk budget fits 800 GB with room for about four weeks of Lighthouse growth

| Item | Size | Growth | Delete when |
|---|---|---|---|
| Node database `/data/node` | 353 GB after the restore (measured, block 49631764) | To about 420 GB (plan estimate) | Never |
| State download `sync/` | 125 GB (64 chunks, 124.6 GB measured) plus diffs | None | Right after `restore` reports `root_ok` |
| ZisK keys `/keys` | 34.7 GB (proving key 20.2, GPU const files 8.1, pilfflonk 6.4) plus 6.5 GB tarball while unpacking | Program cache 0.3 to 0.5 GB per guest; recurser about 0.3 GB after `gpuonly` | Old guests' `cache/` entries after a guest change |
| ZisK build in `/keys` (`reference` only) | About 12 GB | None | Never (reused) |
| Lighthouse `lighthouse/` | 1.5 GB after its first hour (measured) | About 5.7 GB a day with `--prune-payloads false` (measured on the running node) | Re-sync from a checkpoint in a planned window (see below) |
| Witness dump `/data/witness_dump` | About 2.6 GB (1024 blocks) | Bounded | Never |
| Saved diffs `/data/diffs` | Unmeasured on Gnosis; 0.2 to 0.6 GB a day estimated | Until uploaded | After the hourly upload to the state release |
| Prove server job store `/data/run/jobs` | Up to 12 GB (`--range-retain-gb 12`, 32 programs) | Bounded | Never |
| Logs `/data/logs` | Up to 1 GB per process (256 MB times 4) | Bounded | Never |
| Images | See "Sizes"; Lighthouse about 0.3 GB | One per pulled version | `docker image prune` after an upgrade |

| Phase | Used | Free of 800 GB (744 GiB usable) |
|---|---|---|
| During the restore (database, download, keys, images) | About 540 GB | About 200 GB |
| After deleting `sync/` | About 415 GB | About 330 GB |
| Thirty days later (database 420 GB, Lighthouse plus 170 GB, diffs 18 GB) | About 610 GB | About 130 GB |

800 GB is enough for the restore and for about four to six weeks after it. Lighthouse's payload history is what grows without bound. Before the free space falls under 100 GB, re-sync Lighthouse from a checkpoint while the node is at the tip: stop Lighthouse, delete `lighthouse/beacon`, start it. The node misses the blocks of the outage window and catches them up from Lighthouse only once it has payloads again, so do this right after a planned node restart, never while the node is behind. The monthly state re-base (`state-<block>` every 30 days) is the natural window. A 1 TB disk removes the deadline.

## First start on a fresh machine

Run on the GPU machine as a user in the `docker` group, from a checkout (or copy) of `docker/gnosis/`. Steps 4 to 6 also run in parallel with each other once step 3 is done.

| # | Do | Expect |
|---|---|---|
| 1 | Install the NVIDIA driver (610 or newer, CUDA 13.1 runtime), Docker, the NVIDIA container toolkit (`nvidia-ctk runtime configure --runtime=docker`), `gh`, `openssl` | `nvidia-smi` lists two `NVIDIA RTX PRO 5000 Blackwell` cards, 48935 MiB each |
| 2 | `cp env.example .env`, set `Z6M_ROOT` and `Z6M_UID=$(id -u) Z6M_GID=$(id -g)`; `./first-start.sh check prepare` | GPU list, `memory` and `free` lines without warnings; `$Z6M_ROOT/{data,keys,config,secrets,lighthouse,sync}`; `secrets/jwt.hex` mode 0400 |
| 3 | `echo $GH_TOKEN \| docker login ghcr.io -u <user> --password-stdin`; `docker compose pull` | Both images pulled |
| 4 | `./first-start.sh lighthouse` | `{"data":{"head_slot":...,"is_syncing":...}}` from `127.0.0.1:25052`. Lighthouse checkpoint-syncs and keeps payloads from now on; start it before the download so the node can catch up from the checkpoint block |
| 5 | `GH_TOKEN=... STATE_REPO_DIR=<clone of erigontech/z6m-state-gnosis> ./first-start.sh fetch` | `fetch.sh` downloads `state-<block>` (about 125 GB, about 30 minutes at 73 MB/s) and every diff, and verifies each sha256 against `manifest.json` |
| 6 | `./first-start.sh keys` | `z6m zisk-keys`: three tarballs md5-checked, `check-setup` done, `.consttree` removed, then `rootC and pilfflonk vkey match keys.json`; about 20 minutes at 10 MB/s |
| 7 | `./first-start.sh restore` | `z6m_reconcile` imports the checkpoint (about 75 minutes on an idle host, about 50 GB of memory, up to 600 GB of scratch at the peak), applies the diffs, recomputes the root at each file's end, and compares the head with Lighthouse (`--beacon`). Exit 0 |
| 8 | `rm -rf $Z6M_ROOT/sync` | 125 GB free again |
| 9 | `./first-start.sh node` | `z6m health` shows `node: running`; `/data/logs/node.log` shows catch-up from Lighthouse, then one block every 5 s |
| 10 | Shadow run: compare head and roots with the old node for 12 h (`soak.py`) | No mismatch |
| 11 | Enable settlement: put `poster.key` in `secrets/` (owner `Z6M_UID`, mode 0600) and the reuse map of verifier contracts in `config/reuse_sepolia.json` ([settlement_deployments.md](settlement_deployments.md)); set `loop.enabled` in `config/z6m.json`. Test mode deploys its own `GnosisRangeVerifierMulti`; leave `loop.settle_contract` empty | `docker compose run --rm z6m config` lists `live` |
| 12 | `./first-start.sh all` | `z6m health` exit 0: `prove` running, `live` `proving`; the first fold takes about 150 s (recurser setup); `/data/run/live/live/events.jsonl` shows ZisK and Airbender legs per range |

| If it fails | Do |
|---|---|
| `node blocked: no state database` | Step 7 did not run or wrote elsewhere: the database is `/data/node/state.mdbx` inside the container |
| `node blocked: .../SYNC_FAILED exists` | Read `/data/logs/node.log`; remove the file only once the cause is fixed |
| `prove blocked: ZisK keys missing` | Step 6 |
| `... blocked: no GPU visible` | The NVIDIA container toolkit is not configured, or compose's `deploy.resources` was dropped |
| `poster key ... missing` or the signer refuses the key | The file must be a regular file owned by the container user with no group or other bits |
| The node waits for payloads Lighthouse does not have | Lighthouse was started after the checkpoint block or with payload pruning: re-run step 4 with an empty `lighthouse/`, then restart the node |
| Health `node head ... unchanged` | Lighthouse is down or syncing; `docker compose logs lighthouse` |

## Day-to-day commands

| Task | Command |
|---|---|
| State and reasons | `docker compose exec z6m z6m health`, `z6m status` |
| One process's log | `tail -f $Z6M_ROOT/data/logs/prove.log` |
| Change the role | `Z6M_ROLE=node,prover docker compose up -d z6m` |
| Upgrade | `docker compose pull z6m && docker compose up -d z6m` (the node flushes on stop) |
| Versions | `docker compose run --rm --no-deps z6m version` |
| A tool | `docker compose run --rm --no-deps z6m z6m_diff info <file>` |
| Image self-test | `docker run --rm <image> smoke` |

## CI builds the image without a GPU

| Item | Value |
|---|---|
| Triggers | Push to `som/gnosis-zkrollup` touching the image's inputs; `gnosis-v*` tags. No pull request trigger |
| Jobs | `stages` (matrix `cpp`, `zisk-tools`, `zisk-prover`, `airbender`) into the registry cache `:cache-<stage>`; `image` assembles, pushes `:<sha>`, `:<short>`, `:gnosis`, `:<tag>`, then runs `version` and `smoke`; `guest-repro` runs first and feeds the guest program to both |
| CUDA | `CUDA_ARCHS` variable `Z6M_CUDA_ARCHS`, default `120`; `80;89;90;120` is upstream's list (four times the kernel compile time) |
| Guest program | The `guest-repro` job rebuilds it from the commit, uploads it as the `guest-program` artifact and fails unless its sha256 is the pinned one; `stages` and `image` download it and check the pin again. `docker/gnosis/fetch-guest.sh` (private release `vars.Z6M_GUEST_REPO`, token optional when `gh` is logged in) is for local and machine builds only |
| Secrets | `GITHUB_TOKEN` (packages write) only; `PAT_TOKEN` is used when set but not required. Environment `ci` |
| GPU-free tests | `.github/workflows/gnosis-tests.yml`: node host tests, rollup suites, `forge test`, Python suites, supervisor tests |

## Sizes

Uncompressed, as `docker image ls` shows them; `CUDA_ARCHS=120`.

| Image or layer | Size |
|---|---|
| Image, `ZISK_BUNDLE=bake` | 6.83 GB |
| Image, `ZISK_BUNDLE=reference` | 14.3 GB (CUDA devel and the build toolchain) |
| CUDA 13.1 runtime base layers | 2.4 GB |
| Runtime packages (Python, Node.js, g++ and headers for the recurser setup) | 1.03 GB |
| ZisK tools and pilfflonk-js (`/opt/zisk`) | 0.74 GB |
| Foundry | 0.25 GB |
| Node and rollup programs | 0.08 GB |
| `z6m_prover_zisk`, `z6m_prover_airbender` and the rest | 0.13 GB |
| Guest programs and Airbender recursion programs | 0.03 GB |
