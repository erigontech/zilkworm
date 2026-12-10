# The Gnosis proving stack runs as one container image on a fresh GPU machine

`ghcr.io/erigontech/zilkworm-gnosis` holds every executable of the stack. One entrypoint, `z6m`, starts the configured processes in order and keeps them running. Lighthouse runs beside it from its upstream image. This runbook takes a fresh machine with two NVIDIA cards and an 800 GB disk to a node at the tip and both provers proving.

| Item | Value |
|---|---|
| Image | `ghcr.io/erigontech/zilkworm-gnosis:<commit sha>`, `:gnosis` (newest build of `som/gnosis-zkrollup`), `:gnosis-v*` (tags). Private package |
| Built by | `.github/workflows/z6m-gnosis-image.yml` from `docker/z6m.Dockerfile` |
| Run files | `docker/gnosis/compose.yaml`, `env.example`, `z6m.example.json`, `first-start.sh` |
| State release | Private `erigontech/z6m-state-gnosis` (`scripts/fetch.sh`, then `z6m_reconcile`) |
| Not in the image | Lighthouse, ZisK proving keys, node database, JWT secret, settlement key |

## The image holds these programs

| Path | Programs | Built from |
|---|---|---|
| `/opt/z6m/bin` | `z6m_node`, `z6m_import`, `z6m_export`, `z6m_reconcile`, `z6m_diff` | CMake, `ZILK_HOST_EXEC=ON ZILK_NODE=ON` |
| `/opt/z6m/bin` | `z6m_rollup`, `z6m_prove_server`, `mfbd_chain` | CMake, `ZILK_ROLLUP_BACKEND=ON` (guest layout) |
| `/opt/z6m/bin` | `z6m_prover_zisk` (resident mode, `inspect` is the proof inspector) | Cargo, `--features gpu,resident`; `ZISK_BUNDLE=bake` only |
| `/opt/zisk/bin` | `cargo-zisk`, `cargo-zisk-dev`, `ziskemu`, proofman setup files; `/opt/zisk/home/zisk` (pilfflonk-js) | ZisK `v1.4.0-alpha` (commit `64a1f166`) via `rollup/scripts/install_zisk_gpu.sh`; `ZISK_BUNDLE=bake` only |
| `/opt/z6m/bin` | `z6m_prover_airbender`; `/opt/z6m/guest/airbender/z6m_guest.{bin,text}`; `/opt/z6m/fsv` | Airbender `1132405b`, guest `make z6m_guest USE_HASH_KEY=ON`, fsv checked against `prover/docker/fsv.sha256` |
| `/opt/z6m/guest/zisk` | `z6m_guest.elf` (sha256 `e7b2144b...c5bb19`), `keys.json` | Rebuilt from the tree by the image workflow's `guest-repro` job and checked against `ZISK_GUEST_SHA256`; `keys.json` is `docker/z6m/keys-e7b2144b.json` (program VK `0xb97e71d1..`, recurser VK `0xaacb5914..`) |
| `/opt/z6m/src/rollup` | `live/z6m_live.py`, `settle_signer.py`, `settle_poster.py`, `guest/z6m_zisk_guest.sh`, `circuits/aggregations/gnosis.toml`; `/opt/z6m/src/tools/beacon` (the live loop needs it for canonical hashes) | The tree |
| `/opt/foundry/bin` | `cast`, `forge`, `anvil` 1.10.1 | Release tarball, sha256 `577ba554...ad06bc` |
| `/opt/z6m/bin` | `z6m`, `z6m_supervisor.py`, `z6m_health.py`, `z6m-airbender-feed`, `z6m-zisk-keys`, `z6m-zisk-bootstrap`, `z6m-smoke` | `docker/z6m/` |

## Roles pick the processes

| Role (`Z6M_ROLE` or `role`) | Processes, in start order |
|---|---|
| `node` | `node` |
| `prover` | `prove-zisk`, `prove-airbender` (`airbender-feed` only when `provers.airbender.feed` is set; the per-block feed is retired) |
| `loop` | `live` (needs `loop.enabled`) |
| `all` | All of the above, plus `txfeed` when enabled |
| A comma list | For example `node,prover` |

| Process | Command | Listens | Waits for |
|---|---|---|---|
| `node` | `z6m_node` with the flags of the running Gnosis node (`--catchup-cl`, `--witness-dump-dir`, `--save-diff ... --retention 1536`, `--stub-storage-leaves`) | authrpc `127.0.0.1:28561`, diff API `127.0.0.1:28572` | State database and JWT present |
| `prove-zisk` | `z6m_prove_server --prover zisk --gpu-pool /data/run/gpu-locks --gpus 0,1`, resident prover, `--range-batch-min 5` | `127.0.0.1:18931` | Keys in `/keys`, a GPU |
| `prove-airbender` | `z6m_prove_server --prover airbender --gpus 1`; computes the verification key once per guest | `127.0.0.1:18932` | A GPU |
| `airbender-feed` (retired; off in the live layout) | Sends each dumped block to `prove-airbender`, newest first; events and the newest 2048 proofs in `/data/run/airbender` | none | `prove-airbender` |
| `live` | `z6m_live.py --config /data/run/live-config.json` (range jobs on `prove-zisk`, settlement by `settle_signer.py` and `cast`) | none | `node`, `prove-zisk` |

## The supervisor restarts one process at a time

| Behaviour | Rule |
|---|---|
| Crash | Only that process restarts, after 5 s, doubling to 300 s; the count resets after 10 minutes up. A prover crash never touches the node |
| Missing input | The process is `blocked` with the reason (no database, no JWT, no keys, no GPU, no settlement contract); rechecked every 30 s |
| Stop | SIGTERM to the container: the loop, feeder and provers stop first, the node last with up to 600 s to flush. Compose gives 15 minutes |
| Cards | ZisK takes card 0 first and card 1 when free. Airbender uses card 1 only. One process per card (41.6 GB ZisK, 31 to 45 GB Airbender of 48.9 GB) |
| ZisK falls behind | `provenLag` in the loop's `status.json` at or above 200 blocks: Airbender stops, card 1 goes to ZisK's second worker. Back after the lag stays at or below 20 for 600 s |
| Logs | `/data/logs/<process>.log` and `supervisor.log`, rotated at 256 MB, 3 kept |
| Health | `z6m health`: exit 0 when every process runs, the node head moved within 120 s, the provers answer `/v1/health` and settlement is not halted. The image's `HEALTHCHECK` runs it every 30 s after 15 minutes |
| User | uid 10001 by default; compose runs it as `Z6M_UID:Z6M_GID` |

## Configuration is one file plus environment overrides

| Source | Example |
|---|---|
| `/config/z6m.json` | `docker/gnosis/z6m.example.json` |
| `Z6M_ROLE` | `node` |
| `Z6M__<section>__<key>` (JSON or text) | `Z6M__provers__yield__lag_blocks=100`, `Z6M__node__extra_args='["--workers","8"]'` |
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
| Not changed by the mode | The running service links the same library either way; the settlement verifier contracts (`ZiskVerifier.sol` AGPL-3.0, `PlonkVerifier.sol` GPL-3.0) are not in the image; the CUDA runtime is under NVIDIA's licence |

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
| ZisK job store `/data/run/jobs-zisk` | Up to 50 GB (`--range-retain-gb 50`) | Bounded | Never |
| Airbender job store and proofs | Jobs removed by the feeder after each proof; newest 2048 proofs, about 2 GB | Bounded | Never |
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
| 7 | `./first-start.sh restore` | `z6m_reconcile` imports the checkpoint (about 1 h 45 min, about 50 GB of memory), applies the diffs, recomputes the root at each file's end, and compares the head with Lighthouse (`--beacon`). Exit 0 |
| 8 | `rm -rf $Z6M_ROOT/sync` | 125 GB free again |
| 9 | `./first-start.sh node` | `z6m health` shows `node: running`; `/data/logs/node.log` shows catch-up from Lighthouse, then one block every 5 s |
| 10 | Shadow run: compare head and roots with the old node for 12 h (`soak.py`) | No mismatch |
| 11 | Enable settlement: put `poster.key` in `secrets/` (owner `Z6M_UID`, mode 0600), set `loop.enabled`, `loop.settle_contract` in `config/z6m.json` (record in `settlement_deployments.md`) | `docker compose run --rm z6m config` lists `live` |
| 12 | `./first-start.sh all` | `z6m health` exit 0: `prove-zisk` and `prove-airbender` running, `live` `proving`; the first fold takes about 150 s (recurser setup); `/data/run/airbender/events.jsonl` gains one line per block |

| If it fails | Do |
|---|---|
| `node blocked: no state database` | Step 7 did not run or wrote elsewhere: the database is `/data/node/state.mdbx` inside the container |
| `node blocked: .../SYNC_FAILED exists` | Read `/data/logs/node.log`; remove the file only once the cause is fixed |
| `prove-zisk blocked: ZisK keys missing` | Step 6 |
| `... blocked: no GPU visible` | The NVIDIA container toolkit is not configured, or compose's `deploy.resources` was dropped |
| `poster key ... missing` or the signer refuses the key | The file must be a regular file owned by the container user with no group or other bits |
| The node waits for payloads Lighthouse does not have | Lighthouse was started after the checkpoint block or with payload pruning: re-run step 4 with an empty `lighthouse/`, then restart the node |
| Health `node head ... unchanged` | Lighthouse is down or syncing; `docker compose logs lighthouse` |

## Day-to-day commands

| Task | Command |
|---|---|
| State and reasons | `docker compose exec z6m z6m health`, `z6m status` |
| One process's log | `tail -f $Z6M_ROOT/data/logs/prove-zisk.log` |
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
