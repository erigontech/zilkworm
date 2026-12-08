# Runbook: prove Gnosis blocks on a GPU machine

This runbook takes a source tree to real range proofs on a GPU machine, through the proving API and a local SSH tunnel, then settles them on a local anvil with the real verifier.

| Fact | Value |
|---|---|
| GPU machine | NVIDIA cards, SSH key-only, user `root`, reachable at `<gpu-host>:<gpu-port>` |
| Cards | Shared as a pool through `<lock-dir>/gpu<N>.lock`. Every GPU process takes a free card; none is pinned. One ZisK process holds about 41.6 GB of a 48 GB card, so two never share one |
| Server on the machine | `z6m_prove_server` on `127.0.0.1:$PORT`, one worker per pool card |
| Local side | Tunnel to that port, then `z6m_rollup --range-job` or the live loop |
| Spend rule | GPU runs are bounded; stop the server when the run ends (step 12) |
| Reference | `proving_api.md` (endpoints and flags), `driver.md`, `live_loop.md`, `settlement_deployments.md` |

## Variables

Set these in each shell. Values in angle brackets are yours.

```
export T=<repo root of the source tree>
export GPU_KEY=<private key file for root@<gpu-host>>
export GPU_KNOWN=<known_hosts file holding the host key of the GPU machine>
export GPU_HOST=<gpu-host> GPU_PORT=<gpu-port>
export SSHB="ssh -F /dev/null -p $GPU_PORT -i $GPU_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=$GPU_KNOWN -o BatchMode=yes root@$GPU_HOST"
export SCPB="scp -F /dev/null -P $GPU_PORT -i $GPU_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=$GPU_KNOWN -o BatchMode=yes"
export PORT=18931                      # server port on the machine and the tunnel's local port
export RUNDIR=<local directory for logs, stores and anvil state>
export DUMP=<node witness dump directory: index.jsonl plus <n>.mfbd, read only>
```

On the GPU machine, `WORK` is the directory `install_zisk_gpu.sh` installs under (its `WORK`, default `$HOME/z6m`); `SRC=$WORK/src_run` holds the tree and `DATA=$WORK/data/run` holds the guest program ELF, `keys.json` and job directories.

The ssh options keep ssh away from the default key and known-hosts files: `-F /dev/null`, one explicit key with `IdentitiesOnly=yes`, one explicit known-hosts file.

## 1. The machine is reachable and its pool is idle

```
$SSHB 'nvidia-smi --query-gpu=index,name,memory.used --format=csv,noheader; ls <lock-dir>'
```

Expect the cards and one `gpu<N>.lock` per card. A card with several GB in use belongs to another job: the server waits for a free card (health `gpuPool.cards[].lastRefusal`) instead of taking it.

## 2. The ZisK install is complete

On a fresh machine run `rollup/scripts/install_zisk_gpu.sh` as root (re-runnable, `--help` lists the steps and variables). It installs the pinned ZisK version, the proving and pilfflonk keys and the toolchain, and writes `install.json`. Then source its environment in every box shell below:

```
export Z=$WORK/zisk-1.4.0-alpha
export RUSTUP_HOME=$Z/rustup CARGO_HOME=$Z/cargo ZISK_HOME=$Z/home-blake3
export PATH=$Z/bin:$CARGO_HOME/bin:/usr/local/cuda/bin:$PATH
```

## 3. The tree is a `git archive`, not a clone

The machine gets the tree without `.git`. The evmone submodule is archived apart because `git archive` stops at a submodule boundary.

```
cd $T
S=$(git rev-parse --short=9 HEAD)
git archive --format=tar.gz -o $RUNDIR/tree-$S.tar.gz HEAD
git -C third_party/evmone archive --format=tar.gz --prefix=third_party/evmone/ -o $RUNDIR/evmone-$S.tar.gz HEAD
$SSHB "mkdir -p $WORK/xfer"
$SCPB $RUNDIR/tree-$S.tar.gz $RUNDIR/evmone-$S.tar.gz root@$GPU_HOST:$WORK/xfer/
$SSHB "rm -rf $SRC && mkdir -p $SRC && cd $SRC \
  && tar xzf $WORK/xfer/tree-$S.tar.gz && tar xzf $WORK/xfer/evmone-$S.tar.gz"
```

Commit or stash first: `git archive HEAD` carries only committed files.

The guest program is the rollup ELF, built where the RISC-V toolchain is installed with `make z6m_guest_zisk_rollup` (output `prover/guest_zisk/build-rollup/z6m_guest.elf`). Copy it to `$DATA/z6m_guest.elf` on the machine. Its sha256 must equal `guestElfSha256` in `keys.json` (step 5).

## 4. The build runs on the machine

`z6m_prover_zisk` embeds the guest program ELF at build time, so the ELF goes to `prover/guest_zisk/build/z6m_guest.elf` first.

```
$SSHB 'bash -s' <<BOX
set -e
export Z=$WORK/zisk-1.4.0-alpha
export RUSTUP_HOME=\$Z/rustup CARGO_HOME=\$Z/cargo ZISK_HOME=\$Z/home-blake3
export PATH=\$Z/bin:\$CARGO_HOME/bin:/usr/local/cuda/bin:\$PATH
cd $SRC
mkdir -p prover/guest_zisk/build && cp $DATA/z6m_guest.elf prover/guest_zisk/build/z6m_guest.elf
cmake -S . -B build_rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON
cmake --build build_rollup -j12 --target z6m_prove_server z6m_fake_zisk z6m_rollup z6m_fake_guest
export CUDA_ARCHS=\$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -1 | tr -d .)
(cd prover/prover_zisk && cargo build --release --no-default-features --features gpu,resident -j12)
BOX
```

`ZILK_ROLLUP_ZSTD` defaults to `AUTO`: the server and the client use zstd when `zstd.h` and libzstd are installed. Health `encodings` must then list `zstd` (step 7). Do not edit the tree while this runs.

## 5. The install check passes

`gpu_preflight.sh` reads only; it installs nothing.

```
$SSHB "cd $SRC && rollup/scripts/gpu_preflight.sh --zisk-home $ZISK_HOME --elf $DATA/z6m_guest.elf \
       --build build_rollup --zisk-host prover/prover_zisk/target/release/z6m_prover_zisk"
```

Run it with the step 2 environment. Every check must be OK or WARN with a reason you accept. A FAIL (version line, proving key, pilfflonk key, disk) is fixed by re-running the matching `install_zisk_gpu.sh` step.

The preflight's built-in guest program sha256 is the one of the Docker image's pinned guest program, not the current one; pass `--elf-sha256 <sha of $DATA/z6m_guest.elf>` so the check compares the ELF you staged.

## 6. `keys.json` exists and matches the ELF

`keys.json` holds `programVK`, `rootC`, `recurserVK`, `guestElfSha256`, `zisk`, `hash`, `snark` and `pilfflonkVk`. The server and every client refuse to start on a mismatch with the ELF. Cut the file with `rollup/scripts/zisk_keys.sh` (`--help` lists the options): prove one block, then pass `--block-proof` with that proof and `--aggregation-toml rollup/circuits/aggregations/gnosis.toml`. Keep the file next to the ELF as `$DATA/keys.json` and copy it back:

```
$SSHB "jq -c '{zisk, hash, snark, guestElfSha256, programVK, recurserVK}' $DATA/keys.json"
$SCPB root@$GPU_HOST:$DATA/keys.json $RUNDIR/keys.json
```

When the new ELF replaces another, add `--prune --keep-keys OLD_keys.json` (with the provers stopped). It deletes the ROM cache sets and recurser keys of retired guest programs, keeping the new one and the replaced one for rollback, and every `*.consttree` under the proving key: GPU proving reads `.const_gpu`, and the CPU setup writes about 80 GB of `.consttree` files.

## 7. The server stages the allow-list program

Folds and the resident prover read the program named in `rollup/circuits/aggregations/gnosis.toml` (`z6m_rollup_guest`) from the cargo target directory of `rollup/circuits`, not from `--guest-elf`. With a real ZisK tool, `--stage-guest-elf auto` (the default) copies `--guest-elf` there at start, keeps an equal file, and refuses to start (exit 2) when a different file sits there. Nothing to do by hand; health `allowListElf.staged` and `.sha256` confirm it in step 8. `rollup/circuits/stage_guest_elf.sh <elf>` does the same copy by hand.

## 8. The server starts on the pool and answers health

```
$SSHB 'bash -s' <<BOX
export Z=$WORK/zisk-1.4.0-alpha
export RUSTUP_HOME=\$Z/rustup CARGO_HOME=\$Z/cargo ZISK_HOME=\$Z/home-blake3
export PATH=\$Z/bin:\$CARGO_HOME/bin:/usr/local/cuda/bin:\$PATH
unset CUDA_VISIBLE_DEVICES GPU_ID
export CUDA_DEVICE_ORDER=PCI_BUS_ID ZISK_VERSION=1.4.0-alpha
R=$SRC; D=$DATA; ELF=\$D/z6m_guest.elf
P=\$R/prover/prover_zisk/target/release/z6m_prover_zisk
export Z6M_ZISK_ELF=\$ELF Z6M_ZISK_ELF_SHA256=\$(sha256sum \$ELF | cut -d' ' -f1) ZISKEMU=\$(command -v ziskemu)
mkdir -p \$D/jobs
cd \$R/rollup/circuits
setsid nohup \$R/build_rollup/rollup/prover_service/z6m_prove_server --jobs-dir \$D/jobs --listen 127.0.0.1:$PORT \\
  --prover zisk --gpu-pool <lock-dir> --gpus 0,1 --zisk-version \$ZISK_VERSION \\
  --guest-cmd \$R/rollup/guest/z6m_zisk_guest.sh --keys-json \$D/keys.json \\
  --zisk-cli \$(command -v cargo-zisk) --zisk-dev-cli \$(command -v cargo-zisk-dev) --zisk-host \$P \\
  --guest-elf \$ELF --aggregation-toml \$R/rollup/circuits/aggregations/gnosis.toml \\
  --zisk-resident \$P --zisk-resident-idle-s 30 \\
  >> \$D/prove_server.log 2>&1 < /dev/null &
echo \$! > \$D/prove_server.pid
BOX
$SSHB "curl -s --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:$PORT/v1/health \
  | jq -c '{zisk, workers, gpuPool: .gpuPool.cards, encodings, allowListElf, guestElfSha256, warning}'"
```

| Expect | Value |
|---|---|
| `workers` | One per pool card |
| `allowListElf` | `staged` true or equal file, `sha256` equal to `guestElfSha256` |
| `encodings` | Contains `zstd` |
| `warning` | Absent |

The server holds a card only while it has a ready job (one-shot) or while a resident prover is alive; the resident closes after 30 idle seconds and the lock goes with it.

### One card batches the pending blocks of a range

The server proves the pending blocks of a range together (`proving_api.md`, "Several pending blocks of a range prove as one block proof"); the driver and the live loop send one block per request and need no flag. With one card (`--gpus 0`) blocks that arrive while the worker proves are batched. The flags `--max-blocks-per-proof` (default 10, at most 64), `--range-batching adaptive|fixed`, `--range-batch-steps` and `--range-batch-min` tune it; their meaning is in the `z6m_prove_server` usage text and `proving_api.md`. `stage-report` (step 10) shows block proofs, blocks covered and GPU seconds per proof.

## 9. The tunnel forwards the server port

```
mkdir -p $RUNDIR/run
setsid nohup $T/rollup/scripts/prover_tunnel.sh --host $GPU_HOST --port $GPU_PORT --identity $GPU_KEY \
  --known-hosts $GPU_KNOWN --local-port $PORT --remote-port $PORT --log $RUNDIR/run/tunnel.log \
  > $RUNDIR/run/tunnel.out 2>&1 < /dev/null &
export PROVER_URL=http://127.0.0.1:$PORT
```

The `$!` of `setsid nohup ... &` is the wrapper, not the tunnel, so no pid file is kept; step 12 stops the `prover_tunnel.sh` processes by name. Check health through the tunnel and compare it with the local keys:

```
curl -s --retry 10 --retry-connrefused --retry-delay 2 $PROVER_URL/v1/health \
  | jq -c '{zisk, workers, gpus: [.gpus[].model], guestElfSha256, keys}'
jq -c '{programVK, rootC, recurserVK, guestElfSha256}' $RUNDIR/keys.json
```

`keys` and `guestElfSha256` must equal the local file; the client refuses to start otherwise.

## 10. A range job proves ten blocks through the API

Warm the residents first: the first block proof starts them and they close after `--zisk-resident-idle-s` (30 s in step 8) without work. Run two single-block `--stop-after block` runs right before this step, or accept a cold first range.

The local machine needs the built driver, a local `ziskemu` and the guest program ELF (the client replays each block locally for the expected publics), and `z6m_prover_zisk` for the local inspect. `--witness-dir $DUMP` is the node's witness dump (a directory holding `index.jsonl`), only read. `--node` is its fallback for blocks the dump no longer holds. Use recent blocks: the dump keeps a bounded window.

```
A=<first block>; B=$((A + 9))
export Z6M_ZISK_ELF=<guest program ELF> Z6M_ZISK_ELF_SHA256=<its sha256> ZISKEMU=<ziskemu>
$T/build_rollup/rollup/driver/z6m_rollup --chain gnosis --backend zisk --store $RUNDIR/run/store \
  --witness-dir $DUMP --node http://127.0.0.1:28572 \
  --guest-cmd $T/rollup/guest/z6m_zisk_guest.sh --keys-json $RUNDIR/keys.json --guest-elf $Z6M_ZISK_ELF \
  --zisk-host <local z6m_prover_zisk> --prover-url $PROVER_URL --prover zisk --range-job \
  --from $A --to $B > $RUNDIR/run/driver.log 2>&1
$T/build_rollup/rollup/driver/z6m_rollup stage-report $RUNDIR/run/store > $RUNDIR/run/stage_report.md
```

Exit 0 and `calldata: .../calldata.json` in the log mean a verified range proof. The driver refuses a range proof whose publics, keys or `isAggregate` differ from its own fold, before writing calldata. In the range `done` event the `wrap` duration is the client side only; the server's wrap time is in `stage-report`.

## 11. The live loop settles on a local anvil with the real verifier

```
export ANVIL_PORT=<a free local port>
anvil --host 127.0.0.1 --port $ANVIL_PORT > $RUNDIR/run/anvil.log 2>&1 &
echo $! > $RUNDIR/run/anvil.pid
until cast chain-id --rpc-url http://127.0.0.1:$ANVIL_PORT >/dev/null 2>&1; do sleep 1; done
python3 $T/rollup/live/z6m_live.py --run-dir $RUNDIR/run/live --chain gnosis --chain-id 100 \
  --witness-source dump --dump-dir $DUMP \
  --driver $T/build_rollup/rollup/driver/z6m_rollup --guest-cmd $T/rollup/guest/z6m_zisk_guest.sh \
  --elf $Z6M_ZISK_ELF --elf-sha256 $Z6M_ZISK_ELF_SHA256 --ziskemu $ZISKEMU \
  --backend zisk --keys-json $RUNDIR/keys.json --guest-elf $Z6M_ZISK_ELF --zisk-host <local z6m_prover_zisk> \
  --prover-url $PROVER_URL --prover zisk --range-job \
  --anvil-rpc http://127.0.0.1:$ANVIL_PORT --deploy-verifier zisk --range-size 10 \
  > $RUNDIR/run/live.log 2>&1 &
echo $! > $RUNDIR/run/live.pid
```

`--deploy-verifier zisk` deploys `ZiskVerifier`, `ZiskVerifierAdapter` and `GnosisRangeVerifier` on the anvil with the keys of `keys.json`; the mock verifier is refused with `--backend zisk`. A fake or mismatched proof reverts `InvalidProof`. Add `--beacon-api <loopback beacon URL>` to confirm canonical hashes against the beacon chain.

Watch `$RUNDIR/run/live/events.jsonl` for `block` (block proof) events and, per range, `fold`, `wrap`, `settle done` with `gasUsed` and the contract terminal. The live loop starts a range job once the range's block proofs exist and feeds the next range while the current one wraps (`--range-job` with the dump source), so settlement keeps pace as long as block proving does. Settling on Sepolia instead is `settlement_deployments.md`.

| Stop the run | Command |
|---|---|
| Loop | `kill $(cat $RUNDIR/run/live.pid)` |
| Anvil | `kill $(cat $RUNDIR/run/anvil.pid)` |

## 11a. Two legs settle each range 2 of 2

The same loop proves every range with Airbender as well and settles it through `GnosisRangeVerifierMulti` (threshold 2). The server holds one card per prover.

```
# on the GPU machine: the step 8 server plus the Airbender range prover on its own card
  --prover zisk:0 --prover airbender:1 --gpus 0,1 \
  --airbender-bin <z6m_prover_airbender> --airbender-range-guest <rollup guest prefix> \
  --airbender-calldata <airbender_l1_calldata> --airbender-range-max-blocks 20 --airbender-idle-s 86400 \
  --airbender-env FSV_DIR=<full_statement_verifiers> --airbender-env RISCV_MERGE_WINDOW=0 \
  --airbender-env RUST_MIN_STACK=1073741824
# on the local side: the step 11 loop plus
  --legs zisk,airbender --airbender-program-vk <auxInput> --airbender-elf-sha256 <sha256 of the guest .bin> \
  --contracts-dir $T/contracts
```

| Item | Behaviour |
|---|---|
| Deploy | `deploy_zisk_verifier.sh` for the ZisK leg, then the Airbender verifier stack (setup data, null registry, wrap verifier, adapter; reused across test-mode jumps) and the Multi contract, by JSON-RPC from the loop |
| Airbender leg | Once every block of a range is in the dump, the loop frames them into one MFBD envelope and posts it as an Airbender range job; the next range is posted ahead |
| Settle | Waits for both proofs, refuses when their 256-byte public values differ, then sends `submitRange(publicValues, [zisk, airbender], mask)` by `eth_sendTransaction` (the calldata is over the 128 KiB argument limit of `cast`) |
| Failure | An Airbender failure, or no proof `--airbender-timeout-s` (600) after the last witness, fails the range: test mode jumps, strict mode retries both legs |
| Events | `settle done` adds `legs`, `threshold`, `verifiedLegs`, `airbenderJob`, `airbenderProveMs`, `airbenderWaitMs`; `live/airbender_events.jsonl` holds the Airbender leg's block, wrap, settle and range events for the tracker |
| Status | `legs`, `threshold`, `airbenderProgramVk` and the last Airbender ranges |
| Single leg | `--legs zisk` (the default) is the ZisK-only loop of step 11 |

`--range-size` may be up to `--airbender-max-blocks` (20). Sepolia stays a manual step: `submit_range_multi.sh` posts one chosen range to a deployed Multi contract (`two_of_two.md`).

### Airbender block proofs share the range card

Adding `--airbender-guest <block guest prefix> --airbender-vk <block vk> --airbender-shared --airbender-block-newest-first --airbender-block-max-lag 8 --airbender-block-max-age-s 60 --airbender-block-retain 200 --program-retain 32 --range-retain-gb 12` to the server runs one resident on card 1 for both kinds (`proving_api.md`). Range jobs keep priority; block proofs fill the gaps.

```
python3 -I rollup/live/airbender_block_feed.py --prover-url http://127.0.0.1:$PORT \
  --dump <witness dump> --out <run>/airbender_block --status <run>/live/status.json
```

| Item | Behaviour |
|---|---|
| Input | New lines of `<dump>/index.jsonl` from the head on; feeds only while `status.json` is under 60 s old |
| Job | `POST /v1/block?prover=airbender` with the block's MFBD; at most `--max-outstanding` (16) open jobs, the rest are skipped |
| Events | `<out>/airbender_events.jsonl`: `proof` (the prover's event plus `jobId`), `skipped` (`reason`), `failed` (`error`) |
| State | `<out>/feed_state.json`: open jobs and the index position, so a restart resumes |
| Tracker | A source with its own prover id (for example `zilkworm-airbender-block`), so block rows do not overwrite range rows; the dashboard shows it in its range prover's colour |

## 12. Stop everything and confirm the cards are free

```
pkill -f "prover_tunnel.sh.*--local-port $PORT"; sleep 1; pgrep -af prover_tunnel.sh || echo tunnel-stopped
$SSHB "kill -TERM \$(cat $DATA/prove_server.pid); sleep 5; \
  pgrep -af 'z6m_prove_server|z6m_prover_zisk' || echo none; nvidia-smi --query-compute-apps=pid,name,used_memory --format=csv"
```

The server exits within a few seconds of SIGTERM (a running job becomes `failed` with `server stopped` and is re-queued on resubmission), and its resident provers close with it. `pgrep` prints `none` and `nvidia-smi` lists no process of ours; processes of other users on the cards are not ours to stop.

| If it fails | Do |
|---|---|
| Server exits 2 at start | Read the first stderr line: usage, a different ELF at the allow-list path, a ZisK version that differs from `--zisk-version` |
| Health `warning` | The installed ZisK differs from the expected version: redo the install check (step 5) |
| Resident never ready | Health `provers[].residentStartError`; jobs run one-shot meanwhile. A missing proving key or allow-list ELF are the usual causes |
| Every fold fails with `Failed to read ELF` | The allow-list ELF is not staged (step 7) |
| Tunnel log repeats `ssh exited 255` | Wrong key, port or host key; it retries with backoff up to 60 s |
| Range `failed` with `verify of ... failed` | A block proof or fold failed the server's CPU check; read `error` and `logTail` in the range status |
| Locked card, no free card | Another job holds the pool; the worker waits (`gpuLock` in `stageMs`) |
