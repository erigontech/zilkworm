# Runbook: prove Gnosis blocks on the LAN GPU box

This runbook takes a tree snapshot to real range proofs on the LAN GPU box (two NVIDIA cards, SSH on `$BOX` port `$BOX_PORT`), through the proving API and a local SSH tunnel, then settles them on a local anvil with the real verifier. The long checklist that follows it (fresh-box install, ZisK build, measurements, estimates) is the reference for each step.

| Fact | Value |
|---|---|
| Box | LAN GPU box, SSH `$BOX:$BOX_PORT` (see Variables), user `root`, key-only |
| Cards | Two, shared as a pool through `/root/locks/gpu<N>.lock`; other agents use them too. Every GPU process takes a free card; none is pinned. One ZisK process holds about 41.6 GB of a 48 GB card, so two never share one |
| Server on the box | `z6m_prove_server` on `127.0.0.1:18931` (a free loopback port; any port works if the tunnel uses it) |
| Local side | Tunnel to that port, then `z6m_rollup --range-job` or the live loop |
| Spend rule | GPU runs are bounded; stop the server when the run ends (step 12) |
| Reference | `proving_api.md` (every endpoint and flag), `driver.md`, `live_loop.md` |

## Variables

Set these in each shell. Values in angle brackets are yours; nothing here names a key or home directory.

```
export T=<repo root of the snapshot's source tree>
export BOX_KEY=<private key file for root@$BOX>
export BOX_KNOWN=<known_hosts file holding the box host key>
export BOX=<box host or IP> BOX_PORT=<box SSH port>
export SSHB="ssh -F /dev/null -p $BOX_PORT -i $BOX_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=$BOX_KNOWN -o BatchMode=yes root@$BOX"
export SCPB="scp -F /dev/null -P $BOX_PORT -i $BOX_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=$BOX_KNOWN -o BatchMode=yes"
export PORT=18931                      # server port on the box and the tunnel's local port
export RUNDIR=<local directory for logs, stores and anvil state>
export DUMP=<node witness dump directory: index.jsonl plus <n>.mfbd, read only>
```

The ssh options keep ssh away from `~/.ssh`: `-F /dev/null`, one explicit key with `IdentitiesOnly=yes`, one explicit known-hosts file.

## 1. The box is reachable and its pool is idle

```
$SSHB 'nvidia-smi --query-gpu=index,name,memory.used --format=csv,noheader; ls /root/locks'
```

Expect two cards and `gpu0.lock`, `gpu1.lock`. A card with several GB in use belongs to another job: the server waits for a free card (health `gpuPool.cards[].lastRefusal`) instead of taking it.

## 2. The snapshot is a `git archive`, not a clone

The box gets the tree without `.git`. The evmone submodule is archived apart because `git archive` stops at a submodule boundary.

```
cd $T
S=$(git rev-parse --short=9 HEAD)
git archive --format=tar.gz -o $RUNDIR/tree-$S.tar.gz HEAD
git -C third_party/evmone archive --format=tar.gz --prefix=third_party/evmone/ -o $RUNDIR/evmone-$S.tar.gz HEAD
$SSHB 'mkdir -p /root/z6m/xfer/lan'
$SCPB $RUNDIR/tree-$S.tar.gz $RUNDIR/evmone-$S.tar.gz root@$BOX:/root/z6m/xfer/lan/
$SSHB "rm -rf /root/z6m/src_lan && mkdir -p /root/z6m/src_lan && cd /root/z6m/src_lan \
  && tar xzf /root/z6m/xfer/lan/tree-$S.tar.gz && tar xzf /root/z6m/xfer/lan/evmone-$S.tar.gz"
```

Commit or stash first: `git archive HEAD` carries only committed files. Also copy the gated block guest ELF the same way (its sha256 is the one in `keys.json` `leafElfSha256`; the Z14 release holds it) to `/root/z6m/data/lan/block_guest.elf`.

## 3. The build runs on the box

`z6m_prover_zisk` embeds the guest ELF at build time, so the ELF goes to `prover/guest_zisk/build/z6m_guest.elf` first. `source` the box's ZisK environment (it puts `cargo-zisk`, `cargo-zisk-dev`, `ziskemu` and the CUDA toolchain on `PATH`; `/root/z6m/scripts/env14.sh`).

```
$SSHB 'bash -s' <<'BOX'
set -e
source /root/z6m/scripts/env14.sh
cd /root/z6m/src_lan
mkdir -p prover/guest_zisk/build && cp /root/z6m/data/lan/block_guest.elf prover/guest_zisk/build/z6m_guest.elf
cmake -S . -B build_rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON
cmake --build build_rollup -j12 --target z6m_prove_server z6m_rollup_backend z6m_fake_zisk z6m_rollup z6m_fake_leaf
export CUDA_ARCHS=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -1 | tr -d .)
(cd prover/prover_zisk && cargo build --release --no-default-features --features gpu,resident -j12)
BOX
```

`ZILK_ROLLUP_ZSTD` defaults to `AUTO`: the server and the client use zstd when `zstd.h` and libzstd are installed. Health `encodings` must then list `zstd` (step 7). Do not edit `src_lan` while this runs.

## 4. The install check passes

`gpu_preflight.sh` reads only; it installs nothing.

```
$SSHB 'source /root/z6m/scripts/env14.sh; cd /root/z6m/src_lan \
  && rollup/scripts/gpu_preflight.sh --zisk-home "$ZISK_HOME" --elf /root/z6m/data/lan/block_guest.elf \
       --build build_rollup --zisk-host prover/prover_zisk/target/release/z6m_prover_zisk'
```

Every check must be OK or WARN with a reason you accept. A FAIL (version line, proving key, pilfflonk key, disk) is fixed with the matching step of the reference checklist below (steps 2 to 4 there).

## 5. `keys.json` exists and matches the ELF

`keys.json` holds `leafProgramVK`, `leafRootC`, `recurserVK`, `leafElfSha256`, `zisk`, `hash`, `snark` and `pilfflonkVk`. The server and every client refuse to start on a mismatch. Reuse the file kept with the ELF, or cut it with `rollup/scripts/zisk_keys.sh` (reference step 9: one block proof, then `--leaf-proof` and `--aggregation-toml`).

```
$SSHB 'jq -c "{zisk, hash, snark, leafElfSha256, leafProgramVK, recurserVK}" /root/z6m/data/lan/keys.json'
$SCPB root@$BOX:/root/z6m/data/lan/keys.json $RUNDIR/keys.json
```

## 6. The allow-list ELF is staged by the server

Folds and the resident prover read the program named in `rollup/circuits/aggregations/gnosis.toml` (`z6m_gnosis_leaf`) from the cargo target dir of `rollup/circuits`, not from `--leaf-elf`. With a real ZisK tool, `--stage-leaf-elf auto` (the default) copies `--leaf-elf` there at start, keeps an equal file, and refuses to start (exit 2) when a different file sits there. Nothing to do by hand; health `allowListElf.staged` and `.sha256` confirm it in step 7.

## 7. The server starts on the pool and answers health

```
$SSHB 'bash -s' <<BOX
source /root/z6m/scripts/env14.sh
unset CUDA_VISIBLE_DEVICES GPU_ID
export CUDA_DEVICE_ORDER=PCI_BUS_ID ZISK_VERSION=1.4.0-alpha
R=/root/z6m/src_lan; D=/root/z6m/data/lan; ELF=\$D/block_guest.elf
P=\$R/prover/prover_zisk/target/release/z6m_prover_zisk
export Z6M_ZISK_ELF=\$ELF Z6M_ZISK_ELF_SHA256=\$(sha256sum \$ELF | cut -d' ' -f1) ZISKEMU=\$(command -v ziskemu)
mkdir -p \$D/jobs /root/z6m/logs/lan
cd \$R/rollup/circuits
setsid nohup \$R/build_rollup/rollup/prover_service/z6m_prove_server --jobs-dir \$D/jobs --listen 127.0.0.1:$PORT \\
  --prover zisk --gpu-pool /root/locks --gpus 0,1 --zisk-version \$ZISK_VERSION \\
  --leaf-cmd \$R/rollup/leaf/z6m_zisk_leaf.sh --keys-json \$D/keys.json \\
  --zisk-cli \$(command -v cargo-zisk) --zisk-dev-cli \$(command -v cargo-zisk-dev) --zisk-host \$P \\
  --leaf-elf \$ELF --aggregation-toml \$R/rollup/circuits/aggregations/gnosis.toml \\
  --zisk-resident \$P --zisk-resident-idle-s 30 \\
  >> /root/z6m/logs/lan/prove_server.log 2>&1 < /dev/null &
echo \$! > \$D/prove_server.pid
BOX
$SSHB "curl -s --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:$PORT/v1/health \
  | jq -c '{zisk, workers, gpuPool: .gpuPool.cards, encodings, allowListElf, leafElfSha256, warning}'"
```

| Expect | Value |
|---|---|
| `workers` | 2, one per pool card |
| `allowListElf` | `staged` true or equal file, `sha256` equal to `leafElfSha256` |
| `encodings` | contains `zstd` |
| `warning` | absent |

The server holds a card only while it has a ready job (one-shot) or while a resident prover is alive; the resident closes after 30 idle seconds and the lock goes with it.

## 8. The tunnel forwards the server port

```
mkdir -p $RUNDIR/run
setsid nohup $T/rollup/scripts/prover_tunnel.sh --host $BOX --port $BOX_PORT --identity $BOX_KEY \
  --known-hosts $BOX_KNOWN --local-port $PORT --remote-port $PORT --log $RUNDIR/run/tunnel.log \
  > $RUNDIR/run/tunnel.out 2>&1 < /dev/null &
export PROVER_URL=http://127.0.0.1:$PORT
```

The `$!` of `setsid nohup ... &` is the wrapper, not the tunnel, so no pid file is kept; step 12 stops the `prover_tunnel.sh` processes by name.

## 9. Health through the tunnel equals the local keys

```
curl -s --retry 10 --retry-connrefused --retry-delay 2 $PROVER_URL/v1/health \
  | jq -c '{zisk, workers, gpus: [.gpus[].model], leafElfSha256, keys}'
jq -c '{leafProgramVK, leafRootC, recurserVK, leafElfSha256}' $RUNDIR/keys.json
```

`keys` and `leafElfSha256` must equal the local file; the client refuses to start otherwise.

## 10. A range job proves ten blocks through the API

Warm the residents first: the first block proof starts them (8 to 9 s each) and they close after `--zisk-resident-idle-s` (30 s in step 7) without work. Run two single-block `--stop-after leaf` runs right before step 10 or step 11, or accept a cold first range.

The local machine needs the built driver, a local `ziskemu` and the guest ELF (the client replays each block locally for the expected publics) and `z6m_prover_zisk` for the local inspect. `--witness-dir $DUMP` is the node's witness dump (the `dump` source: a directory holding `index.jsonl`); it is only read. `--node` is its fallback for blocks the dump no longer holds. Use recent blocks: the dump keeps about 1024.

```
A=<first block>; B=$((A + 9))
export Z6M_ZISK_ELF=<guest ELF> Z6M_ZISK_ELF_SHA256=<its sha256> ZISKEMU=<ziskemu>
$T/build-rollup/rollup/driver/z6m_rollup --chain gnosis --backend zisk --store $RUNDIR/run/store \
  --witness-dir $DUMP --node http://127.0.0.1:28572 \
  --leaf-cmd $T/rollup/leaf/z6m_zisk_leaf.sh --keys-json $RUNDIR/keys.json --leaf-elf $Z6M_ZISK_ELF \
  --zisk-host <local z6m_prover_zisk> --prover-url $PROVER_URL --prover zisk --range-job \
  --from $A --to $B > $RUNDIR/run/driver.log 2>&1
$T/build-rollup/rollup/driver/z6m_rollup stage-report $RUNDIR/run/store > $RUNDIR/run/stage_report.md
```

Exit 0 and `calldata: .../calldata.json` in the log mean a verified range proof. The driver refuses a range proof whose publics, keys or `isAggregate` differ from its own fold, before writing calldata. In the range `done` event the `wrap` duration is the client side only (about 0.1 s); the real wrap time is in `stage-report`. Measured in this setup (two cards, residents, cold start included): a 10-block range in 75.2 s; one-shot proving on one card takes about 310 to 345 s per 10 blocks.

## 10a. A range job proves its pending blocks together on one card

The server batches (`proving_api.md`, "Several pending blocks of a range prove as one block proof"); the driver and the live loop send one block per PUT as before and need no flag. Start the step 7 server with one card and the batching flags, then run step 10 or 11 unchanged.

| Flag (server) | Value for the one-card batched run | Meaning |
|---|---|---|
| `--gpu-pool /root/locks --gpus 0` | one card | One worker, so blocks that arrive while it proves are batched |
| `--max-blocks-per-proof` | 10 (default) | Most blocks in one block proof; at most 64 |
| `--range-batching` | `adaptive` (default) or `fixed` | `fixed` waits for the whole range and proves it as one block proof |
| `--range-batch-steps` | 0 (default) | Optional step budget per block proof |
| `--range-batch-min` | 1 (default) | Adaptive: queued consecutive blocks needed before a batch starts, or the range's whole remaining tail. 5 gives about two proofs per 10-block range, latency near adaptive, GPU time near fixed |

```
# step 7 command with these flags in place of --gpus 0,1
  --prover zisk --gpu-pool /root/locks --gpus 0 --zisk-version $ZISK_VERSION \
  --max-blocks-per-proof 10 --range-batching adaptive \
```

Read the result with `stage-report` (block proofs, blocks covered, GPU seconds per proof and per block) and the `leaf` events (`firstBlock`, `lastBlock`, `blocks`). Measured on one card (MB S2): a block proof is 6.1 s plus 0.123 s per million steps, so one block proof of 10 live blocks takes about 20 s against 8 s for one.

## 11. The live loop settles on a local anvil with the real verifier

```
export ANVIL_PORT=<a free local port>
anvil --host 127.0.0.1 --port $ANVIL_PORT > $RUNDIR/run/anvil.log 2>&1 &
echo $! > $RUNDIR/run/anvil.pid
until cast chain-id --rpc-url http://127.0.0.1:$ANVIL_PORT >/dev/null 2>&1; do sleep 1; done
python3 $T/rollup/live/z6m_live.py --run-dir $RUNDIR/run/live --chain gnosis --chain-id 100 \
  --witness-source dump --dump-dir $DUMP \
  --driver $T/build-rollup/rollup/driver/z6m_rollup --leaf-cmd $T/rollup/leaf/z6m_zisk_leaf.sh \
  --elf $Z6M_ZISK_ELF --elf-sha256 $Z6M_ZISK_ELF_SHA256 --ziskemu $ZISKEMU \
  --backend zisk --keys-json $RUNDIR/keys.json --leaf-elf $Z6M_ZISK_ELF --zisk-host <local z6m_prover_zisk> \
  --prover-url $PROVER_URL --prover zisk --range-job \
  --anvil-rpc http://127.0.0.1:$ANVIL_PORT --deploy-verifier zisk --range-size 10 \
  > $RUNDIR/run/live.log 2>&1 &
echo $! > $RUNDIR/run/live.pid
```

`--deploy-verifier zisk` deploys `ZiskVerifier`, `ZiskVerifierAdapter` and `GnosisRangeVerifier` on the anvil with the keys of `keys.json`; the mock verifier is refused with `--backend zisk`. A fake or mismatched proof reverts `InvalidProof`. Watch `$RUNDIR/run/live/events.jsonl` for `leaf` (block proof) events and, per range, `fold`, `wrap`, `settle done` with `gasUsed` (about 473,500) and the contract terminal. The live loop starts a range job once the range's block proofs exist and feeds the next range while the current one wraps (`--range-job` with the dump source), so settlement keeps pace as long as block proving does. Settling on Sepolia instead is `settlement_deployments.md`.

| Stop the run | Command |
|---|---|
| Loop | `kill $(cat $RUNDIR/run/live.pid)` |
| Anvil | `kill $(cat $RUNDIR/run/anvil.pid)` |

## 12. Stop everything and confirm the cards are free

```
pkill -f "prover_tunnel.sh.*--local-port $PORT"; sleep 1; pgrep -af prover_tunnel.sh || echo tunnel-stopped
$SSHB 'kill -TERM $(cat /root/z6m/data/lan/prove_server.pid); sleep 5; \
  pgrep -af "z6m_prove_server|z6m_prover_zisk" || echo none; nvidia-smi --query-compute-apps=pid,name,used_memory --format=csv'
```

The server exits within a few seconds of SIGTERM (a running job becomes `failed` with `server stopped` and is re-queued on resubmission), and its resident provers close with it. `pgrep` prints `none` and `nvidia-smi` lists no process of ours; processes of other users on the cards are not ours to stop.

| If it fails | Do |
|---|---|
| Server exits 2 at start | Read the first stderr line: usage, a different ELF at the allow-list path, a ZisK version that differs from `--zisk-version` |
| Health `warning` | The installed ZisK differs from the expected version: redo the install check (step 4) |
| Resident never ready | Health `provers[].residentStartError`; jobs run one-shot meanwhile. Missing `--proving-key` default or allow-list ELF are the usual causes |
| Every fold fails with `Failed to read ELF` | The allow-list ELF is not staged (step 6) |
| Tunnel log repeats `ssh exited 255` | Wrong key, port or host key; it retries with backoff up to 60 s |
| Range `failed` with `verify of ... failed` | A block proof or fold failed the server's CPU check; read `error` and `logTail` in the range status |
| Locked card, no free card | Another job holds the pool; the worker waits (`gpuLock` in `stageMs`) |

---

# Reference checklist: a fresh GPU box to real ZisK proofs for Gnosis mainnet

The steps below take a fresh NVIDIA box from nothing to real ZisK proofs (the pinned version, `$ZISK_VERSION`) of Gnosis mainnet (chain 100) blocks, settled on a local anvil and shown as REAL on the proving dashboard. Run them in order. ZisK 1.4.0-alpha (blake3 keys, pilfflonk SNARK) has run on the GPU box: the install, the example guests, and real leaf, fold and wrap proofs of Gnosis blocks with the Z14 gated block-proof ELF (table "Measured on the GPU box"). The driver, the server and the live loop have not yet run there with real proofs. Commands that need no GPU were run on the build machine and their real output is quoted. Numbers carry a tag:

| Tag | Meaning |
|---|---|
| measured (source) | Observed, with the log or document that holds it |
| estimate | Derived or upstream-stated, not observed on this setup. All estimates are listed at the end |
| `logs/...`, `M6P/...` | Build-machine records under `temp/runtime/gnosis/M6P/` (not in git) |

| Fixed input | Value |
|---|---|
| Source chain | Gnosis mainnet, `--chain gnosis`, chain id 100. Chiado (10200) stays only as an offline corpus; nothing here runs against a live Chiado node |
| Leaf ELF | Multi-block rollup guest for ZisK 1.4 (1 to 64 linked blocks per input), sha256 `ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f` (MB S1, branch `som/gnosis-MB-multiblock`, `make z6m_guest_zisk_rollup`). The single-block gated ELF `69bcee2f...` (Z14 069fab081) and the 1.3.2 guest `2f20d4a8...` are older programs with other VKs |
| ZisK | `$ZISK_VERSION` (git tag `$ZISK_TAG`, commit `64a1f16`), blake3 keys, pilfflonk wrap (`--pilfflonk`). 1.4 ships no PLONK key and no PLONK verifier. Version-specific values: table "Version-specific facts" below |
| GPUs | The two cards are a pool (owner decision 2026-12-04): every GPU process takes a free card through `/root/locks/gpu<N>.lock`, either with `/root/locks/gpu_run.sh CMD...` or the server's `--gpu-pool /root/locks --gpus 0,1`. One ZisK process per card, no spanning. Airbender (not built in this tree) takes cards from the same pool |
| Sample blocks | Gnosis mainnet 49612127..49612341 (215 blocks, witnesses synthesized from public RPC; native, rollup and `ziskemu` replay 215/215, G1 gate V) |
| Settlement | Local anvil only (chain 31337). The contract proves execution, not consensus (`settlement.md`) |

Related records: `proving_api.md`, `driver.md`, `aggregator.md`, `wrapper.md`, `settlement.md`, `live_loop.md`, `public_inputs.md`, `docs/zisk-docs.md`, `rollup/backend/README.md`.

| Layout | GPU box runs | Local machine runs | Steps |
|---|---|---|---|
| API mode (default) | `z6m_prove_server` on `127.0.0.1:8080` with `--prover zisk --gpu-pool /root/locks --gpus 0,1`, `keys.json` and the real ZisK tools | `prover_tunnel.sh`, then the driver and the live loop with `--prover-url http://127.0.0.1:8080` | 1 to 12 on the GPU box, then 12a, then 13 to 15 with their API mode variants |
| Local mode (alternative) | Everything: the driver and the live loop call the ZisK tools directly | Nothing | 1 to 16 on the GPU box, commands as written |

The HTTP contract, the tunnel and the client checks are in `proving_api.md`.

## The shell variables are set once per shell

`REPO` is the tree restored in step 1. Every later command uses only these variables. Run the block in every new shell after step 1; before step 1 `$REPO` must not exist yet, because step 1 clones into it.

```
export ZISK_VERSION=1.4.0-alpha
export ZISK_TAG=v$ZISK_VERSION
export REPO=$HOME/zilkworm
export XFER=$HOME/m6-transfer
export BRANCH=som/gnosis-M6P-zisk-backend
export WORK=$HOME/z6m
export ZISK_HOME=$WORK/zisk-$ZISK_VERSION/home-blake3
export PILFFLONK_JS=$ZISK_HOME/zisk/pilfflonk-js
export PKS=$ZISK_HOME/provingKeySnark
export CUDA_DEVICE_ORDER=PCI_BUS_ID  # the card comes from the pool: run GPU steps as /root/locks/gpu_run.sh CMD...
export OUT=$REPO/temp/runtime/m6
export TMPDIR=$OUT/tmp
export ELF=$XFER/leaf-ef8ae343.elf
export ELF_SHA=ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f
export SAMPLES=$XFER/samples
export P=$REPO/prover/prover_zisk/target/release/z6m_prover_zisk
export DRV=$REPO/build_rollup/rollup/driver/z6m_rollup
export LEAF_CMD=$REPO/rollup/leaf/z6m_zisk_leaf.sh
export TOML=$REPO/rollup/circuits/aggregations/gnosis.toml
export ZISKEMU=$ZISK_HOME/bin/ziskemu
export ANVIL_PORT=<a free local port>
export PSRV=$REPO/build_rollup/rollup/prover_service/z6m_prove_server
export PROVER_URL=http://127.0.0.1:8080
export PATH=$WORK/zisk-$ZISK_VERSION/bin:$WORK/zisk-$ZISK_VERSION/cargo/bin:$HOME/.cargo/bin:$HOME/.foundry/bin:$PATH
```

| Variable | Why |
|---|---|
| `ZISK_VERSION`, `ZISK_TAG` | The pinned ZisK release and its git tag; every command below uses them. Another release changes these two lines and the version-facts table |
| `PSRV`, `PROVER_URL` | The proving server binary (step 6) and the client end of the tunnel (step 12a) |
| `TMPDIR` on disk | `/tmp` is often tmpfs; the ZisK tools and the SDK write large temporary files there. `temp/` is git-ignored |
| `WORK`, `ZISK_HOME` | `install_zisk_gpu.sh` builds into `$WORK/zisk-$ZISK_VERSION` and puts the blake3 keys in `home-blake3`; ZisK resolves `provingKey`, `provingKeySnark`, `cache` and `recurser` below `ZISK_HOME` |
| `PILFFLONK_JS`, `PKS` | `cargo-zisk verify` of a pilfflonk proof runs `$PILFFLONK_JS/bin/verify.js` under node 18 or newer; `PKS` is the pilfflonk key dir (`-w` of `wrap`) |
| `CUDA_VISIBLE_DEVICES`, `CUDA_DEVICE_ORDER=PCI_BUS_ID` | Set per step to the card taken from the pool (`gpu_run.sh` or the server's `--gpu-pool`); never pinned by hand |
| `ZISKEMU` | Read by `z6m_zisk_leaf.sh`, the emulator leaf the driver runs before every proof |
| `ANVIL_PORT` | The live loop's and `gpu_preflight.sh`'s default settlement port |
| `PATH` | The installed ZisK binaries; `$HOME/.foundry/bin` is the default `foundryup` location of forge, cast and anvil |

### Version-specific facts (ZisK 1.4.0-alpha)

| Fact | Value for this version |
|---|---|
| Version line | `cargo-zisk 1.4.0-alpha [gpu] (64a1f16 ...)` (measured, box). The backend checks that the first `--version` line of `cargo-zisk` and `cargo-zisk-dev` contains the expected version: `--zisk-version`, else `keys.json` `zisk`, else the compiled default `1.4.0-alpha` |
| Key tarballs and md5 (blake3) | `zisk-provingkey-1.4.0-alpha.tar.gz` 6,539,109,839 B md5 `6b5ab75f09097b697543d4176250181c`; `zisk-provingkey-pilfflonk-1.4.0-alpha.tar.gz` 4,671,900,811 B md5 `814debe1b47629b0172e67cd5c2c5c45`; `zisk-verifykey-1.4.0-alpha.tar.gz` md5 `846634ce08412f69e421433a6014745a` (table in `install_zisk_gpu.sh`) |
| Key layout | `provingKey/zisk/vadcop_final/vadcop_final.verkey.{bin,json}` (rootC; the verify key tarball unpacks here), `provingKeySnark/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` (pilfflonk verify key), leaf VK `cache/<Hash ID>_<keyhash>_4194304_blake3_2_2.verkey.bin`, recurser VK `recurser/provingKey/recurser/<id>/recurser_aggregator.verkey.bin` |
| rootC | blake3 `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, the pinned `getRootCVadcopFinal()`; limbs `[17146226293136250724,16833344589786796689,10321050178608571017,2095991909911874349]` |
| `leafProgramVK` of the multi-block ELF | `0x13a0b9fb8bcda6f00613c67db045ca48994dc0a5e72f9dc4bafd4079c34403e0` (measured, box, MB S2; the single-block ELF had `0x3a2b72d7132979c1911c5e9263599f3a6451cab1f09e11d66fe4964777b33e83`) |
| `recurserVK` (`gnosis.toml`, multi-block ELF) | `0x470d70f3f231ba285f2fa2a0af9551e3db7832c94b1f840dbbeb336897a228b1` (measured, box, MB S2; the single-block ELF had `0x4b33d3a609f831a420c676f9f83890b9b63e632b10aa62e22116494b2f2c5ec8`) |
| STARK proof file | Flat u64 LE words: `[0]` minimal, `[1]` n_publics = 69, `[2]` leaf flag (1 leaf, 0 fold), `[3..6]` programVK (fold: recurser VK), `[7..70]` the 64 user slots, then the proof; a leaf ends with a seed and `ZISKSEED`. Leaf 412,800 B, fold 412,760 B |
| SNARK file | `ZISKPLNK` followed by the bincode `Proof` (pilfflonk), 520,750 to 520,858 B |
| Calldata | `publicValues` 512 B (unchanged); `proofBytes` `abi.encode(bytes32[211])`, 6,752 B. The settlement contract takes `bytes` |
| Verifier kind | `proofSystem()` `zisk-pilfflonk-blake3-v1.4.0`; `ZiskVerifier.VERSION()` `v1.4.0-alpha` |
| CLI quirks | `check-setup -a` means no aggregation; `-s` is `--snark`. `cargo-zisk toolchain install` deletes every `$ZISK_HOME` entry except `bin toolchains provingKey verifyKey cache zisk` (so `provingKeySnark` and `recurser`): install keys after it. `cargo-zisk setup` has no GPU flag and writes 83 GB of CPU `.consttree`: never run it on a GPU box |

### Measured on the GPU box

Box: vast.ai, 2x RTX PRO 5000 Blackwell 48,935 MiB (sm_120), driver 610.57.04, CUDA 13.3, 32 cores, 246 GB RAM, Ubuntu 24.04, ZisK built from the tag with `CUDA_ARCHS=120`. Sources: `M6P/logs/GPU/GPU-B.md`, `M6P/logs/GPU/zisk14_cli.md`, `M6P/logs/GPU/real14/cand69bcee2f/logs/`.

| Item | Value |
|---|---|
| Leaf, Gnosis 49612127 (14.4 M steps), one-shot `cargo-zisk prove -g -y` | 18.6 s wall, 7.43 s prove; 49612128 (16.0 M) 18.0 s; 49612175 (39.3 M) 19.9 s |
| Fold of two leaves, `aggregate -g` | 150 s the first time (recurser auto-setup, no `.consttree`), then 9 to 10 s wall, 0.17 s fold |
| Pilfflonk wrap of a fold | 13.2 to 13.3 s wall (3.2 s prove plus 1.35 s SNARK key load) |
| Verify | leaf and fold under 0.01 s; wrapped 0.4 s (node pilfflonk-js) |
| Export calldata | 0.06 s; `proofBytes` 6,752 B, `publicValues` 512 B |
| On-chain `verifySnarkProof` (anvil, `eth_estimateGas`) | 442,513 gas leaf, 442,705 gas fold; a flipped byte reverts `InvalidProof` |
| Resident prover (`z6m_prover_zisk resident`, SDK client kept alive) | start 8 to 9 s once; leaf 7.5 to 9.4 s; fold 0.17 s; wrap 3.6 s; holds 41.6 GB of the GPU until its stdin closes |
| VRAM per ZisK process | about 41.6 GB of 48.9 GB (peak 42.3 GB at wrap), held for the process life; two processes cannot share one GPU |
| Host RSS per process | 19.5 to 22.8 GB |
| Cold start per one-shot process | about 10 s (proofman init 6.6 to 7.6 s plus about 3 s process start and ROM) |
| GPU memory when idle | released when the process exits (every one of 63 runs); ZisK has no idle-release mode in a resident process |
| One worker per GPU against one process spanning two GPUs | 1.5x throughput for one worker per GPU; spanning only cuts single-proof latency. The owner gives ZisK GPU 0 only |
| Disk | 52.7 GB installed GPU-only; root disk 100 GB for GPU-only, 200 GB if `cargo-zisk setup` runs (83 GB `.consttree`), 300 GB if 1.3.2 stays installed beside it |
| Downloads | 8 to 10 MB/s: proving key 12.5 min, pilfflonk key 7.5 min |
| Install | `install_zisk_gpu.sh`: source build about 2.3 min, a second run 5 s (every step skipped) |

## 1. The tree, the leaf ELF and the inputs travel as files

| Item | Value |
|---|---|
| Purpose | Carry the superproject branch, the local-only evmone commit `80f227e02`, the leaf ELF and mainnet witnesses to the box |
| Time | Bundles: under 1 s each (measured, build machine). Restore: about 1 s plus copy time (measured, `logs/C10/bundle`) |
| Disk | `z6m.bundle` 21.8 MB, `evmone.bundle` 7.4 MB (measured at `3d9d04425`, `logs/F1/bundle.log`); leaf ELF about 3.4 MB; framed input 2.6 MB; 4.1 to 5.8 MB per sample block without its `fetch/` dir (measured); restored tree 50 MB before builds |

On the build machine (`BM` is the checkout that holds `temp/runtime/gnosis`). The M6P commits land on `som/gnosis-M6P-zisk-backend` in the worktree `$BM/temp/runtime/gnosis/M6P/wt`. Cut the bundle only after every M6P change is committed there, including the zisk backend with its driver flags and the driver events: a bundle carries commits only, and without them steps 6, 7, 8, 13 and 15 do not exist in the restored tree. The evmone bundle carries the submodule's checked-out `HEAD` (detached at `80f227e02`, the gitlink), so no branch is needed in the submodule.

```
export BM=/path/to/z6m
export SRC=$BM/temp/runtime/gnosis/M6P/wt
export BRANCH=som/gnosis-M6P-zisk-backend
export PACK=$BM/temp/runtime/m6-transfer
( set -e
mkdir -p $PACK/samples
git -C $SRC status --short
test "$(git -C $SRC branch --show-current)" = "$BRANCH" || { echo "not on $BRANCH"; exit 1; }
echo "on $BRANCH"
test "$(git -C $SRC/third_party/evmone rev-parse HEAD)" = "$(git -C $SRC ls-tree HEAD third_party/evmone | awk '{print $3}')" || { echo "evmone not at gitlink"; exit 1; }
echo "evmone at gitlink"
git -C $SRC bundle create $PACK/z6m.bundle $BRANCH
git -C $SRC/third_party/evmone bundle create $PACK/evmone.bundle HEAD
git -C $SRC bundle verify $PACK/z6m.bundle
git -C $SRC/third_party/evmone bundle verify $PACK/evmone.bundle
cp $BM/temp/runtime/gnosis/MB/elf/z6m_rollup_mb_final.elf $PACK/leaf-ef8ae343.elf
cp $BM/temp/runtime/gnosis/M6P/data/in_49612127.bin $PACK/
for n in $(seq 49612127 49612160); do rsync -a --exclude fetch/ $BM/temp/runtime/gnosis/G1/data/samples/$n $PACK/samples/; done
cp $BM/rollup/scripts/install_zisk_gpu.sh $PACK/
cd $PACK && sha256sum z6m.bundle evmone.bundle leaf-ef8ae343.elf in_49612127.bin install_zisk_gpu.sh > SHA256SUMS
)
```

The block runs in a subshell: a failed check stops it before `git bundle create` and leaves the shell open.

Copy `$PACK/` to `$XFER/` on the GPU box (rsync, scp or a disk). On the GPU box:

```
cd $XFER && sha256sum -c SHA256SUMS
git clone -b $BRANCH $XFER/z6m.bundle $REPO
cd $REPO
git submodule init third_party/evmone
git config submodule.evmone.url $XFER/evmone.bundle
git -c protocol.file.allow=always submodule update third_party/evmone
test "$(git -C third_party/evmone rev-parse HEAD)" = "$(git ls-tree HEAD third_party/evmone | awk '{print $3}')" && echo "evmone at gitlink"
git grep -q -- --zisk-cli rollup/driver/driver.cpp && git grep -q hardwareId rollup/driver/driver.cpp && echo "M6P backend and events present"
sha256sum $ELF
mkdir -p $OUT $TMPDIR
```

| Expected (measured, build machine, `M6P/wt` at `3d9d04425` before the M6P commits, `logs/F1/bundle.log`) | Line |
|---|---|
| `git status --short` | No output |
| Branch and gitlink checks | `on som/gnosis-M6P-zisk-backend`, then `evmone at gitlink` |
| `bundle verify`, superproject | `<sha> refs/heads/som/gnosis-M6P-zisk-backend` and `The bundle records a complete history.` |
| `bundle verify`, evmone | `80f227e02c3577d87ae66aa741c86293155220f3 HEAD` and `The bundle records a complete history.` |
| Submodule update | `Submodule path 'third_party/evmone': checked out '80f227e02c3577d87ae66aa741c86293155220f3'` |
| Gitlink check (GPU box) | `evmone at gitlink` |
| M6P check | `M6P backend and events present` |
| ELF | `ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f  .../leaf-ef8ae343.elf` (the multi-block block-proof ELF; replace both the file and `ELF_SHA` for a new ELF) |

| If it fails | Do |
|---|---|
| `fatal: transport 'file' not allowed` | Keep `-c protocol.file.allow=always` on the `submodule update` line |
| `git status --short` lists files | Commit them on `$BRANCH` (or ship a tarball of the worktree instead); uncommitted work does not travel in a bundle |
| `not on som/gnosis-M6P-zisk-backend` or `evmone not at gitlink` on the build machine | Check out `$BRANCH` in `$SRC`, then `git -C $SRC submodule update third_party/evmone` |
| No `M6P backend and events present` line | The bundle was cut before the zisk backend or the driver events landed: cut it again from the current `$BRANCH` |
| ELF sha256 differs | The file is damaged or another build. Copy it again; never derive keys from another ELF |

`third_party/mdbx-go` stays uninitialized: none of the targets below need it. The ELF is built by line Z14; its build recipe and hash are in Z14's records.

## 2. The image has the NVIDIA driver, CUDA and the system packages

| Item | Value |
|---|---|
| Purpose | Everything that needs root. `install_zisk_gpu.sh` step `apt` installs the packages when run as root; nothing else here is system-wide |
| Time | apt: not measured |
| Disk | Root disk 100 GB for a GPU-only 1.4 box (measured install 52.7 GB plus a 6.5 GB download peak plus proofs and caches) |

| Need | Version | Note |
|---|---|---|
| Image | Ubuntu 24.04 with CUDA 13.3 devel (nvcc), as measured; CUDA 12.9 or newer works | The release `cargo-zisk-gpu` (CUDA 12.9 static) also runs on driver 610.57 (measured) |
| NVIDIA driver | 610.57.04 measured; 525.60.13 or newer per the ZisK book | `nvidia-smi` must list the GPU |
| Distro packages | `install_zisk_gpu.sh` step `apt`: the ZisK book's list plus `libprotobuf-dev nodejs npm cmake ninja-build jq rsync tmux` | `libprotobuf-dev` is needed by the source build (protoc well-known types, measured) |
| node | 18 or newer | `cargo-zisk verify` of a pilfflonk proof runs `pilfflonk-js` under node; `NPM_CONFIG_AUDIT=false` avoids the Ubuntu npm 9.2 audit crash in the recurser setup |
| Locked memory | `ulimit -l` unlimited | Only the `assembly` executor needs it; the GPU prover ran with the default |
| Rust | rustup; `install_zisk_gpu.sh` installs the tag's toolchain under `$WORK` | User install |
| Foundry | forge, cast, anvil 1.10.1 | Optional on the box: settlement can run on the local machine's anvil (the box's foundry install was blocked; GPU-B) |
| RAM | 64 GB minimum, 128 GB preferred | Host RSS 19.5 to 22.8 GB per ZisK process (measured) |
| GPU | 48 GB card measured | About 41.6 GB VRAM per ZisK process (measured); ZisK runs on GPU 0 only |
| Disk | 100 GB GPU-only, 200 GB if `cargo-zisk setup` runs, 300 GB with 1.3.2 beside it | Measured install 52.7 GB; `.consttree` 83 GB |

```
nvidia-smi --query-gpu=name,driver_version,memory.total,compute_cap --format=csv
nvcc --version
node --version
df -h /
```

| Expected | Line |
|---|---|
| `nvidia-smi` | One CSV row per GPU; measured `NVIDIA RTX PRO 5000 Blackwell, 610.57.04, 48935 MiB, 12.0` |
| `nvcc` | `release 13.3` (measured) or 12.9 or higher |
| `node` | `v18` or higher |

| If it fails | Do |
|---|---|
| `nvidia-smi` missing or errors | Driver not installed or not loaded: pick another image or reboot |
| No `nvcc` | Use a CUDA devel image; the driver's runtime alone cannot build GPU ZisK |

## 3. The pinned ZisK version is a GPU build

| Item | Value |
|---|---|
| Purpose | `cargo-zisk`, `cargo-zisk-dev`, `ziskemu` `$ZISK_VERSION` built from the tag with GPU support, the proofman setup files, circom and `pilfflonk-js` |
| Time | About 2.3 min source build on 32 cores (measured, box) |
| Disk | Source and targets 10.3 GB, binaries 0.57 GB, toolchain 1.2 GB (measured, box) |

`rollup/scripts/install_zisk_gpu.sh` is the measured GPU-B install, version-parametrised (`ZISK_VERSION`, tag commit and key md5s in tables keyed by version). It is re-runnable: each step skips when its stamp is present. `DRY_RUN=1` prints the plan and runs nothing. Run it as root on the box (step `apt` needs root); `CUDA_ARCHS` comes from `nvidia-smi`.

```
WORK=$WORK DRY_RUN=1 bash $XFER/install_zisk_gpu.sh
WORK=$WORK bash $XFER/install_zisk_gpu.sh apt fetch rustup build install proofman toolchain 2>&1 | tee $OUT/install-1.log
cargo-zisk --version
cargo-zisk-dev --version
ziskemu --version
```

| Expected | Line |
|---|---|
| Dry run | `zisk 1.4.0-alpha tag v1.4.0-alpha commit 64a1f1664184e76053686745d50c6b9aaa51b034` |
| GPU box (measured) | `cargo-zisk 1.4.0-alpha [gpu] (64a1f16 ...)` |

| If it fails | Do |
|---|---|
| `zisk HEAD ... != 64a1f16...` | The tag moved or the clone is another repo: stop and report |
| `not a 1.4.0-alpha [gpu] build` | `nvcc` was not on `PATH` at build time: fix and rerun step `build` |
| protoc error about well-known types | `libprotobuf-dev` missing: rerun step `apt` |
| npm crash in audit | `NPM_CONFIG_AUDIT=false` (the script sets it) |

## 4. The blake3 proving key and the pilfflonk key are installed and checked

| Item | Value |
|---|---|
| Purpose | `$ZISK_HOME/provingKey` with GPU const files, the verify key, `$ZISK_HOME/provingKeySnark` for `wrap --pilfflonk`; CPU `.consttree` removed |
| Time | Proving key download 12.5 min, pilfflonk key 7.5 min at 8 to 10 MB/s; `check-setup -s -g` 42 s (measured, box) |
| Disk | Proving key 6.54 GB tarball, 20.2 GB unpacked, plus 8.07 GB `.const_gpu`; pilfflonk key 4.67 GB tarball, 6.4 GB unpacked (measured, box) |

```
WORK=$WORK bash $XFER/install_zisk_gpu.sh keys snarkkeys checksetup gpuonly report 2>&1 | tee $OUT/install-2.log
od -An -v -t x8 -N32 --endian=little $ZISK_HOME/provingKey/zisk/vadcop_final/vadcop_final.verkey.bin | tr -d ' \n'; echo
ls $PKS/final/provingKey/final/pilfflonk/
find $ZISK_HOME -name '*.consttree' | wc -l
jq -c '{zisk, cli, constGpuBytes}' $WORK/zisk-$ZISK_VERSION/install.json
```

| Expected | Line |
|---|---|
| md5 | Each tarball checked against the script's table and the bucket's `.md5` file |
| rootC line | `edf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, equal to the pinned blake3 `getRootCVadcopFinal()` |
| pilfflonk dir | `pilfflonk.shift.bin pilfflonk.srs.bin pilfflonk.verifier.sol pilfflonk.vkey.json`. The backend takes the key dir from `--proving-key-snark`, else `$ZISK_HOME/provingKeySnark`, passes it as `-w` to `wrap` and passes `final/provingKey/final/pilfflonk/pilfflonk.vkey.json` as `--pilfflonk-vk` to `verify` of every wrapped proof; `keys.json` `pilfflonkVk` pins the sha256 of that file |
| `.consttree` count | `0` (`GPU_ONLY=1`, the default) |
| `install.json` | `constGpuBytes` about 8,073,009,696 (measured) |

| If it fails | Do |
|---|---|
| `published md5 ... != table` | The bucket changed the tarball: stop and report; never extract a mismatching key |
| rootC differs | Wrong family (poseidon1) or another version: remove `$ZISK_HOME/provingKey` and rerun step `keys` |
| `provingKeySnark` or `recurser` vanished | `cargo-zisk toolchain install` ran after the keys and deleted them: rerun step `snarkkeys` |

`cargo-zisk-dev check-setup -s -g` writes `.const_gpu` files only. Do not pass `-a` to `check-setup`: it means no aggregation. The pilfflonk key is the release bucket's; 1.4 publishes no PLONK key.

## 5. The preflight passes every check

| Item | Value |
|---|---|
| Purpose | One read-only report of GPU (and that GPU 0 is idle for ZisK), CUDA, keys, the pilfflonk key and `pilfflonk-js`, node 18 or newer, disk (100 GB GPU-only, 200 GB with `GPU_ONLY=0`, less once the keys are in), tools, ELF, host binaries and the anvil port (default 18595, the same as `$ANVIL_PORT`) |
| Time | Seconds (measured, build machine) |
| Disk | None |

```
$REPO/rollup/scripts/gpu_preflight.sh --zisk-home $ZISK_HOME --elf $ELF --elf-sha256 $ELF_SHA --zisk-host $P \
  --build $REPO/build_rollup --store $OUT --zisk-gpu 0 --json $OUT/preflight.json
```

Run it now and again after step 6: until the host tools are built, `z6m_prover_zisk`, `Host GPU build` and `z6m_rollup` fail.

| Expected | Line |
|---|---|
| GPU box, after step 6 | `Summary: N PASS, M WARN, 0 FAIL` and exit 0. WARN rows for `ulimit -l`, RAM (below 120 GiB) and forge, anvil, cast (settlement on the local machine) are acceptable |
| Stub run (measured, `rollup/scripts/tests/gpu_preflight_stub_test.sh`, `logs/C12/gpu_preflight_stub_test.log`) | `ZisK GPU ... GPU 0 ..., idle (CUDA_VISIBLE_DEVICES=0)`, `Key rootC ... = 0xedf3a1f8...63cb2d (blake3 1.4.0-alpha)`, `Pilfflonk key`, `Pilfflonk JS`, `node v20...` all PASS |

| If it fails | Do |
|---|---|
| Any FAIL | The report's "What is missing" list names the fix and the step of this checklist |
| `cargo-zisk ... is not a [gpu] build` | Step 3 with `nvcc` on `PATH` |
| `ZisK GPU ... busy` | Another process holds GPU 0 (a ZisK process needs about 41.6 GB): stop it before proving |
| `Const trees ... CPU .consttree files remain` | `install_zisk_gpu.sh gpuonly`; never run `cargo-zisk setup` on a GPU-only box |

## 6. The host tools are built

| Item | Value |
|---|---|
| Purpose | `z6m_rollup` (driver), `z6m_rollup_backend`, `z6m_prove_server` (API mode), the fake tools for step 8, the fold witness generator, `z6m_prover_zisk` with `inspect` and the `gpu` feature, the pinned contract dependencies |
| Time | `build_rollup`: about 1 min (estimate; 39 s measured for a similar target set, `logs/baseline/BASELINE.md`). GPU host: not measured at 1.4 (the resident tool built in 1 min 40 s against the tag's SDK, GPU-B) |
| Disk | Not measured |

`prover/prover_zisk/build.rs` embeds `prover/guest_zisk/build/z6m_guest.elf` and stops the build when it is missing ("ZisK guest ELF not found"). Nothing in this checklist runs the embedded ELF (every host call passes `--elf` or is `inspect`), so copy the leaf ELF there. `make z6m_guest_zisk` (xPack 15.2.0-1.1) builds the real default guest instead.

```
cd $REPO
mkdir -p prover/guest_zisk/build && cp $ELF prover/guest_zisk/build/z6m_guest.elf
export CUDA_ARCHS=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -1 | tr -d .)
(cd prover/prover_zisk && cargo build --release --no-default-features --features gpu,resident)
cat prover/prover_zisk/target/release/build/proofman-starks-lib-c-*/output | grep -i 'compiled with'
$P inspect --help
cmake -S . -B build_rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON
cmake --build build_rollup -j12 --target z6m_rollup z6m_rollup_backend z6m_fake_zisk z6m_fake_leaf z6m_prove_server
rollup/circuits/test/run_vectors.sh
contracts/script/fetch_deps.sh
$DRV 2>&1 | sed -n '1,8p'
```

| Expected | Line |
|---|---|
| GPU host | `STARKS compiled with GPU support` |
| `inspect --help` | Prints the inspect usage; `inspect` reads the 1.4 flat STARK file and the `ZISKPLNK` SNARK file (step 10) |
| Driver usage (measured) | `zisk backend:    --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --leaf-elf PATH --aggregation-toml PATH` |

| If it fails | Do |
|---|---|
| `CPU-only support (CUDA not detected)` | `nvcc` not on `PATH` during `cargo build`; fix and rebuild. Never run `make z6m_prover_zisk` afterwards: it replaces the GPU binary with the CPU one |
| CMake configure fails downloading Catch2 | The first configure needs network access |
| Configure prints `rollup: zstd uploads off` | Install `libzstd-dev` on both ends and reconfigure; uploads then go zstd level 3 (health `encodings`). Uploads still work uncompressed |
| `run_vectors.sh` fails | circom 2.2.3, snarkjs and node must be on `PATH`; it builds `rollup/circuits/build/fold_test_main_cpp/fold_test_main`, which step 8 and the driver's fold cross-check use |

Rust is unavoidable here: the SNARK file's `Proof` is a ZisK SDK bincode type, and the resident prover (`z6m_prover_zisk resident`) keeps the SDK's in-process client alive.

## 7. A CPU reference run gives the inputs and the expected publics

| Item | Value |
|---|---|
| Purpose | `block.mfbd`, the native-checked `leaf.stream` and the C++ fold publics for blocks 49612127..49612129, plus framed inputs for `cargo-zisk prove`. No GPU, no key |
| Time | 2.7 s for 2 blocks with real `ziskemu` leaves (measured, `logs/C10/mockrun/driver.out`) |
| Disk | About 25 MB (measured) |

```
cd $OUT
Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256=$ELF_SHA $DRV --chain gnosis --from 49612127 --to 49612127 --backend mock \
  --store $OUT/ref --witness-dir $SAMPLES --leaf-cmd $LEAF_CMD --test-keys
Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256=$ELF_SHA $DRV --chain gnosis --from 49612128 --to 49612129 --backend mock \
  --store $OUT/ref --witness-dir $SAMPLES --leaf-cmd $LEAF_CMD --test-keys
for n in 49612127 49612128 49612129; do
  python3 -I -c 'import sys,struct; r=open(sys.argv[1],"rb").read(); open(sys.argv[2],"wb").write(struct.pack("<Q",len(r))+r+b"\0"*(-len(r)%8))' \
    $OUT/ref/100/jobs/block/$n/block.mfbd $OUT/in_$n.bin
  echo "$n 0x$(xxd -p -c 256 $OUT/ref/100/jobs/block/$n/leaf.stream)" > $OUT/expect_$n.txt
done
cmp $OUT/in_49612127.bin $XFER/in_49612127.bin && echo "framed input identical"
jq -r .publics $OUT/ref/100/mock/fold/49612127-49612129.json > $OUT/expect_fold_49612128-49612129.txt
```

| Expected (measured, build machine) | Line |
|---|---|
| Driver | `warning: no --witness-generator, circuit cross-check of folds is skipped`, then `range 49612128-49612129 leaf=external backend=mock` |
| Framing | `framed input identical` (the copied `in_49612127.bin` is the framed MFBD `[u64 LE length][MFBD][zero pad to 8]`) |
| Input sizes | `in_49612127.bin` 2,589,984 B, `in_49612128.bin` 2,921,208 B, `in_49612129.bin` 2,473,728 B |
| Stream 49612127 | Starts `31564e47640000000000000` (schema `GNV1`, chain id 100), anchor 49612126, terminal 49612127 with state root `0xf1f20e84...` |

| If it fails | Do |
|---|---|
| `bad_input: no {block,raw_block,witness_raw}.json` | A block dir is missing from `$SAMPLES`: copy it (step 1) |
| Leaf refuses the ELF | `Z6M_ZISK_ELF_SHA256` mismatch or a non-rollup ELF: recheck step 1 |

The mock calldata in `$OUT/ref` is under test keys. Keep it: step 14 uses it as a negative case.

## 8. The fake end to end checks the box's toolchain without a GPU

| Item | Value |
|---|---|
| Purpose | `e2e_anvil.sh` with `BACKEND=zisk`: every ZisK role runs on `z6m_fake_zisk` (proves nothing), the driver, store, `keys.json`, anvil deploy and settlement, and the negative cases run for real on mainnet samples 49612149..49612159 |
| Time | 11 s (measured at 1.3.2, build machine, this exact command, `logs/F1/step8/e2e-fake.log`) |
| Disk | Under 100 MB (estimate) |

`LEAF=fake` is required: with `BACKEND=zisk` the script runs the fake leaf (`z6m_fake_leaf`), and `ROLLUP_ELF` only names the leaf ELF whose sha256 becomes the fake leaf VK. No `ziskemu` runs here. `keys.json` is written by `zisk_keys.sh` through the fake `setup`; the fake mimics the 1.4 argv (`wrap --pilfflonk`, `verify --pilfflonk-vk`) and exports 211 proof words whose first 24 are the mock proof, so the script settles words 0..23 on `MockZiskVerifier`.

```
cd $REPO
LEAF=fake BACKEND=zisk WITNESS_DIR=$SAMPLES FROM=49612150 MID=49612152 TO=49612156 \
  ROLLUP_ELF=$ELF AGGREGATION_TOML=$TOML \
  OUT=$OUT/e2e-fake ANVIL_PORT=18596 rollup/scripts/e2e_anvil.sh --chain gnosis 2>&1 | tee $OUT/e2e-fake.log
```

Prefix `Z6M_PROVE_SERVER=$PSRV` (with another `OUT`) to run the same end to end through a local `z6m_prove_server` on the fake toolchain; the `remote prover (skipped)` row becomes a `remote prover` row naming the server URL, and a row checks `remoteJob` and `localInspect` on the stage events.

| Expected | Line |
|---|---|
| Last line (measured) | `E2E PASS` |
| Rows | Every row PASS or INFO (INFO: leaf, zisk backend, remote prover (skipped), ranges). Rows include `keys.json via zisk_keys.sh (fake setup) PASS zisk 1.4.0-alpha blake3 pilfflonk`, `driver run 1 (49612150..49612152) PASS`, `events: prover, tool, real, proofBytes, proveMs, hardwareId PASS`, `calldata: wrapperId pilfflonk, 211 proof words PASS settles words 0..23 on the mock verifier`, the submits, `replay range 1 -> AnchorMismatch PASS`, `skip block 49612157 -> AnchorMismatch PASS`, `restart: nothing redone, same bytes PASS` |

| If it fails | Do |
|---|---|
| `BACKEND=zisk runs the fake ZisK toolchain and needs LEAF=fake` | Keep `LEAF=fake` at the start of the command |
| `not executable: .../z6m_fake_zisk`, `z6m_fake_leaf` or `fold_test_main` | Step 6 build targets and `run_vectors.sh` |
| `bad_input: no {block,raw_block,witness_raw}.json` | Copy blocks 49612149..49612159 into `$SAMPLES` (step 1 copies 49612127..49612160) |
| `forge`, `cast` or `anvil not in PATH` | Foundry 1.10.1 under `$HOME/.foundry/bin` |

The fake's keys are not real (table "The fake toolchain tests plumbing, not proofs"); nothing from this run goes to step 10 onwards.

## 9. keys.json holds the leaf VK, rootC, the recurser VK and the pilfflonk key hash

| Item | Value |
|---|---|
| Purpose | Prove one leaf (its words 3..6 are the leaf VK, no `cargo-zisk setup -e`), set the recurser up, write `$OUT/keys.json` |
| Time | Leaf 18.6 s (measured, box); `setup --aggregation` 157.7 s (measured, box, example TOML) |
| Disk | Leaf proof 412,800 B; program cache 0.27 to 0.54 GB per ELF; recurser dir 2.0 GB via `setup --aggregation` (1.7 GB of it `.consttree`, removed by `gpuonly`) |

`cargo-zisk setup -e` has no GPU flag and writes 83 GB of CPU `.consttree`: on a GPU box the leaf VK comes from a proof instead (`zisk_keys.sh --leaf-proof`). `stage_leaf_elf.sh` copies the ELF to the cargo target path that the allow-list name `z6m_gnosis_leaf` resolves to. Stage again after any `cargo build` in `rollup/circuits/`.

```
$REPO/rollup/circuits/stage_leaf_elf.sh $ELF
cargo-zisk prove -e $ELF -i $OUT/in_49612127.bin -o $OUT/leaf-49612127.proof.bin -g -y 2>&1 | tee $OUT/prove-49612127.log
cd $(dirname $TOML)/.. && $REPO/rollup/scripts/zisk_keys.sh --dry-run --out $OUT/keys.json --elf $ELF \
  --leaf-proof $OUT/leaf-49612127.proof.bin --aggregation-toml $TOML --zisk-cli $(command -v cargo-zisk)
cd $(dirname $TOML)/.. && $REPO/rollup/scripts/zisk_keys.sh --out $OUT/keys.json --elf $ELF \
  --leaf-proof $OUT/leaf-49612127.proof.bin --aggregation-toml $TOML --zisk-cli $(command -v cargo-zisk) | tee $OUT/zisk_keys.out
WORK=$WORK bash $XFER/install_zisk_gpu.sh gpuonly
jq . $OUT/keys.json
```

| Expected | Line |
|---|---|
| Stage | `staged .../elf/riscv64ima-zisk-zkvm-elf/release/z6m_gnosis_leaf`, then the ELF sha256, then `config OK` |
| `leafProgramVK` | `0x13a0b9fb8bcda6f00613c67db045ca48994dc0a5e72f9dc4bafd4079c34403e0` for the multi-block ELF (measured, box) |
| `leafRootC` | `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, no rootC warning |
| `recurserVK` | `0x470d70f3f231ba285f2fa2a0af9551e3db7832c94b1f840dbbeb336897a228b1` for the multi-block ELF and `gnosis.toml` (measured, box) |
| `zisk`, `hash`, `snark` | `"1.4.0-alpha"`, `"blake3"`, `"pilfflonk"` |
| `pilfflonkVk` | sha256 of `$PKS/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` |
| `leafElfSha256` | `0xef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f` |

| If it fails | Do |
|---|---|
| `leaf flag is 0, expected 1` | `--leaf-proof` got a fold proof |
| `n_publics is ..., expected 69` | Not a 1.4 STARK proof file |
| `no pilfflonk vkey` | Step 4 `snarkkeys` |
| Recurser setup fails in `npm install` | `NPM_CONFIG_AUDIT=false`; the setup fetches `pil2-compiler` from git (unpinned upstream) |

Alternatives that skip `setup --aggregation` (no `.consttree` at all): run step 11's `aggregate -g` first (it sets the recurser up on the GPU, 141 to 150 s, same VK), then `zisk_keys.sh --fold-proof <fold proof>` or `--recurser-id <id>` (the id is in the aggregate log, `Recurser ID: <id>`).

Then confirm the allow-list baked into the recurser holds exactly the leaf VK (settlement checks 8 and 9). The manifest's limb format is unconfirmed, so the script accepts decimal or hex:

```
D=$ZISK_HOME/recurser/provingKey/recurser/$(sed -n 's/.*Recurser ID: *\([0-9a-f]*\).*/\1/p' $OUT/keys.setup-recurser.log | tail -1)
python3 -I - $D/recurser.manifest.json $OUT/keys.json <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))["inputs"]; k = json.load(open(sys.argv[2]))
b32 = lambda l: "0x" + "".join("%016x" % (int(x, 0) if isinstance(x, str) else int(x)) for x in l)
vks = [b32(v) for v in m["program_vks"]]
print("program_vks", vks, "leaf ok:", vks == [k["leafProgramVK"]])
print("zisk_vk", b32(m["zisk_vk"]), "rootC ok:", b32(m["zisk_vk"]) == k["leafRootC"])
PY
```

| Expected | Line |
|---|---|
| Manifest check | `leaf ok: True` and `rootC ok: True` (manifest layout not re-checked at 1.4) |

## 10. One leaf proves, inspects and verifies

| Item | Value |
|---|---|
| Purpose | The VadcopFinal proof of block 49612127 from step 9: its publics equal the emulator stream |
| Time | 18.6 s wall, 7.43 s prove, 14,393,273 steps (measured, box, gated ELF) |
| Disk | 412,800 B per block proof (measured) |

```
$P inspect --proof-path $OUT/leaf-49612127.proof.bin | tee $OUT/leaf-49612127.inspect.json
cut -d' ' -f2 $OUT/expect_49612127.txt
jq -c '[.leafRootC[2:] | (.[0:16],.[16:32],.[32:48],.[48:64])] | map("0x"+.) ' $OUT/keys.json
echo '[17146226293136250724,16833344589786796689,10321050178608571017,2095991909911874349]' > $OUT/rootc_leaf.json
cargo-zisk verify -p $OUT/leaf-49612127.proof.bin --setup-vk $OUT/rootc_leaf.json
```

| Expected | Line |
|---|---|
| Inspect | `"kind":"vadcop_final"`, `"programVk"` = `keys.json` `leafProgramVK`, `"rootC":"0xedf3a1f8...63cb2d"`, `"publics"` = the second field of `expect_49612127.txt`, `"proofBytes":412800` |
| Publics (measured, box) | Equal to `ziskemu` 1.4 output and to the 1.3.2 emulator stream for 49612127, 49612128 and 49612175 |
| Verify | Exit 0 (under 0.01 s) |

| If it fails | Do |
|---|---|
| `prove` out of GPU memory | Another process holds GPU 0 (one ZisK process needs about 41.6 GB): check `nvidia-smi --query-compute-apps` |
| `publics` differ from the stream | Stop: the proof is of another program or input. Compare `programVk` with `leafProgramVK` and the input with step 7 |

## 11. Two leaves fold into one recurser proof

| Item | Value |
|---|---|
| Purpose | Leaves of 49612128 and 49612129, one `aggregate`, publics equal to the C++ fold of step 7, allow-list enforced |
| Time | Leaves 18 to 20 s each; `aggregate -g` 150 s the first time without a recurser dir (auto-setup), then 9 to 10 s (measured, box) |
| Disk | Fold proof 412,760 B (measured) |

```
for n in 49612128 49612129; do
  cargo-zisk prove -e $ELF -i $OUT/in_$n.bin -o $OUT/leaf-$n.proof.bin -g -y 2>&1 | tee $OUT/prove-$n.log
  $P inspect --proof-path $OUT/leaf-$n.proof.bin
done
$REPO/rollup/circuits/stage_leaf_elf.sh $ELF
cd $(dirname $TOML)/.. && cargo-zisk aggregate -a $TOML --proof-a $OUT/leaf-49612128.proof.bin --proof-b $OUT/leaf-49612129.proof.bin \
  -o $OUT/fold-49612128-49612129.proof.bin -g 2>&1 | tee $OUT/aggregate.log
$P inspect --proof-path $OUT/fold-49612128-49612129.proof.bin | tee $OUT/fold.inspect.json
cat $OUT/expect_fold_49612128-49612129.txt
python3 -I -c 'import json,sys;h=json.load(open(sys.argv[1]))["recurserVK"][2:];print(json.dumps([int(h[i:i+16],16) for i in range(0,64,16)]))' $OUT/keys.json > $OUT/recurser_vk.json
cargo-zisk verify -p $OUT/fold-49612128-49612129.proof.bin --setup-vk $OUT/recurser_vk.json
cargo-zisk verify -p $OUT/fold-49612128-49612129.proof.bin --setup-vk $OUT/rootc_leaf.json; echo "wrong pin exit $?"
```

| Expected | Line |
|---|---|
| Fold inspect | `"kind":"recurser"`, `"programVk"` = `"rootC"` = `recurserVK`, `"publics"` = `expect_fold_49612128-49612129.txt` (anchor 49612127, terminal 49612129), `"proofBytes":412760` |
| Fold verify | Exit 0 |
| Wrong pin | `wrong pin exit` non-zero; the measured message says the proof "verifies under another key" |
| Limb one-liner | Four decimal u64 limbs of `recurserVK` |

| If it fails | Do |
|---|---|
| `aggregate` rejects a leaf | The staged ELF differs from the proven one: rerun `stage_leaf_elf.sh $ELF` and compare its sha256 with `ELF_SHA` |
| Fold publics differ from the C++ fold | Stop and keep both proofs: the circuit and `zilk::rollup::fold` disagree |

## 12. The pilfflonk wrap exports 211 proof words

| Item | Value |
|---|---|
| Purpose | Pilfflonk SNARK of the fold, export to Solidity form, check keys, publics and the 6,752-byte `proofBytes` |
| Time | Wrap 13.2 s wall; verify 0.4 s; export 0.06 s (measured, box, gated ELF fold) |
| Disk | SNARK file 520,750 to 520,858 B; export JSON about 14.7 KB (measured) |

```
cargo-zisk wrap -p $OUT/fold-49612128-49612129.proof.bin --pilfflonk -w $PKS -o $OUT/fold.snark -g 2>&1 | tee $OUT/wrap.log
$P inspect --proof-path $OUT/fold.snark
cargo-zisk-dev export-solidity-calldata -p $OUT/fold.snark -o $OUT/fold.export.json
jq -r '"programVK \(.programVK)\nrootC \(.rootCVadcopFinal)\npublicValues bytes \((.publicValues|length-2)/2)\nproofBytes bytes \((.proofBytes|length-2)/2)"' $OUT/fold.export.json
cargo-zisk verify -p $OUT/fold.snark --setup-vk $OUT/recurser_vk.json --pilfflonk-vk $PKS/final/provingKey/final/pilfflonk/pilfflonk.vkey.json
```

| Expected | Line |
|---|---|
| Inspect | `"kind":"pilfflonk"`, `"programVk"` = `"rootC"` = `recurserVK`, publics as step 11 |
| Export (measured, box) | `programVK` and `rootC` = `recurserVK`, `publicValues bytes 512`, `proofBytes bytes 6752` |
| Verify (measured, box) | Exit 0. A fold-rooted SNARK needs `--setup-vk` (exit 1 without it); verify needs node 18 or newer and `PILFFLONK_JS` |

| If it fails | Do |
|---|---|
| `wrap` says one of `--plonk`, `--pilfflonk`, `-c` is required | Keep `--pilfflonk`; 1.4 has no default kind |
| verify cannot find `verify.js` | `export PILFFLONK_JS=$ZISK_HOME/zisk/pilfflonk-js` (step 3 step `proofman` installs it) |

## 12a. The GPU box serves the proving API through an SSH tunnel

| Item | Value |
|---|---|
| Purpose | API mode: `z6m_prove_server` on the GPU box (127.0.0.1:8080, ZisK on any free pool card: `--prover zisk --gpu-pool /root/locks --gpus 0,1`), reached from the local machine through `prover_tunnel.sh`. Contract: `proving_api.md` |
| Skip | In local mode: run steps 13 to 15 on the GPU box as written |
| Time | Server start: seconds (reads the leaf ELF, probes the ZisK version and hardware) |
| Disk | `$OUT/jobs`: inputs, proofs and logs per job, about the same as a driver store |

On the GPU box (after steps 1 to 12; `keys.json` from step 9):

```
mkdir -p $OUT/jobs
Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256=$ELF_SHA $PSRV --jobs-dir $OUT/jobs --listen 127.0.0.1:8080 --prover zisk --gpu-pool /root/locks --gpus 0,1 \
  --zisk-version "$ZISK_VERSION" --leaf-cmd $LEAF_CMD --keys-json $OUT/keys.json \
  --zisk-cli $(command -v cargo-zisk) --zisk-dev-cli $(command -v cargo-zisk-dev) --zisk-host $P \
  --leaf-elf $ELF --aggregation-toml $TOML --proving-key-snark $PKS --gpu \
  --zisk-resident $P --zisk-resident-idle-s 30 \
  > $OUT/prove-server.log 2>&1 &
curl -s --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:8080/v1/health \
  | jq -c '{zisk, tool, workers, provers, keys, leafElfSha256, allowListElf, warning}'
```

| Check | Meaning |
|---|---|
| Allow-list ELF | Folds (`cargo-zisk aggregate`) and the resident prover read `$TOML`'s program from `<cargo target dir of rollup/circuits>/elf/riscv64ima-zisk-zkvm-elf/release/z6m_gnosis_leaf`, not from `--leaf-elf`. The server stages `$ELF` there at start when the file is absent (`--stage-leaf-elf auto`, real ZisK) and refuses to start when a different ELF is there: rerun `stage_leaf_elf.sh $ELF` after a new ELF. Health `allowListElf.sha256` must equal `0x$ELF_SHA`. A missing file used to fail every fold at `Failed to read ELF ... (are the guest programs built for this profile?)` |

On the local machine: a checkout of `$BRANCH` with the shell variables set for that machine, `$DRV` built (step 6 without the GPU host), `ziskemu` `$ZISK_VERSION` (CPU) for the local emulator leaves, `$ELF`, `$SAMPLES`, and `$OUT/keys.json` copied from the GPU box. The identity and known-hosts files are explicit; the tunnel never reads `~/.ssh`.

```
export GPU_HOST=<gpu box host>
export GPU_SSH_PORT=<gpu box ssh port>
export TUN_ID=<private key file>
export TUN_KNOWN=<known_hosts file holding the box's host key>
$REPO/rollup/scripts/prover_tunnel.sh --host $GPU_HOST --port $GPU_SSH_PORT --identity $TUN_ID \
  --known-hosts $TUN_KNOWN --local-port 8080 --log $OUT/tunnel.log &
TUNNEL_PID=$!
curl -s --retry 10 --retry-connrefused --retry-delay 2 $PROVER_URL/v1/health \
  | jq -c '{zisk, workers, gpus: [.gpus[].model], keys, leafElfSha256}'
jq -c '{leafProgramVK, leafRootC, recurserVK, leafElfSha256}' $OUT/keys.json
```

| Expected | Line |
|---|---|
| Server log | `z6m_prove_server listening on 127.0.0.1:8080` |
| Health, both ends | `"zisk":"$ZISK_VERSION"` (the value), `"workers":1`, `provers` `[{"name":"zisk","gpus":[0],"tool":"cargo-zisk 1.4.0-alpha",...,"gpuResident":false}]`, no `warning`; `keys` and `leafElfSha256` equal the local `keys.json` |
| Resident prover | `--zisk-resident $P` starts `z6m_prover_zisk resident` on GPU 0 at the first job (8 to 9 s once), keeps it while jobs come, and closes its stdin after `--zisk-resident-idle-s` (30 s) without jobs, which frees the GPU. While it runs, health shows `gpuResident: true` and `residentPid`, and events carry `resident: true`. If it dies it is restarted once, then the job falls back to one-shot `cargo-zisk`; the checks are the same either way |
| Tunnel log | `tunnel 127.0.0.1:8080 -> root@<host>:<port> 127.0.0.1:8080` |

| If it fails | Do |
|---|---|
| `--listen ... is not a loopback address` | Keep `127.0.0.1`; remote access goes through the tunnel only |
| Health has `warning` | The installed ZisK differs from `$ZISK_VERSION`: redo step 3 |
| `local port 127.0.0.1:8080 is already in use` | Stop the other listener or pass `--local-port N` and use `PROVER_URL=http://127.0.0.1:N` |
| Tunnel log repeats `ssh exited 255` | Wrong host key, identity or port; the script keeps retrying with backoff up to 60 s |
| Keys differ | Copy `$OUT/keys.json` from the GPU box again; the driver refuses mismatching keys |

Stop the tunnel with `kill $TUNNEL_PID` (exit 0) and the server with `kill` (exit 0; jobs then running become `failed`, `server stopped`, and are re-queued on resubmission).

| Trust in API mode | Detail |
|---|---|
| The server proves | The client cannot run the STARK verifier itself; verify runs as a job on the server |
| The client checks | Keys and ELF hash at start; kind, keys and publics of every result against the local emulator stream and the C++ fold rule; proof bytes against `proofSha256` |
| Local inspect | With `--zisk-host $P` (or `z6m_prover_zisk` on `PATH`) the client also reads kind, keys and publics from each downloaded leaf and fold proof; events and manifests carry `localInspect: true`. `--remote-no-local-inspect` turns it off |
| Without local inspect | A server that lies about a leaf or fold is caught only by the on-chain pilfflonk check of the final wrap |
| Final check | The on-chain verifier (`ZiskVerifier` blake3 through the adapter) is the only cryptographic check the local machine relies on |

Full table: `proving_api.md`, "The client trusts the server for proving, and checks what it can".

## 13. The driver proves a mainnet range with the zisk backend

| Item | Value |
|---|---|
| Purpose | `z6m_rollup --backend zisk` over 49612130..49612133: 4 emulator leaves, 4 proofs, 3 folds, 1 wrap, `calldata.json` |
| Time | Estimate 3 to 5 min one-shot: 4 leaves at 18 to 20 s, 3 folds at 10 s plus their verifies, 1 wrap at 13 s plus its verify and export (measured per command, box); under 1 min with the resident prover |
| Disk | 4 x 412,800 B leaves, 3 x 412,760 B folds, one 520 KB SNARK, plus about 25 MB of job files |

```
Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256=$ELF_SHA $DRV --chain gnosis --from 49612130 --to 49612133 --backend zisk \
  --store $OUT/store-zisk --witness-dir $SAMPLES --leaf-cmd $LEAF_CMD --keys-json $OUT/keys.json \
  --zisk-cli $(command -v cargo-zisk) --zisk-dev-cli $(command -v cargo-zisk-dev) --zisk-host $P \
  --leaf-elf $ELF --aggregation-toml $TOML --proving-key-snark $PKS --gpu 2>&1 | tee $OUT/driver-zisk.log
R=$OUT/store-zisk/100/ranges/49612130-49612133
jq -c '{isAggregate, words: (.proof|length)}' $R/calldata.json
jq -c 'select(.kind) | {kind, prover, tool, real, proofBytes, proveMs}' $OUT/store-zisk/100/zisk/leaf/*.json $OUT/store-zisk/100/zisk/fold/*.json $OUT/store-zisk/100/zisk/wrap/*.json
ls $OUT/store-zisk/100/zisk/wrap/
```

| Expected | Line |
|---|---|
| Driver | `range 49612130-49612133 leaf=external backend=zisk`, exit 0 |
| Calldata | `{"isAggregate":true,"words":211}`; `calldata.json` also carries `proofBytes` (the same 6,752 bytes as one hex string) and `wrapperId` `pilfflonk` |
| Manifests | `"prover":"zisk"`, `"tool":"cargo-zisk $ZISK_VERSION"`, `"real":true`, leaf `proofBytes` 412800, wrap `proofBytes` the SNARK file size |
| Events | `jq -c 'select(.event=="job") \| {kind, prover, tool, real, proofBytes, proveMs, gpu, hardwareId}' $OUT/store-zisk/events.jsonl` shows the same `tool`, `real` true and a `hardwareId`; `$OUT/store-zisk/hardware.json` names the GPU |
| Wrap dir | `49612129-49612133.bin` (6,752 bytes), `.snark`, `.export.json`, `.json` (store names are `<anchor>-<terminal>`) |
| Command logs | `$OUT/store-zisk/100/work/zisk/<op>-<range>.log` per command |

| If it fails | Do |
|---|---|
| `backend returned publics that differ from the leaf stream` | The proof's publics are not the emulator's: inspect the leaf proof named in the log and compare with step 10 |
| A command times out | Raise `--zisk-timeout-s` (default 3600 per command) and record the time |

The driver reruns are cheap: finished jobs are skipped and re-verified.

API mode, on the local machine with the tunnel of step 12a up. No `--zisk-*`, `--aggregation-toml`, `--proving-key-snark` or `--gpu`: the server holds them. The store is separate; step 14 then uses `R=$OUT/store-remote/100/ranges/49612130-49612133`.

```
Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256=$ELF_SHA $DRV --chain gnosis --from 49612130 --to 49612133 --backend zisk \
  --store $OUT/store-remote --witness-dir $SAMPLES --leaf-cmd $LEAF_CMD --keys-json $OUT/keys.json \
  --leaf-elf $ELF --zisk-host $P --prover-url $PROVER_URL --prover zisk 2>&1 | tee $OUT/driver-remote.log
jq -c 'select(.event=="job") | {kind, prover, remoteJob, gpu, remoteStageMs, localInspect, hardwareId, tool, real}' $OUT/store-remote/events.jsonl
jq -c '{proverUrl, local: (.local != null)}' $OUT/store-remote/hardware.json
```

| Expected (API mode) | Line |
|---|---|
| Driver | `range 49612130-49612133 leaf=external backend=zisk`, exit 0 |
| Events | Every job has `"prover":"zisk"`, a 64-character `remoteJob`, `gpu` 0, `remoteStageMs`, the server's `hardwareId`, `"tool":"cargo-zisk $ZISK_VERSION"` and `"real":true`; leaf and fold have `"localInspect":true` |
| `hardware.json` | The server's GPUs, `"proverUrl":"http://127.0.0.1:8080"`, the local probe under `local` |
| Rerun | Nothing proved again: the same content gives the same job ids |

| If it fails (API mode) | Do |
|---|---|
| `prover leafProgramVK differs from the local keys` (or `leafRootC`, `recurserVK`, leaf ELF sha256) | The local `keys.json` or ELF is not the server's: copy `$OUT/keys.json` from the GPU box again |
| `prover URL host ... is not loopback` | Use the tunnel end `$PROVER_URL` |
| `job ... timed out` | Queue time counts: raise `--zisk-timeout-s` |
| `does not match its proofSha256` or `local inspect: ...` | The downloaded proof is not the one the server describes: keep both logs and the job directory on the GPU box, rerun once |
| `prover health has no tool` (or `hardwareId`, `leafElfSha256`) | The server is not a `z6m_prove_server` of this branch: rebuild it (step 6) |
| `cannot connect to 127.0.0.1:8080` | The tunnel is down: read `$OUT/tunnel.log` |

## 14. The real verifier on anvil accepts the driver's calldata

| Item | Value |
|---|---|
| Purpose | Deploy `ZiskVerifier`, the adapter and `GnosisRangeVerifier` (chain id 100, anchor 49612129) on a fresh anvil; submit `calldata.json`; check the negatives |
| Time | Deploy 7.6 s (measured, `logs/C10/deploy.out`). Submit under 1 s (estimate) |
| Disk | Negligible |
| Gas | `verifySnarkProof` 442,705 for a fold (measured, `eth_estimateGas` on anvil, box calldata, includes the 21,000 base and about 7.3 kB calldata); `submitRange` 493,376 execution gas for the real fold (measured, forge `RealZisk14Calldata.t.sol`; the receipt adds the 21,000 base and the calldata) |

In API mode run this step on the local machine with `R=$OUT/store-remote/100/ranges/49612130-49612133` on both `R=` lines.

```
anvil --port $ANVIL_PORT > $OUT/anvil-14.log 2>&1 &
ANVIL_PID=$!
RPC=http://127.0.0.1:$ANVIL_PORT
until cast chain-id --rpc-url $RPC >/dev/null 2>&1; do sleep 1; done
R=$OUT/store-zisk/100/ranges/49612130-49612133
$REPO/rollup/scripts/deploy_zisk_verifier.sh --rpc-url $RPC --keys-json $OUT/keys.json --anchor-json $R/anchor.json \
  --chain-id 100 --out $OUT/deploy-14/deployment.json
RV=$(jq -r .rangeVerifier $OUT/deploy-14/deployment.json)
POSTER=$(cast rpc --rpc-url $RPC eth_accounts | jq -r '.[0]')
submit() { { read -r pv; read -r pr; read -r ag; } < <(jq -r '.publicValues, ("0x" + (.proof | map(ltrimstr("0x")) | join(""))), (.isAggregate | tostring)' "$1")
  cast send $RV 'submitRange(bytes,bytes,bool)' "$pv" "$pr" "$ag" --from $POSTER --unlocked --rpc-url $RPC --json; }
submit $R/calldata.json | jq -r '"status \(.status) gas \(.gasUsed)"'
cast call --rpc-url $RPC $RV 'terminalNumber()(uint64)'
submit $R/calldata.json 2>&1 | grep -o 'AnchorMismatch\|0x53be431d' | head -1
$REPO/rollup/scripts/deploy_zisk_verifier.sh --rpc-url $RPC --keys-json $OUT/keys.json \
  --anchor-json $OUT/ref/100/ranges/49612128-49612129/anchor.json --chain-id 100 --out $OUT/deploy-neg/deployment.json
RV=$(jq -r .rangeVerifier $OUT/deploy-neg/deployment.json)
submit $OUT/ref/100/ranges/49612128-49612129/calldata.json 2>&1 | grep -o "BadProofLength\|$(cast sig 'BadProofLength()')" | head -1
cast call --rpc-url $RPC $RV 'terminalNumber()(uint64)'
kill $ANVIL_PID
```

| Expected | Line |
|---|---|
| Deploy | `VERSION()` `v1.4.0-alpha` and `getRootCVadcopFinal()` equal to `leafRootC` checked by the wrapper; `proofSystem` `zisk-pilfflonk-blake3-v1.4.0`; `terminalNumber=49612129` |
| Submit | `status 0x1` and a gas value above 493,376 (execution gas measured in forge, plus base and calldata) |
| Terminal | `49612133` |
| Replay | `AnchorMismatch` or its selector `0x53be431d` |
| Mock calldata of step 7 on a second real deployment anchored at 49612127 | `BadProofLength` from the adapter (24 words, not 211), then terminal `49612127` |

| If it fails | Do |
|---|---|
| `refusing chain id` or `refusing non-local RPC` | The wrapper deploys only to a loopback anvil with chain id 31337; start a plain `anvil` |
| `on-chain rootC ... != keys.json leafRootC` | Wrong key or wrong pinned verifier: recheck steps 4 and 9 |
| Submit reverts `InvalidProof` | Compare `programVK`/`rootCVadcopFinal` of the wrap's `.export.json` with `recurserVK` in `keys.json` |

## 15. The live loop proves and settles, and the dashboard shows REAL

| Item | Value |
|---|---|
| Purpose | `z6m_live.py --backend zisk --deploy-verifier zisk` replaying mainnet samples 49612128..49612147 from the `dir` source, settling ranges of 10 on anvil, watched by the proving dashboard |
| First run | This is the first full zisk live loop run anywhere: on the fake toolchain the loop cannot settle (the real verifier rejects fake proofs and the loop refuses the mock verifier), so no earlier step covers it |
| Time | Estimate 15 to 25 min for 20 blocks one-shot (E10). Block jobs pass `--stop-after leaf`: one block proof each (18 to 20 s measured), no wrap. Each range job of 10 reuses the leaves, then runs 9 folds and 1 wrap (one-shot about 3 min with verifies; resident about 0.17 s per fold plus 3.6 s for the wrap). A full proven range settles before the next block job starts, so settlement keeps going while tip proving lags the chain |
| Disk | Estimate 100 MB per 20 blocks; the loop prunes old jobs |

```
RUN=$OUT/live-run
mkdir -p $RUN/anvil
anvil --port $ANVIL_PORT --state $RUN/anvil/state.json > $RUN/anvil/anvil.log 2>&1 &
ANVIL_PID=$!
until cast chain-id --rpc-url http://127.0.0.1:$ANVIL_PORT >/dev/null 2>&1; do sleep 1; done
python3 $REPO/rollup/live/z6m_live.py --run-dir $RUN --chain gnosis --chain-id 100 \
  --witness-source dir --witness-dir $SAMPLES --dir-from 49612127 --dir-to 49612147 --chain-block-time-s 60 \
  --driver $DRV --leaf-cmd $LEAF_CMD --elf $ELF --elf-sha256 $ELF_SHA --ziskemu $ZISKEMU \
  --anvil-rpc http://127.0.0.1:$ANVIL_PORT --backend zisk --keys-json $OUT/keys.json --deploy-verifier zisk \
  --zisk-cli $(command -v cargo-zisk) --zisk-dev-cli $(command -v cargo-zisk-dev) --zisk-host $P \
  --leaf-elf $ELF --aggregation-toml $TOML --proving-key-snark $PKS --gpu \
  > $RUN/live.log 2>&1 &
LIVE_PID=$!
python3 $REPO/tools/dashboard/proving_dashboard.py --live-dir $RUN/live --bind 127.0.0.1 --port 8591 > $RUN/dashboard.log 2>&1 &
DASH_PID=$!
until [ -f $RUN/live/deployment.json ]; do sleep 2; done
jq -c '{verifierKind, sourceChainId, anchor: .anchor.number}' $RUN/live/deployment.json
curl -s --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:8591/api | jq -c '{backendKind, hardware: .hardware.line}'
```

API mode, on the local machine with the tunnel up: the same loop command with the ZisK tool flags replaced by `--prover-url` (anvil and the dashboard as above):

```
python3 $REPO/rollup/live/z6m_live.py --run-dir $RUN --chain gnosis --chain-id 100 \
  --witness-source dir --witness-dir $SAMPLES --dir-from 49612127 --dir-to 49612147 --chain-block-time-s 60 \
  --driver $DRV --leaf-cmd $LEAF_CMD --elf $ELF --elf-sha256 $ELF_SHA --ziskemu $ZISKEMU \
  --anvil-rpc http://127.0.0.1:$ANVIL_PORT --backend zisk --keys-json $OUT/keys.json --deploy-verifier zisk \
  --leaf-elf $ELF --prover-url $PROVER_URL --prover zisk --prover-poll-ms 2000 \
  > $RUN/live.log 2>&1 &
LIVE_PID=$!
```

| Expected (API mode) | Line |
|---|---|
| `status.json` | `"proverUrl":"http://127.0.0.1:8080"` |
| Watchdog | Adds 300 s (`REMOTE_MARGIN_S`) per remote job; fold and wrap count two jobs each (the job and its verify) |
| Dashboard | Hardware line ends with "remote prover via http://127.0.0.1:8080"; each range row shows the remote job id, GPU index and remote stage times |

Stop with `kill $LIVE_PID $DASH_PID $ANVIL_PID`. The dashboard's node card shows "unavailable" (and the build-error banner names the node) because the `dir` source has no `z6m_node`; that is expected here.

| Expected | Line |
|---|---|
| Deployment | `{"verifierKind":"zisk-pilfflonk-blake3-v1.4.0","sourceChainId":100,"anchor":49612127}` |
| Dashboard | `"backendKind":"REAL"` (MIXED if the run dir saw other backends in its last 50 ranges); each stage row tagged by its event's `real` field, with prover, leaf, fold and wrap sizes and times; the hardware line names the GPU from `hardware.json` (`tools/dashboard/README.md`). Open `http://127.0.0.1:8591/` |
| Settlement | `settle done` events in `$RUN/live/events.jsonl`; the dashboard terminal advances by up to 10 blocks per range |

| If it fails | Do |
|---|---|
| Stages show FAKE or MOCK | `--zisk-cli` points at `z6m_fake_zisk` or `--backend` is `mock`; the tag comes from the `tool` field of the driver events |
| Stages show "n/a" | The driver events carry no `tool`: the tree predates the driver events, cut the bundle again (step 1) |
| Hardware shows "unknown" | No `nvidia-smi` on `PATH` when the driver started, so `hardware.json` has no GPU |
| Loop state `error` on an old `deployment.json` | Stop the loop and anvil, `mv $RUN/live/deployment.json $RUN/live/deployment.json.old`, `rm -f $RUN/anvil/state.json`, then run the block above again (fresh anvil, new deployment) |
| Watchdog kills a job | Timeouts default to 1800, 1800 and 3600 s per stage for `zisk`; pass larger `--leaf-timeout-s`, `--fold-timeout-s`, `--wrap-timeout-s` |
| Settle reverts `BadProofLength` | The calldata has 24 words: the range was wrapped by the mock or fake backend, not ZisK |

## 16. The GPU-only checks confirm what the fake cannot

The fake toolchain (`z6m_fake_zisk`) mirrors the pinned version's command lines. These items differ from the real tools or are unconfirmed (`M6P/logs/C3/GPU_CHECKS.md`). Record each result in the run log.

| # | Check | Where | Expected | If it differs |
|---|---|---|---|---|
| 1 | `wrap --pilfflonk` accepts a recurser proof | Step 12 | Exit 0, export written (measured, box, gated ELF fold) | Report |
| 2 | `verify --setup-vk <recurser VK>` passes for a fold; a wrong pin fails | Step 11 | Exit 0, then non-zero (measured, box) | Report the exit codes; the backend's off-chain verify relies on both |
| 3 | `prove -y` exits non-zero when verification fails; `prove` exits non-zero on a guest error | Optional: prove a corrupted copy of `in_49612127.bin` | Non-zero exit. 1.4 `ziskemu` exits non-zero with no output on a failed run | The backend would accept a bad proof file: report before any settlement |
| 4 | The leaf VK of `zisk_keys.sh --leaf-proof` equals the `prove -g` cache file `$ZISK_HOME/cache/<Hash ID>_*_blake3_2_2.verkey.bin` | Step 9 | Equal | Report; pass `--leaf-verkey <cache file>` |
| 5 | Recurser verkey under `$ZISK_HOME/recurser/provingKey/recurser/<id>/` | Step 9 | That path (measured, box) | Pass `--recurser-verkey <file>` to `zisk_keys.sh` and report |
| 6 | Fold export: `programVK` = `rootCVadcopFinal` = recurser VK | Step 12 | Equal (measured, box) | Settlement uses `(recurserVK, recurserVK)`: report, do not deploy |
| 7 | Proof sizes: 412,800 B leaf, 412,760 B fold, about 520.8 KB SNARK, 6,752 B proof words | Steps 10 to 13 | As stated (measured, box) | Record the sizes |
| 8 | Wrapped `verify` needs node 18 or newer and `PILFFLONK_JS` | Step 12 | Exit 0 with both | Record |
| 9 | Default output name `<ts>-proof.bin` may gain a job-id segment | n/a | The backend always passes `-o` | None |
| 10 | `z6m_prover_zisk inspect` prints the CONTRACT JSON for the 1.4 STARK and SNARK files | Steps 10 to 12 | One JSON line (tested on the box's real files, `cargo test` in `prover/prover_zisk`) | Rebuild the host from this tree |
| 11 | `prove -g` works without a prior `setup -e` | Fresh `ZISK_HOME` | Works, writes no `.consttree` (measured, box) | None |
| 12 | 3600 s per command covers GPU proving with key load | Steps 10 to 13 | Every command under 20 s once the recurser is set up; first `aggregate` 150 s | Raise `--zisk-timeout-s` |
| 13 | `gnosis.toml` `programs` allow-list makes the recurser refuse a leaf of another program VK | Optional: prove a block with any other ZisK ELF, then `aggregate` it with `leaf-49612128.proof.bin` | `aggregate` fails | The allow-list is not enforced: report, do not deploy |
| 14 | The backend passes `--pilfflonk-vk <PKS>/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` (and `--setup-vk <recurser VK>` for an aggregate) to `verify` of every wrapped proof, and refuses to start when the file is missing or its sha256 differs from `keys.json` `pilfflonkVk` | Steps 4 and 12 | File present, exit 0 | Record the real path and report |
| 15 | `cargo-zisk --version` and `cargo-zisk-dev --version` print the version line of the version-facts table; the backend refuses to start otherwise | Step 3 | `cargo-zisk $ZISK_VERSION [gpu] ...` | Reinstall `$ZISK_VERSION` |
| 16 | `cargo-zisk verify` after every fold and wrap takes seconds | Step 13 | Under 0.5 s (measured, box) | Record |
| 17 | `inspect` prints only the JSON object on stdout | Steps 10 to 12: `RUST_LOG=info $P inspect --proof-path $OUT/leaf-49612127.proof.bin 2>/dev/null \| jq .` | `jq` parses it | Report: the backend fails every job |
| 18 | The resident prover's proofs are byte-equal in publics to the one-shot proofs and it frees GPU 0 after its idle window | Step 12a with `--zisk-resident` | Equal publics (measured, box); `nvidia-smi --query-compute-apps` empty about 8 s after the idle window | Run without `--zisk-resident` |

## 17. Settlement on Sepolia posts one submitRange per range of 10

The live loop can settle on Sepolia (chain id 11155111) instead of a local anvil. Hoodi is not used. Proving is unchanged: one block proof per block job (`--stop-after leaf`), then per range of 10 one fold tree (ZisK 1.4 `aggregate` is binary, so 9 folds), one pilfflonk wrap (the range proof) and one `submitRange`.

| Item | Value |
|---|---|
| Chain entry | `rollup/live/settlement_chains.json` `sepolia`: chainId 11155111, RPC `https://ethereum-sepolia-rpc.publicnode.com`, explorer `https://sepolia.etherscan.io/tx/<hash>`. The code accepts only 11155111 and 31337 (local tests) and refuses every other id, 560048 included |
| Leaf ELF | Multi-block block-proof ELF `ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f`. The deployment pins it; a new ELF hash changes `leafProgramVK` and `recurserVK` and needs a one-command redeploy (`deploy_settlement.sh`) |
| Keys of the multi-block ELF | `leafProgramVK` `0x13a0b9fb8bcda6f00613c67db045ca48994dc0a5e72f9dc4bafd4079c34403e0`, `leafRootC` `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, `recurserVK` `0x470d70f3f231ba285f2fa2a0af9551e3db7832c94b1f840dbbeb336897a228b1` |
| Contracts | `ZiskVerifier` (blake3 pilfflonk, `contracts/lib/zisk-contracts/blake3`, pinned by `contracts/deps.lock`), `ZiskVerifierAdapter`, `GnosisRangeVerifier(chainId 100, leafProgramVK, leafRootC, recurserVK, adapter, poster, anchor)` |
| Records | Every deploy appends to `docs/rollup/settlement_deployments.md` and to each `--record FILE`, with explorer links. Source is not submitted for explorer verification |
| Gas (Sepolia `eth_estimateGas`, read only) | Deploy 36,708,543 + 2,119,058 + 4,683,715 |
| Gas (anvil 11155111, Osaka rules) | Deploy 5,116,069 + 322,154 + 707,355; `submitRange` of the real 10-block range proof 473,576 |

### Sepolia runs Amsterdam rules and the verifier deploy fits

Read on 2026-12-04 from `https://ethereum-sepolia-rpc.publicnode.com` with plain JSON-RPC reads (`M6P/logs/H1/sepolia_readonly/`), nothing signed or sent.

| Item | Value | Evidence |
|---|---|---|
| Active fork | Amsterdam (Glamsterdam), active since timestamp 1791294816, fork id `0x6c1d9423` | `eth_config` `current`; the latest header has `blockAccessListHash` and `slotNumber`; builder deposit and exit system contracts listed |
| Block gas limit | 200,000,000 | Latest header `gasLimit` |
| Per-tx gas cap | No 16,777,216 cap is enforced | `eth_simulateV1` with validation: the verifier create succeeds at gas 40,000,000 (36,418,341 used) and fails out of gas at 16,777,216; block 12270400 holds two txs that used 34,383,229 and 53,837,595 gas |
| Fees | Base fee 45 wei, `eth_maxPriorityFeePerGas` 2 wei | Latest header, RPC |
| Poster wallet | 10 ETH, nonce 0 | `eth_getBalance`, `eth_getTransactionCount` |

| Deploy tx | Sepolia estimate (from the poster wallet) | Anvil Amsterdam, 200M block | Anvil Osaka |
|---|---|---|---|
| `ZiskVerifier` (23,446 B initcode, 23,416 B runtime) | 36,708,543 | 36,418,341 | 5,116,069 |
| `ZiskVerifierAdapter` | 2,119,058 (verifier code by state override) | 2,101,418 | 322,154 |
| `GnosisRangeVerifier` | 4,683,715 (adapter and verifier code by state override) | 4,645,893 | 707,355 |

At today's fees the three deploys cost about 2 gwei in total (43.5M gas at 47 wei). The cost cap (0.05 ETH per tx on gas limit x max fee) refuses the verifier deploy once `2 x baseFee + priority` passes about 1.13 gwei, and anvil's default 30M block refuses it at the estimate; both send nothing. Nothing in the contracts changes.

### The key is read only by the signer

| Rule | How |
|---|---|
| One reader | `rollup/live/settle_signer.py` opens the key file by path, after every guard has passed. `deploy_settlement.sh`, `settle_poster.py` and `z6m_live.py` pass the path, never the key |
| Foundry signs | `cast mktx --interactive` with every field given (chain, nonce, gas, fees, target, data) and `cast wallet address --interactive`. The signer starts cast on a pty and types the key only after cast has turned echo off. The tx cast returns is decoded by `cast decode-transaction` and must match signer, chain, nonce, gas, fees, target, value 0 and data before it is journaled. There is no signing or hashing code of our own |
| Never on a command line or in the environment | Foundry 1.10.1 has no environment variable for a raw key (`--private-key` shows no `[env:]`; with `ETH_PRIVATE_KEY` set, `cast send`, `cast mktx` and `cast wallet address` fail with "Error accessing local wallet"). The pty keeps the key off argv and the environment; `ETH_*` variables are dropped from cast's environment. `test_settlement.py` runs the poster with a `cast` shim that records every cast argv and environment, scans `/proc` for every child, and finds no key |
| Key file | One hex line, a regular file owned by this user with mode 600, opened with `O_NOFOLLOW` and checked on the open descriptor |
| Pinned wallet | Each entry of `settlement_chains.json` pins its wallet: `sepolia` is `0xA3Cc6116991F3616008Ad1cCAeC53Ee64691F1C9`. The signer, the poster and `deploy_settlement.sh` refuse a key that derives to another address. `sepolia-rehearsal` (11155111) and `local` (31337) are pinned to anvil dev key 1 and accept only a loopback RPC |
| No dumps | The signer and each cast it starts set `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 (cast regains dumpable at `execve`, the core limit stays 0) |
| Tools | `cast` and `forge` resolve once to an absolute path; the file must be owned by this user or root and not group or world writable. Cast gets only `PATH`, `HOME`, `LANG` |
| What it signs | Creates of `ZiskVerifier`, `ZiskVerifierAdapter`, `GnosisRangeVerifier` whose initcode starts with the `forge inspect` bytecode, and `submitRange(bytes,bytes,bool)` to a contract whose `poster()` is this wallet and whose `proofSystem()` starts with `zisk`. Value is always 0. Nothing else |
| Chain | Every signing call reads `eth_chainId` first and refuses unless it equals the entry's chain id, before it estimates or opens the key. 31337 and the rehearsal entry need a loopback RPC |
| Tests | Anvil dev keys only, on anvil `--chain-id 11155111` |

### Every transaction passes the spend and balance guards

| Guard | Rule | On refusal |
|---|---|---|
| Ceilings | On every chain but 31337 the signer clamps the caps: max fee at most 5 gwei, cost at most 0.05 ETH per tx, balance floor at least 2 ETH (deploys included). Flags can tighten them, never loosen them | As below |
| Fee cap | `baseFee + priority` at most 5 gwei (default); `maxFeePerGas = min(2 x baseFee + priority, cap)` | `fee_cap`, exit 4, nothing sent |
| Cost cap | `gasLimit x maxFeePerGas` at most 0.05 ETH (default; `gasLimit` = estimate x 1.2, at most the block gas limit; an estimate above the block limit is refused) | `cost_cap`, exit 4 |
| Balance | The loop stops below 2 ETH, or below 50 estimated submits if that is more; deploys need one estimated cost | `low_balance`, exit 5; the loop writes `loop low_balance` and exits with code 5 |
| Revert | `eth_estimateGas` reverts: the custom error is named (`InvalidProof`, `AnchorMismatch`, ...) | `revert`, exit 1, nothing sent |
| Stuck tx | No receipt within `--settle-receipt-timeout-s`: same nonce, fee bumped by 25 % (at least 10 %, the replacement rule), up to `--settle-max-bumps` | `stuck`, exit 6 when a bump would pass a cap; the journal keeps the tx |
| RPC errors | Each call retries after 1, 2, 4, 8 s; the loop then retries the range after 10, 30, 60 s | `rpc`, exit 8 |
| Journal resume | A journaled tx is rebroadcast only within today's fee and cost caps and above the balance floor, for the same chain and wallet | `fee_cap`, `cost_cap`, `low_balance` |
| Send errors | Only `already known`, `known transaction`, `already imported`, `already exists` count as sent; `nonce too low` counts only when a journaled tx has a receipt | `rpc`, exit 8 |
| Breaker | The loop halts settlement after 2 consecutive reverts (mined, or named at the estimate; a mined revert can be counted twice when the same calldata is retried) or 3 stuck-tx fee bumps, and when the contract terminal at a range's end has another hash | `loop settle_halted` with the reason |

### Deploy once with deploy_settlement.sh

```
KEYFILE=<path to the poster key file, mode 600>
$REPO/rollup/scripts/deploy_settlement.sh --chain sepolia --poster-key-file $KEYFILE \
  --poster 0xA3Cc6116991F3616008Ad1cCAeC53Ee64691F1C9 \
  --leaf-elf-sha256 ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f \
  --leaf-vk 0x13a0b9fb8bcda6f00613c67db045ca48994dc0a5e72f9dc4bafd4079c34403e0 \
  --leaf-root-c 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d \
  --recurser-vk 0x470d70f3f231ba285f2fa2a0af9551e3db7832c94b1f840dbbeb336897a228b1 \
  --zisk-version 1.4.0-alpha --hash-family blake3 \
  --anchor-block $ANCHOR --gnosis-rpc http://127.0.0.1:28545 \
  --out $OUT/sepolia_deployment.json --state-dir $STATE_DIR \
  --record <coordinator record file>
```

| Step | Check |
|---|---|
| Chain | `eth_chainId` of the RPC equals the `sepolia` entry (11155111), else exit 1 before anything else. The mock verifier is not deployable by this script; `deploy_zisk_verifier.sh` keeps the 31337-only mock path |
| Anchor | `--gnosis-rpc` must be loopback and report chain id 100; block N's hash and state root come from it (read only). `--beacon-api` (loopback, `DEPOSIT_CHAIN_ID` 100) reads them from the canonical execution payload header instead, with no execution client. `--anchor-json` with `number`, `hash`, `stateRoot` is the offline form |
| Gates before the range verifier | Right after the `ZiskVerifier` deploy: `getRootCVadcopFinal()` equals `--leaf-root-c` and `VERSION()` equals `--zisk-version` (default `$ZISK_VERSION` or 1.4.0-alpha, v prefix optional), else exit 1 before the adapter. After the adapter: `FAMILY()` and the `proofSystem()` family equal `--hash-family` (default blake3), `proofWords()` is 211 (69 for poseidon1) and `zisk()` is the verifier, else exit 1 before `GnosisRangeVerifier`. A rerun with the same journal repeats the checks |
| Readback | Range verifier `chainId`, the three keys, `verifier`, `poster`, `terminalNumber`, `terminalHash`, `terminalStateRoot` equal the arguments and `proofSystem()` equals the adapter's |
| Rerun | Journals live in `<state-dir>/journal/<chain>-<wallet>-<contract set>`, the set being a hash of the chain, wallet, keys, anchor, ZisK version, family and the three artifacts. A rerun of the same set, with any `--out`, prints `resumed` per contract, returns the mined receipts and sends nothing; a pending deploy is rebroadcast, never duplicated. Delete that journal directory to force a redeploy of the same set |
| Output | `--out` JSON (addresses, tx hashes, blocks, gas, keys, ELF sha256, anchor) and the markdown record with explorer links |

### The loop settles on Sepolia with three flags

```
python3 $REPO/rollup/live/z6m_live.py <the step 15 flags without --anvil-rpc and --deploy-verifier> \
  --settle-chain sepolia --poster-key-file $KEYFILE \
  --settle-contract $(jq -r .rangeVerifier.address $OUT/sepolia_deployment.json) --range-size 10
```

| Flag | Default | Meaning |
|---|---|---|
| `--settle-chain` | `anvil` | `sepolia` needs `--backend zisk`, `--settle-contract`, `--poster-key-file`; refuses `--deploy-verifier` and `--verifier-address` |
| `--settle-rpc` | the entry's RPC | Override (the rehearsal points it at anvil) |
| `--range-size` | 10 | Blocks per range: one fold tree, one wrap, one submit |
| `--settle-max-fee-gwei` | 5 | Fee cap |
| `--settle-max-cost-eth` | 0.05 | Cost cap per tx |
| `--settle-min-balance-eth` | 2 | Balance floor |
| `--settle-min-balance-submits` | 50 | Balance floor in estimated submits |
| `--settle-priority-gwei` | RPC suggestion | Priority fee |
| `--settle-receipt-timeout-s` | 180 | Wait before a fee bump |
| `--settle-max-bumps` | 3 | Fee bumps before `stuck` |

At start the loop checks the contract: code present, `chainId()` 100, `proofSystem()` zisk, the three keys equal `keys.json`, and `poster()` equal to the key file's address (from `settle_signer.py address`). Any mismatch is a `Fatal` state with the reason.

### Resume reads the contract, never resubmits

| Case | Behaviour |
|---|---|
| Restart | `terminalNumber`, `terminalHash`, `terminalStateRoot` are read from the contract; proving continues at `terminalNumber + 1` |
| Range already settled | `settle done` with `txHash` null, message "already settled"; no transaction |
| Killed with a tx pending | `<run>/live/settle_journal.json` holds the signed tx before it is broadcast. The next attempt finds it: mined, it returns that receipt; pending, it rebroadcasts the same tx and waits (bumping within the caps); replaced or dropped, it signs again at the current nonce (for other calldata the node must know none of the journaled hashes and the latest nonce must equal the journal's; the new tx carries a fee bump) |
| Unknown pending tx | The wallet has pending transactions not in the journal: `pending_other`, nothing sent |

### Settlement events carry the chain, the proof and the timings

| Event | Fields added |
|---|---|
| `settle` done | `chain` (`sepolia`), `chainId` (11155111), `contract`, `txHash`, `explorerUrl`, `gasUsed`, `effectiveGasPrice`, `blockNumber`, `calldataMs` (calldata build), `submitMs` (sign and send to tx hash), `confirmMs` (tx hash to receipt), plus the range proof's `prover`, `tool`, `real`, `proofBytes`, `proveMs`, `gpu`, `hardwareId`; `settleGas` stays |
| `settle` failed | `chain`, `chainId`, `contract`, `error` |
| Every range event | `tipBlock`, `rangeEnd`, `lagBlocks` (tip minus range end), `lagSeconds` (now minus the range end's block timestamp) |
| `loop` `low_balance` | `poster`, `balance`, `minBalance`, `estimatedCost`, `multiple`, `chain`, `chainId`, `contract` |
| `loop` `deployed` | `chain`, `chainId`, `contract`; message names the poster |

`status.json` adds `settleChain`, `settleChainId`, `settleRpcHost` (host name only) and `settledTerminalStateRoot`; `anvilRpc` is null when settling on Sepolia. The proving dashboard reads the settled terminal from `status.json` and shows a Lag column (blocks and time) per range.

### The rehearsal ran on anvil 11155111

`M6P/logs/H1/rehearsal.sh` (log `rehearsal.log`): anvil `--chain-id 11155111 --hardfork osaka`, anvils on 560048 and 1, anvil dev key 1, the real 10-block range proof of GPU-C (Gnosis 49616613..49616622, anchor 49616612); held proofs only, no tunnel or API. 59 checks pass.

| Check | Result |
|---|---|
| `deploy_settlement.sh`, the poster and the signer against chains 560048 and 1 | Refused before signing, no transaction; `--chain-id 560048` and `1` are usage errors |
| Deploy with the anchor from the local Gnosis node (49616612) | 3 transactions, all readbacks equal; a rerun with the same journal sends nothing |
| Deploy under anvil's Amsterdam default (30M block) | Refused at the estimate, no transaction |
| Deploy under Amsterdam with Sepolia's 200M block and 45 wei base fee | 3 transactions: 36,418,341 + 2,101,418 + 4,645,893 gas |
| Wrong `--leaf-root-c`, `--zisk-version 1.3.2`, `--hash-family poseidon1` | Each aborts with the mismatch named, before `GnosisRangeVerifier` (1, 1 and 2 transactions sent, none for the range verifier) |
| Fee cap, cost cap, 20000 ETH balance floor, estimate multiple | `fee_cap`, `cost_cap`, `low_balance`, `low_balance`, no transaction |
| Tampered range proof (proof word 31, terminal state root) | `InvalidProof` both |
| Real 10-block range proof, poster killed with the tx pending, restarted | One transaction, accepted, 473,576 gas, terminal 49616622 |
| Restart after the submit | "already settled", no transaction |
| Replay | `AnchorMismatch` |
| Live loop in Sepolia mode | Attaches, resumes at terminal 49616622, `nextFrom` 49616623, range size 10, no transaction |

## The fake toolchain tests plumbing, not proofs

| The fake proves | The fake does not prove |
|---|---|
| The backend builds the right argv for `prove`, `aggregate`, `wrap`, `verify`, `export-solidity-calldata` and `inspect`, and rejects malformed or tampered proof files | Any cryptographic statement: its proofs are short text files with a sha256 seal |
| The publics the backend checks are the emulator's stream (the fake runs `ziskemu` or `Z6M_FAKE_ZISK_EXEC`) and the C++ fold rule | That ZisK proves this ELF, that the recurser enforces the allow-list, or that the pilfflonk wrap accepts a fold |
| Driver, store, calldata (211 words, `wrapperId` `pilfflonk`) and anvil settlement work end to end (`MockZiskVerifier` accepts the first 24 words, which are the mock proof) | Real keys: fake leaf VK = sha256(ELF), rootC = sha256("z6m-fake-rootc"), recurser VK = sha256("z6m-fake-recurser") |
| `tool` = `fake` reaches the store manifests and the dashboard shows FAKE | Timing, VRAM or proof sizes (fake proofs are hundreds of bytes and instant) |

## Known limits stay open after this checklist

| Item | State |
|---|---|
| `e2e_anvil.sh` | `BACKEND=zisk` runs the fake toolchain only (step 8); steps 13 and 14 are the real zisk end to end |
| Failed runs from the stock CLI | `cargo-zisk prove` proves an all-zero stream of a failed block; the driver catches it (publics must equal the emulator stream), a manual run must compare publics by hand |
| Keyed-hash residual risk | A block producer can grind `extraData` against the seed (`keyed_hash.md`) |
| Licences | `ZiskVerifier.sol`, `IZiskVerifier.sol` AGPL-3.0, `PilfflonkVerifier.sol` MIT. Legal reading before publishing a deployment (`wrapper.md`) |
| Pilfflonk key provenance | Release bucket key, md5 pinned in `install_zisk_gpu.sh`; ceremony not reviewed (`wrapper.md`) |
| Leaf ELF | Multi-block block-proof ELF `ef8ae343`; a later ELF changes `leafProgramVK` and `recurserVK` (rerun step 9) |
| Resident prover | Holds about 41.6 GB of GPU 0 while it runs; ZisK has no idle release, so the server stops it after the idle window. ZisK's own coordinator binds `0.0.0.0` in code and is not used |
| Consensus | The contract proves execution, not consensus (`settlement.md`) |

### A poisoned block needs a new deployment

A poisoned block is one the leaf cannot prove (guest error, OOM, step cap). The contract has no admin, reset or upgrade.

| Step | Action |
|---|---|
| 1 | Stop the poster. Record `terminalNumber`, `terminalHash`, `terminalStateRoot` |
| 2 | Fix the guest, build a new rollup ELF, record its sha256 |
| 3 | `stage_leaf_elf.sh <new ELF>`, prove one leaf, then `zisk_keys.sh --elf <new ELF> --leaf-proof <leaf>` (new leaf VK, new recurser id and VK) and the manifest check of step 9 |
| 4 | `deploy_zisk_verifier.sh` (anvil) or `deploy_settlement.sh` (Sepolia, step 17) with the new keys and the old terminal as the anchor |
| 5 | Resume from the old terminal; old proofs do not verify against the new contract. Publish both deployments, both ELF hashes and the reason |

## Every estimate in this checklist

| # | Estimate | Basis |
|---|---|---|
| E1 | Leaf proving 18 to 20 s wall one-shot, 7.5 to 9.4 s resident, per Gnosis block of 14 to 40 M steps | Measured on the box for 3 blocks; larger blocks not measured |
| E2 | Proof sizes are fixed by the layout (412,800 B leaf, 412,760 B fold) | Measured on the box |
| E3 | `aggregate` 9 to 10 s after the first (150 s with the recurser auto-setup) | Measured on the box for one fold |
| E4 | Pilfflonk wrap about 13 s | Measured on the box, two wraps |
| E5 | `setup --aggregation` about 160 s | Measured on the box with the example TOML |
| E6 | Downloads about 20 min for both keys | 8 to 10 MB/s measured on the box |
| E7 | Disk 100 GB GPU-only, 200 GB with `cargo-zisk setup`, 300 GB with 1.3.2 beside it | 52.7 GB measured install times 1.3 plus downloads and work |
| E8 | RAM 64 GB minimum | 22.8 GB peak host RSS per process measured |
| E9 | `submitRange` 493,376 execution gas, now measured | forge `RealZisk14Calldata.t.sol` on the real fold calldata; replaces the 520k estimate |
| E10 | Driver 4-block range 3 to 5 min; live 20 blocks 15 to 25 min one-shot | E1, E3, E4 plus verifies |
| E11 | GPU `check-setup -s -g` 42 s | Measured on the box |
| E12 | Fake end to end (step 8) under 100 MB; `build_rollup` about 1 min | 39 s for a similar target set (`logs/baseline/BASELINE.md`) |
| E13 | Submit under 1 s | anvil, one transaction |
