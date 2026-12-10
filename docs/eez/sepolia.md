# EEZ on Sepolia: timeless blob batches proved 2 of 2 (history)

History: this run (rollup 1, an empty stand-in chain sequenced by the EEZ composer) was retired on 2026-12-10 at 18:01 UTC with `stop.sh`; records kept. Gnosis Chain is now the EEZ rollup on Sepolia (`gnosis.md`).

Timeless blob batches of an EEZ rollup settle on Sepolia (11155111) with a real ZisK proof and a real Airbender proof, threshold 2. Live batches with cross-chain calls stay a devnet feature: both proofs must land inside one 12 s slot (`latency_budget.md`).

## Route

| Part | Choice |
|---|---|
| Batch profile | Timeless blob only (`EEZ_TIMELESS_ONLY=1`); no 0x45 groups, no cross-chain calls |
| Proof window | Several L1 slots (composer patch 0003): the Sync block targets `ceil((proof + slack) / 12 s)` slots ahead |
| L1 | Remote RPC, no embedded node (`EEZ_L1_CHAIN=remote`, patch 0005); retries on HTTP 429 and 5xx, lagging heads skipped (0004, 0007) |
| Posting | Mempool, one type-3 transaction per batch through the poster guard; no bundle relay |
| Blob reads | The guard keeps the sidecars of the blob transactions it relays and serves the beacon calls the composer makes (genesis, spec, blobs by versioned hash). No external beacon endpoint |
| Proof systems | Two `ZilkwormProofSystem` contracts over the Sepolia `ZiskVerifierAdapter` and `AirbenderVerifierAdapter` already used by the range settlement; no ECDSA proof system, no mock |

## Processes

All under `rollup/ops/eez_sepolia/`, started and stopped by PID file. One env file holds paths and settings (`env.example`); key files are paths only.

| Process | Script | Signs | Key input |
|---|---|---|---|
| Poster guard | `poster_guard.py` | nothing | none |
| Deploy | `deploy.sh` through `forge_launch.sh` | registry, proof systems, manager, registration | key file read into forge's env by the launcher |
| Composer | `composer_launch.sh` | each `postAndVerifyBatch` | key file read into the composer's env by the launcher; allowlisted env only |
| Prover server | `eez_prover_server` with `--pause-file`, `--stop-file`, `--cadence-s` | nothing | none |
| Tunnel | `rollup/scripts/prover_tunnel.sh` | nothing | SSH identity file |
| Maintenance | `maint_loop.sh` | nothing | none |

## Limits

| Limit | Value | Enforced by |
|---|---|---|
| Fee cap | 0.05 gwei max fee per gas; a post above it is skipped and recorded | guard, composer `EEZ_L1_MAX_FEE_PER_GAS`, forge launcher |
| Blob fee cap | 10 gwei max fee per blob gas | composer `EEZ_L1_MAX_FEE_PER_BLOB_GAS` |
| Cost per transaction | at most 0.05 ETH (gas limit times max fee plus blob gas times max blob fee) | guard |
| Balance floor | posting stops below 0.005 ETH | guard (stop marker), prover server refuses Finalize |
| Sender, chains | the EEZ key only; Sepolia and local chains (7331, 31337) | guard, forge launcher |
| Cadence | one admitted settlement window per 300 s, never under 120 s; both attesters of that window pass | prover server gate |
| Gnosis loop priority | proving and posting pause when the minimum proven lag over 60 s (the lag a range proof leaves behind) is above 10, and resume at 8 or below; an unknown lag pauses | `maint_loop.sh` samples every 5 s and writes the pause marker; the server checks it before any prove job is posted |
| Batch size | at most 64 L2 blocks of 6 s (the guest cap), 384 s of L2 time per batch, so the backlog does not grow at the 300 s cadence | composer `EEZ_MAX_BLOCKS_PER_BATCH` |
| Funding | one 0.2 ETH transfer, no top-up | `fund.py` marker file |

## Steps

| Step | Command |
|---|---|
| Key | `keygen.py KEY_PATH` (mode 600, prints only the address) |
| Funding | `fund.py --to ADDRESS --key-file POSTING_WALLET_KEY --work-dir DIR` |
| Guard | `start.sh forwarder` |
| Deploy | `deploy.sh` (writes `deploy/deployments.env`, `txs.jsonl`, the L2 genesis and the prover chain config) |
| Run | `start.sh` (tunnel, server, forwarder, composer, maintenance); `status.sh` prints processes, balance, spend and the last guard events; `stop.sh` |
| Pause by hand | create `run/PAUSE`; the maintenance loop never lifts a pause it did not set |

## Rehearsal on a local devnet

Same scripts with `L1_CHAIN_ID=7331`, a devnet key file and `EEZ_L1_CHAIN_PATH` set to the devnet genesis file. Found and fixed there before Sepolia:

| Finding | Fix |
|---|---|
| alloy's retry layer failed a whole JSON-RPC batch when one call reverted, so no batch was ever prepared | patch 0007: retry HTTP 429 and 5xx only, replies returned as received |
| The cadence gate refused the second attester of a window, so 2 of 2 was never met | gate keyed on range and terminal hash |
| The guard refused JSON-RPC batches | each element checked on its own |
| forge 1.7.1 reads no key from the env and ignores `ETH_RPC_URL` | deploy scripts take `PRIVATE_KEY` from the env; the launcher passes `--rpc-url` |
