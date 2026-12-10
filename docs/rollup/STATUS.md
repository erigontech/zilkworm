# Gnosis rollup prover demo: status on 2026-12-10

Demo and test mode, on a testnet. It proves Gnosis execution, not consensus or finality. Nothing here is production.

## What is live

| Item | State |
|---|---|
| Settlement | Gnosis Chain is an EEZ rollup (GIP-153): rollup id 2 in the EEZ registry on Sepolia. A range is settled when the registry accepts it 2 of 2 (ZisK and Airbender proof systems), 10-block ranges, one range per 50 s of chain time (`../eez/gnosis.md`) |
| Fallback contract | The standalone `GnosisRangeVerifierMulti` posting still runs as a fallback. Test mode replaces it on every restart, failed range or gap, often several times a day. The deployment record on the Proofs page and the tracker's `/api/ranges` (fields `contract`, `contracts_24h`) name the contract in use and the earlier ones with the reason for each |
| ZisK leg | One 10-block proof per range since 2026-12-10 15:17 UTC (`--range-batch-min 10`), wrapped once (pilfflonk on BN254), no fold; guest program `e7b2144b` |
| Airbender leg | Two 5-block proofs joined inside one aggregation proof, then one L1 wrap; guest program `ea808cc9` |
| Settled means | The EEZ registry accepted the range 2 of 2 for rollup 2 (`L2ExecutionPerformed`); "confirming" until then. With `settlement_source` set to `multi`, the tracker reads the fallback contract's `RangeVerified` log instead (2 Sepolia blocks below the head; reread until 64 blocks deep; no log after 10 minutes is `settle_dropped` and shows as failed) |
| Dashboards | Node (node and proving band), Logs, Proofs (contract in use, contracts of the last 24 h with reasons, incident classes, Proof systems, Verify it yourself, cost and percentiles), EEZ (status table) |
| EEZ | Gnosis is rollup id 2 in the EEZ registry on Sepolia; every range is forwarded and accepted 2 of 2. The earlier stand-in rollup (rollup 1) and the devnet runs (timeless blob batches, live outbound batches) are history |

## What is not

| Item | State |
|---|---|
| EEZ live inbound and mixed batches | Not reached (0 accepted) |
| EEZ inside a 12 s slot | Not possible with current proofs (`../eez/latency_budget.md`) |
| Strict mode | Not run, and not possible on Sepolia: the loop refuses two legs on a public chain outside test mode. The nearest run is test mode with `--test-resume` and `--test-retry-reorg` (both off today) |
| Consensus and finality | Not proved; the poster picks the chain; settle depth is 2 blocks (`settlement.md`, "Finality and settle depth") |
| Tracker verification | The tracker runs no verifier; the on-chain settlement is the check (`../../gnoproofs/README.md`, "PRD T4 features") |
| Production | See the gap list in `adoption.md` |

## Keys of the running guest program

| Key | Value |
|---|---|
| ZisK guest program sha256 | `0xe7b2144bfbe1a06bdd29a8b101e5132ae0f08ad1739bede9031742c9edc5bb19` |
| ZisK programVK | `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66` |
| ZisK rootC | `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d` |
| ZisK recurserVK | `0xaacb59144d6955799598d59e13063bbcb8810ce7db827a3c5fc71a6cce55b582` |
| Airbender guest program `.bin` sha256 | `ea808cc964e25d65bd8fa76df8068844c953845ea143a862d14032d977e0056d` |
| Airbender joined key (Gnosis leg) | `0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454` |
| Airbender rootC (wrap verifier code hash) | `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb` |

How each key is derived: `security_sheet.md#derive-the-keys`.

## Versions and sources

The live commit is the tracker's `/api/sources` `repo.commit` (the `DEPLOYED` file of the deploy); the Proofs page links every row below from it.

| Item | Source |
|---|---|
| Repository | [erigontech/zilkworm](https://github.com/erigontech/zilkworm) |
| Guest program, ZisK | [prover/guest_zisk](../../prover/guest_zisk), built as an ELF |
| Guest program, Airbender | [prover/guest_airbender](../../prover/guest_airbender), built as a `.bin` |
| Guest program, rollup input | [rollup/guest](../../rollup/guest) |
| ZisK | [1.4.0-alpha](https://github.com/0xPolygonHermez/zisk/releases/tag/v1.4.0-alpha), commit [64a1f166](https://github.com/0xPolygonHermez/zisk/tree/64a1f1664184e76053686745d50c6b9aaa51b034) |
| Airbender | [zksync-airbender 1132405b](https://github.com/matter-labs/zksync-airbender/tree/1132405b5db980a30dca0bbbeb79d3c365b1d835), the squash merge of [PR 609](https://github.com/matter-labs/zksync-airbender/pull/609) |
| Airbender patch | [PR 586](https://github.com/matter-labs/zksync-airbender/pull/586), carried in [prover/prover_airbender/patches](../../prover/prover_airbender/patches) |
| EEZ composer | [eez-rollup0 4c20a5bb](https://github.com/eez-association/eez-rollup0/tree/4c20a5bbdadea172d6a49f2d283b0848c048c140) with the patches in [rollup/eez_prover/devnet](../../rollup/eez_prover/devnet) |

## Measured results

Window: 24 h to 2026-12-09 23:13 UTC unless noted; "gen" is since 2026-12-09 17:45 UTC (current guest program). Source: measurement run of that date, all read-only.

| Measure | Value |
|---|---|
| Blocks covered 2 of 2 (24 h) | 97.61% (16,525 of 16,929); Sepolia only 96.02% |
| Blocks covered 2 of 2 (gen) | 98.08% (3,835 of 3,910) |
| Last block to both proofs ready, s (24 h) | p50 34.5, p90 40.3, p99 75.4, max 124.5 |
| Last block to `RangeVerified` L1 time, s (24 h) | p50 53.0, p90 66.0, p99 93.5, max 150 |
| Settle gas per range | 4,625,304 (min 4,625,304, max 4,629,400; 2,358 settles) |
| Settle gas per Gnosis block | 462,530 |
| Settle gas per day | 7,516,725,208 observed (1,625 settles); 7,992,525,312 at full chain rate |
| Contract deploys per day | 10 on Sepolia in 24 h (6,397,968 to 6,397,980 gas each, 63,979,752 in total) |
| GPU work per range, p50 | ZisK 37.5 s, Airbender 31.0 s (card seconds, not wall time) |
| Gnosis reorgs (24 h) | 3, each one block deep; 6 since 2026-12-07 |
| Dropped settlements | 1 of 2,358 Sepolia settle transactions in 48 h |

Details and the method for every row: `adoption.md` (cost, headroom), `live_loop.md` ("Known failures").

## Known failures

| Date | Range | Cause | State |
|---|---|---|---|
| 2026-12-09 16:04 UTC | 49702191-49702200 | A witness read 3 s before its block was replaced by a one-block reorg; not a guest program bug | The loop now names such a failure `reorg_detected`; it still jumps to the head instead of retrying (`live_loop.md`) |
| 2026-12-09 21:04 UTC | 49705711-49705720 | Settlement transaction sat in a Sepolia block that was replaced | The tracker now shows it failed (`settle_dropped`) |

## Documents

| Document | What it holds |
|---|---|
| `adoption.md` | Who it is for, hardware, access, licences, what Sepolia gives Gnosis, cost, headroom, gap list to production |
| `security_sheet.md` | Per proof system: field, hash, soundness, setup, upstream state, patches, licences; how to derive each key |
| `two_of_two.md` | The 2 of 2 range proof, what it covers and does not, contracts, gas, sizes |
| `settlement.md` | What the settlement contract accepts and does not prove; poster; anchor; attacks; finality and settle depth |
| `settlement_deployments.md` | Sepolia runbook and the hand deployments |
| `live_loop.md` | The live loop, test mode, Sepolia settlement, known failures |
| `aggregator.md` | K-block proofs, folds, wrap, glossary |
| `wrapper.md` | The ZisK wrap, pilfflonk, the pinned verifier, licences |
| `public_inputs.md` | The 64-slot public values |
| `driver.md`, `proving_api.md`, `live_proving.md` | Driver, prove server API, GPU runbook |
| `z6m-container.md` | The container image and its runbook |
| `telemetry.md` | Metrics, alerts, what the dashboards do not cover |
| `eez_guest.md`, `eez_two_of_two.md`, `../eez/README.md`, `../eez/latency_budget.md` | EEZ statement, 2 of 2 batches, status table, latency budget |
| `gnosis_differences.md`, `keyed_hash.md` | Gnosis rule differences; the keyed hash option |

## When the guest program or a prover changes

- [ ] Update the keys table in this file and `security_sheet.md`.
- [ ] Update the deck numbers (flow, keys, latency, contract).
- [ ] Update `z6m-container.md` (guest sha256, `keys.json`, program VK).
- [ ] Add the new hand deployment, if any, to `settlement_deployments.md`.
- [ ] Update the tracker's pinned keys (`settlement_keys` in the tracker config) so the on-chain readback matches.
- [ ] Check CI `guest-repro` reproduces the new ZisK guest program sha256 (it does not cover the Airbender `.bin`).
