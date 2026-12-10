# Adoption: who this is for, what it needs, what stands between it and production

Status date 2026-12-10. Numbers are from the 2026-12-09 measurement run (24 h to 23:13 UTC) unless noted; "derived" marks arithmetic on measured values.

## Who it is for

| Reader | Use today |
|---|---|
| A chain or rollup team weighing a validity-proof record of its execution | Read the Sepolia contract's `RangeVerified` logs; judge the proofs, the keys and the limits |
| A prover team | Compare two zkVMs proving one guest program on one witness |
| Gnosis | A public record of verified execution on a testnet; nothing reads it yet |

## Hardware

| Item | Value | Source |
|---|---|---|
| GPUs | Two 48 GB cards (2 x RTX PRO 5000 Blackwell, 48,935 MiB each): ZisK on card 0, Airbender on card 1 | measurement run |
| CPU | Threadripper 7980X | tracker `/api/provers` |
| Disk | 800 GB (node database 353 GB after restore, state download 125 GB, ZisK keys 34.7 GB) | `z6m-container.md` |
| Container memory | About 80 GB used of a 94 GB limit (Airbender range prover RSS 47.7 GB, ZisK resident 29.7 GB) | measurement run, older single-pass layout |
| Peak VRAM | ZisK 42.5 GB, Airbender 45.5 GB; measured 2026-12-05 on an older layout, not measured for the current one | measurement run |

## How to get the image and the state

| Item | Access today | Since |
|---|---|---|
| Image `ghcr.io/erigontech/zilkworm-gnosis` | Public package: anonymous pull and tag list work | 2026-12-06, first CI push |
| Source, branch `som/gnosis-zkrollup` of `erigontech/zilkworm` and of `erigontech/zvm1` (evmone) | Public repositories | 2026-12-06 |
| Settlement contracts on Sepolia | Public chain | 2026-12-04, first hand deployment (`settlement_deployments.md`) |
| State release `erigontech/z6m-state-gnosis` | Private repository | |
| Runbook | `z6m-container.md` | |

A third party can pull the image and read the source and the contracts; the state release needs access granted by the owner.

## Licences

| Part | Licence | Note |
|---|---|---|
| ZisK verifier contracts `ZiskVerifier.sol`, `IZiskVerifier.sol` | AGPL-3.0 | Fetched at build time, never vendored; deployed on Sepolia since 2026-12-04 |
| ZisK library baked into the default image | AGPL-3.0 (compiled form) | `z6m-container.md`; image public since 2026-12-06 |
| `PilfflonkVerifier.sol`, rest of ZisK | MIT OR Apache-2.0 | |
| Contracts and code of this repository | Apache-2.0 | `src/` does not import the ZisK files |
| Generated Airbender `GkrWhirVerifier.sol` and its generated files | Our copy: UNLICENSED. Upstream: MIT OR Apache-2.0 since zksync-airbender PR #612 (merged 2026-12-09) | Vendored unchanged before #612, published in this repository since 2026-12-08. Re-vendoring changes the wrap verifier bytecode, so its code hash, the Airbender leg's `rootC`, changes and the Multi must be redeployed |

Decision open for the owner: the AGPL verifier, the AGPL library in the image and the UNLICENSED Airbender files are already published (dates above). The open questions are whether to keep them public and whether to re-vendor the Airbender verifier under #612.

## What settled on Sepolia gives Gnosis today

| Gives | Does not give |
|---|---|
| A public record that a chain of Gnosis blocks executes correctly under the guest program, from each contract's anchor, verified by two proof systems | A consumer: nothing reads the contract |
| | Consensus or finality; the anchor is chosen by the operator and is not proved |
| | One continuous chain: test mode replaces the contract 10 to 15 times a day (10 in the 24 h to 2026-12-09 23:13 UTC, 15 to 2026-12-10 10:00 UTC) |

## Cost

| Item | Value | Basis |
|---|---|---|
| Settle gas per range (10 blocks) | 4,625,304 (min 4,625,304, max 4,629,400) | 2,358 Sepolia settles |
| Settle gas per Gnosis block | 462,530 | measured |
| Settle gas per day | 7,516,725,208 observed; 7,992,525,312 at full chain rate (1,728 ranges) | measured; arithmetic |
| Deploy gas | 6,397,968 to 6,397,980 per contract; 63,979,752 per 24 h (10 deploys) | measured |
| Fee at the loop's price, 24 h | 0.0034 testnet ETH (cap 0.05 gwei) | Sepolia only; mainnet cost not measured |
| Why 4.63M | Calldata floor: gas = 15,000 + 64 x 72,036 calldata bytes; Airbender proof is 64,726 of those bytes (`two_of_two.md`) | measured |

Gas per block against range size. The settlement call carries the same calldata at any range size, so the cost per settlement is constant.

| Blocks per range | Gas per block | Gas per day at full chain rate | Status |
|---|---:|---:|---|
| 10 | 462,530 | 7,992,525,312 | measured |
| 100 | 46,253 | 799,252,531 | derived; not reachable today (guest program cap 64 blocks, Airbender range prover default 10, limit about 20) |
| 1,000 | 4,625 | 79,925,253 | derived; not reachable today |

Proving cost per range, p50 card seconds: ZisK 37.5, Airbender 31.0 (about 0.53 and 0.44 s per Mgas). Cost per range in money: not measured.

## Headroom

| Item | ZisK (card 0) | Airbender (card 1) |
|---|---|---|
| GPU work per 10-block range, p50 / p90, s | 37.5 / 48.2 | 31.0 / 37.0 |
| Duty (work / 50 s of chain), p50 / p90 | 75% / 96% | 62% / 74% |
| Fit: work = a + b x Mgas | 25.2 s + 0.172 s per Mgas (R2 0.92) | 23.7 s + 0.102 s per Mgas (R2 0.89) |
| Mgas per 5 s block at 100% duty (pooled / p90 rate / fit) | 10.4 / 7.8 / 14.4 | 12.7 / 9.0 / 25.8 |
| Ranges over 50 s of work (of 383) | 23, all at 139 Mgas or more | none (max 44.2 s) |
| Steps or cycles per 5-block proof, p50 / max | 77.8M / 311.4M steps | 193.2M / 419.9M cycles |

| Gnosis load | Value |
|---|---|
| Gas per block, 24 h | mean 8.45 Mgas, p99 16.99, max 17.04 |
| Largest range proved | 170.0 Mgas (1,344 transactions): ZisK 57.3 s, Airbender 41.4 s of work; RangeVerified 82 s after the last block |
| Lag jump in the window | One, at 19:15 UTC: 21 ranges of 70 to 170 Mgas pushed the proofs-ready delay from 34 s to 124 s |

ZisK runs out first: Gnosis blocks reach 17 Mgas, above its fitted 14.4 Mgas per block. GPU utilisation and VRAM for the current layout: not measured.

## Gaps to production, in order

| # | Gap | Today |
|---|---|---|
| 1 | Strict mode | Not run; the loop refuses two legs on a public chain outside test mode. Test mode allows gaps and jumps (coverage 97.61% in 24 h) |
| 2 | Finality depth | Settle depth 2, no finality wait; decision open (`settlement.md`) |
| 3 | Range size and L1 cost | 462,530 gas per block at 10 blocks; larger ranges need a higher guest cap and cycle limit |
| 4 | One long-lived contract | 10 to 15 deploys a day, each anchored on the operator's word; `--test-resume` and `--test-retry-reorg` (off by default) target the restart and reorg causes |
| 5 | Verified explorer sources | Not submitted |
| 6 | Poster key custody | One permissioned poster key in a file |
| 7 | Audits | None stated in the repo (`security_sheet.md`) |
| 8 | Monitoring | GPU utilisation and VRAM not measured; prove server and signer logs not on the dashboard (`telemetry.md`) |
| 9 | Mode A shelf life | Mode A on mainnet loses its use after the EEZ transition; the EEZ path is not on Sepolia and cannot meet a 12 s slot (`../eez/latency_budget.md`) |
