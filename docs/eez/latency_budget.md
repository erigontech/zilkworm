# Latency budget: real proofs against a 12 s L1 slot

Source: Phase 3 results on a local devnet (blob profile, Fulu), guest program `e7b2144b`, Airbender `ea808cc9`. A live batch starts all execution at Finalize, so every stage below sits inside the slot. Sepolia runs timeless blob batches only, with a multi-slot proof window (`sepolia.md`).

## Stages today

| Stage | Time | Note |
|---|---|---|
| ZisK leg, no queue | prove 7.5 to 8.0 s + wrap 3.7 s | proof 6,752 B |
| Airbender leg, no queue | about 17 s: base 2.1, recursion 1.1, compression 1.5, L1 wrap 12.2 to 13.0 s | proof 64,726 B |
| Request to both proofs, timeless blob, median / p90 (n=21) | 29.3 s / 37.5 s | 60 s slots, Gnosis loop sharing the cards |
| Request to both proofs, live outbound, median / p90 (n=5) | 35.9 s / 39.9 s | ZisK leg queued 22.7 s median behind the loop |
| Request to both proofs, timeless blob, 120 s slots (n=3) | 19.5 s / 34.6 s | |
| Real proofs overall | 18 to 42 s | composer refuses `proof_time + slack >= slot` |

## What a 12 s slot allows

| Item | Value |
|---|---|
| Slot | 12 s |
| Composer rule | `proof_time + submission_slack` must be under the slot; both proofs must finish inside it |
| Budget from the Sync block for a live batch | Under about 9 s for both proofs (12 s minus about 1 s slack minus about 2 s from head arrival to trigger; `SEPOLIA_PLAN.md`) |
| Gap | The Airbender L1 wrap alone (12.2 to 13.0 s) exceeds the slot; ZisK without a queue is about 11.5 s |
| Largest slot that works with 2 s L2 blocks | 64 s (guest cap of 64 blocks) |
| Effect on the Gnosis loop | One EEZ batch per 60 s slot raised the Gnosis proven lag about 2 blocks per minute; one batch per 120 s slot kept it at 4 to 8 |

## Options

| Option | What changes | Open question |
|---|---|---|
| Prove before Finalize | Move execution and proving ahead of the slot so Finalize only seals | Live batches bind the inclusion block's parent hash, so a proof cannot start before it is known |
| A different final wrap for live batches | Replace the Airbender L1 wrap (12.2 to 13.0 s) with a faster final proof | Calldata and verify gas change; not built |
| More cards | Dedicated cards for EEZ and the Gnosis loop | Cuts queue wait only; fixed cost stays about 11.5 s (ZisK) and 17 s (Airbender) |
| Longer slots on a devnet | 48 to 120 s slots | Not a public L1 |
| Timeless blob batches only on Sepolia | Multi-slot proof window (composer patch 0003) | Built and running (`sepolia.md`); live batches stay on the devnet |

## Measured non-empty batch

One measured non-empty batch: not measured. The batches were nearly empty (about 4M emulator steps per 60 L2 blocks), so no run shows proof time for a heavy batch.
