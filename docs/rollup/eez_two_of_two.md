# An EEZ batch is accepted only with a ZisK proof and an Airbender proof

An EEZ rollup can require several proof systems per batch. Zilkworm provides two over one statement: the rollup guest program proved by ZisK, and the same guest program proved by Airbender to its L1 wrap in one pass over the whole batch (the range proof path of [two_of_two.md](two_of_two.md), no block proofs and no folds). The rollup registers both with threshold 2. Statement: [eez_guest.md](eez_guest.md).

## Both legs prove one statement

| Item | ZisK leg | Airbender leg |
|---|---|---|
| Guest program | rollup guest program, ELF `e7b2144b...bb19` | rollup guest program, `.bin` `ea808cc9...056d` |
| Input | the `EEZ1` envelope in a ZisK stdin frame | the same envelope, unframed |
| Committed output | the 64 public values slots: schema `0x455A5631` in slot 0, `P` in slots 39..46 | `keccak256` of the same 256 bytes as eight words |
| Program identity | program VK `0xb97e71d1...ce66`, rootC `0xedf3a1f8...cb2d` | program key `0x0b6ee826...6708` (L1 wrap `auxInput`), rootC = code hash of the wrap verifier |
| Proof on L1 | 6,752 bytes | 64,726 bytes |

Both guest programs ran on devnet windows 211..216 and 217..222 in their emulators (ziskemu, Airbender simulator) and on the GPU: the 256 bytes are identical and the Airbender public input equals their `keccak256`.

| Window | Airbender cycles | ZisK steps | `P` | `keccak256` of the frame |
|---|---:|---:|---|---|
| 211..216 | 1,265,193 | 409,035 | `0x93c62c2b...d41e` | `0x11704d4c...d1fc` |
| 217..222 | 1,277,975 | 415,542 | `0x9a9517f1...1577` | `0x4bc7e137...c78f` |

## One contract serves both legs

`ZilkwormProofSystem` implements EEZ's `IProofSystem.verify(proof, publicInputsHash)` over any `IZkProgramVerifier`. It rebuilds the 512-byte verifier form of the EEZ frame from `P` and hands it to the verifier with its pinned program key and rootC; a revert becomes `false`, which EEZ turns into `InvalidProof`.

| Deployment | Verifier | Program key | rootC |
|---|---|---|---|
| ZisK proof system | `ZiskVerifierAdapter` over `ZiskVerifier` | ZisK program VK | ZisK rootC |
| Airbender proof system | `AirbenderVerifierAdapter` over `GkrWhirVerifier` | Airbender program key | wrap verifier code hash |

The Airbender adapter checks the wrap verifier's code hash, calls it with the proof, and requires `auxInput` equal to the program key and `publicInput` equal to `keccak256` of the 256-byte frame. `DeployZilkwormProofSystem.s.sol` with `AIRBENDER=1` deploys the setup data contract, null registry, wrap verifier, adapter and proof system.

| Rejected | Why |
|---|---|
| Another batch's proof, or a wrong `P` | The frame rebuilt from `P` differs, so the keccak (Airbender) or public values (ZisK) differ |
| A proof under another program key | The adapter compares `auxInput` (Airbender) or the verifier binds the program VK (ZisK) |
| A Gnosis range proof as an EEZ batch | No `P` rebuilds a frame with schema `0x474E5631` in slot 0 |
| An EEZ batch proof as a Gnosis range | `GnosisRangeVerifierMulti` refuses schema `0x455A5631` (`BadSchema`) |

## The rollup registers both proof systems with one vkey

EEZ derives one `publicInputsHash` per proof system: `P_k = keccak(shared, keccak(0, rollupId, vkey_k))`. The guest program derives the rollup's vkey from the domain, L1 chain id, registry and rules record, so both proof systems are registered with that vkey and `P` is the same for both: one guest run serves both legs.

| Rollup contract call | Value |
|---|---|
| `addProofSystem(zisk, vkey)`, `addProofSystem(airbender, vkey)` | vkey from `eez_input --print-vkey` |
| `setThreshold(2)` | both proofs required |
| `postAndVerifyBatch` | `proofSystems` ascending by address, `proofs` aligned, the rollup's `proofSystemIndexes` `[0, 1]` |

## The Composer asks each proof system separately

The Composer's attestation quorum (`EEZ_PROVERS`, one entry per proof system) sends each member a copy of the batch naming that member's proof system only, collects proofs until the on-chain threshold is met, and posts them sorted by proof system. `eez_prover_server --proof-producer zisk-airbender` is listed twice, once per proof system, at the same URL.

| Step | Server |
|---|---|
| Finalize of a batch | Builds the `EEZ1` envelope (blob and live flags from the request, see `eez_guest.md`), runs the guest program in ziskemu, checks `P` against the settlement |
| First Finalize of that `P` | Posts the ZisK program job and the Airbender range job to the proving service in parallel |
| Each Finalize | Returns the proof of the proof system its settlement names; the other member's request finds its job already running |
| Checks | ZisK: 6,752 bytes, program VK, public values. Airbender: program key, the 256-byte frame, `publicInput = keccak256(frame)`, at most 65,280 bytes (the Composer's frame limit) |

On the proving service the ZisK job runs on the ZisK card, the Airbender job on the shared Airbender process, ahead of Airbender block proofs.

## A local devnet settled 14 batches 2 of 2

Kurtosis EEZ devnet: L1 chain 7331 (Prague, 48 s slots, 60M gas limit), Composer with two snark members at one `eez_prover_server --proof-producer zisk-airbender`, proving service on one GPU machine (ZisK card 0, shared Airbender process card 1) while the live Gnosis loop kept proving on the same machine. Each batch is 24 L2 blocks with a light transfer load. Times are from the server's Finalize to the proof returned.

| Measure (14 batches) | Median | p90 |
|---|---:|---:|
| Request to both proofs returned | 31.4 s | 44.1 s |
| ZisK leg | 18.7 s | 30.3 s |
| ZisK queue wait / prove / wrap | 8.6 s / 6.8 s / 3.7 s | 19.7 s / 6.8 s / 3.8 s |
| Airbender leg | 29.0 s | 42.7 s |
| Airbender queue wait / base, recursion, compression / L1 wrap | 10.9 s / 4.6 s / 12.7 s | 25.3 s / 4.7 s / 13.5 s |
| `postAndVerifyBatch` gas | 3,778,208 | 3,780,592 |
| `postAndVerifyBatch` calldata | 73,284 B | 73,316 B |

Queue wait is time behind Gnosis block proofs on the same card. The Airbender L1 wrap is the longest fixed stage.

| Gas (forge, real proofs) | Gas |
|---|---:|
| Airbender proof system `verify` | 2,221,815 |
| ZisK proof system `verify` | 321,849 |
| `postAndVerifyBatch` 2 of 2, execution only | 3,802,553 |

| Airbender proof system deploy (anvil) | Gas |
|---|---:|
| Setup data contract | 3,594,276 |
| Wrap verifier `GkrWhirVerifier` | 4,444,625 |
| `AirbenderVerifierAdapter` | 353,084 |
| `ZilkwormProofSystem` | 281,114 |

Every rejection below was an `eth_call` of `postAndVerifyBatch` on the devnet against a settled batch's real proofs.

| Case | Result |
|---|---|
| Both proofs | accepted |
| Airbender proof only | `ThresholdNotMet` |
| ZisK proof only | `ThresholdNotMet` |
| Airbender proof of another batch | `InvalidProof` |
| ZisK proof of another batch | `InvalidProof` |
| Proofs swapped between the proof systems | `InvalidProof` |
| Airbender proof system pinning another program key | `InvalidProof` |
| Airbender proof with one byte flipped | `InvalidProof` |

## Blob and live batches settle 2 of 2 on a local devnet

Kurtosis EEZ devnet with the blob profile: L1 chain 7331, 12 s slots, cross-chain traffic of 2 inbound and 2 outbound calls per wave. Two `ZilkwormProofSystem` contracts at threshold 2, each over a mock verifier that checks the proof carries `P`; `eez_prover_server --backend real` ran `eez_input` and the guest in ziskemu for every Finalize and refused any `P` that differed from its own digest. The run with real ZisK and Airbender proofs follows below.

| Batches (all 1 blob) | n | Finalize to proof, median / p90 | Guest steps, median | Gas, median / p90 | Calldata, median |
|---|---:|---:|---:|---:|---:|
| All | 32 | 1.61 s / 2.03 s | 2,379,363 | 307,744 / 319,697 | 5,124 B |
| Live, 2 inbound and 1 outbound (4 entries) | 16 | 1.61 s | 2,389,318 | 310,556 / 319,697 | 5,188 B |
| Live, 1 outbound (2 entries) | 7 | 1.60 s | 1,441,198 | 220,870 / 245,882 | 4,036 B |
| Timeless | 7 | 1.58 s / 1.69 s | 1,150,203 | 157,311 / 157,311 | 3,172 B |

| Check on 26 captured batches (21 live with 0x45 groups, 5 timeless) | Result |
|---|---|
| Guest `P`, native and ziskemu, equals the service digest | 26 of 26 |
| Same calldata with the signer's raw vkey equals the signed `publicInputsHash` | 26 of 26 |
| Versioned hashes equal the captured blob transaction's | 26 of 26 |
| Airbender simulator frame equals ziskemu (2 live, 1 timeless) | 3 of 3 |

| Case (`eth_call` before a live 4-entry batch) | Result |
|---|---|
| Both proofs | accepted |
| One proof only (each leg) | `ThresholdNotMet` |
| Proofs of another batch | `InvalidProof` |
| One proof byte flipped | `InvalidProof` |
| Proofs for another L1 parent in `customData` | `InvalidProof` |
| Correct proofs one L1 block later | `InvalidProof` |

### With real ZisK and Airbender proofs

The same devnet with both proof systems on their real verifiers under the keys of guest program `e7b2144b` / `ea808cc9` (ZisK program VK `0xb97e71d1...ce66`, Airbender program key `0x0b6ee826...6708`), the reference signer removed, threshold 2. `eez_prover_server --proof-producer zisk-airbender` proved every batch on the proving service while the live Gnosis loop shared both cards.

| Setting | Value | Reason |
|---|---|---|
| L1 slot | 60 s, not 12 s | the composer refuses `proof_time + slack >= slot`, and real proofs take 18 to 42 s |
| `proof_time` / `submission_slack` | 44.1 s / 2 s | their sum must not be a multiple of the 2 s L2 block, or the Sync trigger fires exactly at its deadline and every slot is deferred |
| `EEZ_MAX_BLOCKS_PER_BATCH` | 60 | the cap is rounded down to a multiple of K (30 here) and must exceed K for the backlog to drain; with 2 s L2 blocks and the 64-block guest cap, the slot can be at most 64 s |
| Bundles | forwarded in order to the L1 execution client's mempool by `rollup/eez_prover/devnet/bundle_shim.py` | the pinned rbuilder builds no blocks at slots longer than 12 s |

| Batches accepted 2 of 2 with real proofs | n | Request to both proofs, median / p90 | ZisK leg, median / p90 | Airbender leg, median / p90 | Gas, median / p90 | Calldata |
|---|---:|---:|---:|---:|---:|---:|
| Timeless blob | 21 | 29.3 s / 37.5 s | 18.7 s / 32.9 s | 25.4 s / 35.3 s | 3,776,532 / 3,778,028 | 73,124 B |
| Live, 2 outbound 0x45 groups | 5 | 35.9 s / 39.9 s | 34.4 s / 38.3 s | 21.5 s / 29.1 s | 3,887,496 / 4,212,823 | 74,916 B |

The composer is eez-rollup0 `4c20a5bb` with the two patches in `rollup/eez_prover/devnet/patches/` (SNARK proof mode, signerless quorum members, `EEZ_PROVERS`); the Kurtosis `main.star` and ethereum-package patches are there too. The scripts behind the batch counts, all in `rollup/eez_prover/devnet/` (`RUNBOOK.md` has the order):

| Result | Run | Scripts |
|---|---|---|
| 30 timeless blob batches | run 1 (48 s slots, 6), run 3 (60 s, 21), run 4 (120 s, 3) | `run_start.sh`, `start_server.sh`, `register.sh`, `traffic.py`, `pace.sh` (runs 1 and 3), `run_slots.sh` (run 4), `watch.py`, `report.py` |
| 5 live outbound batches | run 3 (60 s) | the same, with `traffic.py wave 1 0 out` |
| Negatives | runs 1 and 3 | `negative.py` |

One recorded batch with both proofs is `rollup/eez_prover/devnet/fixtures/`. The run settings other than run 4 are in the table above and `env.example`.

None reverted. Without queueing, the ZisK leg is 7.5 to 8.0 s of proving plus a 3.7 s wrap (proof 6,752 bytes). The Airbender leg is about 17 s, of which the L1 wrap takes 12.2 to 13.0 s. Its proof was 64,726 bytes every time, 554 bytes under the Composer's 65,280-byte limit. The other time is queue wait behind Gnosis block proofs.

| Effect on the Gnosis loop | Proven lag |
|---|---|
| No EEZ proving | 4 to 10 |
| One EEZ batch every 60 s | grows about 2 blocks per minute |
| One EEZ batch every 120 s | 4 to 8 |

Live batches with inbound deliveries did not settle with real proofs. Keeping the loop's lag in single digits meant pausing EEZ proving, and each pause left a backlog that the Composer settles as timeless chunks before it drains held cross-chain transactions. A cadence the loop can carry (one batch every 120 s) needs a batch cap above 60 blocks, or a longer L2 block time.

| Captured batch as a program job on both provers | ZisK steps | Airbender cycles | Frames equal the EEZ frame of `P` | `verify` on both proof systems |
|---|---:|---:|---|---|
| Timeless blob, 205..210 | 1,144,948 | 25,059,396 | yes | true, true |
| Live, 2 inbound and 1 outbound, 211..216 | 2,536,143 | 28,408,022 | yes | true, true |
| Live, 1 outbound, 217..222 | 1,482,608 | 26,111,718 | yes | true, true |

| Case (`eth_call`, real proofs) | Live outbound batch | Timeless blob batch |
|---|---|---|
| Both proofs | accepted | accepted |
| One proof only (each leg) | `ThresholdNotMet` | `ThresholdNotMet` |
| Proofs of another batch (wrong `P`) | `InvalidProof` | `InvalidProof` |
| One byte flipped (each leg) | `InvalidProof` | `InvalidProof` |
| Another blob versioned hash | `InvalidProof` | `InvalidProof` |
| One L1 block later (other L1 parent) | `InvalidProof` | not applicable |

| Gas | Value |
|---|---:|
| ZisK proof system `verify` (estimate, calldata included) | 451,634 |
| Airbender proof system `verify` (estimate, calldata included) | 3,258,452 |
| ZisK proof system deploy (`ZiskVerifier`, adapter, proof system) | 5,116,093 + 322,154 + 281,114 |

## Tests

| Suite | Tests | Covers |
|---|---:|---|
| `contracts/airbender/test/AirbenderEEZEbe6c54cB7afee01.t.sol` | 7 | Both legs on two real batches, keccak of the frame, wrong hash, wrong program key and wrap, tampered proof, Gnosis range versus EEZ batch in both directions |
| `contracts/it/ZilkwormEEZ.t.sol` (blob and live part) | 15 | Blob batch with the real guest `P` through the real EEZ (`vm.blobhashes`), live batches with `Rollup.getCustomData`, wrong blob hash, no blob, calldata with blobs, wrong parent, wrong L1 parent or timestamp, selector mismatch, Solidity encoding and hashing of effect entries |
| `contracts/it/ZilkwormEEZ.t.sol` (2 of 2 part) | 6 | `postAndVerifyBatch` with both real proofs at threshold 2; one proof, another batch's proof (each leg), another program key, swapped proofs |
| `rollup/eez_prover` | 3 | Airbender producer checks, the 2 of 2 producer's routing, reuse and retry, ZisK frame removal |
