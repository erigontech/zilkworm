# A range is accepted only when a ZisK proof and an Airbender proof agree

The settlement contract `contracts/src/GnosisRangeVerifierMulti.sol` accepts a Gnosis block range only when two proof systems over one guest program, ZisK and Airbender, each verify a proof of the same 256-byte public values. Public values: `public_inputs.md`. Single-leg contract: `settlement.md`. ZisK leg: `wrapper.md`.

## What 2 of 2 covers

| Covered | Not covered |
|---|---|
| A soundness bug in either zkVM, its prover or its verifier: a forged proof must pass both | The guest program: the EVM, the Gnosis rules and the witness checks are one code base, so both legs prove the same wrong execution |
| | The witness path: both legs get one witness from one node through one proving service |
| | Canonicality: the poster picks the chain (`settlement.md`) |

2 of 2 is not client diversity. Real diversity needs a second guest program or a second EVM as a third leg (future work).

## Both legs prove one statement

| Item | ZisK leg | Airbender leg |
|---|---|---|
| Guest program | `prover/guest_zisk` with `Z6M_ROLLUP=ON` | `prover/guest_airbender` with `Z6M_ROLLUP=ON` (`make z6m_guest_airbender_rollup`) |
| Shared code | `zilk_core` state transition, `public_values_v1::pack`, chain read from the input at run time | Same sources, same selection |
| Input | MFBD range (up to 64 blocks) or EEZ1 batch | Same files; `prove-range` admits 10 blocks by default (`--max-blocks`) |
| Failed run | Commits nothing | Commits nothing (`finish_error`) |
| Committed output | The 64 public-values slots | `keccak256` of the 256-byte stream as eight LE u32 words (x10..x17) |
| Program identity | `programVK`, `rootC` of the ZisK program | The recursion chain hash the wrap reports as `auxInput` (x18..x25) |
| L1 proof | pilfflonk over BN254 | GKR + WHIR over Proth120 (zksync-airbender `verifier_evm`, PR #609 split) |

## The two guest programs commit identical public values

Each input ran in both emulators: ziskemu 1.4.0 on the ZisK rollup guest program and the Airbender simulator on the Airbender rollup guest program. The 256 bytes matched byte for byte, and `keccak256` of the ZisK output equalled the Airbender output words.

| Input | Blocks | Airbender cycles | keccak256(public values) |
|---|---:|---:|---|
| Gnosis range 49671300..49671309 | 10 | 449,930,505 | `0xccdc6e2a...1cc8` |
| Gnosis range 49671310..49671311 | 2 | 89,904,675 | `0x4ec8ad7c...09e0` |
| Gnosis range of 5 blocks | 5 | 247,700,729 | `0x0c6f2da0...76cf` |
| Gnosis block 49669471 | 1 | 43,706,450 | `0x2816c00b...489d` |
| EEZ1 batch 211..216 | 0 | 1,265,193 | `0x11704d4c...d1fc` |
| Blocks 49671300 and 49671302 (gap) | 2 | fails | nothing committed |

The prover's cycle limit is 1,073,741,822, so a range holds about 20 Gnosis blocks of this size. The guest program accepts up to 64.

## The settlement contract counts legs against a threshold

| Property | Detail |
|---|---|
| Legs | 1 to 8; each `(verifier, programVK, rootC, recurserVK)`, immutable |
| Threshold | Immutable; 2 of 2 for ZisK plus Airbender |
| State machine | As `GnosisRangeVerifier`: stored terminal triple, anchor must match, terminal must ascend, permissioned poster, no admin |
| `submitRange(publicValues, proofs[], aggregateMask)` | One proof per leg in leg order; an empty entry skips the leg; any supplied proof that fails reverts |
| Event | `RangeVerified` with bitmasks of verified and aggregate legs |
| Constructor checks | Zero chain, poster, verifier or key; equal keys; duplicate verifier; duplicate `proofSystem()` |
| ZisK adapter | `ZiskVerifierAdapter` plugs in unchanged |

## The Airbender adapter binds program and statement

`contracts/src/AirbenderVerifierAdapter.sol` implements `IZkProgramVerifier`.

| Check | Error |
|---|---|
| `rootC` equals the wrap verifier's code hash (covers registry, setup address, setup hash, final PC) | `WrapVerifierMismatch` |
| Public values are the 512-byte verifier form with zero padding | `BadPublicValuesLength`, `NonZeroPadding` |
| The wrap verifier accepts the proof under `staticcall` | `ProofRejected`, `BadVerifierReturn` |
| `auxInput` equals `programVK` | `ProgramMismatch` |
| `publicInput` equals `keccak256` of the 256-byte stream | `PublicValuesMismatch` |

The wrap verifier reports each proof to a registry. `AirbenderNullRegistry` accepts every mark without storage, so the verifier runs under `staticcall`; the settlement contract keeps the state.

## The wrap verifier is vendored from PR #609

| Item | Value |
|---|---|
| Source | `matter-labs/zksync-airbender` PR #609, merged as `1132405b5db980a30dca0bbbeb79d3c365b1d835` (head `7c1e2691e05d7ee6ee71d221a9b9f4494c7e56af`, same tree), `verifier_evm/generated_contracts/pessimistic_conjecture/merged/` |
| Files | `contracts/airbender/src/GkrWhirVerifier.sol`, `contracts/airbender/setup.json`, `contracts/airbender/test/fixtures/{single_tx_calldata,verified_mark}.hex`, copied unchanged |
| Licence | Our generated files carry `SPDX-License-Identifier: UNLICENSED`; upstream relicensed them `MIT OR Apache-2.0` in PR #612 (merged 2026-12-09), after this copy was vendored |
| Upstream status | Merged 2026-12-07 (squash 1132405b on `av_gkr_compiler`); the pin is that commit |
| Compiler | solc 0.8.38, `via_ir`, 1 optimizer run, EVM `osaka`: `FOUNDRY_PROFILE=airbender` |
| Soundness mode | Pessimistic conjecture, 2^21 wrap |
| Prover crates | The same commit in `prover/prover_airbender/Cargo.toml` and `prover/airbender_l1_calldata/Cargo.toml` |

## Gas and sizes

| Item | Value |
|---|---:|
| Wrap verifier runtime | 20,287 B |
| Setup data contract runtime | 16,410 B |
| `AirbenderVerifierAdapter` runtime (0.8.38 / 0.8.20) | 1,095 B / 1,366 B |
| `GnosisRangeVerifierMulti` runtime | 3,191 B |
| `AirbenderNullRegistry` runtime | 144 B |
| Upstream proof calldata | 64,726 B |
| Upstream proof, one transaction to the verifier (Osaka, anvil receipt) | 3,176,329 gas |
| Verifier execution under `staticcall` | 2,132,150 gas |
| Through the adapter, execution | 2,311,859 gas |
| Setup data contract creation | 3,594,276 gas |
| Wrap verifier creation | 4,444,625 gas |
| `submitRange`, 2 of 2 with mock legs | 108,549 gas |
| Real range proof, wrap verifier execution (forge) | 3,180,813 gas |
| Real range proof through the adapter, `staticcall` (forge) | 2,195,405 gas |
| Real 2 of 2 `submitRange`, execution (forge) | 3,737,015 gas |
| Real 2 of 2 `submitRange`, Osaka anvil receipt | 3,695,605 gas |
| Real 2 of 2 `submitRange`, Sepolia receipt | 4,625,304 gas |
| Airbender leg alone, Sepolia `eth_estimateGas` | 4,191,627 gas |
| Range proof artifact (zlib) / calldata / ZisK proof | 505 KB / 64,726 B / 6,752 B |

Every runtime is under the 24,576-byte limit. The receipt figure uses `AirbenderNullRegistry`; upstream reports 3,289,095 gas with a registry that stores the mark. The 4,625,304 gas on Sepolia against 3.70M on a local Osaka anvil comes from the calldata floor, not from code deposit (a submit deploys no code). Replaying the same Sepolia transaction with `cast run` gives 3,697,106 gas under `osaka`, `prague` and `cancun` rules and exactly 4,625,304 under `amsterdam` rules. The gas is 15,000 + 64 x calldata bytes: 72,036 bytes give 4,625,304 (two transactions checked) and 72,100 bytes give 4,629,400 (two checked). Execution plus standard calldata cost (3,722,806) is below that, so the floor binds and adds 902,498 gas; opcode repricing adds 25,700 more. Sepolia's fork name is inferred from the replay equality, not read from the node. The Airbender proof is 64,726 of the 72,036 calldata bytes.

## The range prover runs one bundle through every stage

| Step | Command | Output |
|---|---|---|
| Execute | `z6m_prover_airbender --guest-bin <rollup guest> execute-range --file-name range.mfbd` | Public values, keccak, cycles |
| Prove | `z6m_prover_airbender --guest-bin <rollup guest> prove-range --file-name range.mfbd --target l1` | `range.l1.json.zlib`, `public_values.bin`, `statement.json` |
| Resume | `prove-range --target <stage> --resume <earlier artifact>` | Next stage from a stored artifact |
| Calldata | `airbender_l1_calldata range.l1.json.zlib <dir>` | `calldata.hex`, `verified_mark.hex` |

The pinned prover crates carry six patches applied by `cargo_44g.sh` (`prover/prover_airbender/patches/SERIES.md`): the 44 GiB GPU arena preset, a 256 MiB worker stack, `airbender_no_word_fusion.patch`, the aggregation program of upstream PR #586 (closed unmerged), the Gnosis frame join on top of it, and the shared-programs pipeline change. At 7c1e269 the JIT fuses runs of word stores, and the guest program jumps into such runs (evmone keccak, `memset`), so the replayer panics with `expected zero timestamp for non-determinism record`. The patch sets `MAX_GROUP_SIZE` to 1.

Stages are base, unrolled recursion, unified recursion, compression and the L1 wrap. `prove-range` checks that the wrap's `publicInput` equals `keccak256` of the executed public values. `airbender_l1_calldata` is a separate crate because the encoder's crate enables `deterministic_pow`, which must stay off in the prover. On upstream's own L1 artifact it reproduces upstream's calldata and verified mark byte for byte.

## History: a single-pass range proof took about 32 seconds

This section and the next three describe the layout before the in-proof join (guest program b7afee01, one Airbender range proof per range). The live layout is "The Airbender leg joins two 5-block batches inside the proof".

Range proofs ran on one GPU with the 44 GiB arena (45.5 GB VRAM at every size, peak host RSS 47.4 GB). Times in milliseconds.

| Blocks | Cycles | Base | Recursion and compression | L1 wrap | Total | Wall with setup |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 54.2M | 3,212 | 4,212 | 11,941 | 19,365 | 48.8 s |
| 2 | 95.0M | 4,269 | 4,534 | 11,972 | 20,775 | 48.7 s |
| 5 | 221.0M | 7,258 | 4,584 | 12,700 | 24,542 | 53.5 s |
| 10 | 438.8M | 11,835 | 6,671 | 13,189 | 31,695 | 61.9 s |

The wrap costs about 12 s at any size; base proving grows with cycles. Setup (about 20 s) is paid once per process. The per-block guest program on the same pin proves block 49672610 (54.2M cycles) in a median 3,706 ms.

## History: the Airbender program identity is the recursion chain hash

| Item | Value |
|---|---|
| Single range `programVK` of guest b7afee01 (replaced; the live joined key is in the key table below) | `0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a` |
| Source | Registers x18..x25 of the L1 wrap's final state (`auxInput`) |
| Depends on | Rollup guest program b7afee01, the 7c1e269 pessimistic verifier programs, and zero unrolled recursion layers |
| Reproduce | Any `prove-range` or `prove-range-dir` with that guest program (`statement.json` or event field `auxInput`) |

The key is the recursion chain hash the host computes for the guest program (its .bin and .text, the recursion verifier programs and the recursion depth). The wrap's `auxInput` equals it, and `prove-range` refuses a proof whose `auxInput` differs from the artifact's chain hash. Upstream's `compute_trusted_params` stops before the L1 wrap, so setups alone do not give it; the chain hash of the artifact at the pinned depth does.

The key also depends on the recursion depth. Left to itself the pipeline adds one unrolled recursion layer once the base proof is large (about 440M cycles and up for this guest program), and that depth wraps to `0x0ccdc5b815da1e328ed4e8ca0b9aace15866f722889070106402970d747d14e3`. Live 10-block ranges cross that size, so the range commands default `RECURSION_UNROLLED_LAYERS` to 0 and every single range proof of that guest program carried the key above. The joined key of the in-proof join does not depend on the batches' recursion depth.

| Unrolled layers | Base proof | `auxInput` |
|---|---|---|
| 0 (pinned) | Any size | `0x46414bf7...d05a` |
| 1 (pipeline's own choice) | About 440M cycles and up | `0x0ccdc5b8...14e3` |

## History: range 49672610..49672619 is accepted on Sepolia by both legs

The range was already settled by ZisK. The Airbender range proof commits the same `keccak256` of the public values, `0x78e14a02e8...9a4b`.

| Item | Value |
|---|---|
| Contracts | `settlement_deployments.md`, record 20261207T224259Z |
| `GnosisRangeVerifierMulti` | `0x8cdbdc8e0f645b5479546f22f1cd3213391e9234`, 2 of 2, anchor 49672609 |
| Submission | tx `0xa2a528ec524e1085eb15622de2f24c46b952a72bf57d7345b307b840d0dd579c`, block 12291549, gas 4,625,304 |
| Deploy | `rollup/scripts/deploy_settlement.sh --airbender-program <auxInput>` reuses an existing ZisK verifier and adapter |
| Submit | `rollup/scripts/submit_range_multi.sh --public-values pv.hex --proof zisk.hex --proof airbender.hex --aggregate-mask 1` |

Calldata above the 128 KiB argument limit is signed by digest in `settle_signer.py`.

| Posting another range to this contract | Rule |
|---|---|
| Anchor | The contract accepts only a range whose first block is its stored terminal plus one: today 49672620 |
| Live loop ranges | They follow the chain head and jump in test mode, so they do not start at that terminal |
| A range at the head | Needs a new `GnosisRangeVerifierMulti` anchored just before it (`deploy_settlement.sh --airbender-program <auxInput>`) |
| Tool | `submit_range_multi.sh` by hand, or the live loop in test mode on Sepolia (`live_loop.md`), which deploys a Multi per anchor over the six reused contracts |

## History: the live loop settled every range 2 of 2 on a local anvil

`z6m_live.py --legs zisk,airbender` (`live_proving.md` step 11a) proves each 10-block range with ZisK on one card and with the resident Airbender range prover on the other, checks that the two 256-byte public values are equal, and sends both proofs to `GnosisRangeVerifierMulti` (threshold 2).

| Part | Design |
|---|---|
| Airbender prover | `prove-range-dir`: setup once (about 21 s), then one range per input file; the simulator run overlaps the GPU proof |
| Proving service | The Airbender range proof is a program job (`POST /v1/program?prover=airbender`) on the same job API, store and GPU pool as ZisK; `--prover zisk:0 --prover airbender:1` keeps each prover on its own card |
| Loop | Posts the Airbender range once every block of it is in the witness dump, one range ahead; settlement waits for both |
| Contracts | The loop deploys the Airbender verifier stack once per anvil and a Multi contract per anchor |

Measured over 31 minutes on two 48 GB cards, 35 ranges of 10 blocks, all settled with both legs verified. Seconds unless noted.

| Measure | Median | p90 | Max |
|---|---:|---:|---:|
| Range's last block to 2 of 2 settlement | 31.7 | 35.0 | 40.4 |
| ZisK: block proofs of the range | 19.5 | 22.5 | 35.0 |
| Airbender: last witness to wrapped proof | 29.1 | 31.4 | 34.4 |
| Airbender: execute (overlaps the proof) | 2.1 | 2.4 | 2.6 |
| Airbender: base | 11.2 | 12.4 | 14.3 |
| Airbender: recursion and compression | 4.5 | 4.9 | 5.3 |
| Airbender: L1 wrap | 12.6 | 13.7 | 13.8 |
| Settlement waiting for Airbender | 6.6 | 9.1 | 10.3 |
| Settlement gas | 3,698,014 | 3,698,979 | 3,699,744 |

| Resource | Peak |
|---|---|
| Card 0 (ZisK) | 42.5 GB VRAM |
| Card 1 (Airbender) | 45.6 GB VRAM |
| ZisK resident RSS | 29.7 GB |
| Airbender range prover RSS | 47.7 GB |
| Container anon plus shmem | about 80 GB of a 94 GB limit |

Ranges held 339M to 585M cycles. The only jump in the window was a planned prove server restart. Ten-block ranges keep up with the chain, so 20-block ranges were not needed; the loop allows them (`--range-size 20`).

## The Airbender leg joins two 5-block batches inside the proof

With `--airbender-batch-blocks 5` the Airbender leg proves blocks N+1..N+5 while N+6..N+10 arrive, proves N+6..N+10 after the tenth block, joins the two batch proofs in an aggregation program and wraps once for L1. The wrapped proof makes the statement a single proof of the whole range makes, as ZisK's fold does, so the leg uses the plain `AirbenderVerifierAdapter`. The aggregation program is zksync-airbender PR #586 (closed upstream as application level, head 4e8ed3ab) rebased onto 7c1e269, `prover/prover_airbender/patches/airbender_aggregation.patch`, with our frame join on top, `patches/airbender_frame_join.patch`.

| Part | Design |
|---|---|
| Batch proof | The rollup guest program over 5 blocks, proved to the final unified recursion layer (`POST /v1/program?prover=airbender&stage=batch`); output `keccak256(frame)` |
| Second batch | `&after=<batch job>`: proved to the same layer, joined with the batch, then compression and the L1 wrap |
| Aggregation input | Private ND stream: proof count, the program's accepted chain set, then per batch its unified proof and its 256-byte frame (64 words) |
| Aggregation checks | Exactly 2 proofs; each recursion chain in the accepted set (the rollup guest program's 0, 1 and 2+ unrolled-layer chains); `keccak256(frame i)` equals proof i's output; frame 1 schema GNV1; schema and chain id equal; batch 1's terminal triple equals batch 2's anchor triple; slots 39..63 zero in both |
| Aggregation output | x10..x17 `keccak256(range frame)` (batch 1's anchor, batch 2's terminal); x18..x25 after the wrap: one chain hash per guest program, whatever the range size or each batch's recursion depth |
| L1 | `AirbenderVerifierAdapter` (key from the Multi's leg, so the deployed adapter is reused), proof bytes are the wrap calldata; `GnosisRangeVerifierMulti` and `IZkProgramVerifier` unchanged |
| Host checks | The prover joins the frames before proving and the pipeline checks each frame's keccak against its batch output; after the wrap it checks public input `keccak256(range frame)`, the aux input and the claim's batches and frames; the prove server fails an Airbender range result whose public input is not the keccak of its `publicValues` |
| Range alignment | `--range-align 10`: every anchor and terminal is a multiple of 10; the blocks before the first aligned anchor are recorded as skipped with reason `range alignment` |
| Retired | `AirbenderBatchAdapter` and its mid triple, `deploy_settlement.sh --airbender-batches`; earlier the per-block Airbender feed and shared resident |

Every recorded GPU negative stopped at the host pre-check (`range_dir.rs`, `batches.rs`) before the aggregation program ran. The aggregation program's own panics are the backstop, shown by its 16 unit tests, not by a GPU run.

| Negative case | First stop (host) | Backstop |
|---|---|---|
| Batches not contiguous | Prover refuses before aggregating (GPU run: "the batches are not contiguous") | Aggregation program panics, so no proof exists |
| Swapped order | Same (GPU run with batch 2 proved first) | Same |
| Frame that does not hash to the batch output | Pipeline pre-check | Aggregation program panics |
| Other chain id or schema, non-zero tail | Prover frame join | Aggregation program |
| Batch proof of another program | Pipeline verification of the batch artifact | Chain outside the accepted set in the aggregation program |
| One or three batches | Pipeline count check | Aggregation program proof count |
| A batch statement, another range, the AB3 key or the single range key on L1 | | `AirbenderVerifierAdapter`: `PublicValuesMismatch` or `ProgramMismatch` (real proof, `AirbenderJoinedRangeB7afee01.t.sol`) |

| Key | Value |
|---|---|
| Joined range `programVK` of the Airbender leg, running guest program ea808cc9 | `0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454` |
| Single range `programVK`, running guest program ea808cc9 (EEZ and `--airbender-batch-blocks 0`) | `0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708` |
| Joined range `programVK` of the Airbender leg (guest b7afee01, replaced) | `0x940cc9d174efb2811346c8d98f6b9131a57fdd8a365ee2e03a7a44fb652679df` |
| Derivation from a guest program | `z6m_prover_airbender --guest-bin <dir>/z6m_guest.bin aggregated-key` (patched build from `cargo_44g.sh`, reads `z6m_guest.bin` and `z6m_guest.text`, CPU, about 1 min) |
| Replaced AB3 key (keccak of both batch digests) | `0xda50dcc5179a301c3d93a1604f6fb99c06d7857a31297208941101111da9d231` |
| Single range `programVK` (guest b7afee01, replaced) | `0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a` |
| Aggregation ELF sha256, pessimistic | `4aa0057e3dc71bd3d9910b970e75315462b3205aaaa03b8d2a8e5a9ecb8053cd` |
| Aggregation ELF sha256, Ethproofs | `27b13075ae40f3006b3661dc7a8d50b020972df2af0fc58c29255d3e26cf040f` |
| Rebuild from source | `prover/prover_airbender/rebuild_aggregation_elf.sh`: rev 1132405b, the patch stack, `dump_bin.sh --variant caches` on Rust 1.99.1; reproduces both ELFs byte for byte, no host paths inside |

Measured on card 1 over blocks 49702701..49702730 (three ranges, one resident), seconds.

| Stage | Batch 1 | Second batch, joined |
|---|---:|---:|
| Base | 5.9 to 7.4 | 5.2 to 6.2 |
| Recursion | 1.7 to 2.1 | 1.5 to 1.7 |
| Aggregation layer and final | | 0.9 to 1.1 |
| Compression | | 1.4 to 2.1 |
| L1 wrap | | 12.4 to 12.9 |
| Job total | 7.6 to 9.2 | 23.0 to 23.1 |

| Aggregation layer | Cycles |
|---|---:|
| AB3, `keccak256(d1 \|\| d2)` | 4,476,500 |
| AB4, frame join | 4,567,900 (+91,400, +2.0%) |

## Tests

| Suite | Tests | Covers |
|---|---:|---|
| `contracts/test/GnosisRangeVerifierMulti.t.sol` | 23 | Both legs, either leg alone, 1 of 2, 2 of 3, wrong and tampered public values, replay, poster, proof count, aggregate mask, program and wrap mismatch, constructor checks, adapter statement, gas, sizes |
| `contracts/airbender/test/AirbenderTwoOfTwoEbe6c54cB7afee01.t.sol` | 9 | Real ZisK and Airbender proofs of range 49672610..49672619: wrap, adapter, tampered proof, 2 of 2 accepted, either leg missing, Airbender leg of another range, ZisK leg against another range |
| `contracts/airbender/test/AirbenderJoinedRangeB7afee01.t.sol` | 6 | Real joined range proof of 49702701..49702710 through the plain adapter: accepted, wrap inputs equal `keccak256(range frame)` and the key, AB3 and single range keys rejected, another range, both batch statements, tampered wrap |
| `contracts/airbender/test/AirbenderWrap.t.sol` | 6 | Upstream proof by call and `staticcall`, tampered proofs, adapter reaching `PublicValuesMismatch` and `ProgramMismatch`, adapter gas, sizes |
| `prover/prover_airbender` unit tests | 31 | Statement parsing, output byte order, envelope header, the resident's input order and pruning, frame join (contiguity, chain id, schema, padding), the batch `.prev` sidecar, a second batch without its first |
| `rollup/prover_service` prove server | 64 | Airbender range proofs as program jobs on the prover's own card, a failed range proof failing its job, batch and `after=` jobs, a failed batch failing the second, `publicValues` size and keccak checks, public input equal to that keccak (fake prover `rollup/backend/tests/fake_airbender.sh`) |
| `rollup/live/test_z6m_live.py`, `test_airbender_leg.py` | 110, 4 | Airbender leg against a fake service, envelope framing, two-leg flags, settlement waiting, failing and sending both proofs, the Airbender event feed, batch events, range alignment at start, jump and redeploy; batch 1 before the tenth block, `after=`, a failed second batch, a program key mismatch |
| `gnoproofs/test_incidents.py`, `tools/dashboard` | 9, 23 | Multi `RangeVerified` logs as `2of2`, one range row per range with a leg per prover, `z6m_settlement_verified_legs` |

Run `forge build`, `forge test` and `FOUNDRY_PROFILE=airbender forge test` in `contracts/`; the 2 of 2 test loads the default `ZiskVerifier` artifact.
