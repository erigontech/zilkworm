# The settlement contract accepts a range only under a pinned VK pair

The L1 contract `contracts/src/GnosisRangeVerifier.sol`. Public values: `docs/rollup/public_inputs.md`. Proof system: `docs/rollup/wrapper.md`.

## The contract accepts a range under a pinned VK pair

`submitRange` accepts a range iff a proof under the pinned VK pair shows Gnosis execution from the stored terminal block to the new terminal block. The VK pair is `(programVK, rootC)` for a block proof and `(recurserVK, recurserVK)` for an aggregate, immutable in the constructor.

## The contract proves execution, not consensus

| Item | Detail |
|---|---|
| Proven | A chain of blocks, valid under the rules of the pinned guest program, extends from the stored anchor |
| Not proven | That Gnosis validators finalized or canonized those blocks (PRD 7.4) |
| Canonicality | Supplied by the poster |

State this limit in every public description.

## One permissioned poster supplies liveness and chain choice

| Property | Detail |
|---|---|
| Trusted for | Liveness and which fork to follow |
| Not trusted for | Validity (the proof checks it) |
| Admin, reset, upgrade | None |
| Wrong-fork submission | A valid range on a non-canonical fork advances the state and blocks later canonical ranges, since the anchor no longer matches |
| Mitigation | Redeploy with a new anchor |

## The initial anchor is a trust assumption

| Item | Detail |
|---|---|
| Source | Constructor arguments `anchorNumber`, `anchorHash`, `anchorStateRoot` |
| Assumption | The deployer picked a real block of the right chain |
| Advice | Choose a finalized block |

## Finality and settle depth

| Fact | Value |
|---|---|
| Settle depth | 2 blocks behind the head; no finality wait |
| One-block reorgs seen | 3 in 24 h, 6 since 2026-12-07, 13 since the tracker started on 2026-12-04; all one block deep, none deeper |
| Effect | One reorg (block 49705340) failed a range before settlement; the loop redeployed |
| Gnosis finality distance (14 samples, 2026-12-09 23:20 to 23:23 UTC) | Head minus finalized 32 to 47 slots, 160 to 235 s at 5 s slots; 40 to 44 execution blocks |
| Settlement latency (24 h) | Last block to `RangeVerified` p50 53.0 s, p99 93.5 s, so every settlement lands before its range is final |
| Latency at finalized | Would add about the finality distance, 160 to 235 s, to the 53 s median (derived) |
| Risk | A reorg deeper than the settle depth after settlement leaves a wrong terminal on chain; the contract has no reset (redeploy only) |

## The `settle done` event splits the time to settle

| Field | Span |
|---|---|
| `waitMs` | Range queued until the worker takes it |
| `preSendMs` | Worker takes it until the send starts: gas gate, continuity read, any redeploy |
| `signerMs` | Signer process start until its result: `prepMs` + `submitMs` + `confirmMs` + process start |
| `prepMs` | Signer checks before signing: chain id, target, nonces, gas estimate and caps, key address |
| `submitMs` | Signer signs and broadcasts the tx |
| `confirmMs` | Send until the receipt |
| `postConfirmMs` | Receipt in hand until the done event: the `RangeVerified` log read |
| `queuedMs` | Queued until the done event; `waitMs` + `preSendMs` + `signerMs` + `postConfirmMs` |

The settled terminal comes from the range's own public values once the receipt shows `RangeVerified`; a receipt without that log fails the range. The continuity check trusts the terminal this worker confirmed last and reads the chain only when the next range anchors elsewhere. Signer stderr goes to `logs/signer.log` with UTC stamps, rotated at 1 MB with one `.1` kept.

Decision open for the owner: settle depth against the measured reorg depth, and whether to wait for finality. No decision is taken here.

## Each attack has one stopping check

| Attack | Check | Test |
|---|---|---|
| Replay of a submitted range | Anchor must equal the stored terminal: `AnchorMismatch` | `test_replayReverts` |
| Wrong anchor (gap, other fork) | Same check on number, hash and state root | `test_wrongAnchorReverts`, `test_onlyAnchorNumberDiffers`, `test_onlyAnchorHashDiffers`, `test_onlyAnchorStateRootDiffers` (each with a valid mock proof for the modified publics) |
| Wrong chain | `chainId` in the publics must equal the immutable: `ChainIdMismatch` (the circuit also pins it) | `test_onlyChainIdDiffers` (valid mock proof for the modified publics); vectors `chain_wrong` via `test_decodeRejectVectors`; circuit vectors `a_chain_wrong`, `b_chain_wrong` |
| Tampered publics | The digest changes, so the verifier rejects | `test_tamperedPublicsReverts` |
| Foreign VK (proof for another program) | The pinned `programVK` and `rootC` enter the digest | `test_wrongVkPairReverts`; `UpstreamPilfflonkProof.t.sol:test_wrongProgramVKReverts` against the real verifier |
| Block proof submitted as aggregate, or the reverse | `isAggregate` selects the pair, a proof under the other pair fails the digest | `test_wrongVkPairReverts` |
| Bad length, schema or padding | `PublicValuesV1.decode`: `BadLength`, `BadSchema`, `NonZeroPadding` | `test_decodeRejectVectors`, `test_onlySchemaDiffers`, `test_everyPaddingByteRejected` |
| Empty or reversed range | `terminalNumber > anchorNumber`: `NotAscending` | `test_decodeRejectVectors`, `test_onlyOrderViolated` |
| Non-zero words 2..23 in a mock proof, or a mock proof that is not 768 bytes | `BadMockProof` (mock only) | `test_proofWithExtraWordReverts`, `test_proofLengthNot768Reverts` |
| Real proof of the wrong length | Adapter: `BadProofLength` unless `32 * proofWords()` bytes (211 words for blake3) | `test_wrongLengthRejectedByAdapter`, `test_mockProofRejectedByRealVerifier` |
| Mock proof on a real deployment | The adapter rejects its length; padded to 211 words the real verifier rejects it (`InvalidProof`) | `test_mockProofRejectedByRealVerifier` |
| Non-poster | `msg.sender == poster`: `NotPoster` | `test_nonPosterReverts` |
| Zero verifier, poster, chain id or key, or equal keys | Constructor: `ZeroVerifier`, `ZeroPoster`, `DuplicateKeys`, `ZeroChainId`, `ZeroKey`, `ProgramKeysEqual` | `test_constructorRejectsZero` |
| Verifier address without code | Adapter: `NoVerifierCode` | `test_adapterRejectsCodelessVerifier` |

All tests are in `contracts/test/GnosisRangeVerifier.t.sol` and `contracts/test/UpstreamPilfflonkProof.t.sol`. Run `forge test -vv --gas-report` in `contracts/` (75 tests passed in the last run, ZisK 1.4.0-alpha blake3).

## Deployment-time choices are trust assumptions

| Item | Detail |
|---|---|
| Verifier address, `programVK`, `rootC`, `recurserVK`, `proofSystem` | Set at deployment. A consumer must check them against the pinned ZisK verifier and the published VKs |
| Always-accept verifier | Not forbidden on chain. A deployment with one is valid to the contract |
| Constructor chain guard | Protects only `MockZiskVerifier`. It does not constrain `GnosisRangeVerifier` |

## The mock verifier is bound to anvil

| Guard | Detail |
|---|---|
| Constructor | `MockZiskVerifier` reverts with `NotLocalChain` unless `block.chainid == 31337` (`test_mockConstructorOffAnvilReverts`) |
| Deploy script | `contracts/script/DeployAndSubmit.s.sol` requires chain 31337 before it deploys a mock |
| Event | `RangeVerified` carries `proofSystem` (`mock` or `zisk-pilfflonk-blake3-v1.4.0`), so a mock acceptance is visible on chain |
| Proof format | Word 0 is `bytes32("GNL3-MOCK-PROOF-V1")`, word 1 the digest, words 2..23 zero |

The script check is skipped when a verifier address is passed in. The constructor guard is the one that cannot be bypassed.

## Deployment needs nine checks before the first submission

| Check | Why |
|---|---|
| The allow-list has exactly one entry | An empty list accepts block proofs from any program (`docs/rollup/aggregator.md`) |
| That entry's program VK equals the contract's `programVK` | Otherwise the block proof path and the fold path accept different programs |
| The recurser manifest and `recurser_id` are published | A consumer can rebuild and compare the recurser VK |
| The verifier address has code | An address without code makes the verify call succeed vacuously or revert, depending on the call form |
| For the real verifier, `getRootCVadcopFinal() == rootC` | A different root means block proofs verify under another VadcopFinal setup |
| `recurserVK` equals the VK printed by `cargo-zisk setup --aggregation` | The aggregate path pins this value for both program VK and rootC |
| The TOML passes `rollup/circuits/aggregations/check_config.sh` | Catches placeholder, empty and multi-entry allow-lists, and a name that is not a bin target of `rollup/circuits/Cargo.toml`, before setup. It checks the name only, not the VK |
| After `cargo-zisk setup --aggregation`, the `programVK` constants baked into the generated `recurser_aggregator.circom` (under the recurser directory for the `recurser_id`, or in the manifest), packed as bytes32 (4 u64 big-endian limbs, limb 0 first), equal the contract's `programVK` | The CLI maps the bin target name to an ELF, release profile, with a debug map only if `cargo metadata` fails (`cli/src/commands/user/recurser_common.rs@v1.4.0-alpha:24-30`), so a stale release ELF or a same-named package bakes a different VK. |
| The recurser setup uses the same VadcopFinal proving key as the block proof path, so the baked `rootCVadcopFinalZisk` equals `rootC` | Otherwise block proofs inside folds verify under a different VadcopFinal setup than block proofs on the block proof path |

## An accepted proof proves a bounded statement

| Item | Detail |
|---|---|
| Assumptions | A sound ZisK stack (VadcopFinal, Recurser scaffold, pilfflonk wrap and its setup). Honest deployment constants: verifier address, `programVK`, `rootC`, `recurserVK`, allow-list equal to `{programVK}`, initial anchor, poster |
| Block proof path | Program `programVK` under `rootC` output exactly the 64 slots of the public values |
| Aggregate path | There exist k >= 2 runs of the allow-listed program, each with the schema, the deployment's chain id, zero padding, u32 slots and `anchorNumber < terminalNumber`. For consecutive runs, `Li.terminal == Li+1.anchor` on number, hash and state root. The public values are the anchor of `L1` joined with the terminal of `Lk` |
| Both paths | The anchor equals the stored terminal, the chain matches, and the terminal is above the anchor |
| Not covered | Consensus, finality, and which fork is canonical |

## The guest program must meet seven requirements

| Id | Requirement |
|---|---|
| a | Write the GNV1 slots once, as the last action of a fully successful run. Nothing may fail after the write, and no partial write is allowed (ZisK proves a run that halts with exit code 0, whatever it committed; 1.4 refuses only traps and non-zero exits) |
| b | Anchor is `(parent.number, keccak(parent header), parent.stateRoot)`, with the pre-state verified against that root |
| c | Terminal is `(header.number, keccak(header), computed post-state root)`, and the computed root must equal `header.stateRoot` |
| d | Check `header.parentHash == anchorHash` and `header.number == parent.number + 1`. The circuit enforces only strictly increasing numbers, so contiguity comes from hash links plus this rule |
| e | Chain id comes from the compiled allow-list config the input's network name selects (`chiado` 10200, `gnosis` 100), never from a number in the witness |
| f | For the Gnosis statement, slots 39..63 are zero. The EEZ frame (schema `0x455A5631`, hash in slots 39..46) is not a Gnosis statement: the contract rejects it by schema (`BadSchema`) |
| g | The ELF behind the allow-list and behind `programVK` is the same audited build |

## The ABI is one function, one event and thirteen errors

```
submitRange(bytes publicValues, bytes proof, bool isAggregate)
event RangeVerified(uint64 indexed anchorNumber, uint64 indexed terminalNumber,
  bytes32 anchorHash, bytes32 terminalHash, bytes32 terminalStateRoot,
  bool isAggregate, bytes32 proofSystem)
```

| Item | Detail |
|---|---|
| `publicValues` | 256-byte v1 stream; the contract builds the 512-byte verifier form |
| `proof` | Opaque bytes forwarded to the verifier: `abi.encode(bytes32[211])` for the blake3 pilfflonk adapter, 24 words for the mock |
| Errors | `ZeroVerifier`, `ZeroPoster`, `DuplicateKeys`, `ZeroChainId`, `ZeroKey`, `ProgramKeysEqual`, `NotPoster`, `ChainIdMismatch`, `AnchorMismatch`, `NotAscending`, plus `BadLength`, `BadSchema`, `NonZeroPadding` from `PublicValuesV1` |
| Views | `chainId`, `programVK`, `rootC`, `recurserVK`, `verifier`, `poster`, `proofSystem`, `terminalNumber`, `terminalHash`, `terminalStateRoot` |
| State written | Terminal number, hash and state root, after the verify call |
| Gas | `docs/rollup/wrapper.md` (One verify costs about 307k gas) and `contracts/README.md`; the first real submission on Sepolia cost 490,008 gas |
