# The settlement contract accepts a range only when every required leg verifies it

The live L1 contract is `contracts/src/GnosisRangeVerifierMulti.sol`: 2 of 2, a ZisK leg and an Airbender leg. The legs, their adapters and measurements are in `two_of_two.md`. Public values: `public_inputs.md`. ZisK proof system: `wrapper.md`. The single-leg `GnosisRangeVerifier` is the earlier slice; the last section says what of it still applies.

## The contract accepts a range under pinned keys per leg

`submitRange` accepts a range iff at least `threshold` legs verify a proof that shows Gnosis execution from the stored terminal block to the new terminal block, all over the same 256-byte public values. Each leg pins `(programVK, rootC)` for a block proof and `(recurserVK, recurserVK)` for an aggregate, immutable in the constructor. Any supplied proof that fails reverts the call.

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

Tests are in `contracts/test/GnosisRangeVerifierMulti.t.sol` unless named otherwise.

| Attack | Check | Test |
|---|---|---|
| Replay of a submitted range | Anchor must equal the stored terminal: `AnchorMismatch` | `test_replayRejected` |
| Wrong anchor (gap, other fork) | Same check on number, hash and state root | `test_replayRejected`; per field in `GnosisRangeVerifier.t.sol` (`test_onlyAnchor*Differs`), same code |
| Wrong chain | `chainId` in the public values must equal the immutable: `ChainIdMismatch`. The fold circuit only requires both inputs to carry the same chain id | `test_chainIdMismatchRejected`; circuit vectors `a_chain_wrong`, `b_chain_wrong` |
| Tampered public values | Each leg's digest or statement changes, so its verifier rejects | `test_tamperedPublicValuesRejected` |
| One leg's proof of other public values | That leg's verifier rejects | `test_ziskProofOfOtherPublicValuesRejected`, `test_airbenderProofOfOtherPublicValuesRejected` |
| Fewer legs than the threshold | `BelowThreshold` | `test_ziskAloneRejected`, `test_airbenderAloneRejected`, `test_noProofsRejected` |
| Wrong number of proof entries | `ProofCountMismatch` | `test_proofCountMismatch` |
| Aggregate bit above the last leg or on a skipped leg, or on a leg with no recurser key | `BadAggregateMask`, `NoAggregateKey` | `test_aggregateMask` |
| Proof of another Airbender program, or another wrap verifier | Adapter: `ProgramMismatch`, `WrapVerifierMismatch` | `test_airbenderProgramMismatch`, `test_airbenderWrapMismatch` |
| Bad length, schema or padding | `PublicValuesV1.decode`: `BadLength`, `BadSchema`, `NonZeroPadding` | `test_badSchemaRejected`; `GnosisRangeVerifier.t.sol` `test_decodeRejectVectors`, `test_everyPaddingByteRejected` |
| Empty or reversed range | `terminalNumber > anchorNumber`: `NotAscending` | `test_notAscendingRejected` |
| Non-poster | `msg.sender == poster`: `NotPoster` | `test_nonPosterRejected` |
| Bad constructor | `ZeroChainId`, `ZeroPoster`, `BadLegCount` (0 or over 8 legs), `BadThreshold`, `ZeroVerifier`, `ZeroKey`, `ProgramKeysEqual`, `DuplicateKeys`, `DuplicateVerifier`, `DuplicateProofSystem` | `test_constructorChecks` |
| Real ZisK proof of the wrong length, mock proof on a real deployment | ZisK adapter: `BadProofLength`; padded, the real verifier rejects it (`InvalidProof`) | `UpstreamPilfflonkProof.t.sol` `test_wrongLengthRejectedByAdapter`; `GnosisRangeVerifier.t.sol` `test_mockProofRejectedByRealVerifier` |

Run `forge test -vv` in `contracts/`, and `FOUNDRY_PROFILE=airbender forge test -vv` for the Airbender tests.

## Deployment-time choices are trust assumptions

| Item | Detail |
|---|---|
| Per leg: verifier address, `programVK`, `rootC`, `recurserVK` | Set at deployment. A consumer reads `leg(i)` and checks it against the pinned verifiers and the published keys (`STATUS.md`, "Keys of the running guest program") |
| `threshold`, `legCount`, `poster`, `chainId` | Set at deployment; readable views |
| Always-accept verifier | Not forbidden on chain. A deployment with one is valid to the contract |
| Proof system of a leg | Not in the event; `leg(i).verifier.proofSystem()` names it, and the constructor refuses two legs with the same one |

## The mock verifier is bound to local chains

| Guard | Detail |
|---|---|
| Constructor | `MockZiskVerifier` reverts with `NotLocalChain` unless `block.chainid` is 31337 (anvil) or 7331 (the EEZ devnet L1) (`test_mockConstructorOffAnvilReverts`) |
| Deploy script | `contracts/script/DeployAndSubmit.s.sol` requires chain 31337 before it deploys a mock |
| Visibility on chain | `proofSystem()` of the leg's verifier returns `mock` |
| Proof format | Word 0 is `bytes32("GNL3-MOCK-PROOF-V1")`, word 1 the digest, words 2..23 zero |

The script check is skipped when a verifier address is passed in. The constructor guard is the one that cannot be bypassed.

## Deployment needs these checks before the first submission

| Leg | Check | Why |
|---|---|---|
| ZisK | The allow-list has exactly one entry, equal to the leg's `programVK` | An empty list accepts block proofs from any program; another entry makes the two paths accept different programs (`aggregator.md`) |
| ZisK | `getRootCVadcopFinal() == rootC` on the verifier, and the verifier address has code | Otherwise block proofs verify under another VadcopFinal setup, or the call is vacuous |
| ZisK | `recurserVK` equals the VK printed by `cargo-zisk setup --aggregation`, and the `programVK` baked into the generated `recurser_aggregator.circom` equals the leg's `programVK` | A stale release ELF or a same-named package bakes a different VK (`cli/src/commands/user/recurser_common.rs@v1.4.0-alpha:24-30`) |
| ZisK | The TOML passes `rollup/circuits/aggregations/check_config.sh` | Catches placeholder, empty and multi-entry allow-lists before setup; it checks the name only |
| Airbender | The leg's `rootC` equals the wrap verifier's code hash, and the setup data's code hash matches `contracts/airbender/setup.json` | The adapter enforces the first on every call; the live loop checks both at start (`live_loop.md`) |
| Airbender | The leg's `programVK` equals the joined range key of the running guest program (`two_of_two.md`, "The Airbender leg joins two 5-block batches inside the proof") | The adapter compares it with the wrap's `auxInput` |

## An accepted range proves a bounded statement

| Item | Detail |
|---|---|
| Assumptions | Sound ZisK and Airbender stacks, and honest deployment constants: legs, keys, ZisK allow-list equal to `{programVK}`, initial anchor, poster |
| ZisK block proof path | Program `programVK` under `rootC` output exactly the 64 slots of the public values |
| ZisK aggregate path | There exist k >= 2 runs of the allow-listed program, each with the schema, one chain id shared by all runs, zero padding, u32 slots 0..38 and `anchorNumber < terminalNumber`. For consecutive runs, `Li.terminal == Li+1.anchor` on number, hash and state root. The public values are the anchor of `L1` joined with the terminal of `Lk` |
| Airbender leg | The wrap's `auxInput` is the pinned program key and its `publicInput` is `keccak256` of the 256-byte public values (`two_of_two.md`) |
| Contract, every range | The chain id equals the deployment's, the anchor equals the stored terminal, and the terminal is above the anchor |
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
| g | The program behind each leg's keys is the same audited build |

## The ABI is one function, one event and twenty-one errors

```
submitRange(bytes publicValues, bytes[] proofs, uint256 aggregateMask)
event RangeVerified(uint64 indexed anchorNumber, uint64 indexed terminalNumber,
  bytes32 anchorHash, bytes32 terminalHash, bytes32 terminalStateRoot,
  uint256 verifiedLegs, uint256 aggregateLegs)
```

| Item | Detail |
|---|---|
| `publicValues` | 256-byte v1 stream, the same for every leg; the contract builds the 512-byte verifier form |
| `proofs` | One entry per leg in leg order; an empty entry skips the leg. ZisK: `abi.encode(bytes32[211])`; Airbender: the wrap calldata |
| `aggregateMask` | Bit i set when `proofs[i]` is an aggregate (recurser keys) |
| Event | `verifiedLegs`: bit i set when leg i verified; `aggregateLegs`: the mask |
| Errors | `ZeroVerifier`, `ZeroPoster`, `ZeroChainId`, `ZeroKey`, `DuplicateKeys`, `ProgramKeysEqual`, `BadLegCount`, `BadThreshold`, `DuplicateVerifier`, `DuplicateProofSystem`, `NotPoster`, `ChainIdMismatch`, `AnchorMismatch`, `NotAscending`, `ProofCountMismatch`, `BadAggregateMask`, `NoAggregateKey`, `BelowThreshold`, plus `BadLength`, `BadSchema`, `NonZeroPadding` from `PublicValuesV1` |
| Views | `chainId`, `poster`, `threshold`, `MAX_LEGS` (8), `legCount`, `leg(i)`, `terminalNumber`, `terminalHash`, `terminalStateRoot` |
| State written | Terminal number, hash and state root, after every leg's verify call |
| Gas | 4,625,304 per 2 of 2 range on Sepolia, almost all calldata (`two_of_two.md`, "Gas and sizes") |

## The single-leg contract is the earlier slice (history)

`contracts/src/GnosisRangeVerifier.sol` takes one ZisK proof: `submitRange(bytes publicValues, bytes proof, bool isAggregate)`, and its `RangeVerified` event carries `isAggregate` and `proofSystem`. It holds the same anchor, chain and order checks and the same poster rule. It was deployed on Sepolia by hand from 2026-12-04 to 2026-12-07 (first real submission 490,008 gas; records in `settlement_deployments.md`) and is still what `live_loop.md` strict mode with `--legs zisk` deploys on a local anvil. Its tests are `contracts/test/GnosisRangeVerifier.t.sol` and `UpstreamPilfflonkProof.t.sol`.
