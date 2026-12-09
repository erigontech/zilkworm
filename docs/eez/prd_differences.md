# PRD versus pinned code

PRD sections 3.2 and 8 against the pinned repositories, and what was built. Evidence is in the EEZ findings (core, rollup0, fixtures).

| PRD statement | Pinned code | What we did |
|---|---|---|
| 8.1: the verifier contract calls a Groth16 verifier with `publicInputsHash` as the only public input | EEZ does not specify the verifier; the hash is 256 bits, larger than the BN254 scalar field | Pilfflonk on BN254 (`docs/rollup/wrapper.md`). The hash travels as ZisK public values in slots 39 to 46 beside the schema word in slot 0, so no field reduction exists; `ZilkwormProofSystem` rebuilds the 512-byte verifier form |
| 3.2, 8.1: a proof is proof bytes the Composer accepts | The prover client requires a 65-byte ECDSA proof that recovers to the attester (`eez-prover-client` lib.rs:766) and reads `signer()` from the proof system | Composer patch on branch `zilk-eez-composer`: `EEZ_PROVERS ...=snark` skips ECDSA recovery, still binds the digest, and acts as a signerless quorum member. No `signer()` shim in the contract |
| 8.2: silent on timeouts | Hard-coded 5 s exchange deadline from Finalize to Proof | Composer patch adds `EEZ_PROVER_EXCHANGE_TIMEOUT_MS` |
| 8.5: a slower prover can serve timeless batches | The Composer's proof budget `EEZ_PROOF_TIME_MS` is capped below the 12 s L1 slot | A real ZisK proof (up to about 31 s with the resident prover) cannot meet it on 12 s slots. The devnet ran real proofs with 48 s L1 slots and a larger `proof_time` (10 batches settled, `running.md`); the mock-verifier run remains for 12 s slots |
| 8.4: customDataHashes undefined | `keccak256(abi.encode(uint64 rollupId, bytes customData))` per rollup; `customData` is empty only for `getCustomData(0)` | Timeless profile: `customData` empty, `blockNumber == 0`. A live batch (`uint64.max`) hashes differently and is rejected |
| 8.1: the guest runs settlement checks | The checks are the signer SPEC sections 6 to 11, a larger surface than hashing | Window checks (S1 to S7) are in the guest. Admission, quotas, calldata shape and blob rejection are in the service. The guest takes no calldata; L1 hash equality binds it. Inbound, outbound and blob checks are not built |
| 8.4: do not copy the hash definition from the PRD | The PRD's `keccak256(a, b, ...)` is not a plain encoding: three `abi.encode(bytes32[])`, one hash, one array, a 20-byte address, then a packed pair | Implemented from `EEZ.sol`; 14 vectors and 30 hashes generated from a real `postAndVerifyBatch` match the C++ and the Python oracle |
| 8.4: rollupUpdates correctness is circuit-only | `currentRoot` and `newRoot` are block hashes, not state roots | The guest takes them from `keccak(parent header)` and the last block's hash |
| 8.4: no domain separation | Confirmed | Domain tag `ZILKWORM_EEZ_GUEST_V2` plus L1 chain id, registry and rules hash in the derived vkey |
| 8.6: streaming conformance vectors are in the provers repo | Primary home is `eez-rollup0/crates/eez-control-rpc/conformance/`; the provers copy is byte-identical | Replay from the rollup0 copy with a patched replayer (digest equality replaces ECDSA recovery). Our own vectors: `zilk_core/core/eez/testdata/` (public inputs), `zilk_core/dev/eez/testdata/` (devnet and captured windows, DA), `rollup/vectors/gen_eez_public_inputs_v1.py` (oracle) |
| 8.6: replay `evm-golden/execution.json` through Zilkworm | The file has genesis alloc and blocks, no witnesses | `eez_golden` builds tries from the alloc and replays all nine scenarios |
| 8.3: block hooks pinned to the Merge | Also: nonzero parent beacon root and withdrawals are rejected, not skipped; EIP-4788 start-of-block call skipped | Rejected in the rule set; the 4788 call is skipped under EEZ rules |
| 8.3: Amsterdam rejected | `amsterdamTime` or `bogotaTime` in the config | Rejected at config load |
| 8.3: fees to a genesis fee collector | Only when `feeCollector` is configured, London or later, nonzero | `feeCollector` is a rules-record field |
| Not in the PRD: header rules | The deriver fixes timestamp, prev_randao and gas_limit | Checked in the guest, a stricter rule than PRD section 8 names (V2 rules record) |
| Not in the PRD: requests hash | reth compares `requests_hash` with the header from Prague | Guest requires sha256 of no requests |
| Not in the PRD: terminal block | The signer settles an ordinary-only window only if it ends in an empty block | S7 |
| 8.5: calldata settlement | Confirmed; blob profile needs KZG in the prover | Blob batches are built and settled: 30 timeless blob batches accepted 2 of 2 with real proofs on the devnet |
| 8.2: optional operations may return UNIMPLEMENTED | The Composer falls back to Begin plus backfill, inside the 5 s deadline | Resume, Rewind, Cancel and subrange Finalize are implemented, 21 of 21 conformance cases |
| 8.2: 64 KiB reply cap | Client decode limit 64 KiB; reference signer replies at most 1024 bytes | Rejected messages kept short; pilfflonk calldata fits |
