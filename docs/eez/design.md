# EEZ proof system design

History: this page records the first design, a timeless ordinary-only guest program. The live and blob profiles are built and proved since (`docs/rollup/eez_guest.md`, `docs/rollup/eez_two_of_two.md`); the statement table below and the scope rows marked not built describe that first version.

Pins: eez-core-protocol `f1535a3d`, eez-rollup0 `4c20a5bb`, provers `a1516ec0`. Field-level reference for the guest is `docs/rollup/eez_guest.md`; this page records what was decided and why.

## Statement

The guest proves one 32-byte value, `P = publicInputsHash`, for the single canonical batch that a valid window implies.

| # | Claim |
|---|---|
| S1 | The `EEZ1` envelope parses exactly; version 1; `rollupId != 0`; rules record valid |
| S2 | 1 to 64 blocks, each exact-RLP-decoded, header hash recomputed |
| S3 | The parent header of block 1 is in the witness; hashes and state roots link every block to its predecessor |
| S4 | Every block is valid under the EEZ rule set and the header rules below |
| S5 | No type 0x45 or 0x7e transaction, none sent from the system address |
| S6 | No `CrossChainCallExecuted` log emitted by EEZL2 |
| S7 | The last block has no transactions |
| S8 | `P` is the publicInputsHash of the single-anchor timeless calldata batch `hash(parent of block 1) -> hash(last block)` |

Statement in one line: a window of K valid EEZ blocks under rules R, from the state of block `a` to an empty block `t`, with no cross-chain activity, and `P` is the publicInputsHash of the batch `a -> t` whose callData is the window's canonical DA, for `rollupId` and the vkey derived from R and the deployment domain.

## Scope

First version: timeless, ordinary-only windows that end in an empty Sync block. The reference signer only settles such windows when they hold no effects, so the guest never accepts what the signer would refuse.

| Item | State |
|---|---|
| Ordinary transactions, calldata DA, single anchor | In scope |
| Terminal block empty | Required (S7): a non-empty terminal block without a 0x45 transaction fails the signer's effect binding |
| Windows over 64 blocks | Rejected by the guest and the server (RESOURCE_EXHAUSTED); `kRollupMaxBlocks` stays 64 |
| Blob DA, KZG | Built: guest packing and EIP-4844 proofs, `eez_input --blob`, service Finalize with `blobs`; proved 2 of 2 on the devnet |
| Inbound and outbound calls, 0x45 transactions, sourceHash, Sync reconstruction | History: not built in the first version, where S5 to S7 rejected any such window. Built since: the live profile (`docs/rollup/eez_guest.md`); outbound batches proved 2 of 2, inbound and mixed not reached on the devnet |
| Live profile (`customData` for `uint64.max`, posting context) | History: service side only in the first version. Built and proved since: 5 live outbound batches accepted 2 of 2 with real proofs |
| Single-proof-system pin (`proofSystems == [configured]`) | Service admission only, not in the statement; lets Zilkworm and ECDSA share a batch |

## publicInputsHash

`H` is keccak256, `u256(x)` a 32-byte big-endian word. Every field is a function of `(rollupId, vkey, blocks)`.

| Field | Value |
|---|---|
| `currentRoot`, `newRoot` | Block hashes: `keccak(H0)` (parent header of block 1) and hash of the last block |
| `entryHashes` | One element: `H(abi.encode(anchor entry))`, 544 bytes, `etherDelta = 0`, no calls, empty return data |
| anchor `rollingHash` | `H(H(0^32 ‖ u64be(rid) ‖ a) ‖ 0^32)` |
| `staticEntryHashes`, `blobHashes` | `[]` |
| `callData` | DA re-encoded from the validated blocks: container `0x00 0x02 ‖ u64le(rid) ‖ varint ‖ ops`, ops carry block count, tx counts, maximal beneficiary and extraData runs, tx bytes |
| `customDataHashes` | `[H(u256(rid) ‖ u256(0x40) ‖ u256(0))]` |
| `boundSender` | 20 zero bytes |
| `acc` | `H(0^32 ‖ u256(rid) ‖ vkey)` |

```text
shared = H(abi.encode(entryHashes) ‖ abi.encode(statics) ‖ abi.encode(blobs) ‖ H(callData)
           ‖ abi.encode(customDataHashes) ‖ boundSender)      // 372-byte preimage
P      = H(shared ‖ acc)
```

Hash equality on L1 forces the posted batch to equal the canonical one, so the guest needs no settlement calldata and no ABI decoder. DA is encoded, never decoded: `decode(encode(x)) == x`, so any L1 callData with the same keccak holds exactly these blocks.

## vkey and DOMAIN_V2

| Item | Value |
|---|---|
| `DOMAIN_V2` | `keccak256("ZILKWORM_EEZ_GUEST_V2")` |
| `vkey` | `keccak256(DOMAIN_V2 ‖ u256(l1ChainId) ‖ u256(uint160(eezRegistry)) ‖ keccak256(rules record))` |
| Registered as | The rollup manager's `verificationKey` for `ZilkwormProofSystem`; `eez_input --print-vkey` prints it |
| Why derived in the guest | EEZ's hash binds no chain id, registry or L2 rules; the vkey is the only per-deployment slot. Deriving it binds them without one ELF per deployment and without a circular program VK |

`programVK` is a constant of the deployed `ZilkwormProofSystem` and is not part of the vkey.

## EEZ1 envelope and rules record

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `EEZ1` |
| 4 | 4 | version, u32 LE, 1 |
| 8 | 8 | rollupId, u64 LE |
| 16 | 8 | l1ChainId, u64 LE |
| 24 | 20 | eezRegistry |
| 44 | 4 | rules length, u32 LE, 128 |
| 48 | 128 | rules record |
| 176 | rest | MFBD envelope, one single-block bundle per block, network name `eez` |

| Rules record offset | Field |
|---|---|
| 0 | l2ChainId |
| 8, 16, 24, 32 | shanghaiTime, cancunTime, pragueTime, osakaTime |
| 40, 41 | feeCollectorPresent, feeCollector (20 bytes) |
| 61, 81 | systemAddress `0xff..fe`, eezl2Address `0x4200..07` |
| 101, 109 | l2BlockTimeSecs, l2GasLimit (nonzero) |
| 117 | 11 reserved bytes, zero |

The envelope reuses `run_mfbd` multi-block linking and all-or-nothing commit unchanged. The host converts each `debug_executionWitness` result to MFBD with `z6m_json_witness_to_mfbd`; the guest re-verifies the witness, so the host is untrusted. The record fixes the fork schedule, so the vkey of a rollup is tied to it.

## Header rules

The deriver fixes these header fields; the guest checks each for every block (block 1 against the witness parent header).

| Field | Rule |
|---|---|
| timestamp | `parent.timestamp + l2BlockTimeSecs` |
| prev_randao | zero |
| gas_limit | `l2GasLimit` |
| parent_beacon_block_root | zero from Cancun |
| withdrawals | empty from Shanghai |
| requests_hash | sha256 of no requests, from Prague |
| beneficiary, extra_data | carried in the DA bytes, bound by `P` |

## Public-values layout

The statement uses the 64-slot frame of `docs/rollup/public_inputs.md` with its own schema word.

| ZisK slots | Content |
|---|---|
| 0 | schema `0x455A5631` |
| 1 to 38 | zero |
| 39 to 46 | `P`, bytes `4k..4k+3` in slot `39+k`, little-endian; output stream bytes 156..187 equal the hash bytes |
| 47 to 63 | zero |

Nothing is committed on failure. `ZilkwormProofSystem.publicValues` rebuilds the 512-byte verifier form from `P`, with the schema word, in the layout of the Gnosis frame. Keccak output is never all zero, so an empty output cannot match a real digest.

## Proof bytes

| Item | Value |
|---|---|
| Format | The ZisK pilfflonk calldata the program verifier takes (`docs/rollup/wrapper.md`); 6,752 bytes for the real verifier, 24 words (768 bytes) for the mock verifier |
| Verifier call | `verifier.verify(programVK, rootC, publicValues(P), proof)` |
| Failure | A rejecting verifier makes `verify` return false (EEZ reverts `InvalidProof`); a missing verifier still reverts |
| Server | `--proof-producer mock` returns the mock word; `zisk-resident` posts the input to `POST /v1/program` of a `z6m_prove_server` (`--prover-url`), requires a 6,752-byte proof, checks the public values against the emulator hash and the program VK against `--program-vk`, and gives up after `--zisk-prove-timeout-s` (default 120) |
| Size | Fits the Composer's 64 KiB reply cap |

## Trust and soundness notes

| Note | Detail |
|---|---|
| Accepted set | A subset of the signer's accepted set (D2); anything else commits nothing |
| Skipped signer checks | Each is either inside `P`, so any deviation fails `verify`, or an unhashed admission rule the signer itself treats as policy |
| Service checks | The server decodes `abi_calldata` (signer profile, entries `[anchor, outbound*, inbound*]`), requires the canonical encoding, and recomputes the digest from it with the same vkey, the versioned hashes and the live customData; this is a diagnostic and a refusal path, `P` already binds the calldata on L1 |
| Host untrusted | Witness conversion and `eez_input` are outside the proof; the guest re-checks MFBD, state roots and every rule |
| Header rules | The deriver's timestamp, prev_randao and gas_limit rules are checked in the guest, from the rules record |
| Requests hash | Under Prague the header's `requests_hash` must equal sha256 of no requests |
| Type 0x45 | Admitted only under a Rollup0 chain config; the mempool and spec paths reject it |
| Type 0x7e | Rejected because the decoder refuses unknown types, no rule names it |
| chainId 6290 | Selects the Rollup0 rules unless the config sets `"eez": false`, because the captured fixtures carry no flag |
| Window ownership | The statement `Window` owns the transaction bytes it commits instead of viewing the caller's buffer |
| Mock verifier | A devnet run with `MockZiskVerifier` accepts a word derived from `programVK`, `publicValues` and `rootC`, so it proves nothing; real ZisK proofs settle on the devnet with the real verifier (`running.md`) |
| Timing | A real ZisK proof (up to about 31 s with the resident prover) cannot meet the Composer's proof-time budget on a 12 s L1 slot; the devnet run uses 48 s slots (`running.md`) |
