# EEZ statement of the rollup guest program

The rollup guest program is one ZisK ELF with one program VK. Given an MFBD input it proves a Gnosis range ([public_inputs.md](public_inputs.md)); given an `EEZ1` envelope it proves one EEZ `publicInputsHash` for a window of Rollup0 blocks. The input magic selects the statement, and the chain config the input carries selects the rules.

| Input | Statement | Rules | Networks accepted in the bundles |
|---|---|---|---|
| `MFBD` | Gnosis range, schema `0x474E5631` | Gnosis allow-list (`chiado`, `gnosis`) | `chiado`, `gnosis` |
| `EEZ1` | EEZ batch, schema `0x455A5631` | built from the envelope's rules record | `eez` |

The chain id alone does not identify an EEZ rollup: fork times, block time, gas limit and fee collector come from the rules record, so the envelope carries them.

## Statement

For an `EEZ1` envelope the guest commits the 32-byte `P` only if every row holds. Otherwise the committed public values are all zero: the ZisK runtime ignores `main`'s return value and halts 0 (`prover/guest_zisk/src/zisk_runtime.cpp`, the `syscall_halt(0)` after `main()`), so a rejected input is a provable run with no schema word, and every verifier rejects it by the schema word.

| # | Claim |
|---|---|
| S1 | Envelope parses exactly, version 1 or 2, `rollupId != 0`, rules record valid, settlement record valid (version 2) |
| S2 | 1 to 64 blocks, each exact-RLP-decoded, header hash recomputed |
| S3 | The parent header of block 1 is in the witness, the hash chain and state roots link every block to its predecessor |
| S4 | Every block is valid under the EEZ rule set built from the rules record: the deriver's header fields (below) and, from Prague, `requests_hash` equal to sha256 of no requests |
| S5 | No block before the last holds a type 0x45 transaction or one sent from the system address |
| S6 | No receipt log of a block before the last is `CrossChainCallExecuted` emitted by EEZL2 |
| S7 | The last block is empty, or (live only) is the execution groups of [Live profile](#live-profile) |
| S8 | `P` is the publicInputsHash of the batch `[anchor, effects...]`, calldata or blob profile; live binds `customData = abi.encode(uint256 timestamp, l1Parent)` |
| S9 | Blob profile: n equals `ceil((len(stream) + 1) / 126976)` and every packed blob passes EIP-4844 `verify_blob_kzg_proof` against its commitment |

`P` is built from `(rollupId, vkey, blocks)` and, for blobs, the commitments, so the guest needs no settlement calldata. The DA stream is re-encoded from the validated blocks (beneficiary and extraData runs, transaction bytes as in the transaction trie), never decoded.

## Live profile

The live flag admits execution groups in the last block (eez-proof-signer SPEC sections 8 to 12). A live envelope needs a nonzero L1 parent. A live batch with an empty last block proves the anchor alone with the live custom data.

| Item | Rule |
|---|---|
| Groups | outbound: `loadExecutionTable` (0xbf2eebd3) 0x45 then one user transaction; inbound: `executeIncomingCrossChainCall` (0xc3fb5f3d) 0x45. Outbound groups first, every transaction in a group, any other shape rejects |
| System transactions | target `0x4200..07`, succeed, and equal their rebuild byte for byte: chainId, `sourceHash = keccak(abi.encode("SOURCE_ENTRY_V1", l2ChainId, l1Parent, k))` for group k, gas `min(2^24, gasLimit - cumulativeGas)`, value, input |
| Checkpoints | candidate hash = the last header with the prefix's state root, transactions root, receipts root, bloom and gasUsed; one before the first group and one per group end; the last equals the block hash |
| Prefix state roots | the last bundle re-executed from a fresh copy of its bytes with the transaction list cut at each inner checkpoint; the full block uses the main run's root |
| Outbound entry | from the six-field event, its L1 target from `authorizedProxies[proxy]` (EEZL2 slot 0): `etherDelta = -value`, one L2-to-L1 call, rolling `CALL_END(CALL_BEGIN(l1Seed, callHash), true, loadReturnData)` |
| Inbound entry | `proxyEntryHash` = call hash, `etherDelta = +value`, rolling `l1Seed(updates, callHash)`, returnData from the delivery |
| State chain | anchor `newRoot` = first candidate; entry k runs from candidate k to candidate k+1 |
| DA | terminal projection keeps the user transactions only; per group `03 ‖ 04 call ‖ 06/07 ‖ 0a` actions appended to the stream |

| Cost | Value |
|---|---|
| Extra executions | one re-run of the last block per group (the pre-execution prefix and each inner group end) |
| Extra memory | one copy of the last bundle, live only |
| Gnosis and non-live EEZ | none: no copy, no re-run |

## Blob profile

| Step | Rule |
|---|---|
| Stream | the calldata stream, then `0x01` CloseBlobStream, zero padded to `n * 126976` bytes |
| Packing | per 32-byte field element: byte 0 zero, stream byte k of the 31-byte chunk at offset `31 - k`; 4096 elements per blob (`eez-payload-codec` container.rs `pack_blobs`) |
| Binding | `verify_blob_kzg_proof(blob, C, pi)`: challenge `sha256("FSBLOBVERIFY_V1_" ‖ u128be(4096) ‖ blob ‖ C) mod r`, barycentric evaluation over the bit-reversed 4096th roots of unity of 7, then the precompile 0x0a pairing check |
| P | `blobHashes` = the n versioned hashes `0x01 ‖ sha256(C)[1:]`, `callData` empty |
| Cost | zero field elements are skipped; the root table is built only when more than 1/6 of the elements are nonzero |
| Steps per blob | about 0.8 M ziskemu steps, about 24 M Airbender cycles |
| 32-bit limbs (Airbender) | blst field elements are copied with memcpy, small constants come from scalar bytes, `eez_blob.cpp` is built with `-fno-strict-aliasing`; `eez_blob_limb32_check` checks the vector on blst with 32-bit limbs under LTO |

The blob bytes are never guest input: the guest packs them itself, so a wrong commitment or proof fails the pairing.

## Input

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `EEZ1` |
| 4 | 4 | version, u32 LE, 1 or 2 |
| 8 | 8 | rollupId, u64 LE |
| 16 | 8 | l1ChainId, u64 LE |
| 24 | 20 | eezRegistry |
| 44 | 4 | rules length, u32 LE, 128 |
| 48 | 128 | rules record |
| 176 | rest | version 1: MFBD envelope, one single-block bundle per block, network name `eez` |

Version 2 inserts a settlement record before the MFBD envelope.

| Offset | Size | Field |
|---|---|---|
| 176 | 1 | flags: bit 0 live, bit 1 blob, other bits zero |
| 177 | 32 | intended L1 parent hash, zero unless live |
| 209 | 4 | blob count n, u32 LE: 0 without blob, 1 to 16 with blob |
| 213 | 3 | zero, so the MFBD envelope stays 8-byte aligned |
| 216 | 96 n | per blob: KZG commitment (48), KZG proof (48) |
| 216 + 96 n | rest | MFBD envelope |

A version 2 envelope with no flags proves the same `P` as version 1.

Rules record (128 bytes): l2ChainId, shanghaiTime, cancunTime, pragueTime, osakaTime (u64 LE each, offsets 0 to 39), feeCollectorPresent (offset 40), feeCollector (41), systemAddress `0xff..fe` (61), eezl2Address `0x4200..07` (81), l2BlockTimeSecs (u64 LE, 101), l2GasLimit (u64 LE, 109), 11 reserved zero bytes (117). Both new values must be nonzero.

The record fixes the fork times of the chain. A window that crosses a fork is proven under the one schedule the record states, so the vkey of a rollup is tied to its schedule.

## Header fields

The deriver (`eez-deriver` deriver.rs:843-877, `BUILDER_GAS_LIMIT` in eez-driver lib.rs:31) fixes these header fields; the guest checks each for every block, block 1 against the witness parent header.

| Field | Rule | Source |
|---|---|---|
| timestamp | `parent.timestamp + l2BlockTimeSecs` | deriver.rs:843-846 |
| prev_randao | zero | deriver.rs:875 |
| gas_limit | `l2GasLimit` (30,000,000) | deriver.rs:876 |
| parent_beacon_block_root | zero from Cancun (rule set) | deriver.rs:877-879 |
| withdrawals | empty from Shanghai (rule set) | deriver.rs:880-882 |
| beneficiary, extra_data | carried in the DA bytes, so bound by `P` | deriver.rs:874, 883 |
| requests_hash | sha256 of no requests from Prague (reth compares with the header) | block.rs:139-158 |
| difficulty, nonce, ommers, base fee, blob gas | Merge rule set | |

## vkey

`vkey = keccak256(DOMAIN || u256(l1ChainId) || u256(eezRegistry) || keccak256(rules record))` with `DOMAIN = keccak256("ZILKWORM_EEZ_GUEST_V2")`. Register it as the rollup's `verificationKey` for the Zilkworm proof system. `eez_input --print-vkey` prints it from the same inputs.

## Public values

The EEZ statement uses the same 64-slot frame as a Gnosis range, with its own schema word, so a proof of one statement never verifies as the other.

| Slots | Content |
|---|---|
| 0 | schema `0x455A5631` |
| 1 to 38 | zero |
| 39 to 46 | `P`, bytes `4k..4k+3` in slot `39+k` little-endian, so stream bytes 156..187 equal the hash bytes |
| 47 to 63 | zero |

`ZilkwormProofSystem.publicValues(P)` rebuilds this frame in the 512-byte verifier form; `GnosisRangeVerifier` and the fold circuit require schema `0x474E5631` and reject it.

## Build and run

| Step | Command |
|---|---|
| Guest ELF | `make z6m_guest_zisk_rollup` (`prover/guest_zisk/build-rollup/z6m_guest.elf`), the same ELF as for Gnosis ranges |
| Native runner and host tools | `make zisk-rollup-ref` (`state_transition`, `eez_input` in `build-zisk-ref-rollup/zilk_core/dev/cli`) |
| Input from a signer window | `eez_input --fixture DIR --rollup-id N --l1-chain-id N --registry 0x.. --l2-block-time S [--l2-gas-limit G] --out FILE [--zisk-frame]` (the chain config keys `l2BlockTimeSecs` and `l2GasLimit` are read when the flags are absent; gas limit defaults to 30,000,000) |
| Blob input | add `--blob [--blob-out DIR] [--kzg-setup FILE]`: version 2, commitments and proofs computed on the host, prints the versioned hashes and `P`; `--blob-out` writes `blob-<i>.bin`. `--v2` writes version 2 without flags; `--live --l1-parent 0x..` sets the live flag and parent |
| Execute | `ziskemu -e z6m_guest.elf -i FILE.zin -o out.bin -m` (`.zin` is `--zisk-frame` output) |
| Vector check | `tools/scripts/eez_guest_check.py` |

The host converts each `debug_executionWitness` result to MFBD with `z6m_json_witness_to_mfbd` and chains the bundles; the guest re-verifies everything, so the host stays untrusted.

## Proof producers

`eez_prover_server` runs the guest program in `ziskemu` on Finalize, then a producer turns the same `.zin` input into the on-chain proof. `mock` returns a 768-byte word for `MockZiskVerifier`; `zisk-resident` returns the 6,752-byte proof the `ZilkwormProofSystem` verifies, after checking the public values against the emulator hash.

| Producer | How it proves | Finalize to proof, devnet (p50 / max) |
|---|---|---|
| `mock` | 768-byte word for `MockZiskVerifier`, no GPU | about 1.3 s (emulator only) |
| `zisk-resident` | posts the input to `POST /v1/program` of a `z6m_prove_server` whose `--guest-elf` is the rollup guest program (the one it proves block ranges with); the resident ZisK prover holds it, so no prover starts per batch | 16.0 s / 30.7 s |

| Flag | Producer | Meaning |
|---|---|---|
| `--prover-url http://127.0.0.1:PORT` | `zisk-resident` | the prove server, loopback only (usually an SSH tunnel); the sha256 of `--elf` is sent and the server refuses another ELF |
| `--program-vk 0x..` | `zisk-resident` (required) | reject a proof whose program VK differs; it is the rollup guest program's VK, the same one `GnosisRangeVerifier` pins |
| `--zisk-prove-timeout-s N` | `zisk-resident` | give up after N seconds (default 120) |

The resident stages on the devnet (14 batches): queue 4.1 s p50 (18.9 s max, waiting behind a Gnosis block proof), prove 6.8 s, wrap 3.7 s, export 0.06 s. The program job API is in [proving_api.md](proving_api.md).

## Finalize with blobs and a live context

`eez_prover_server` serves the blob and live profiles of the signer (SPEC sections 7 and 12) when the real backend is used. The fake backend still answers UNIMPLEMENTED.

| Request | Service rule | Refusal |
|---|---|---|
| `blobs` nonempty | `abi_calldata` is required; the decoded `callData` is empty; `blobIndices == [0..n)` with `n == len(blobs)`; at most 16 blobs of exactly 131072 bytes | INVALID_ARGUMENT (size, count, missing calldata), FAILED_PRECONDITION (indices, callData, count) |
| `blobs` | `eez_input --blob-in DIR` packs the window itself and refuses (exit 3) any physical blob that is not the guest packing | FAILED_PRECONDITION |
| `blobs` | commitments and proofs come from `rollup/kzg` inside `eez_input`; the service reads the versioned hashes it prints and folds them into its own digest | INTERNAL if the tool fails or prints another count |
| `posting_context` | `blockNumber == uint64.max`; parent hash nonzero; `chain_id` and `parent_number` zero; `target_timestamp` equals the terminal L2 header timestamp; `--live --l1-parent` goes to `eez_input` | INVALID_ARGUMENT (shape), FAILED_PRECONDITION (selector, timestamp) |
| No context | `blockNumber == 0`; a live selector without context, or a context with the timeless selector, is refused | FAILED_PRECONDITION |
| Digest | `P` over the decoded entry hashes, the versioned hashes and `customData = abi.encode(uint256(timestamp), parent)` must equal the guest `P` | FAILED_PRECONDITION, no proof |

`decode_settlement` reads the full `postAndVerifyBatch` ABI and requires the canonical re-encoding. Profile rules 1 to 10 are enforced, and the entries must be `[anchor, outbound*, inbound*]`.

| Entry | Shape checked by the service |
|---|---|
| Anchor (first) | zero proxy hash, no calls, empty returnData, etherDelta 0, rolling hash equal to the L1 seed |
| Outbound | zero proxy hash, one call (revertNextNCalls 0, not static, gas 0, source rollup this rollup, source not the system address), empty returnData, etherDelta at most 0 |
| Inbound | nonzero proxy hash, no calls, etherDelta at least 0, rolling hash equal to the L1 seed |
| All | one update of this rollup, `U[i].current == U[i-1].new`, destination this rollup, success, no expected L1 to L2 calls, `immediateEntryCount` the leading run of zero proxy hashes |

The service cannot rebuild effects from the window. The guest builds the entries from execution, so a service that decodes entries the guest did not build gets a `P` mismatch and no proof. `eez_input --live --blob-in DIR` accepts a terminal block with 0x45 groups: the host cannot build their DA actions, so it commits to the physical blobs of `DIR`, and the guest accepts only if its own packing of the executed groups equals them.

## Vectors

| Vector | Check |
|---|---|
| Captured devnet window 79..84 | Conformance digest `0x2ee766eb..41d9` from the raw attester vkey, 42-byte DA, anchor entry and rolling hash against `postbatch.hex` |
| Same window, subranges | Native and emulator `P` equal the stdlib Python oracle `rollup/vectors/gen_eez_public_inputs_v1.py` |
| Outbound window 626..630 | DA with real transactions equals the Rust `eez-payload-codec` output |
| Settlement vectors | `contracts/it/fixtures/eez_blob_window.json` (real guest `P` of a blob batch of devnet 211..216, live digests) and `eez_effect_vectors.json` (entries with an outbound and an inbound effect), read by `eez_prover_tests` and by `contracts/it` through the real EEZ |
| Blob windows 79..84, 82..84, devnet 211..216, 217..222 | Native and emulator `P` equal the oracle given the versioned hashes; the oracle's own packing equals the physical blobs |
| KZG | `eez_blob_test`: consensus-spec `verify_blob_kzg_proof` vectors (29), host commitment and proof equal on the 9 valid ones |
| Live, empty last block | windows 79..84, 84, devnet 211..216, 217..222, blob 79..84: native and emulator `P` equal the oracle with `--live`; another L1 parent changes `P` |
| Reference numbers | `eez_effects_test`: rolling hash and public-inputs vectors of `eez-protocol`, action manifests of `eez-payload-codec`, the sourceHash oracle; the Python oracle `--selftest` checks the same |
| Effects | `eez_effects_test`: a synthetic `[load, user, delivery]` block gives the oracle's entries, actions and `P`; tampered sourceHash, gas or chainId, unpaired load, mixed order, group without live, failed system transaction, unauthorized proxy, nonzero callGas, missing event, 0x45 in an earlier block are rejected |
| Checkpoints | `eez_checkpoint_probe`: prefix roots of 630 (after tx 2, 4, 5) and 2175 (1, 2, 3) equal the recorded ones |
| Captured batches | `testdata/capture-*` (timeless blob 205..210, live 211..216 with 2 inbound and 1 outbound group, live 217..222 with 1 outbound group): guest `P` equals the service digest of the signer's calldata under the derived vkey, and that calldata under the signer's raw vkey equals the digest the signer signed (`eez_prover_tests` `Captured*`, `eez_guest_check` `cap_*`) |
| Captured negatives | one flipped blob byte, other or flipped commitment, flipped proof, other L1 parent, live flag cleared, 0x45 source hash or chain id changed with the transactions root fixed, gas above the system cap, a group in an intermediate block: native run exits nonzero; on ZisK, all-zero public values |
| Negatives | Link, tampered RLP and witness, bad envelope, K out of range, wrong network, non-empty terminal block, wrong commitment or proof, wrong n, cut record, nonzero flag bits: native run exits nonzero; on ZisK, all-zero public values |

## Host builds

| Item | Behavior |
|---|---|
| Type 0x45 | `Z6M_EEZ` is ON in native builds, but only a chain config with the Rollup0 rules admits a native transaction; `pre_validate_transaction` without the `eez` argument (mempool, spec pass) rejects it |
| chainId 6290 | A chain config with chainId 6290 and no `eez` key selects the Rollup0 rules, because the captured fixtures rely on it; `"eez": false` opts out |
| Type 0x7e | Rejected only because the transaction decoder refuses unknown types; no rule in the statement names it |

## Not covered

Reentrant and static calls, failed calls, `revertNextNCalls`, more than one call per group and the single-proof-system pin are outside this profile; windows needing them are rejected or checked by the service. A window whose last block holds groups needs the physical blob on the host (`eez_input --live --blob-in`), because the host cannot rebuild the groups' DA actions; the guest still packs the blob itself and accepts only if it equals the physical one.

## Devnet captures

| Capture | Kind | Entries |
|---|---|---|
| `capture-timeless-blob-205-210` | timeless, 1 blob | anchor |
| `capture-live-both-211-216` | live, 1 blob, 2 inbound deliveries and 1 outbound pair | 4 |
| `capture-live-out-217-222` | live, 1 blob, 1 outbound pair | 2 |

For each capture the guest's `P` (native and ziskemu) equals the service digest, and with the signer's raw vkey the same calldata gives the `publicInputsHash` the reference signer signed. 26 captures of one devnet run passed the same checks; three are committed.

## Host KZG

`rollup/kzg/blob_kzg.{hpp,cpp}` (host only) computes `blob_to_kzg_commitment` and `compute_blob_kzg_proof` over blst. The setup is `rollup/kzg/g1_lagrange_4096.bin`, the 4096 G1 Lagrange points of c-kzg `trusted_setup.txt` (sha256 `d39b9f2d..26b7`) written by `tools/scripts/kzg_g1_lagrange_bin.py`; its sha256 `52c7615a..960b` is checked at load.
