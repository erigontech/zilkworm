# EEZ statement of the rollup guest program

The rollup guest program is one ZisK ELF with one program VK. Given an MFBD input it proves a Gnosis range ([public_inputs.md](public_inputs.md)); given an `EEZ1` envelope it proves one EEZ `publicInputsHash` for a window of Rollup0 blocks. The input magic selects the statement, and the chain config the input carries selects the rules.

| Input | Statement | Rules | Networks accepted in the bundles |
|---|---|---|---|
| `MFBD` | Gnosis range, schema `0x474E5631` | Gnosis allow-list (`chiado`, `gnosis`) | `chiado`, `gnosis` |
| `EEZ1` | EEZ batch, schema `0x455A5631` | built from the envelope's rules record | `eez` |

The chain id alone does not identify an EEZ rollup: fork times, block time, gas limit and fee collector come from the rules record, so the envelope carries them.

## Statement

For an `EEZ1` envelope the guest commits the 32-byte `P` only if every row holds. Otherwise it exits nonzero and commits nothing.

| # | Claim |
|---|---|
| S1 | Envelope parses exactly, version 1, `rollupId != 0`, rules record valid |
| S2 | 1 to 64 blocks, each exact-RLP-decoded, header hash recomputed |
| S3 | The parent header of block 1 is in the witness, the hash chain and state roots link every block to its predecessor |
| S4 | Every block is valid under the EEZ rule set built from the rules record: the deriver's header fields (below) and, from Prague, `requests_hash` equal to sha256 of no requests |
| S5 | No block holds a type 0x45 transaction or one sent from the system address |
| S6 | No receipt log is `CrossChainCallExecuted` emitted by EEZL2 |
| S7 | The last block has no transaction |
| S8 | `P` is the publicInputsHash of the single-anchor timeless calldata batch `hash(parent of block 1) -> hash(last block)` |

`P` is built from `(rollupId, vkey, blocks)` alone, so the guest needs no settlement calldata. `callData` is re-encoded from the validated blocks (beneficiary and extraData runs, transaction bytes as in the transaction trie), never decoded.

## Input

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
| Execute | `ziskemu -e z6m_guest.elf -i FILE.zin -o out.bin -m` (`.zin` is `--zisk-frame` output) |
| Vector check | `tools/scripts/eez_guest_check.py` |

The host converts each `debug_executionWitness` result to MFBD with `z6m_json_witness_to_mfbd` and chains the bundles; the guest re-verifies everything, so the host stays untrusted.

## Proof producers

`eez_prover_server` runs the guest program in `ziskemu` on Finalize, then a producer turns the same `.zin` input into the on-chain proof. `mock` returns a 768-byte word for `MockZiskVerifier`; the two ZisK producers return the 6,752-byte proof the `ZilkwormProofSystem` verifies, after checking the public values against the emulator hash.

| Producer | How it proves | Finalize to proof, devnet (p50 / max) |
|---|---|---|
| `mock` | 768-byte word for `MockZiskVerifier`, no GPU | about 1.3 s (emulator only) |
| `zisk-gpu` | runs `--zisk-prove-cmd` per batch: a fresh `cargo-zisk prove` and `wrap`, keys loaded every time | 34.0 s / 35.1 s |
| `zisk-resident` | posts the input to a `z6m_prove_server` started with `--program eez=ELF`, ELF being the rollup guest program the server already proves block ranges with; the resident ZisK prover holds it, so no prover starts per batch | 16.0 s / 30.7 s |

| Flag | Producer | Meaning |
|---|---|---|
| `--prover-url http://127.0.0.1:PORT` | `zisk-resident` | the prove server, loopback only (usually an SSH tunnel) |
| `--prover-program NAME` | `zisk-resident` | the server's `--program` name (default `eez`); the sha256 of `--elf` is sent and the server refuses another ELF |
| `--program-vk 0x..` | `zisk-gpu` (optional), `zisk-resident` (required) | reject a proof whose program VK differs; it is the rollup guest program's VK, the same one `GnosisRangeVerifier` pins |
| `--zisk-prove-timeout-s N` | `zisk-gpu`, `zisk-resident` | give up after N seconds (default 120) |

The resident stages on the devnet (14 batches): queue 4.1 s p50 (18.9 s max, waiting behind a Gnosis block proof), prove 6.8 s, wrap 3.7 s, export 0.06 s, against 18.0 s prove and 14.0 s wrap for the per-batch prover. The program job API is in [proving_api.md](proving_api.md).

## Vectors

| Vector | Check |
|---|---|
| Captured devnet window 79..84 | Conformance digest `0x2ee766eb..41d9` from the raw attester vkey, 42-byte DA, anchor entry and rolling hash against `postbatch.hex` |
| Same window, subranges | Native and emulator `P` equal the stdlib Python oracle `rollup/vectors/gen_eez_public_inputs_v1.py` |
| Outbound window 626..630 | DA with real transactions equals the Rust `eez-payload-codec` output |
| Negatives | Link, tampered RLP and witness, bad envelope, K out of range, wrong network, non-empty terminal block: nonzero exit, nothing committed |

## Host builds

| Item | Behavior |
|---|---|
| Type 0x45 | `Z6M_EEZ` is ON in native builds, but only a chain config with the Rollup0 rules admits a native transaction; `pre_validate_transaction` without the `eez` argument (mempool, spec pass) rejects it |
| chainId 6290 | A chain config with chainId 6290 and no `eez` key selects the Rollup0 rules, because the captured fixtures rely on it; `"eez": false` opts out |
| Type 0x7e | Rejected only because the transaction decoder refuses unknown types; no rule in the statement names it |

## Not covered

Blob DA, effects (inbound and outbound calls), live-profile custom data and the single-proof-system pin are outside this profile; windows needing them are rejected (S5 to S7) or checked by the service.
