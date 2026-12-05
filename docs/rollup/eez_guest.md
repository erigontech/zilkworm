# EEZ guest

The EEZ guest is the Zilkworm ZisK program that proves one EEZ `publicInputsHash` for a window of Rollup0 blocks. It is a separate build (`Z6M_EEZ_GUEST=ON`); the Gnosis rollup guest is unchanged.

## Statement

The guest accepts an `EEZ1` envelope and commits the 32-byte `P` only if every row holds. Otherwise it exits nonzero and commits nothing.

| # | Claim |
|---|---|
| S1 | Envelope parses exactly, version 1, `rollupId != 0`, rules record valid |
| S2 | 1 to 64 blocks, each exact-RLP-decoded, header hash recomputed |
| S3 | The parent header of block 1 is in the witness, the hash chain and state roots link every block to its predecessor |
| S4 | Every block is valid under the EEZ rule set built from the rules record |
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

Rules record: l2ChainId, shanghaiTime, cancunTime, pragueTime, osakaTime (u64 LE each), feeCollectorPresent (1 byte), feeCollector (20), systemAddress `0xff..fe` (20), eezl2Address `0x4200..07` (20), 27 reserved zero bytes.

## vkey

`vkey = keccak256(DOMAIN || u256(l1ChainId) || u256(eezRegistry) || keccak256(rules record))` with `DOMAIN = keccak256("ZILKWORM_EEZ_GUEST_V1")`. Register it as the rollup's `verificationKey` for the Zilkworm proof system. `eez_input --print-vkey` prints it from the same inputs.

## Public values

| Slots | Content |
|---|---|
| 0 to 7 | `P`, bytes `4k..4k+3` in slot `k` little-endian, so the output stream bytes equal the hash bytes |
| 8 to 63 | zero |

## Build and run

| Step | Command |
|---|---|
| Guest ELF | `make z6m_guest_zisk_eez` (`prover/guest_zisk/build-eez/z6m_guest.elf`) |
| Native runner and host tools | `make zisk-eez-ref` (`state_transition`, `eez_input` in `build-zisk-ref-eez/zilk_core/dev/cli`) |
| Input from a signer window | `eez_input --fixture DIR --rollup-id N --l1-chain-id N --registry 0x.. --out FILE [--zisk-frame]` |
| Execute | `ziskemu -e z6m_guest.elf -i FILE.zin -o out.bin -m` (`.zin` is `--zisk-frame` output) |
| Vector check | `tools/scripts/eez_guest_check.py` |

The host converts each `debug_executionWitness` result to MFBD with `z6m_json_witness_to_mfbd` and chains the bundles; the guest re-verifies everything, so the host stays untrusted.

## Vectors

| Vector | Check |
|---|---|
| Captured devnet window 79..84 | Conformance digest `0x2ee766eb..41d9` from the raw attester vkey, 42-byte DA, anchor entry and rolling hash against `postbatch.hex` |
| Same window, subranges | Native and emulator `P` equal the stdlib Python oracle `rollup/vectors/gen_eez_public_inputs_v1.py` |
| Outbound window 626..630 | DA with real transactions equals the Rust `eez-payload-codec` output |
| Negatives | Link, tampered RLP and witness, bad envelope, K out of range, wrong network, non-empty terminal block: nonzero exit, nothing committed |

## Not covered

Blob DA, effects (inbound and outbound calls), live-profile custom data and the single-proof-system pin are outside this profile; windows needing them are rejected (S5 to S7) or checked by the service.
