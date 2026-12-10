# Rollup public values v1

Design record for the 64-slot public values shared by the Gnosis guest program, the fold circuit, the proof backend and the settlement contract. Pinned ZisK version: `v1.4.0-alpha` (commit `64a1f1664184e76053686745d50c6b9aaa51b034`), hash family blake3 (`docs/rollup/wrapper.md`). Citations written `path@v1.4.0-alpha:lines` were re-read at that tag. Citations written `path@v1.3.2-alpha:lines` (commit `1e22630bb7e143c30705a1603ed87cfd3da8c6ec`; `proofman` = pil2-proofman at the same tag) were not re-checked at 1.4 and may have moved.

## Statement

A v1 public-values blob asserts the following.

| Claim | Detail |
|---|---|
| Chain | The execution ran under chain id `chainId`, 10200 (Chiado) or 100 (Gnosis); the guest takes the config from the network in its input and commits that id, and the settlement contract checks it against its immutable |
| Anchor | State root `anchorStateRoot` belongs to the block `(anchorNumber, anchorHash)`, the pre-state of the range |
| Terminal | Executing blocks `anchorNumber+1 .. terminalNumber` on the anchor state yields block `(terminalNumber, terminalHash)` with post-state root `terminalStateRoot` |
| Block proof | The guest program executes K chained blocks, 1 <= K <= `kRollupMaxBlocks`: `terminalNumber = anchorNumber + K` (K = 1 is one block, see "Multi-block input") |
| Aggregate | The fold of two contiguous ranges is the contiguous range: anchor from the first, terminal from the second |

## Supported chains

One guest program, one fold circuit and one settlement contract serve every chain. The chain is a run-time parameter: the guest reads it from its input and accepts only the ids below, the fold circuit requires both inputs to carry the same id and passes it through, and each contract deployment fixes one id and rejects any other. Schema, slot layout and fold rule are the same for every chain; only slots 1..2 differ. Tooling (guest command, driver `--chain`, host) is told the chain it expects and refuses a stream of another chain.

| Chain | Name | Chain id (slots 1..2) | Vector file |
|---|---|---|---|
| Chiado | `chiado` | 10200 (`0x27D8`) | `rollup/vectors/public_values_v1.json` |
| Gnosis | `gnosis` | 100 (`0x64`) | `rollup/vectors/public_values_v1_gnosis.json` |

## Slot table

| Slot | Field | Type | Encoding | Source |
|---|---|---|---|---|
| 0 | `schema` | u32 | constant `0x474E5631` | Constant |
| 1..2 | `chainId` | u64 | little-endian, low slot first | Block proof: the id of the config the guest ran. Fold: equal in both inputs, copied to the output. Contract: must equal the deployment's chain id |
| 3..4 | `anchorNumber` | u64 | little-endian, low slot first | Parent header number |
| 5..12 | `anchorHash` | bytes32 | natural byte order, 4 bytes per slot little-endian | Parent block hash |
| 13..20 | `anchorStateRoot` | bytes32 | same | Pre-state root |
| 21..22 | `terminalNumber` | u64 | little-endian, low slot first | Executed header number |
| 23..30 | `terminalHash` | bytes32 | same | Executed block hash |
| 31..38 | `terminalStateRoot` | bytes32 | same | Post-state root |
| 39..63 | padding | u32 | zero | Constant |

Stream offsets (256 bytes): schema 0..3, chainId 4..11, anchorNumber 12..19, anchorHash 20..51, anchorStateRoot 52..83, terminalNumber 84..91, terminalHash 92..123, terminalStateRoot 124..155, zero 156..255. The stream bytes of a 32-byte field are the field itself, so `anchorHash == bytes32(stream[20:52])`.

## Two statements share the frame

The rollup guest program is one ELF with one program VK. The input magic selects the statement; slot 0 tells the two apart, so no consumer of one accepts the other.

| Slot | Gnosis range (`MFBD` input) | EEZ batch (`EEZ1` input, [eez_guest.md](eez_guest.md)) |
|---|---|---|
| 0 | `0x474E5631` | `0x455A5631` |
| 1..38 | the fields above | zero |
| 39..46 | zero | EEZ `publicInputsHash` (stream bytes 156..187) |
| 47..63 | zero | zero |
| failed run | all zero | all zero |

| Consumer | Pins |
|---|---|
| `GnosisRangeVerifier`, fold circuit, prove server range jobs | schema `0x474E5631`, zero slots 39..63 |
| `ZilkwormProofSystem` | rebuilds schema `0x455A5631` and the hash from `publicInputsHash` |

## Multi-block input

The guest program takes one MFBD envelope holding K blocks. Each block keeps its own single-block bundle, so a K-block input is K one-block MFBD files framed together (`mfbd_chain OUT IN...`, `zilk_core/dev/cli/mfbd_chain.cpp`).

| Field | Layout |
|---|---|
| Header, bytes 0..3 | magic `MFBD` |
| Header, bytes 4..7 | version, u32 little-endian, 1 |
| Header, bytes 8..15 | `n_bundles` = K, u64 little-endian |
| Bundles | K bundles back to back from byte 16, each the bundle of one single-block MFBD file (that file minus its 16-byte header), each followed by zero padding to the next 8-byte boundary |
| Max K | `kRollupMaxBlocks`, the compile-time constant 64 |
| K = 0 or K > max | the run fails, all 64 slots zero |
| K = 1 | byte-identical to the single-block input of the previous guest |

The proving service frames the envelope itself for a range job (`frame_mfbd_chain`, `rollup/driver/guest_input.cpp`, byte-equal to `mfbd_chain`) and accepts a client-framed one on `POST /v1/block?first=F&block=L` (`docs/rollup/proving_api.md`).

Each bundle gets the full single-block validation on its own witness and parent header. Bundle k > 0 must also link to bundle k-1, checked in the guest; any failure leaves the output empty.

| Link rule for bundle k > 0 | Checked against |
|---|---|
| Parent hash | `block.parent_hash` equals the block hash the guest computed for block k-1 |
| Number | `block.number` equals the number of block k-1 plus 1 |
| Chain | the network of bundle k resolves to the chain id of bundle k-1 |
| Parent state root | the state root of the parent header that authenticates bundle k's witness equals the post-state root of block k-1 |

| Public value | Source |
|---|---|
| `anchorNumber`, `anchorHash`, `anchorStateRoot` | bundle 0 |
| `terminalNumber`, `terminalHash`, `terminalStateRoot` | bundle K-1 |
| `chainId` | the chain every bundle shares |

## Allowed chains

One guest program serves both chains. It picks the chain config from the network name in its MFBD input and rejects any other name with all-zero public values. The allow-list is compiled in (`rollup_chain_config`, `zilk_core/dev/state_transition.cpp`).

| Network name in the input | Config | `chainId` committed |
|---|---|---|
| `chiado` | `kChiadoConfig` | 10200 |
| `gnosis` | `kGnosisConfig` | 100 |
| anything else (`Mainnet`, `sepolia`, unknown, empty) | none | run fails, all 64 slots zero |
| a block of one chain labelled as the other | the other chain's config | the other chain's id, so no deployment of the block's own chain accepts it. The guest's allow-list fixes the id to the config that ran; the contract's immutable chain id and per-deployment anchor bind it. A block with transactions or withdrawals fails outright; an empty block may pass in the guest alone, but only extends the other chain's hash chain, which never reaches it |

## Byte order at every boundary

| # | Boundary | Rule | Upstream citation |
|---|---|---|---|
| 1 | Guest bytes to u32 slots | Byte `i` goes to slot `i/4`, little-endian inside the slot. 64 slots at `OUTPUT_ADDR`, no count word. Our guest does a 4-byte `memcpy` per slot (drops `len % 4` tail bytes; the template wrapper static-asserts `N % 4 == 0`) | `ziskos/entrypoint/src/lib.rs@v1.3.2-alpha:329-349`, `ziskos/entrypoint/src/zisklib/lib/zkvm_io.rs@v1.3.2-alpha:107-113`, `core/src/mem.rs@v1.3.2-alpha:118-125`, `prover/guest_zisk/src/zisk_runtime.cpp:98-105` |
| 2 | Slots to Goldilocks elements in the proof publics | Slot `k` becomes `F::from_u32(slot_k)`: a u64 with the high 32 bits zero | `executor/src/adapters.rs@v1.3.2-alpha:161-166`, `executor/src/bus/pub_outs_collector.rs@v1.3.2-alpha:37-41`, `common/src/proof.rs@v1.3.2-alpha:561-575` |
| 3 | Slots as the Circom `AggregatePublics` sees them | `a_publics[64]`, `b_publics[64]`: the 64 user slots only, no flag, no VK. The Recurser copies them without a range check, so our template range-checks slots 0..38 to 32 bits, zeroes 39..63, pins `schema` and requires both inputs to carry the same `chainId` (`aggregate_publics.circom`) | `recurser/templates/aggregator.circom.tera@v1.3.2-alpha:196-217` (call), `:123-128` (plain copy of the user slots, verified in the saved file), `:130-163` (normalize/raw mux), `examples/recurser/l2/guest/aggregations/circuits/aggregate.circom@v1.3.2-alpha:1-38` |
| 4 | Proof publics (block proof) | `[flag=1 \| programVK(4) \| 64 slots]`, 69 elements | `recurser/src/prove/validate.rs@v1.3.2-alpha:7-12`, `proofman@setup/stark-recurser/stark2circom/circuit_templates/stark_inputs.rs@v1.3.2-alpha:88-90` |
| 5 | Proof publics (fold) | `[flag=0 \| recurser VK(4) \| 64 slots]`; flag hard-wired 0, slots `[0, n_publics_agg)` from `AggregatePublics`, rest zero. VK rule: both inputs block proofs gives the `rootCRecurserAgg` free input; A a fold gives `programVK_A`; A a block proof and B a fold gives `programVK_B`; two folds must share one VK | `recurser/templates/aggregator.circom.tera@v1.3.2-alpha:42-83`, `:196-239` (unchecked at 1.4); VK rule `aggregator.circom.tera@v1.4.0-alpha:247-262`, shared-VK check `@v1.4.0-alpha:241-245` |
| 6 | `publicValues` the verifier hashes | 512 bytes: slot `k` is `publicValues[8k..8k+4)` (the 4 stream bytes) followed by 4 zero bytes, i.e. u64 little-endian per slot | `common/src/proof.rs@v1.3.2-alpha:606-624` (`snark_inputs_bytes`), `cli/src/commands/dev/export_solidity_calldata.rs@v1.3.2-alpha:79-93`, `proofman@setup/stark-recurser/stark2circom/circuit_templates/tera/get_sha256_inputs.circom.tera@v1.3.2-alpha:26-34`, `state-machines/publics.json@v1.3.2-alpha:1-8` |
| 7 | `PublicValues::hash_solidity` | Hashes the 256-byte u32 view with big-endian keys. Dead code upstream and a different digest. Must not be used anywhere in this project | `common/src/proof.rs@v1.3.2-alpha:577-604` |
| 8 | `programVK`, `rootC` | 4 Goldilocks limbs, each u64 big-endian, limb 0 first: a plain `bytes32` | `cli/src/commands/dev/export_solidity_calldata.rs@v1.3.2-alpha:118-124`, `common/src/proof.rs@v1.3.2-alpha:650-652`, `zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:22-29` |
| 9 | Digest | `sha256(programVK(32) \|\| publicValues(512) \|\| rootC(32)) mod r`, hash read as a big-endian integer, `r` the BN254 scalar field order, passed as the single pilfflonk public input | `zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:31-43` (`_RFIELD`, `hashPublicValues`), `common/src/proof.rs@v1.3.2-alpha:641-665` |
| 10 | Contract ABI | `submitRange` takes the 256-byte stream; the contract builds the 512-byte form itself. `ZiskVerifier` imposes no length check, so the length is enforced by the circuit and by our contract | `zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:46-61` |
| 11 | Mock proof (tests only) | See "Mock proof format" below | none (project-defined) |

Key pairs passed to `verifySnarkProof`:

| Proof | programVK | rootCVadcopFinal |
|---|---|---|
| Block proof | Guest ROM root (contract constant) | `getRootCVadcopFinal()` |
| Aggregate | Recurser VK (contract constant) | Recurser VK (same constant) |

Both keys are always contract constants, never read from the proof (`zisk-contracts/blake3/IZiskVerifier.sol@v1.4.0-alpha:14-18`).

## Mock proof format

The mock backend and the mock verifier used in tests share one proof encoding: a `uint256[24]` (768 bytes). The real proof is `abi.encode(bytes32[211])` (6,752 bytes, blake3); `submitRange` takes `proof` as `bytes`, so the two shapes do not need to match. `MockZiskVerifier` accepts exactly 768 bytes.

| Word | Content |
|---|---|
| 0 | `bytes32("GNL3-MOCK-PROOF-V1")`: the ASCII bytes left-aligned, zero-padded on the right (constant `mock_proof_word0`) |
| 1 | The mock digest `sha256(programVK \|\| publicValues512 \|\| rootC) mod r` for the key pair in use |
| 2..23 | Zero |

The vector file lists `mock_proof_words` (24 `0x` words) for every block proof (both key pairs) and every fold (aggregate pair), so C++ and Solidity tests compare byte for byte.

## Schema magic

| Item | Detail |
|---|---|
| Value | `0x474E5631` ("GNV1" read big-endian); stream bytes 0..3 are `31 56 4E 47` |
| Why non-zero | A guest run that rejects its input and still halts with exit code 0 (our rollup guest does this) produces a provable proof with all-zero slots. ZisK 1.4 refuses only runs that trap or exit non-zero (ziskemu exits 1 and writes no output). Two all-zero block proofs satisfy every equality link of the fold, so without a pinned constant they would stitch into a valid-looking aggregate |
| Enforcement | The guest commits publics only on the success path. The fold circuit pins `schema` as a constant on both inputs and requires them to carry the same `chainId`. `submitRange` checks the schema and pins the chain id on the final blob. All-zero inputs fail the schema and order rules in the circuit, and the chain id in the contract (vector `a_schema_zero_all_zero_inputs`) |
| Source | Plan section "Soundness rules for the rollup guest build" |

## Fold rule

| Step | Rule |
|---|---|
| Input validity (each side) | `schema` equals the constant, slots 39..63 zero, slots 0..38 below `2^32`, `anchorNumber < terminalNumber` as u64; both sides carry the same `chainId` (the contract pins its value) |
| Link | `a.terminalNumber == b.anchorNumber`, `a.terminalHash == b.anchorHash`, `a.terminalStateRoot == b.anchorStateRoot` (slot-wise) |
| Output | `schema`, `chainId` copied; anchor triple from `a`; terminal triple from `b`; slots 39..63 zero |

The fold is associative on the output (vectors `(L1+L2)+L3` and `L1+(L2+L3)`).

## Absent fields

| Field | Reason |
|---|---|
| `gas_used` | Stays in the off-chain job record; see `docs/rollup/aggregator.md` |
| `blockHashesRoot` | Inner block hashes are provable from `terminalStateRoot` through EIP-2935; see `docs/rollup/aggregator.md` |

## Worked example: block proof L1

Chiado vector set (chain 10200; the Gnosis set has chain 100 and the same numbers), anchor 17000000 to terminal 17000001, hashes `sha256("gnosis-l3-test-block-hash-<n>")`, state roots `sha256("gnosis-l3-test-state-root-<n>")`.

| Item | Value |
|---|---|
| Stream (bytes 0..19) | `31564e47 d827000000000000 4066030100000000 ...` (schema, chainId 10200 = `0x27D8` little-endian, anchorNumber `0x01036640` = 17000000 little-endian) |
| Stream `anchorHash` (20..51) | `a96aabf340e28535fea60eb32d4da89da734dcb95db656cd1bc9c6377910afe5` |
| Verifier form (first 16 bytes) | `31564e4700000000 d827000000000000` (slot 0, slot 1, each followed by 4 zero bytes) |
| Verifier form (slot 5 and 6) | `a96aabf300000000 40e2853500000000` (slots 5 and 6 of `anchorHash`, each with 4 zero bytes) |
| Keys (program pair) | programVK `0xe750ad0a...73dfe4` (fake, `sha256("gnosis-l3-test-leaf-vk")`), rootC `0xedf3a1f8...63cb2d` (real, blake3 at 1.4.0-alpha) |
| Digest (program pair) | `0x1805a6fd977553be14283bce96b9f5f83a0a41f1e1e60b64a23eadb931ff22d6` |

Full bytes are in `rollup/vectors/public_values_v1.json`, block proof `L1`. The digest was reproduced with Python `hashlib.sha256` plus a big-integer reduction. The 512-byte u64-LE layout is confirmed on-chain: `contracts/test/UpstreamPilfflonkProof.t.sol` verifies the upstream `blake3_pilfflonk.bin` through the pinned `ZiskVerifier` with that `publicValues` (`forge test` in `contracts/` passes).

## Vector file

| Item | Detail |
|---|---|
| Path | `rollup/vectors/public_values_v1.json` |
| Sections | `constants`, `slot_map`, `block_proofs`, `folds`, `fold_rejects`, `decode_rejects` |
| Consumers | Circom witness tests, `forge test`, C++ backend tests |
| Regenerate | `python3 rollup/vectors/gen_public_values_v1.py` |
| Check | `python3 rollup/vectors/gen_public_values_v1.py --check` |
| Oracle | Python 3 stdlib only, so it shares no code with the implementations it checks |

## Scope of the claim

The system proves execution, not consensus. The contract learns that a valid execution chain extends from the anchor. It does not learn that Gnosis validators finalized it. In v1 a permissioned poster supplies canonicality; a light client is a later option (PRD section 7.4).
