# Security sheet: what each proof system leg is worth on chain

Every cell comes from a file in this repository. Where the repository does not state a value, the cell says "not stated in the repo". Date: 2026-12-10. Pins: `contracts/deps.lock`, `prover/prover_airbender/Cargo.toml`, `contracts/airbender/`.

## ZisK leg

| Row | Value |
|---|---|
| Field | Goldilocks for the program and recurser keys (4 limbs, `wrapper.md`); BN254 for the final wrap |
| Hash | blake3 (default; poseidon1 is the measured alternative, `wrapper.md`) |
| Soundness mode | Not stated in the repo |
| Target bits | Not stated in the repo |
| Grinding or PoW bits | Not stated in the repo |
| Final wrap | pilfflonk over BN254, circuit domain 2^20, one public signal, proof 6,752 bytes (`wrapper.md`) |
| Setup | Universal SRS from `powersOfTau28_hez_final_24.ptau`; no per-circuit ceremony. Whose ceremony: not stated in the repo beyond the file name. Provenance of the release key: unconfirmed (`wrapper.md`) |
| Post-quantum | No. The final wrap is pilfflonk over BN254, a pairing-based SNARK with a powers-of-tau SRS (`wrapper.md`, `ZiskVerifierAdapter.sol`) |
| Upstream state | Release `v1.4.0-alpha`, commit `64a1f1664184e76053686745d50c6b9aaa51b034`, pinned in `contracts/deps.lock`. Alpha: the release notes say more bugs may be found; GHSA-3j5v-j2rm-9c5f affects 1.3.1-alpha and is fixed in 1.4.0-alpha. No open or closed upstream PR is used |
| Local patches | The verifier files are fetched at a pinned sha256 and not patched. Our own parts: the fold circuit `rollup/circuits/aggregate_publics.circom` and the program allow-list `gnosis.toml`; both define what the aggregate path accepts. Patches to the ZisK prover itself: none; `install_zisk_gpu.sh` builds the pinned tag unchanged |
| Audits | Not stated in the repo |
| Licence, verifier | `ZiskVerifier.sol`, `IZiskVerifier.sol`: AGPL-3.0; `PilfflonkVerifier.sol`: MIT OR Apache-2.0 (`contracts/deps.lock`) |
| Licence, prover | Rest of ZisK: MIT OR Apache-2.0 (`wrapper.md`); the container bakes the AGPL-licensed library in compiled form (`z6m-container.md`) |
| On-chain checks | Adapter `ZiskVerifierAdapter` forwards to `verifySnarkProof`; signal is `sha256(programVK ‖ publicValues512 ‖ rootC) mod r_BN254`; the Multi pins `programVK`, `rootC`, `recurserVK` per leg |

## Airbender leg

| Row | Value |
|---|---|
| Field | Proth120, 7 x 2^120 + 1, in the wrap verifier (`GkrWhirVerifier.sol`). Field of the base proofs: not stated in the repo |
| Hash | keccak256 (Merkle nodes truncated, transcript seeds) in the wrap verifier (`GkrWhirVerifier.sol`) |
| Soundness mode | Pessimistic conjecture, 2^21 wrap (`two_of_two.md`): conjectured, not proven |
| Target bits | Proofs run to the final unified recursion layer at 100-bit security (`docs/airbender_architecture.md`). Bits of the wrap verifier's own check: not stated in the repo |
| Grinding or PoW bits | 20 bits external-challenge PoW and 14 bits batched proximity PoW (`GkrWhirVerifier.sol`: `__TEMPLATE_EXTERNAL_POW_BITS`, `__TEMPLATE_WHIR_BATCH_POW_BITS`). How they count toward the target: not stated in the repo |
| Final wrap | GKR + WHIR over Proth120 (zksync-airbender `verifier_evm`), proof 64,726 bytes, about 2.13M gas in plain EVM (`two_of_two.md`) |
| Setup | No trusted setup. The verifier binds a setup data contract and `setupHash`, checked against `contracts/airbender/setup.json`; the contract holds the keccak Merkle cap, frontier and lookup table of the fixed columns, which the verifier reads with `extcodecopy` and checks Merkle paths against (`GkrWhirVerifier.sol`) |
| Post-quantum | Yes for the wrap verifier: hash-based. `GkrWhirVerifier.sol` uses only `keccak256`, Proth120 `addmod` / `mulmod` and `extcodecopy` of the setup data; it calls no precompile (no pairing, no elliptic curve), and its one external call reports to the registry. The wrap proof is `GKRProof<Proth120, Proth120, Keccak256MerkleTreeWithCap>` (`prover/airbender_l1_calldata/src/main.rs`). Soundness stays conjectured, not proven (row above) |
| Upstream state | `matter-labs/zksync-airbender` PR #609 (wrap verifier), merged 2026-12-07 as `1132405b5db980a30dca0bbbeb79d3c365b1d835` (squash, same tree as the head `7c1e2691`) and pinned there. Aggregation program from PR #586: closed upstream as application level, head `4e8ed3ab`, rebased onto the pin (`prover/prover_airbender/patches/SERIES.md`) |
| Local patches | `airbender_aggregation.patch` and `airbender_frame_join.patch` (the join program: what it checks is part of the proven statement), `airbender_no_word_fusion.patch` (prover JIT), `airbender_preset_44g.patch` and `airbender_worker_stack.patch` (memory), `airbender_shared_programs.patch` (pipeline, unrolled layers). `GkrWhirVerifier.sol` is copied unchanged, so no patch touches the on-chain verifier; the join and frame patches touch what the proof states |
| Audits | Not stated in the repo |
| Licence, verifier | Our vendored `GkrWhirVerifier.sol` carries `SPDX-License-Identifier: UNLICENSED`; upstream relicensed it MIT OR Apache-2.0 in PR #612 (merged 2026-12-09). Re-vendoring changes the Airbender leg's `rootC` (`adoption.md`, "Licences") |
| Licence, prover | MIT OR Apache-2.0 (upstream repository) |
| On-chain checks | `AirbenderVerifierAdapter`: `rootC` equals the wrap verifier's code hash, public values are the 512-byte form, `auxInput` equals `programVK`, `publicInput` equals `keccak256` of the 256-byte stream (`two_of_two.md`) |

## 2 of 2 and post-quantum

The 2 of 2 as a whole is not post-quantum safe: the ZisK leg is not, and L1 settlement relies on ECDSA (secp256k1) signed transactions.

## Derive the keys

Keys of the running guest program are pinned in the tracker config (`settlement_keys`), read back from the contract's legs, and compared with these commands.

| Key | Command | Needs |
|---|---|---|
| ZisK guest program sha256 | `sha256sum prover/guest_zisk/build-rollup/z6m_guest.elf` after `make z6m_guest_zisk_rollup`; CI job `guest-repro` in `.github/workflows/z6m-gnosis-image.yml` rebuilds it and fails unless it equals `ZISK_GUEST_SHA256` | Toolchain image `zilkworm-ci` |
| ZisK programVK | `rollup/scripts/zisk_keys.sh --out keys.json --elf prover/guest_zisk/build-rollup/z6m_guest.elf --program-verkey <cache>/<hash>.verkey.bin ...`; or `z6m_prover_zisk --elf <ELF> setup`; or `cargo-zisk setup -e <ELF>` | ZisK 1.4.0-alpha proving key; no GPU |
| ZisK rootC | Read by `zisk_keys.sh` from `<proving key>/zisk/vadcop_final/vadcop_final.verkey.bin` and cross-checked against the pinned `ZiskVerifier.sol` (skip with `--no-sol-check`) | Proving key |
| ZisK recurserVK | `rollup/circuits/stage_guest_elf.sh <ELF>`, then `cargo-zisk setup --aggregation rollup/circuits/aggregations/gnosis.toml`; `zisk_keys.sh --aggregation-toml rollup/circuits/aggregations/gnosis.toml` runs it and reads the verkey | About 60 GB at peak, CPU |
| ZisK pilfflonkVk | sha256 of `pilfflonk.vkey.json` in the SNARK key (`zisk_keys.sh --pilfflonk-vkey FILE`) | SNARK key |
| Airbender guest `.bin` sha256 | `rollup/scripts/airbender_guest.sh` (clean `make z6m_guest_airbender_rollup`, compared with `.airbender.guestBinSha256` of `docker/z6m/keys-e7b2144b.json`); CI job `airbender-guest-repro` in `.github/workflows/z6m-gnosis-image.yml` | Toolchain image `zilkworm-ci` |
| Airbender joined key | `z6m_prover_airbender --guest-bin <dir>/z6m_guest.bin aggregated-key` with `FSV_DIR=<airbender tree>/tools/gkr_verifier/full_statement_verifiers` and `RUST_MIN_STACK=1073741824`; needs `z6m_guest.text` beside the `.bin`; patched build from `prover/prover_airbender/cargo_44g.sh`; CPU, about 1 minute, 7 GB; `airbender_guest.sh --joined-key <prover>` compares it with `.airbender.joinedProgramVK`; CI job `airbender-guest-repro` builds the prover with `cargo_44g.sh --no-default-features` and runs it | Airbender tree at 7c1e269 with the patch stack |
| Airbender single range key (EEZ) | `auxInput` of any `prove-range` or `prove-range-dir` run with that guest program (`statement.json`), with `RECURSION_UNROLLED_LAYERS` 0 | GPU |
| Airbender rootC | Code hash of the deployed wrap verifier (`cast codehash <GkrWhirVerifier address>`) | RPC |
| Airbender aggregation ELF | `prover/prover_airbender/rebuild_aggregation_elf.sh`; reproduces both aggregation ELFs byte for byte (`two_of_two.md`) | Rust 1.99.1 |
| On-chain readback | `leg(i)`, `legCount`, `threshold`, `poster`, `chainId` of the Multi; the tracker compares them with the pinned keys and shows the result on the Proofs page (Verify it yourself) | RPC |

CI derives the ZisK guest ELF sha256 (`guest-repro`), the Airbender guest `.bin` sha256 and the Airbender joined key (`airbender-guest-repro`). The ZisK programVK, rootC, recurserVK and pilfflonkVk need the ZisK proving keys (GPU container, about 60 GB) and stay manual: `rollup/scripts/zisk_keys.sh --out keys.json --elf prover/guest_zisk/build-rollup/z6m_guest.elf --block-proof <block proof> --aggregation-toml rollup/circuits/aggregations/gnosis.toml`, then compare with `docker/z6m/keys-e7b2144b.json`.

## Current keys

Guest program ZisK `e7b2144b`, Airbender `ea808cc9`.

| Key | Value |
|---|---|
| ZisK guest ELF sha256 | `0xe7b2144bfbe1a06bdd29a8b101e5132ae0f08ad1739bede9031742c9edc5bb19` |
| ZisK programVK | `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66` |
| ZisK rootC | `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d` |
| ZisK recurserVK | `0xaacb59144d6955799598d59e13063bbcb8810ce7db827a3c5fc71a6cce55b582` |
| ZisK pilfflonkVk (sha256 of the vkey file) | `0xf5fa4273a47771d2631184b7cdcc87001827bba3eb515c8a8499af1443b38836` |
| Airbender guest `.bin` sha256 | `ea808cc964e25d65bd8fa76df8068844c953845ea143a862d14032d977e0056d` |
| Airbender joined key (Gnosis leg) | `0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454` |
| Airbender single range key (EEZ) | `0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708` |
| Airbender rootC | `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb` |
