// SPDX-License-Identifier: Apache-2.0
// ZisK backend stub: every operation fails until the machine has the ZisK toolchain and keys.
//
// Commands per operation (cargo-zisk v1.3.2-alpha; flags from L3/research/recurser_facts.md section 6):
//   prove_leaf  cargo-zisk prove -e <elf> -i <input> -o <leaf.proof>
//               No --minimal (a compressed proof cannot be aggregated) and no --plonk (VadcopFinal).
//               Or the z6m_prover_zisk equivalent. -g/--gpu is accepted (absent in a cpu-only build).
//               (cli/src/commands/user/embedded/prove.rs@v1.3.2-alpha:84-87)
//   setup       cargo-zisk setup --aggregation <name>.toml        (once, before the first fold)
//   fold        cargo-zisk aggregate --aggregation <name>.toml --proof-a <a.proof> --proof-b <b.proof> -o <ab.proof> [-g]
//   wrap        cargo-zisk wrap -p <p.proof> --plonk -o <p.plonk.proof> [-g]
//   calldata    cargo-zisk-dev export-solidity-calldata -p <p.plonk.proof> -o <calldata.json>
//               Its publicValues is 512 bytes (u64 per slot): publics_from_solidity_form() drops the
//               zero high halves into our 256-byte stream and rejects a non-zero one.
//   verify      cargo-zisk verify -p <proof>   (any proof kind; optional -k/--plonk-vk, --setup-vk trusted keys,
//               cli/src/commands/user/verify.rs@v1.3.2-alpha:12-26); on-chain, ZiskVerifier for PLONK
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

inline constexpr const char* kZiskUnavailable = "zisk backend not available on this machine";

Result<std::unique_ptr<ProofBackend>> make_zisk_backend(const BackendConfig& config);

Result<Stream> publics_from_solidity_form(std::span<const uint8_t> form512);

}  // namespace zilk::rollup
