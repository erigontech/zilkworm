// SPDX-License-Identifier: Apache-2.0
// ZisK 1.4 backend over cargo-zisk; argv in rollup/backend/README.md.
#pragma once

#include <memory>

#include "proof_backend.hpp"

namespace zilk::rollup {

inline constexpr const char* kZiskVersionDefault = "1.4.0-alpha";

// --zisk-version, else keys.json zisk, else kZiskVersionDefault.
std::string expected_zisk_version(const BackendConfig& config);

// One whitespace token of line equals want, a leading v ignored.
bool version_line_matches(std::string_view line, std::string_view want);

// Pilfflonk key dir defaults to $ZISK_HOME/provingKeySnark.
Result<std::unique_ptr<ProofBackend>> make_zisk_backend(const BackendConfig& config);
std::filesystem::path resolve_proving_key_snark(const BackendConfig& config);
// Defaults to $ZISK_HOME/provingKey, else ~/.zisk/provingKey.
std::filesystem::path resolve_proving_key(const BackendConfig& config);
std::filesystem::path pilfflonk_vk_path(const std::filesystem::path& proving_key_snark);

// argv of `z6m_prover_zisk resident` for this config.
std::vector<std::string> resident_argv(const BackendConfig& config);

// A guest program proof wrapped for chain: export-solidity-calldata fields.
struct ProgramProof {
    Bytes32 program_vk{};
    Bytes32 root_c{};
    std::vector<uint8_t> public_values;  // 512 bytes, solidity form
    std::vector<uint8_t> proof_bytes;    // pilfflonk words
    std::filesystem::path snark;
    uint64_t prove_ms = 0, wrap_ms = 0, export_ms = 0, start_ms = 0;
    std::optional<uint64_t> steps;
    bool resident = false;
};

// Prove, wrap, export; uses the resident client if set.
Result<ProgramProof> prove_program(const BackendConfig& config, const std::filesystem::path& elf,
                                   const std::filesystem::path& input, const std::filesystem::path& work);

struct InspectedProof {
    std::string kind;  // vadcop_final, recurser or pilfflonk
    Bytes32 program_vk{};
    Bytes32 root_c{};
    Stream publics{};
    uint64_t proof_bytes = 0;
    std::string hash;  // blake3 or poseidon1; empty from an older host
};

// config.zisk_host inspect; the JSON goes to out. Refuses a hash family other than config.zisk_hash (empty: blake3).
Result<InspectedProof> inspect_zisk_proof(const BackendConfig& config, const std::filesystem::path& proof,
                                          const std::filesystem::path& out, const std::filesystem::path& log);

Result<Stream> publics_from_solidity_form(std::span<const uint8_t> form512);

// Where cargo-zisk aggregate reads the allow-listed ELF (ziskbuild generate_elf_paths).
struct AllowListElf {
    std::string program;  // empty: the TOML has no allow-list
    std::filesystem::path path;
    std::string sha256;
    bool staged = false;  // copied from the leaf ELF now
};

// Copies elf there if absent; needs cargo.
Result<AllowListElf> stage_allow_list_elf(const std::filesystem::path& aggregation_toml, const std::filesystem::path& elf,
                                          const std::filesystem::path& log_dir);

}  // namespace zilk::rollup
