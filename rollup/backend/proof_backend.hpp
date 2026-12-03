// SPDX-License-Identifier: Apache-2.0
// Proof backend interface. Artifacts are opaque: no PLONK types cross it.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "public_values.hpp"
#include "result.hpp"

namespace zilk::rollup {

enum class ArtifactKind { leaf, fold, wrapped };

std::string_view to_string(ArtifactKind);
std::optional<ArtifactKind> artifact_kind_from_string(std::string_view);

struct ProofArtifact {
    std::string backend;
    ArtifactKind kind = ArtifactKind::leaf;
    std::string wrapper_id;  // empty unless wrapped
    Stream publics{};
    Bytes32 program_vk{};
    Bytes32 root_c{};
    bool is_aggregate = false;
    std::filesystem::path blob;
};

struct LeafInput {
    uint64_t block_number = 0;
    std::filesystem::path slots_file;  // M4: JSON array of 64 u32, or the 256-byte stream as hex
    std::filesystem::path elf;         // M5: ziskemu path
    std::filesystem::path input;       // M5
};

struct BackendConfig {
    uint64_t chain_id = kChiadoChainId;
    Bytes32 leaf_program_vk{};
    Bytes32 root_c{};  // rootCVadcopFinal
    Bytes32 recurser_vk{};
    std::filesystem::path work_dir;           // blobs and scratch
    std::filesystem::path witness_generator;  // circom C++ generator of AggregatePublics; empty: C++ fold rule only
    std::chrono::seconds generator_timeout{120};
    std::filesystem::path cargo_zisk;         // zisk backend only
};

class ProofBackend {
public:
    virtual ~ProofBackend() = default;
    virtual std::string_view id() const = 0;
    virtual Result<ProofArtifact> prove_leaf(const LeafInput&) = 0;
    virtual Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) = 0;
    virtual Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view wrapper_id) = 0;
    virtual Result<void> verify(const ProofArtifact&) = 0;
};

Result<std::unique_ptr<ProofBackend>> make_backend(std::string_view id, const BackendConfig& config);

struct SubmitCalldata {
    std::string backend;
    std::string wrapper_id;
    Stream public_values{};  // 256-byte stream; the contract builds the 512-byte form
    ProofWords proof{};      // opaque words, decoded by the contract as uint256[24]
    bool is_aggregate = false;
};

Result<SubmitCalldata> export_calldata(const ProofArtifact& wrapped);
std::string calldata_to_json(const SubmitCalldata&);
Result<SubmitCalldata> calldata_from_json(std::string_view text);

Result<RangePublics> artifact_range(const ProofArtifact&, uint64_t chain_id);

}  // namespace zilk::rollup
