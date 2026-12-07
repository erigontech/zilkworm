// SPDX-License-Identifier: Apache-2.0
// Layout: <root>/<chain_id>/<backend>/{block,fold,wrap,calldata}/<anchorNumber>-<terminalNumber>.<ext>
#pragma once

#include <filesystem>

#include "proof_backend.hpp"

namespace zilk::rollup {

enum class Stage { block, fold, wrap, calldata };

std::string_view to_string(Stage);
Stage stage_of(ArtifactKind);

class ProofStore {
public:
    ProofStore(std::filesystem::path root, uint64_t chain_id) : root_(std::move(root)), chain_id_(chain_id) {}

    std::filesystem::path dir(std::string_view backend, Stage) const;
    std::filesystem::path manifest_path(std::string_view backend, Stage, uint64_t anchor, uint64_t terminal) const;

    // Copies the blob into the store and writes the manifest; returns the artifact pointing at the stored blob.
    Result<ProofArtifact> save(const ProofArtifact&);
    Result<ProofArtifact> load(std::string_view backend, Stage, uint64_t anchor, uint64_t terminal) const;

    Result<std::filesystem::path> save_calldata(const SubmitCalldata&, uint64_t anchor, uint64_t terminal);
    Result<SubmitCalldata> load_calldata(std::string_view backend, uint64_t anchor, uint64_t terminal) const;

private:
    std::filesystem::path root_;
    uint64_t chain_id_;
};

}  // namespace zilk::rollup
