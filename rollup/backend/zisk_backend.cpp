// SPDX-License-Identifier: Apache-2.0
#include "zisk_backend.hpp"

namespace zilk::rollup {
namespace {

class ZiskBackend final : public ProofBackend {
public:
    std::string_view id() const override { return "zisk"; }
    Result<ProofArtifact> prove_leaf(const LeafInput&) override { return fail(kZiskUnavailable); }
    Result<ProofArtifact> fold(const ProofArtifact&, const ProofArtifact&) override { return fail(kZiskUnavailable); }
    Result<ProofArtifact> wrap(const ProofArtifact&, std::string_view) override { return fail(kZiskUnavailable); }
    Result<void> verify(const ProofArtifact&) override { return fail(kZiskUnavailable); }
};

}  // namespace

Result<std::unique_ptr<ProofBackend>> make_zisk_backend(const BackendConfig&) {
    return std::make_unique<ZiskBackend>();
}

Result<Stream> publics_from_solidity_form(std::span<const uint8_t> form) {
    if (form.size() != kVerifierBytes) return fail("publicValues is not 512 bytes");
    Stream s{};
    for (size_t k = 0; k < kSlotCount; ++k) {
        for (size_t i = 0; i < 4; ++i) s[4 * k + i] = form[8 * k + i];
        for (size_t i = 4; i < 8; ++i)
            if (form[8 * k + i] != 0) return fail("publicValues slot " + std::to_string(k) + " has a non-zero high half");
    }
    return s;
}

}  // namespace zilk::rollup
