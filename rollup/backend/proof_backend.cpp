// SPDX-License-Identifier: Apache-2.0
#include "proof_backend.hpp"

#include <fstream>
#include <iterator>

#include <nlohmann/json.hpp>

#include "mock_backend.hpp"
#include "zisk_backend.hpp"

namespace zilk::rollup {

std::string_view to_string(ArtifactKind k) {
    switch (k) {
        case ArtifactKind::leaf: return "leaf";
        case ArtifactKind::fold: return "fold";
        case ArtifactKind::wrapped: return "wrapped";
    }
    return "unknown";
}

std::optional<ArtifactKind> artifact_kind_from_string(std::string_view s) {
    if (s == "leaf") return ArtifactKind::leaf;
    if (s == "fold") return ArtifactKind::fold;
    if (s == "wrapped") return ArtifactKind::wrapped;
    return std::nullopt;
}

Result<std::unique_ptr<ProofBackend>> make_backend(std::string_view id, const BackendConfig& config) {
    if (id == "mock") return make_mock_backend(config);
    if (id == "zisk") return make_zisk_backend(config);
    return fail("unknown backend '" + std::string(id) + "'");
}

Result<RangePublics> artifact_range(const ProofArtifact& a, uint64_t chain_id) {
    auto r = decode(a.publics, chain_id);
    if (!r) return fail("artifact publics rejected: " + std::string(to_string(r.error())));
    return *r;
}

Result<SubmitCalldata> export_calldata(const ProofArtifact& wrapped) {
    if (wrapped.kind != ArtifactKind::wrapped) return fail("calldata needs a wrapped artifact");
    std::ifstream in(wrapped.blob, std::ios::binary);
    if (!in) return fail("cannot read blob " + wrapped.blob.string());
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.size() != 32 * kProofWords) return fail("proof blob is not 24 words");
    SubmitCalldata c;
    c.backend = wrapped.backend;
    c.wrapper_id = wrapped.wrapper_id;
    c.public_values = wrapped.publics;
    c.is_aggregate = wrapped.is_aggregate;
    for (size_t i = 0; i < kProofWords; ++i) std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(32 * i), 32, c.proof[i].begin());
    return c;
}

std::string calldata_to_json(const SubmitCalldata& c) {
    nlohmann::json j;
    j["backend"] = c.backend;
    j["wrapperId"] = c.wrapper_id;
    j["publicValues"] = to_hex(c.public_values);
    auto& proof = j["proof"] = nlohmann::json::array();
    for (const auto& w : c.proof) proof.push_back(to_hex(w));
    j["isAggregate"] = c.is_aggregate;
    return j.dump(2) + "\n";
}

Result<SubmitCalldata> calldata_from_json(std::string_view text) {
    auto j = nlohmann::json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("calldata is not a JSON object");
    try {
        SubmitCalldata c;
        c.backend = j.at("backend").get<std::string>();
        c.wrapper_id = j.at("wrapperId").get<std::string>();
        auto pv = from_hex(j.at("publicValues").get<std::string>());
        if (!pv || pv->size() != kStreamBytes) return fail("publicValues is not 256 bytes");
        std::copy(pv->begin(), pv->end(), c.public_values.begin());
        const auto& proof = j.at("proof");
        if (!proof.is_array() || proof.size() != kProofWords) return fail("proof is not 24 words");
        for (size_t i = 0; i < kProofWords; ++i) {
            auto w = bytes32_from_hex(proof[i].get<std::string>());
            if (!w) return fail("proof word is not 32 bytes");
            c.proof[i] = *w;
        }
        c.is_aggregate = j.at("isAggregate").get<bool>();
        return c;
    } catch (const nlohmann::json::exception& e) {
        return fail(std::string("calldata field error: ") + e.what());
    }
}

}  // namespace zilk::rollup
