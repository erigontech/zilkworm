// SPDX-License-Identifier: Apache-2.0
#include "proof_backend.hpp"

#include <charconv>
#include <cstdlib>
#include <fstream>
#include <iterator>

#include <nlohmann/json.hpp>

#include "airbender_backend.hpp"
#include "mock_backend.hpp"
#include "remote_http.hpp"
#include "remote_zisk_backend.hpp"
#include "zisk_backend.hpp"

namespace zilk::rollup {

std::string_view to_string(ArtifactKind k) {
    switch (k) {
        case ArtifactKind::block: return "block";
        case ArtifactKind::fold: return "fold";
        case ArtifactKind::wrapped: return "wrapped";
    }
    return "unknown";
}

std::optional<ArtifactKind> artifact_kind_from_string(std::string_view s) {
    if (s == "block") return ArtifactKind::block;
    if (s == "fold") return ArtifactKind::fold;
    if (s == "wrapped") return ArtifactKind::wrapped;
    return std::nullopt;
}

Result<std::unique_ptr<ProofBackend>> make_backend(std::string_view id, const BackendConfig& config) {
    if (id == "mock") return make_mock_backend(config);
    if (id == "zisk") return config.prover_url.empty() ? make_zisk_backend(config) : make_remote_zisk_backend(config);
    if (id == "airbender") return make_airbender_backend(config);
    return fail("unknown backend '" + std::string(id) + "'");
}

Result<void> load_keys_json(const std::filesystem::path& file, BackendConfig& config) {
    std::ifstream in(file, std::ios::binary);
    if (!in) return fail("cannot read keys file " + file.string());
    auto j = nlohmann::json::parse(in, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("keys file is not a JSON object: " + file.string());
    auto key = [&](const char* name) -> Result<Bytes32> {
        if (!j.contains(name) || !j[name].is_string()) return fail(std::string("keys file lacks ") + name);
        auto k = bytes32_from_hex(j[name].get<std::string>());
        if (!k) return fail(std::string("keys file ") + name + " is not 32-byte hex");
        return *k;
    };
    const std::string zv = j.contains("zisk") && j["zisk"].is_string() ? j["zisk"].get<std::string>() : "";
    if (zv.starts_with("1.3.") || zv.starts_with("v1.3.") || j.value("snark", "") == "plonk")
        return fail("keys file " + file.string() + " is for ZisK 1.3.2 (PLONK); regenerate it with rollup/scripts/zisk_keys.sh");
    if (j.contains("hash") && j["hash"] != "blake3" && j["hash"] != "poseidon1")
        return fail("keys file hash is not blake3 or poseidon1");
    if (j.contains("snark") && j["snark"] != "pilfflonk") return fail("keys file snark is not pilfflonk");
    auto vk = key("programVK"), rc = key("rootC"), rec = key("recurserVK");
    for (const auto* k : {&vk, &rc, &rec})
        if (!*k) return std::unexpected(k->error());
    config.program_vk = *vk;
    config.root_c = *rc;
    config.recurser_vk = *rec;
    if (!zv.empty() && config.zisk_version.empty()) config.zisk_version = zv;
    if (j.contains("hash")) config.zisk_hash = j["hash"].get<std::string>();
    if (j.contains("pilfflonkVk")) {
        auto pv = key("pilfflonkVk");
        if (!pv) return std::unexpected(pv.error());
        config.pilfflonk_vk_sha256 = *pv;
    }
    if (j.contains("guestElfSha256")) {
        auto sha = key("guestElfSha256");
        if (!sha) return std::unexpected(sha.error());
        config.guest_elf_sha256 = *sha;
    }
    return {};
}

namespace {
// rollup/vectors/public_values_v1.json constants.example_keys (program and recurser VKs are fake)
constexpr const char* kTestProgramVk = "0xe750ad0a415e87749048607583b2d8826082e8517d98eacf97e27a499873dfe4";
constexpr const char* kTestRootC = "0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d";
constexpr const char* kTestRecurserVk = "0x83ed6067e3c172f3ab69524144b7f0f5f43192e2b471545120a01182a1864c31";
}  // namespace

Result<void> apply_backend_flags(const std::map<std::string, std::string>& opt, std::string_view backend,
                                 BackendConfig& c) {
    auto has = [&](const char* k) { return opt.contains(k); };
    auto get = [&](const char* k) { return opt.at(k); };
    const bool test_keys = has("--test-keys");
    if (test_keys && backend != "mock") return fail("--test-keys is for the mock backend only");
    if (test_keys && has("--keys-json")) return fail("give --keys-json or --test-keys, not both");
    if (has("--keys-json"))
        if (auto r = load_keys_json(get("--keys-json"), c); !r) return r;
    struct K {
        const char* flag;
        const char* test;
        Bytes32* dst;
    };
    for (const K& k : {K{"--program-vk", kTestProgramVk, &c.program_vk}, K{"--root-c", kTestRootC, &c.root_c},
                       K{"--recurser-vk", kTestRecurserVk, &c.recurser_vk}}) {
        if (has(k.flag)) {
            auto v = bytes32_from_hex(get(k.flag));
            if (!v) return fail(std::string(k.flag) + " is not 32-byte hex");
            *k.dst = *v;
        } else if (test_keys) {
            *k.dst = *bytes32_from_hex(k.test);
        } else if (!has("--keys-json")) {
            return fail("keys needed: --keys-json, or --program-vk, --root-c, --recurser-vk (32-byte hex)" +
                        std::string(backend == "mock" ? ", or --test-keys" : ""));
        }
    }
    if (has("--zisk-cli")) c.zisk_cli = get("--zisk-cli");
    if (has("--zisk-dev-cli")) c.zisk_dev_cli = get("--zisk-dev-cli");
    if (has("--zisk-host")) c.zisk_host = get("--zisk-host");
    if (has("--guest-elf")) c.guest_elf = get("--guest-elf");
    if (has("--aggregation-toml")) c.aggregation_toml = get("--aggregation-toml");
    if (has("--proving-key")) c.proving_key = get("--proving-key");
    if (has("--proving-key-snark")) c.proving_key_snark = get("--proving-key-snark");
    c.gpu = has("--gpu");
    if (has("--zisk-version")) {
        if (get("--zisk-version").empty()) return fail("--zisk-version is empty");
        c.zisk_version = get("--zisk-version");
    } else if (const char* v = std::getenv("ZISK_VERSION"); backend == "zisk" && c.zisk_version.empty() && v != nullptr && *v != '\0') {
        c.zisk_version = v;  // flag, keys.json, env, build default: every tool alike
    }
    if (has("--zisk-resident")) {
        if (backend != "zisk") return fail("--zisk-resident needs --backend zisk");
        c.zisk_resident = get("--zisk-resident");
    }
    if (has("--zisk-resident-idle-s")) {
        const std::string v = get("--zisk-resident-idle-s");
        uint64_t secs = 0;
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), secs);
        if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || secs > 86400)
            return fail("bad --zisk-resident-idle-s '" + v + "' (0..86400)");
        if (!has("--zisk-resident")) return fail("--zisk-resident-idle-s needs --zisk-resident");
        c.zisk_resident_idle = std::chrono::seconds(static_cast<int64_t>(secs));
    }
    if (has("--zisk-timeout-s")) {
        const std::string v = get("--zisk-timeout-s");
        uint64_t secs = 0;
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), secs);
        if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || secs == 0 || secs > 86400 * 30)
            return fail("bad --zisk-timeout-s '" + v + "'");
        c.zisk_timeout = std::chrono::seconds(static_cast<int64_t>(secs));
    }
    c.prover_url_allow_remote = has("--prover-url-allow-remote");
    if (has("--prover-url")) {
        if (backend != "zisk") return fail("--prover-url needs --backend zisk");
        if (auto u = check_prover_url(get("--prover-url"), c.prover_url_allow_remote); !u) return std::unexpected(u.error());
        c.prover_url = get("--prover-url");
    } else if (c.prover_url_allow_remote || has("--prover-poll-ms") || has("--remote-no-local-inspect") ||
               has("--prover-max-proof-mib")) {
        return fail("--prover-url-allow-remote, --prover-poll-ms, --prover-max-proof-mib and --remote-no-local-inspect need --prover-url");
    }
    c.remote_no_local_inspect = has("--remote-no-local-inspect");
    if (has("--prover")) {
        const std::string pv = get("--prover");
        if (pv != "zisk" && pv != "airbender") return fail("--prover must be zisk or airbender, got '" + pv + "'");
        if (!has("--prover-url")) return fail("--prover needs --prover-url (it names the server's prover)");
        c.prover = pv;
    }
    if (has("--prover-max-proof-mib")) {
        const std::string v = get("--prover-max-proof-mib");
        uint64_t mib = 0;
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), mib);
        if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || mib == 0 || mib > 4096)
            return fail("bad --prover-max-proof-mib '" + v + "' (1..4096)");
        c.prover_max_proof = static_cast<size_t>(mib) << 20;
    }
    if (has("--prover-poll-ms")) {
        const std::string v = get("--prover-poll-ms");
        uint64_t ms = 0;
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), ms);
        if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || ms == 0 || ms > 600000)
            return fail("bad --prover-poll-ms '" + v + "' (1..600000)");
        c.prover_poll = std::chrono::milliseconds(static_cast<int64_t>(ms));
    }
    return {};
}

bool is_real_tool(std::string_view tool) {
    return (tool.starts_with("cargo-zisk ") || tool.starts_with("z6m_prover_airbender ")) && tool.find("fake") == std::string_view::npos;
}

Result<void> check_proof_words(std::string_view wrapper_id, size_t words) {
    if (wrapper_id == "mock") {
        if (words != kProofWords) return fail("mock proof is not 24 words");
        return {};
    }
    if (wrapper_id == "pilfflonk") {
        if (words != kPilfflonkBlake3Words && words != kPilfflonkPoseidon1Words)
            return fail("pilfflonk proof is not 211 (blake3) or 69 (poseidon1) words, got " + std::to_string(words));
        return {};
    }
    if (wrapper_id == "plonk") return fail("wrapper id 'plonk' is ZisK 1.3.2; this build wraps with 'pilfflonk' (ZisK 1.4)");
    return fail("unknown wrapper id '" + std::string(wrapper_id) + "'");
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
    if (bytes.size() % 32 != 0) return fail("proof blob is not a whole number of 32-byte words");
    if (auto r = check_proof_words(wrapped.wrapper_id, bytes.size() / 32); !r) return std::unexpected(r.error());
    SubmitCalldata c;
    c.backend = wrapped.backend;
    c.wrapper_id = wrapped.wrapper_id;
    c.public_values = wrapped.publics;
    c.is_aggregate = wrapped.is_aggregate;
    c.proof.resize(bytes.size() / 32);
    for (size_t i = 0; i < c.proof.size(); ++i) std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(32 * i), 32, c.proof[i].begin());
    return c;
}

std::string calldata_to_json(const SubmitCalldata& c) {
    nlohmann::json j;
    j["backend"] = c.backend;
    j["wrapperId"] = c.wrapper_id;
    j["publicValues"] = to_hex(c.public_values);
    auto& proof = j["proof"] = nlohmann::json::array();
    std::vector<uint8_t> raw;
    for (const auto& w : c.proof) {
        proof.push_back(to_hex(w));
        raw.insert(raw.end(), w.begin(), w.end());
    }
    j["proofBytes"] = to_hex(raw);
    j["isAggregate"] = c.is_aggregate;
    return j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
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
        if (!proof.is_array()) return fail("proof is not an array of words");
        if (auto r = check_proof_words(c.wrapper_id, proof.size()); !r) return std::unexpected(r.error());
        c.proof.resize(proof.size());
        std::vector<uint8_t> raw;
        for (size_t i = 0; i < proof.size(); ++i) {
            auto w = bytes32_from_hex(proof[i].get<std::string>());
            if (!w) return fail("proof word is not 32 bytes");
            c.proof[i] = *w;
            raw.insert(raw.end(), w->begin(), w->end());
        }
        if (j.contains("proofBytes")) {
            auto pb = from_hex(j.at("proofBytes").get<std::string>());
            if (!pb || *pb != raw) return fail("proofBytes differs from the proof words");
        }
        c.is_aggregate = j.at("isAggregate").get<bool>();
        return c;
    } catch (const nlohmann::json::exception& e) {
        return fail(std::string("calldata field error: ") + e.what());
    }
}

}  // namespace zilk::rollup
