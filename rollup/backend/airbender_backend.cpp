// SPDX-License-Identifier: Apache-2.0
#include "airbender_backend.hpp"

#include <cctype>
#include <chrono>
#include <fstream>
#include <iterator>

#include <nlohmann/json.hpp>

#include "airbender_resident.hpp"
#include "file_util.hpp"
#include "hex.hpp"
#include "mock_backend.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;

constexpr const char* kOnlyBlocks = "airbender produces block proofs only";


Result<std::string> sha256_file(const fs::path& p) {
    auto bytes = read_file(p);
    if (!bytes) return std::unexpected(bytes.error());
    return sha256_hex(*bytes);
}

uint64_t ms_since(std::chrono::steady_clock::time_point t0) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
}

class AirbenderBackend final : public ProofBackend {
public:
    AirbenderBackend(BackendConfig c, AirbenderIdentity id) : cfg_(std::move(c)), id_(std::move(id)) {}

    std::string_view id() const override { return "airbender"; }
    std::string_view tool() const override { return id_.tool; }

    Result<ProofArtifact> prove_block(const BlockInput& in) override {
        const auto t0 = std::chrono::steady_clock::now();
        if (!cfg_.airbender_resident) return fail("airbender backend has no resident prover (z6m_prove_server provides one)");
        if (in.mfbd.empty()) return fail("airbender proves from the MFBD witness: BlockInput.mfbd is empty");
        if (in.slots_file.empty()) return fail("airbender block proof needs the slots file of the guest executor");
        auto stream = read_slots_file(in.slots_file);
        if (!stream) return std::unexpected(stream.error());
        auto range = decode(*stream, cfg_.chain_id);
        if (!range) return fail("block proof publics rejected: " + std::string(to_string(range.error())));
        if (range->anchor.number + 1 != range->terminal.number) return fail("a block proof covers exactly one block");
        const uint64_t block = range->terminal.number;
        if (in.block_number != 0 && in.block_number != block) return fail("block number does not match the slots' terminalNumber");
        auto ev = cfg_.airbender_resident->run(block, in.mfbd, cfg_.airbender_timeout, cfg_.stop);
        if (!ev) return fail(ev.error());
        const nlohmann::json& e = *ev;
        const std::string kind = e.value("event", "");
        if (kind != "proof") return fail("airbender " + (kind.empty() ? std::string("failed") : kind) + " block " + std::to_string(block) + ": " +
                                         (e.contains("error") && e["error"].is_string() ? e["error"].get<std::string>() : "no error given"));
        if (!e.value("verified", false))
            return fail("airbender proof of block " + std::to_string(block) + " did not verify: " +
                        (e.contains("error") && e["error"].is_string() ? e["error"].get<std::string>() : "no error given"));
        std::string proven = e.value("hash", "");
        for (char& c : proven) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (proven != to_hex(range->terminal.hash))
            return fail("airbender proved block hash " + proven + " but the block proof publics end at " + to_hex(range->terminal.hash));
        const fs::path proof = cfg_.airbender_resident->out_dir() / std::to_string(block) / "proof.bin";
        std::error_code ec;
        fs::create_directories(cfg_.work_dir, ec);
        const fs::path blob = cfg_.work_dir / ("airbender-" + std::to_string(block) + ".proof");
        fs::copy_file(proof, blob, fs::copy_options::overwrite_existing, ec);
        if (ec) return fail("cannot copy " + proof.string() + ": " + ec.message());
        const fs::path side = cfg_.work_dir / ("airbender-" + std::to_string(block) + ".event");
        {
            std::ofstream out(side, std::ios::binary);
            out << e.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
            if (!out) return fail("cannot write " + side.string());
        }
        ProofArtifact a;
        a.backend = "airbender";
        a.prover = "airbender";
        a.kind = ArtifactKind::block;
        a.publics = *stream;
        if (auto vk = bytes32_from_hex(id_.vk_sha256)) a.program_vk = *vk;
        a.blob = blob;
        a.sidecars["airbender.json"] = side;
        a.tool = e.value("real", false) ? id_.tool : id_.tool + " fake";
        a.proof_bytes = fs::file_size(blob, ec);
        a.block_hash = e.value("hash", "");
        a.verified = true;
        a.resident = true;
        if (e.contains("timings") && e["timings"].is_object()) {
            for (const auto& [k, v] : e["timings"].items())
                if (v.is_number_unsigned()) a.timing[k] = v.get<uint64_t>();
            if (a.timing.contains("proveMs")) a.prove_ms = a.timing["proveMs"];
        }
        for (const char* k : {"cycles", "gasUsed"})
            if (e.contains(k) && e[k].is_number_unsigned()) a.timing[k] = e[k].get<uint64_t>();
        a.timing["jobMs"] = ms_since(t0);
        if (e.contains("gpu") && e["gpu"].is_string()) {
            const std::string g = e["gpu"].get<std::string>();
            if (!g.empty() && g.find_first_not_of("0123456789") == std::string::npos) a.gpu = std::stoll(g);
        }
        return a;
    }

    Result<ProofArtifact> fold(const ProofArtifact&, const ProofArtifact&) override { return fail(kOnlyBlocks); }
    Result<ProofArtifact> wrap(const ProofArtifact&, std::string_view) override { return fail(kOnlyBlocks); }
    Result<void> verify(const ProofArtifact&) override { return fail(kOnlyBlocks); }

private:
    BackendConfig cfg_;
    AirbenderIdentity id_;
};

}  // namespace

Result<AirbenderIdentity> airbender_identity(const BackendConfig& c) {
    if (c.airbender_bin.empty()) return fail("airbender needs --airbender-bin");
    const bool block = !c.airbender_guest.empty() || !c.airbender_vk.empty();
    if (!block && c.airbender_range_guest.empty())
        return fail("airbender needs --airbender-guest and --airbender-vk, or --airbender-range-guest");
    if (block && c.airbender_guest.empty()) return fail("airbender needs --airbender-guest (path without .bin)");
    if (block && c.airbender_vk.empty()) return fail("airbender needs --airbender-vk");
    AirbenderIdentity id;
    if (block) {
        auto guest = sha256_file(fs::path(c.airbender_guest.string() + ".bin"));
        if (!guest) return std::unexpected(guest.error());
        auto vk = sha256_file(c.airbender_vk);
        if (!vk) return std::unexpected(vk.error());
        id.guest_sha256 = *guest;
        id.vk_sha256 = *vk;
    }
    if (!c.airbender_range_guest.empty()) {
        auto rg = sha256_file(fs::path(c.airbender_range_guest.string() + ".bin"));
        if (!rg) return std::unexpected(rg.error());
        id.range_guest_sha256 = *rg;
    }
    const std::string key = "airbender:" + c.airbender_bin.string();
    std::string line;
    if (c.version_cache) {
        std::lock_guard lock(c.version_cache->mu);
        if (auto it = c.version_cache->lines.find(key); it != c.version_cache->lines.end()) line = it->second;
    }
    if (line.empty()) {
        auto bin = sha256_file(c.airbender_bin);
        if (!bin) return std::unexpected(bin.error());
        line = "z6m_prover_airbender " + bin->substr(2, 12);
        if (c.version_cache) {
            std::lock_guard lock(c.version_cache->mu);
            c.version_cache->lines[key] = line;
        }
    }
    id.tool = line;
    return id;
}

std::vector<std::string> airbender_argv(const BackendConfig& c, const fs::path& in_dir, const fs::path& out_dir,
                                        const std::string& gpu_label) {
    std::vector<std::string> a = {c.airbender_bin.string(), "--guest-bin", c.airbender_guest.string(), "prove-dir", "--in-dir",
                                  in_dir.string(), "--out-dir", out_dir.string(), "--vk", c.airbender_vk.string(), "--keep-proofs", "8"};
    if (!gpu_label.empty()) {
        a.push_back("--gpu-label");
        a.push_back(gpu_label);
    }
    return a;
}

std::vector<std::string> airbender_range_argv(const BackendConfig& c, const fs::path& in_dir, const fs::path& out_dir,
                                              const std::string& gpu_label) {
    std::vector<std::string> a = {c.airbender_bin.string(), "--guest-bin", c.airbender_range_guest.string(), "prove-range-dir",
                                  "--in-dir", in_dir.string(), "--out-dir", out_dir.string(), "--max-blocks",
                                  std::to_string(c.airbender_range_max_blocks), "--keep", "16"};
    if (!c.airbender_calldata.empty()) {
        a.push_back("--calldata-bin");
        a.push_back(c.airbender_calldata.string());
    }
    if (!gpu_label.empty()) {
        a.push_back("--gpu-label");
        a.push_back(gpu_label);
    }
    return a;
}

std::vector<std::string> airbender_shared_argv(const BackendConfig& c, const fs::path& in_dir, const fs::path& out_dir,
                                               const std::string& gpu_label) {
    std::vector<std::string> a = {c.airbender_bin.string(), "--guest-bin", c.airbender_guest.string(), "prove-shared-dir",
                                  "--range-guest", c.airbender_range_guest.string(), "--in-dir", in_dir.string(), "--out-dir",
                                  out_dir.string(), "--vk", c.airbender_vk.string(), "--max-blocks",
                                  std::to_string(c.airbender_range_max_blocks), "--keep", "16", "--keep-proofs", "8"};
    if (!c.airbender_calldata.empty()) {
        a.push_back("--calldata-bin");
        a.push_back(c.airbender_calldata.string());
    }
    if (!gpu_label.empty()) {
        a.push_back("--gpu-label");
        a.push_back(gpu_label);
    }
    return a;
}

Result<std::unique_ptr<ProofBackend>> make_airbender_backend(const BackendConfig& config) {
    auto id = airbender_identity(config);
    if (!id) return std::unexpected(id.error());
    return std::unique_ptr<ProofBackend>(std::make_unique<AirbenderBackend>(config, std::move(*id)));
}

}  // namespace zilk::rollup
