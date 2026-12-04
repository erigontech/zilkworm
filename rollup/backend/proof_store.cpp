// SPDX-License-Identifier: Apache-2.0
#include "proof_store.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <fstream>
#include <iterator>
#include <map>

#include <nlohmann/json.hpp>

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;

std::string range_name(uint64_t anchor, uint64_t terminal) {
    return std::to_string(anchor) + "-" + std::to_string(terminal);
}

Result<void> atomic_write(const fs::path& target, const std::string& bytes) {
    const fs::path tmp = target.string() + ".tmp." + std::to_string(getpid());
    auto cleanup_fail = [&](const std::string& why) {
        std::error_code rm;
        fs::remove(tmp, rm);
        return fail(why);
    };
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return cleanup_fail("cannot create " + tmp.string());
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (n <= 0) {
            ::close(fd);
            return cleanup_fail("cannot write " + tmp.string());
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        return cleanup_fail("cannot fsync " + tmp.string());
    }
    ::close(fd);
    std::error_code ec;
    fs::rename(tmp, target, ec);
    if (ec) return cleanup_fail("cannot rename to " + target.string() + ": " + ec.message());
    const int dfd = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return {};
}

bool sidecar_suffix_ok(const std::string& s) {
    return !s.empty() && s != "bin" && s != "json" && s.find('/') == std::string::npos && s.find("..") == std::string::npos;
}

Result<std::string> read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

}  // namespace

std::string_view to_string(Stage s) {
    switch (s) {
        case Stage::leaf: return "leaf";
        case Stage::fold: return "fold";
        case Stage::wrap: return "wrap";
        case Stage::calldata: return "calldata";
    }
    return "unknown";
}

Stage stage_of(ArtifactKind k) {
    switch (k) {
        case ArtifactKind::leaf: return Stage::leaf;
        case ArtifactKind::fold: return Stage::fold;
        case ArtifactKind::wrapped: return Stage::wrap;
    }
    return Stage::leaf;
}

fs::path ProofStore::dir(std::string_view backend, Stage s) const {
    return root_ / std::to_string(chain_id_) / std::string(backend) / std::string(to_string(s));
}

fs::path ProofStore::manifest_path(std::string_view backend, Stage s, uint64_t anchor, uint64_t terminal) const {
    return dir(backend, s) / (range_name(anchor, terminal) + ".json");
}

Result<ProofArtifact> ProofStore::save(const ProofArtifact& a) {
    auto range = artifact_range(a, chain_id_);
    if (!range) return std::unexpected(range.error());
    const Stage stage = stage_of(a.kind);
    const fs::path d = dir(a.backend, stage);
    std::error_code ec;
    fs::create_directories(d, ec);
    if (ec) return fail("cannot create " + d.string() + ": " + ec.message());
    const std::string name = range_name(range->anchor.number, range->terminal.number);

    std::ifstream in(a.blob, std::ios::binary);
    if (!in) return fail("cannot read blob " + a.blob.string());
    const std::string blob((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (auto r = atomic_write(d / (name + ".bin"), blob); !r) return std::unexpected(r.error());
    nlohmann::json files = nlohmann::json::object();
    std::map<std::string, fs::path> stored;
    for (const auto& [suffix, path] : a.sidecars) {
        if (!sidecar_suffix_ok(suffix))
            return fail("bad sidecar suffix '" + suffix + "'");
        auto bytes = read_text(path);
        if (!bytes) return std::unexpected(bytes.error());
        const std::string file = name + "." + suffix;
        if (auto r = atomic_write(d / file, *bytes); !r) return std::unexpected(r.error());
        files[suffix] = file;
        stored[suffix] = d / file;
    }

    nlohmann::json j;
    j["backend"] = a.backend;
    j["kind"] = std::string(to_string(a.kind));
    j["wrapperId"] = a.wrapper_id;
    j["publics"] = to_hex(a.publics);
    j["programVk"] = to_hex(a.program_vk);
    j["rootC"] = to_hex(a.root_c);
    j["isAggregate"] = a.is_aggregate;
    j["blob"] = name + ".bin";
    j["anchorNumber"] = range->anchor.number;
    j["terminalNumber"] = range->terminal.number;
    if (!files.empty()) j["files"] = files;
    if (!a.tool.empty()) j["tool"] = a.tool;
    if (a.proof_bytes) j["proofBytes"] = *a.proof_bytes;
    if (a.prove_ms) j["proveMs"] = *a.prove_ms;
    if (!a.remote_job.empty()) j["remoteJob"] = a.remote_job;
    if (a.gpu) j["gpu"] = *a.gpu;
    if (!a.hardware_id.empty()) j["hardwareId"] = a.hardware_id;
    if (!a.remote_stage_ms.empty()) j["remoteStageMs"] = a.remote_stage_ms;
    if (a.local_inspect) j["localInspect"] = *a.local_inspect;
    j["prover"] = a.prover.empty() ? a.backend : a.prover;
    j["real"] = is_real_tool(a.tool);
    if (a.resident) j["resident"] = *a.resident;
    if (!a.timing.empty()) j["timing"] = a.timing;
    if (!a.block_hash.empty()) j["blockHash"] = a.block_hash;
    if (a.verified) j["verified"] = *a.verified;
    if (auto r = atomic_write(d / (name + ".json"), j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return std::unexpected(r.error());

    ProofArtifact out = a;
    out.blob = d / (name + ".bin");
    out.sidecars = std::move(stored);
    return out;
}

Result<ProofArtifact> ProofStore::load(std::string_view backend, Stage s, uint64_t anchor, uint64_t terminal) const {
    const fs::path manifest = manifest_path(backend, s, anchor, terminal);
    auto text = read_text(manifest);
    if (!text) return std::unexpected(text.error());
    auto j = nlohmann::json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("manifest is not a JSON object: " + manifest.string());
    try {
        ProofArtifact a;
        a.backend = j.at("backend").get<std::string>();
        auto kind = artifact_kind_from_string(j.at("kind").get<std::string>());
        if (!kind) return fail("manifest has an unknown kind");
        a.kind = *kind;
        a.wrapper_id = j.at("wrapperId").get<std::string>();
        auto pub = from_hex(j.at("publics").get<std::string>());
        auto vk = bytes32_from_hex(j.at("programVk").get<std::string>());
        auto root = bytes32_from_hex(j.at("rootC").get<std::string>());
        if (!pub || pub->size() != kStreamBytes) return fail("manifest publics is not 256 bytes");
        if (!vk || !root) return fail("manifest key is not 32 bytes");
        std::copy(pub->begin(), pub->end(), a.publics.begin());
        a.program_vk = *vk;
        a.root_c = *root;
        a.is_aggregate = j.at("isAggregate").get<bool>();
        auto range = artifact_range(a, chain_id_);
        if (!range) return std::unexpected(range.error());
        const std::string blob_name = j.at("blob").get<std::string>();
        if (blob_name != range_name(range->anchor.number, range->terminal.number) + ".bin")
            return fail("manifest blob name is not <anchor>-<terminal>.bin: " + blob_name);
        a.blob = manifest.parent_path() / blob_name;
        if (j.contains("files")) {
            for (const auto& [suffix, file] : j.at("files").items()) {
                if (!sidecar_suffix_ok(suffix)) return fail("manifest has a bad sidecar suffix '" + suffix + "'");
                const std::string f = file.get<std::string>();
                if (f != range_name(range->anchor.number, range->terminal.number) + "." + suffix)
                    return fail("manifest sidecar name is not <anchor>-<terminal>.<suffix>: " + f);
                a.sidecars[suffix] = manifest.parent_path() / f;
            }
        }
        if (j.contains("tool")) a.tool = j.at("tool").get<std::string>();
        if (j.contains("proofBytes")) a.proof_bytes = j.at("proofBytes").get<uint64_t>();
        if (j.contains("proveMs")) a.prove_ms = j.at("proveMs").get<uint64_t>();
        if (j.contains("remoteJob")) {
            a.remote_job = j.at("remoteJob").get<std::string>();
            if (a.remote_job.size() != 64 || a.remote_job.find_first_not_of("0123456789abcdef") != std::string::npos)
                return fail("manifest remoteJob is not 64 lowercase hex digits");
        }
        if (j.contains("localInspect")) a.local_inspect = j.at("localInspect").get<bool>();
        if (j.contains("prover")) a.prover = j.at("prover").get<std::string>();
        if (j.contains("resident")) a.resident = j.at("resident").get<bool>();
        if (j.contains("gpu") && !j.at("gpu").is_null()) a.gpu = j.at("gpu").get<int64_t>();
        if (j.contains("hardwareId")) a.hardware_id = j.at("hardwareId").get<std::string>();
        if (j.contains("remoteStageMs")) a.remote_stage_ms = j.at("remoteStageMs").get<std::map<std::string, uint64_t>>();
        if (j.contains("blockHash")) a.block_hash = j.at("blockHash").get<std::string>();
        if (j.contains("verified")) a.verified = j.at("verified").get<bool>();
        if (j.contains("timing")) a.timing = j.at("timing").get<std::map<std::string, uint64_t>>();
        if (a.backend != backend || stage_of(a.kind) != s) return fail("manifest backend or kind does not match its location");
        if (range->anchor.number != anchor || range->terminal.number != terminal)
            return fail("manifest publics do not match the file name " + manifest.filename().string());
        return a;
    } catch (const nlohmann::json::exception& e) {
        return fail(std::string("manifest field error: ") + e.what());
    }
}

Result<fs::path> ProofStore::save_calldata(const SubmitCalldata& c, uint64_t anchor, uint64_t terminal) {
    auto range = decode(c.public_values, chain_id_);
    if (!range) return fail("calldata publics rejected: " + std::string(to_string(range.error())));
    if (range->anchor.number != anchor || range->terminal.number != terminal)
        return fail("calldata publics do not match the requested range");
    const fs::path d = dir(c.backend, Stage::calldata);
    std::error_code ec;
    fs::create_directories(d, ec);
    if (ec) return fail("cannot create " + d.string() + ": " + ec.message());
    const fs::path file = manifest_path(c.backend, Stage::calldata, anchor, terminal);
    if (auto r = atomic_write(file, calldata_to_json(c)); !r) return std::unexpected(r.error());
    return file;
}

Result<SubmitCalldata> ProofStore::load_calldata(std::string_view backend, uint64_t anchor, uint64_t terminal) const {
    auto text = read_text(manifest_path(backend, Stage::calldata, anchor, terminal));
    if (!text) return std::unexpected(text.error());
    auto c = calldata_from_json(*text);
    if (!c) return c;
    if (!decode(c->public_values, chain_id_)) return fail("calldata publics do not decode");
    return c;
}

}  // namespace zilk::rollup
