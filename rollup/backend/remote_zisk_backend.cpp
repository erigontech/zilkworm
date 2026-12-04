// SPDX-License-Identifier: Apache-2.0
#include "remote_zisk_backend.hpp"

#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <thread>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "mock_backend.hpp"
#include "remote_http.hpp"
#include "subprocess.hpp"
#include "zisk_backend.hpp"
#include "zstd_codec.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;
using nlohmann::json;
using Clock = std::chrono::steady_clock;

constexpr std::string_view kWrapper = "pilfflonk";
constexpr int kMaxResubmits = 3;

Result<std::string> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

Result<void> write_file(const fs::path& p, std::string_view bytes) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    f.close();
    if (!f) return fail("cannot write " + p.string());
    return {};
}

Bytes32 sha256_of(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

bool zero(const Bytes32& b) {
    for (uint8_t x : b)
        if (x) return false;
    return true;
}

std::string str_or(const json& j, const char* k, std::string dflt = "") {
    return j.is_object() && j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : dflt;
}

std::string error_text(const HttpReply& r) {
    auto j = json::parse(r.body, nullptr, false);
    return str_or(j, "error", r.body.substr(0, 200));
}

bool is_job_id(std::string_view s) {
    return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

std::string range_name(const RangePublics& r) {
    return std::to_string(r.anchor.number) + "-" + std::to_string(r.terminal.number);
}

struct Manifest {
    std::string kind;
    Bytes32 program_vk{};
    Bytes32 root_c{};
    Stream publics{};
    bool is_aggregate = false;
};

Result<Manifest> read_manifest(const json& m) {
    try {
        Manifest r;
        r.kind = m.at("kind").get<std::string>();
        auto vk = bytes32_from_hex(m.at("programVk").get<std::string>());
        auto rc = bytes32_from_hex(m.at("rootC").get<std::string>());
        auto pub = from_hex(m.at("publics").get<std::string>());
        if (!vk || !rc || !pub || pub->size() != kStreamBytes) return fail("remote result field sizes are wrong");
        r.program_vk = *vk;
        r.root_c = *rc;
        std::copy(pub->begin(), pub->end(), r.publics.begin());
        r.is_aggregate = m.at("isAggregate").get<bool>();
        return r;
    } catch (const json::exception& e) {
        return fail(std::string("remote result field error: ") + e.what());
    }
}

std::optional<uint64_t> u64_field(const json& j, const char* k) {
    if (j.contains(k) && j[k].is_number_unsigned()) return j[k].get<uint64_t>();
    return std::nullopt;
}

std::string lower_hex(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s.starts_with("0x") ? s : "0x" + s;
}

constexpr auto kJsonTimeout = std::chrono::seconds(30);
constexpr uint64_t kLongPollS = 20;

uint64_t ms_since(Clock::time_point t0) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
}

std::chrono::milliseconds transfer_timeout(size_t bytes) {
    return std::chrono::seconds(60) + std::chrono::milliseconds(2000 * (bytes >> 20));
}

class RemoteZiskBackend final : public ProofBackend, public RangeProver {
public:
    RemoteZiskBackend(BackendConfig c, HttpUrl url, std::string elf_sha, bool local_inspect)
        : cfg_(std::move(c)), url_(std::move(url)), elf_sha_(std::move(elf_sha)), work_(cfg_.work_dir / "remote"),
          local_inspect_(local_inspect), pool_(url_) {}

    Result<void> connect() {
        auto h = get_json("/v1/health");
        if (!h) return std::unexpected(h.error());
        const json* entry = nullptr;
        if (h->contains("provers") && (*h)["provers"].is_array()) {
            for (const auto& p : (*h)["provers"])
                if (p.is_object() && str_or(p, "name") == cfg_.prover) entry = &p;
            if (!entry) return fail("prover server does not serve prover '" + cfg_.prover + "'");
        } else if (cfg_.prover != "zisk") {
            return fail("prover server lists no provers; it serves zisk only");
        }
        // Only zisk may use the top-level keys.
        const bool own = entry && entry->contains("keys") && (*entry)["keys"].is_object();
        if (!own && cfg_.prover != "zisk")
            return fail("prover server publishes no keys of its own for prover '" + cfg_.prover + "'");
        const json& src = own ? *entry : *h;
        if (!src.contains("keys") || !src["keys"].is_object()) return fail("prover health has no keys");
        const json& k = src["keys"];
        for (const auto& [name, want] : {std::pair{"leafProgramVK", &cfg_.leaf_program_vk}, std::pair{"leafRootC", &cfg_.root_c},
                                         std::pair{"recurserVK", &cfg_.recurser_vk}}) {
            auto got = bytes32_from_hex(str_or(k, name));
            if (!got || *got != *want)
                return fail(std::string("prover ") + name + " differs from the local keys (server " +
                            (k.contains(name) ? k[name].dump() : "none") + ", local " + to_hex(*want) + ")");
        }
        const std::string elf = str_or(src, "leafElfSha256");
        if (elf.empty()) return fail("prover health has no leafElfSha256");
        if (lower_hex(elf) != elf_sha_) return fail("prover leaf ELF sha256 " + elf + " differs from the local " + elf_sha_);
        tool_ = entry ? str_or(*entry, "tool") : str_or(*h, "tool");
        keys_fp_ = entry ? str_or(*entry, "keysFingerprint") : str_or(*h, "keysFingerprint");
        if (tool_.empty()) return fail("prover health has no tool");
        if (cfg_.prover == "zisk" && is_real_tool(tool_) && !version_line_matches(tool_, expected_zisk_version(cfg_)))
            return fail("prover tool '" + tool_ + "' is not ZisK " + expected_zisk_version(cfg_));
        hardware_id_ = str_or(*h, "hardwareId");
        if (hardware_id_.empty()) return fail("prover health has no hardwareId");
        if (h->contains("hardware") && (*h)["hardware"].is_object()) hardware_json_ = (*h)["hardware"].dump();
        if (h->contains("encodings") && (*h)["encodings"].is_array())
            for (const auto& e : (*h)["encodings"])
                if (e == "zstd" && zstd_available()) zstd_ = true;
        long_poll_ = h->contains("longPoll") && (*h)["longPoll"].is_object();
        return {};
    }

    std::string_view id() const override { return "zisk"; }
    std::string_view tool() const override { return tool_; }
    std::string_view hardware_id() const override { return hardware_id_; }
    std::string hardware_json() const override { return hardware_json_; }

    bool prefetches() const override { return true; }
    bool defers_fold_verify() const override { return cfg_.defer_fold_verify; }

    Result<void> prepare_leaf(const LeafInput& in) override {
        auto lb = leaf_body(in);
        if (!lb) return std::unexpected(lb.error());
        auto sub = submit_leaf(*lb);
        if (!sub) return std::unexpected(sub.error());
        std::lock_guard lock(ahead_mu_);
        ahead_[lb->block] = std::move(*sub);
        return {};
    }

    Result<ProofArtifact> prove_leaf(const LeafInput& in) override {
        auto lb = leaf_body(in);
        if (!lb) return std::unexpected(lb.error());
        const uint64_t n = lb->block;
        std::optional<Submitted> sub;
        {
            std::lock_guard lock(ahead_mu_);
            if (auto it = ahead_.find(n); it != ahead_.end()) {
                if (it->second.body_sha == lb->body_sha) sub = std::move(it->second);
                ahead_.erase(it);
            }
        }
        std::map<std::string, uint64_t> timing;
        if (sub) {
            timing = sub->timing;
            timing["uploadAhead"] = 1;
        } else {
            auto s2 = submit_leaf(*lb);
            if (!s2) return std::unexpected(s2.error());
            sub = std::move(*s2);
            timing = sub->timing;
        }
        auto job = run_job(lb->target, "application/octet-stream", lb->body, sub->id, &timing);
        if (!job) return fail("remote leaf " + std::to_string(n) + ": " + job.error().message);
        auto& [id, st, m] = *job;
        auto got = read_manifest(m);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "leaf" || got->is_aggregate) return fail("remote leaf result is a " + got->kind + " artifact");
        if (got->program_vk != cfg_.leaf_program_vk) return fail("leaf proof program VK differs from the configured leaf VK");
        if (got->root_c != cfg_.root_c) return fail("leaf proof rootC differs from the configured rootC");
        if (lb->expected && got->publics != *lb->expected) return fail("leaf proof publics differ from the emulator stream");
        auto range = decode(got->publics, cfg_.chain_id);
        if (!range) return fail("leaf publics rejected: " + std::string(to_string(range.error())));
        if (range->anchor.number + 1 != range->terminal.number) return fail("a leaf covers exactly one block");
        if (range->terminal.number != n) return fail("block number does not match the proof's terminalNumber");
        const std::string tag = "leaf-" + std::to_string(n);
        const fs::path proof = work_ / (tag + ".proof.bin");
        auto size = fetch_proof(id, m, proof, &timing);
        if (!size) return std::unexpected(size.error());
        if (auto r = inspect_local(proof, tag, "vadcop_final", *got, &timing); !r) return std::unexpected(r.error());
        ProofArtifact a = artifact(ArtifactKind::leaf, *got, proof, id, st, m, *size);
        a.local_inspect = local_inspect_;
        a.timing = std::move(timing);
        return a;
    }

    Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) override {
        for (const ProofArtifact* p : {&a, &b}) {
            if (p->kind == ArtifactKind::wrapped) return fail("cannot fold a wrapped artifact");
            if (auto v = check_static(*p); !v) return fail("fold input rejected: " + v.error().message);
        }
        auto expected = zilk::rollup::fold(to_slots(a.publics), to_slots(b.publics), cfg_.chain_id);
        if (!expected) return fail("fold rejected: " + std::string(to_string(expected.error())));
        const Stream want = to_stream(*expected);
        auto range = decode(want, cfg_.chain_id);
        if (!range) return fail("fold publics rejected: " + std::string(to_string(range.error())));
        const std::string rn = range_name(*range);
        std::map<std::string, uint64_t> timing;
        auto job = run_job("/v1/fold", "application/json", json{{"a", a.remote_job}, {"b", b.remote_job}}.dump(), {}, &timing);
        if (!job) return fail("remote fold " + rn + ": " + job.error().message);
        auto& [id, st, m] = *job;
        auto got = read_manifest(m);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "fold" || !got->is_aggregate) return fail("remote fold result is a " + got->kind + " artifact");
        if (got->program_vk != cfg_.recurser_vk || got->root_c != cfg_.recurser_vk)
            return fail("fold proof keys differ from the configured recurser VK");
        if (got->publics != want) return fail("fold proof publics differ from the C++ fold rule");
        const fs::path proof = work_ / ("fold-" + rn + ".proof.bin");
        auto size = fetch_proof(id, m, proof, &timing);
        if (!size) return std::unexpected(size.error());
        if (auto r = inspect_local(proof, "fold-" + rn, "recurser", *got, &timing); !r) return std::unexpected(r.error());
        ProofArtifact o = artifact(ArtifactKind::fold, *got, proof, id, st, m, *size);
        o.is_aggregate = true;
        o.local_inspect = local_inspect_;
        o.timing = std::move(timing);
        if (cfg_.defer_fold_verify) return o;
        const auto v0 = Clock::now();
        if (auto v = verify(o); !v) return fail("fresh fold fails verify: " + v.error().message);
        o.timing["verifyMs"] = ms_since(v0);
        return o;
    }

    Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view wrapper_id) override {
        if (wrapper_id == "plonk") return fail("wrapper id 'plonk' is ZisK 1.3.2; ZisK 1.4 wraps with 'pilfflonk'");
        if (wrapper_id != kWrapper) return fail("zisk backend wraps with wrapper id 'pilfflonk' only");
        if (p.kind == ArtifactKind::wrapped) return fail("artifact is already wrapped");
        if (auto v = check_static(p); !v) return fail("wrap input rejected: " + v.error().message);
        auto range = artifact_range(p, cfg_.chain_id);
        if (!range) return std::unexpected(range.error());
        const std::string rn = range_name(*range);
        std::map<std::string, uint64_t> timing;
        auto job = run_job("/v1/wrap", "application/json", json{{"job", p.remote_job}}.dump(), {}, &timing);
        if (!job) return fail("remote wrap " + rn + ": " + job.error().message);
        auto& [id, st, m] = *job;
        auto got = read_manifest(m);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "wrapped") return fail("remote wrap result is a " + got->kind + " artifact");
        if (str_or(m, "wrapperId", std::string(kWrapper)) != kWrapper) return fail("remote wrap used another wrapper");
        if (got->program_vk != p.program_vk || got->root_c != p.root_c) return fail("wrapped proof keys differ from the input artifact");
        if (got->publics != p.publics || got->is_aggregate != p.is_aggregate)
            return fail("wrapped proof publics differ from the input artifact");
        auto words = calldata_words(m, p);
        if (!words) return std::unexpected(words.error());
        const fs::path stem = work_ / ("wrap-" + rn);
        const fs::path blob = stem.string() + ".words.bin", snark = stem.string() + ".snark";
        if (auto r = write_file(blob, *words); !r) return std::unexpected(r.error());
        auto size = fetch_proof(id, m, snark, &timing);
        if (!size) return std::unexpected(size.error());
        ProofArtifact o = artifact(ArtifactKind::wrapped, *got, blob, id, st, m, *size);
        o.wrapper_id = std::string(kWrapper);
        o.is_aggregate = p.is_aggregate;
        o.sidecars = {{"snark.bin", snark}};
        o.local_inspect = false;
        o.timing = std::move(timing);
        const auto v0 = Clock::now();
        if (auto v = verify(o); !v) return fail("fresh wrap fails verify: " + v.error().message);
        o.timing["verifyMs"] = ms_since(v0);
        return o;
    }

    Result<void> verify(const ProofArtifact& a) override {
        if (auto v = check_static(a); !v) return v;
        if (a.kind == ArtifactKind::wrapped && a.wrapper_id != kWrapper) return fail("unknown wrapper id '" + a.wrapper_id + "'");
        auto job = run_job("/v1/verify", "application/json", json{{"job", a.remote_job}}.dump());
        if (!job) return fail("remote verify of job " + a.remote_job + ": " + job.error().message);
        const json& v = job->manifest;
        if (str_or(v, "kind") != "verify" || str_or(v, "job") != a.remote_job)
            return fail("remote verify of job " + a.remote_job + " answered for another job or kind");
        if (!v.contains("ok") || v["ok"] != true)
            return fail("remote verify of job " + a.remote_job + " failed: " + str_or(v, "error", "no reason"));
        auto local = read_file(a.kind == ArtifactKind::wrapped && a.sidecars.contains("snark.bin") ? a.sidecars.at("snark.bin") : a.blob);
        if (!local) return std::unexpected(local.error());
        auto remote = get_bytes("/v1/jobs/" + a.remote_job + "/proof", local->size());
        if (!remote) return std::unexpected(remote.error());
        if (*remote != *local) return fail("local proof file differs from the prover's proof of job " + a.remote_job);
        if (a.kind == ArtifactKind::wrapped) {
            auto m = get_json("/v1/jobs/" + a.remote_job + "/result");
            if (!m) return std::unexpected(m.error());
            auto words = calldata_words(*m, a);
            if (!words) return std::unexpected(words.error());
            auto blob = read_file(a.blob);
            if (!blob) return std::unexpected(blob.error());
            if (*blob != *words) return fail("proof words differ from the prover's calldata of job " + a.remote_job);
        }
        return {};
    }

    Result<std::string> open_range(uint64_t first, uint64_t size) override {
        if (keys_fp_.empty()) return fail("prover health has no keysFingerprint; the server has no range jobs");
        const json body = {{"chainId", cfg_.chain_id}, {"first", first}, {"size", size}, {"elfSha256", elf_sha_},
                           {"keysFingerprint", keys_fp_}, {"prover", cfg_.prover}};
        auto r = send("POST", "/v1/range", "application/json", body.dump(), limits(kJsonTimeout, cfg_.prover_max_json),
                      Clock::now() + cfg_.prover_retry);
        if (!r) return std::unexpected(r.error());
        auto j = expect_json(*r, "/v1/range", {200, 202});
        if (!j) return std::unexpected(j.error());
        const std::string id = str_or(*j, "rangeId");
        if (!is_job_id(id)) return fail("prover returned a bad range id '" + id + "'");
        return id;
    }

    Result<Put> put_range_block(const std::string& range, uint64_t n, const Bytes32& hash, const std::string& mfbd) override {
        Put out;
        std::string wire;
        HttpHeaders extra = {{"X-Block-Hash", to_hex(hash)}};
        if (zstd_) {
            const auto c0 = Clock::now();
            auto z = zstd_compress(mfbd, 3);
            if (!z) return std::unexpected(z.error());
            wire = std::move(*z);
            extra.emplace_back("Content-Encoding", "zstd");
            out.timing["compressMs"] = ms_since(c0);
        }
        const std::string_view body = zstd_ ? std::string_view(wire) : std::string_view(mfbd);
        const std::string target = "/v1/range/" + range + "/block/" + std::to_string(n);
        const auto deadline = Clock::now() + cfg_.prover_retry;
        for (;;) {
            if (stopped()) return fail("interrupted");
            HttpTiming t;
            auto r = http_request(url_, "PUT", target, "application/octet-stream", body,
                                  limits(transfer_timeout(body.size()), cfg_.prover_max_json), extra, &t);
            if (r && r->status < 500) {
                auto j = expect_json(*r, "PUT block " + std::to_string(n), {200, 202});
                if (!j) return std::unexpected(j.error());
                out.job = str_or(*j, "jobId");
                if (!is_job_id(out.job)) return fail("prover returned a bad job id '" + out.job + "'");
                out.state = str_or(*j, "state");
                out.replaced = j->value("replaced", false);
                out.timing["uploadBytes"] = body.size();
                out.timing["rawBytes"] = mfbd.size();
                out.timing["uploadMs"] = t.total_ms;
                return out;
            }
            if (!r && r.error().stopped) return fail("interrupted");
            const std::string last = r ? "HTTP " + std::to_string(r->status) + ": " + error_text(*r) : r.error().message;
            if (Clock::now() >= deadline) return fail("prover PUT " + target + " failed: " + last);
            if (!pause(deadline)) return fail("interrupted");
        }
    }

    Result<std::string> range_status(const std::string& range, const std::string& version, uint64_t wait_s) override {
        std::string target = "/v1/range/" + range;
        if (!version.empty() && wait_s > 0 && long_poll_) target += "?wait=" + std::to_string(wait_s) + "&version=" + version;
        auto r = send("GET", target, "", "", limits(kJsonTimeout + std::chrono::seconds(wait_s), cfg_.prover_max_json),
                      Clock::now() + cfg_.prover_retry);
        if (!r) return std::unexpected(r.error());
        auto j = expect_json(*r, "/v1/range/" + range, {200});
        if (!j) return std::unexpected(j.error());
        return r->body;
    }

    Result<ProofArtifact> fetch_range_block(const std::string& range, const std::string& entry, const Stream& expected) override {
        const json e = json::parse(entry, nullptr, false);
        if (!e.is_object() || str_or(e, "state") != "done") return fail("block entry is not done");
        const uint64_t n = u64_field(e, "block").value_or(0);
        const std::string id = str_or(e, "jobId");
        if (!is_job_id(id)) return fail("block " + std::to_string(n) + " has no job id");
        auto pub = from_hex(str_or(e, "publics"));
        if (!pub || pub->size() != kStreamBytes || !std::equal(pub->begin(), pub->end(), expected.begin()))
            return fail("block " + std::to_string(n) + " proof publics differ from the emulator stream");
        Manifest got;
        got.kind = "leaf";
        got.program_vk = cfg_.leaf_program_vk;
        got.root_c = cfg_.root_c;
        got.publics = expected;
        std::map<std::string, uint64_t> timing;
        const std::string tag = "leaf-" + std::to_string(n);
        std::error_code ec;
        fs::create_directories(work_, ec);
        const fs::path proof = work_ / (tag + ".proof.bin");
        const std::string want = lower_hex(str_or(e, "proofSha256"));
        if (want.size() != 66) return fail("block " + std::to_string(n) + " has no proofSha256");
        const uint64_t cap = std::min<uint64_t>(u64_field(e, "proofBytes").value_or(cfg_.prover_max_proof), cfg_.prover_max_proof);
        const auto d0 = Clock::now();
        auto bytes = get_bytes("/v1/range/" + range + "/block/" + std::to_string(n) + "/proof", cap);
        if (!bytes) return std::unexpected(bytes.error());
        timing["downloadMs"] = ms_since(d0);
        timing["downloadBytes"] = bytes->size();
        if (bytes->empty() || to_hex(sha256_of(*bytes)) != want) return fail("proof of block " + std::to_string(n) + " does not match its proofSha256");
        if (auto w = write_file(proof, *bytes); !w) return std::unexpected(w.error());
        if (auto r = inspect_local(proof, tag, "vadcop_final", got, &timing); !r) return std::unexpected(r.error());
        ProofArtifact a = artifact(ArtifactKind::leaf, got, proof, id, e, e, bytes->size());
        a.local_inspect = local_inspect_;
        a.timing = std::move(timing);
        return a;
    }

    Result<ProofArtifact> range_result(const std::string& range, const Stream& expected, bool aggregate) override {
        auto m = get_json("/v1/range/" + range + "/result");
        if (!m) return std::unexpected(m.error());
        auto got = read_manifest(*m);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "wrapped") return fail("range result is a " + got->kind + " artifact");
        if (str_or(*m, "wrapperId", std::string(kWrapper)) != kWrapper) return fail("range result used another wrapper");
        if (got->publics != expected) return fail("range proof publics differ from the expected range publics");
        if (got->is_aggregate != aggregate) return fail("range proof isAggregate differs from the range size");
        const Bytes32& vk = aggregate ? cfg_.recurser_vk : cfg_.leaf_program_vk;
        const Bytes32& root = aggregate ? cfg_.recurser_vk : cfg_.root_c;
        if (got->program_vk != vk || got->root_c != root) return fail("range proof keys differ from the configured keys");
        const std::string id = str_or(*m, "jobId");
        if (!is_job_id(id)) return fail("range result has no wrap job id");
        ProofArtifact in;
        in.publics = expected;
        in.is_aggregate = aggregate;
        auto words = calldata_words(*m, in);
        if (!words) return std::unexpected(words.error());
        auto rng = decode(expected, cfg_.chain_id);
        if (!rng) return fail("range publics rejected: " + std::string(to_string(rng.error())));
        std::error_code ec;
        fs::create_directories(work_, ec);
        const fs::path stem = work_ / ("wrap-" + range_name(*rng));
        const fs::path blob = stem.string() + ".words.bin", snark = stem.string() + ".snark";
        if (auto r = write_file(blob, *words); !r) return std::unexpected(r.error());
        std::map<std::string, uint64_t> timing;
        auto size = fetch_proof(id, *m, snark, &timing);
        if (!size) return std::unexpected(size.error());
        json st = *m;
        if (auto s2 = get_json("/v1/jobs/" + id)) st = *s2;
        ProofArtifact o = artifact(ArtifactKind::wrapped, *got, blob, id, st, *m, *size);
        o.wrapper_id = std::string(kWrapper);
        o.is_aggregate = aggregate;
        o.sidecars = {{"snark.bin", snark}};
        o.local_inspect = false;
        o.timing = std::move(timing);
        return o;
    }

private:
    struct Job {
        std::string id;
        json status;
        json manifest;
    };

    bool stopped() const { return cfg_.stop && cfg_.stop(); }

    bool pause(Clock::time_point deadline) const {
        const auto until = std::min(deadline, Clock::now() + cfg_.prover_poll);
        while (Clock::now() < until) {
            if (stopped()) return false;
            std::this_thread::sleep_for(std::min<Clock::duration>(until - Clock::now(), std::chrono::milliseconds(20)));
        }
        return !stopped();
    }

    HttpLimits limits(std::chrono::milliseconds timeout, size_t cap) const { return {timeout, cap, cfg_.stop}; }

    Result<HttpReply> send(std::string_view method, const std::string& target, std::string_view ctype, std::string_view body,
                           const HttpLimits& l, Clock::time_point deadline) const {
        for (;;) {
            if (stopped()) return fail("interrupted");
            auto r = pool_.request(method, target, ctype, body, l);
            if (r && r->status < 500) return std::move(*r);
            if (!r && r.error().stopped) return fail("interrupted");
            const std::string last = r ? "HTTP " + std::to_string(r->status) + ": " + error_text(*r) : r.error().message;
            if (Clock::now() >= deadline) return fail("prover " + std::string(method) + " " + target + " failed: " + last);
            if (!pause(deadline)) return fail("interrupted");
        }
    }

    static Result<json> expect_json(const HttpReply& r, const std::string& target, std::initializer_list<int> ok) {
        if (std::find(ok.begin(), ok.end(), r.status) == ok.end())
            return fail("prover " + target + " answered HTTP " + std::to_string(r.status) + ": " + error_text(r));
        auto j = json::parse(r.body, nullptr, false);
        if (j.is_discarded() || !j.is_object()) return fail("prover " + target + " reply is not a JSON object");
        return j;
    }

    Result<json> get_json(const std::string& target) const {
        auto r = send("GET", target, "", "", limits(kJsonTimeout, cfg_.prover_max_json), Clock::now() + cfg_.prover_retry);
        if (!r) return std::unexpected(r.error());
        return expect_json(*r, target, {200});
    }

    Result<std::string> get_bytes(const std::string& target, size_t expect) const {
        auto r = send("GET", target, "", "", limits(transfer_timeout(expect), cfg_.prover_max_proof),
                      Clock::now() + cfg_.prover_retry);
        if (!r) return std::unexpected(r.error());
        if (r->status != 200) return fail("prover " + target + " answered HTTP " + std::to_string(r->status) + ": " + error_text(*r));
        return std::move(r->body);
    }

    struct LeafBody {
        uint64_t block = 0;
        std::string target, body, body_sha;
        std::optional<Stream> expected;
    };

    struct Submitted {
        std::string id, body_sha;
        std::map<std::string, uint64_t> timing;
    };

    Result<LeafBody> leaf_body(const LeafInput& in) const {
        std::error_code ec;
        if (in.input.empty() || !fs::is_regular_file(in.input, ec))
            return fail("zisk leaf needs the framed guest input, got '" + in.input.string() + "'");
        if (!in.elf.empty()) {
            auto bytes = read_file(in.elf);
            if (!bytes) return std::unexpected(bytes.error());
            if (to_hex(sha256_of(*bytes)) != elf_sha_)
                return fail("guest ELF " + in.elf.string() + " differs from the prover's leaf ELF " + elf_sha_);
        }
        auto framed = read_file(in.input);
        if (!framed) return std::unexpected(framed.error());
        auto body = unframe_zisk_input(*framed);
        if (!body) return fail(in.input.string() + ": " + body.error().message);
        LeafBody lb;
        if (!in.slots_file.empty()) {
            auto s = read_slots_file(in.slots_file);
            if (!s) return std::unexpected(s.error());
            lb.expected = *s;
        }
        lb.block = in.block_number;
        if (lb.block == 0 && lb.expected)
            if (auto r = decode(*lb.expected, cfg_.chain_id)) lb.block = r->terminal.number;
        if (lb.block == 0) return fail("remote leaf needs the block number");
        lb.target = "/v1/leaf?chainId=" + std::to_string(cfg_.chain_id) + "&block=" + std::to_string(lb.block) +
                    "&elfSha256=" + elf_sha_ + "&prover=" + cfg_.prover;
        lb.body = std::move(*body);
        lb.body_sha = to_hex(sha256_of(lb.body));
        return lb;
    }

    // Own connection: polls never queue behind it.
    Result<Submitted> submit_leaf(const LeafBody& lb) const {
        Submitted out;
        out.body_sha = lb.body_sha;
        std::string wire;
        HttpHeaders extra;
        if (zstd_) {
            const auto c0 = Clock::now();
            auto z = zstd_compress(lb.body, 3);
            if (!z) return std::unexpected(z.error());
            wire = std::move(*z);
            extra.emplace_back("Content-Encoding", "zstd");
            out.timing["compressMs"] = ms_since(c0);
        }
        const std::string_view body = zstd_ ? std::string_view(wire) : std::string_view(lb.body);
        const auto deadline = Clock::now() + cfg_.prover_retry;
        for (;;) {
            if (stopped()) return fail("interrupted");
            HttpTiming t;
            auto r = http_request(url_, "POST", lb.target, "application/octet-stream", body,
                                  limits(transfer_timeout(body.size()), cfg_.prover_max_json), extra, &t);
            if (r && r->status < 500) {
                auto j = expect_json(*r, "/v1/leaf", {200, 202});
                if (!j) return std::unexpected(j.error());
                out.id = str_or(*j, "jobId");
                if (!is_job_id(out.id)) return fail("prover returned a bad job id '" + out.id + "'");
                out.timing["uploadBytes"] = body.size();
                out.timing["rawBytes"] = lb.body.size();
                out.timing["uploadMs"] = t.total_ms;
                out.timing["uploadConnectMs"] = t.connect_ms;
                return out;
            }
            if (!r && r.error().stopped) return fail("interrupted");
            const std::string last = r ? "HTTP " + std::to_string(r->status) + ": " + error_text(*r) : r.error().message;
            if (Clock::now() >= deadline) return fail("prover POST /v1/leaf failed: " + last);
            if (!pause(deadline)) return fail("interrupted");
        }
    }

    Result<std::string> submit(const std::string& target, std::string_view ctype, std::string_view body) const {
        const auto t = ctype == "application/json" ? std::chrono::milliseconds(kJsonTimeout) : transfer_timeout(body.size());
        auto r = send("POST", target, ctype, body, limits(t, cfg_.prover_max_json), Clock::now() + cfg_.prover_retry);
        if (!r) return std::unexpected(r.error());
        auto j = expect_json(*r, target.substr(0, target.find('?')), {200, 202});
        if (!j) return std::unexpected(j.error());
        const std::string id = str_or(*j, "jobId");
        if (!is_job_id(id)) return fail("prover returned a bad job id '" + id + "'");
        return id;
    }

    // known: a job id from an earlier upload of this body.
    Result<Job> run_job(const std::string& target, std::string_view ctype, std::string_view body, const std::string& known = {},
                        std::map<std::string, uint64_t>* timing = nullptr) const {
        std::error_code ec;
        fs::create_directories(work_, ec);
        if (ec) return fail("cannot create " + work_.string() + ": " + ec.message());
        const auto deadline = Clock::now() + cfg_.zisk_timeout;
        const bool leaf = ctype == "application/octet-stream";
        std::string id_text = known;
        if (id_text.empty()) {
            auto id = submit(target, ctype, body);
            if (!id) return std::unexpected(id.error());
            id_text = *id;
        }
        const std::string* id = &id_text;
        int resubmits = 0;
        auto again = [&](const std::string& why) -> Result<void> {
            if (++resubmits > kMaxResubmits) return fail("job " + *id + " lost " + std::to_string(kMaxResubmits) + " times: " + why);
            Result<std::string> again_id = fail("unset");
            if (leaf) {
                auto lb = LeafBody{0, target, std::string(body), {}, {}};
                auto sub = submit_leaf(lb);
                if (!sub) return std::unexpected(sub.error());
                again_id = sub->id;
            } else {
                again_id = submit(target, ctype, body);
            }
            if (!again_id) return std::unexpected(again_id.error());
            if (*again_id != *id) return fail("prover gave job " + *again_id + " for the content of job " + *id);
            if (!pause(deadline)) return fail("interrupted");
            return {};
        };
        const std::string poll_target = "/v1/jobs/" + *id + (long_poll_ ? "?wait=" + std::to_string(kLongPollS) : "");
        const HttpLimits poll = limits(long_poll_ ? kJsonTimeout + std::chrono::seconds(kLongPollS) : kJsonTimeout, cfg_.prover_max_json);
        for (;;) {
            if (stopped()) return fail("interrupted");
            if (Clock::now() >= deadline)
                return fail("job " + *id + " timed out after " + std::to_string(cfg_.zisk_timeout.count()) + " s");
            const auto p0 = Clock::now();
            auto r = pool_.request("GET", poll_target, "", "", poll);
            if (!r && r.error().stopped) return fail("interrupted");
            if (r && r->status == 404) {
                if (auto a = again("unknown to the prover"); !a) return std::unexpected(a.error());
                continue;
            }
            if (r && r->status == 200) {
                auto st = json::parse(r->body, nullptr, false);
                const std::string state = str_or(st, "state");
                if (state == "done") {
                    if (timing) {
                        if (auto g = u64_field(st, "endedAgoMs")) (*timing)["pollGapMs"] = *g;
                        if (auto u = u64_field(st, "serverUploadMs")) (*timing)["serverUploadMs"] = *u;
                    }
                    auto m = get_json("/v1/jobs/" + *id + "/result");
                    if (!m) return std::unexpected(m.error());
                    return Job{*id, std::move(st), std::move(*m)};
                }
                if (state == "failed") {
                    const std::string err = str_or(st, "error", "no error text");
                    if (err.find("server restarted") != std::string::npos || err.find("server stopped") != std::string::npos) {
                        if (auto a = again(err); !a) return std::unexpected(a.error());
                        continue;
                    }
                    std::string tail = str_or(st, "logTail");
                    if (tail.size() > 400) tail = tail.substr(tail.size() - 400);
                    return fail("job " + *id + " failed: " + err + (tail.empty() ? "" : " | " + tail));
                }
                if (long_poll_) {
                    // An early answer means the state moved.
                    if (Clock::now() - p0 < std::chrono::milliseconds(500)) std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
            } else if (r && r->status < 500) {
                return fail("prover job " + *id + " status answered HTTP " + std::to_string(r->status) + ": " + error_text(*r));
            }
            if (!pause(deadline)) return fail("interrupted");
        }
    }

    Result<uint64_t> fetch_proof(const std::string& id, const json& m, const fs::path& out,
                                 std::map<std::string, uint64_t>* timing = nullptr) const {
        const std::string want = lower_hex(str_or(m, "proofSha256"));
        if (want.size() != 66) return fail("prover result of job " + id + " has no proofSha256");
        const uint64_t expect = std::min<uint64_t>(u64_field(m, "proofBytes").value_or(cfg_.prover_max_proof), cfg_.prover_max_proof);
        const auto d0 = Clock::now();
        auto bytes = get_bytes("/v1/jobs/" + id + "/proof", expect);
        if (!bytes) return std::unexpected(bytes.error());
        if (timing) {
            (*timing)["downloadMs"] = ms_since(d0);
            (*timing)["downloadBytes"] = bytes->size();
        }
        if (bytes->empty()) return fail("prover sent an empty proof for job " + id);
        if (to_hex(sha256_of(*bytes)) != want) return fail("proof of job " + id + " does not match its proofSha256");
        if (auto r = write_file(out, *bytes); !r) return std::unexpected(r.error());
        return bytes->size();
    }

    Result<void> inspect_local(const fs::path& proof, const std::string& tag, const std::string& kind, const Manifest& got,
                               std::map<std::string, uint64_t>* timing = nullptr) const {
        if (!local_inspect_) return {};
        const auto i0 = Clock::now();
        auto i = inspect_zisk_proof(cfg_, proof, work_ / ("inspect-" + tag + ".json"), work_ / ("inspect-" + tag + ".log"));
        if (timing) (*timing)["inspectMs"] = ms_since(i0);
        if (!i) return fail("local inspect of " + proof.string() + ": " + i.error().message);
        if (i->kind != kind) return fail("local inspect: proof kind is " + i->kind + ", expected " + kind);
        if (i->program_vk != got.program_vk || i->root_c != got.root_c) return fail("local inspect: proof keys differ from the prover's result");
        if (i->publics != got.publics) return fail("local inspect: proof publics differ from the prover's result");
        return {};
    }

    static Result<std::string> calldata_words(const json& m, const ProofArtifact& p) {
        if (!m.contains("calldata") || !m["calldata"].is_object()) return fail("remote wrap result has no calldata");
        const json& c = m["calldata"];
        try {
            auto pv = from_hex(c.at("publicValues").get<std::string>());
            if (!pv || pv->size() != kStreamBytes || !std::equal(pv->begin(), pv->end(), p.publics.begin()))
                return fail("remote calldata publicValues differ from the artifact publics");
            if (c.at("isAggregate").get<bool>() != p.is_aggregate) return fail("remote calldata isAggregate differs");
            const json& proof = c.at("proof");
            if (!proof.is_array()) return fail("remote calldata proof is not an array");
            if (auto r = check_proof_words(kWrapper, proof.size()); !r) return fail("remote calldata: " + r.error().message);
            std::string words;
            for (const auto& w : proof) {
                auto b = bytes32_from_hex(w.get<std::string>());
                if (!b) return fail("remote calldata proof word is not 32 bytes");
                words.append(b->begin(), b->end());
            }
            return words;
        } catch (const json::exception& e) {
            return fail(std::string("remote calldata field error: ") + e.what());
        }
    }

    ProofArtifact artifact(ArtifactKind kind, const Manifest& got, const fs::path& blob, const std::string& id, const json& st,
                           const json& m, uint64_t fetched) const {
        ProofArtifact a;
        a.backend = "zisk";
        a.kind = kind;
        a.publics = got.publics;
        a.program_vk = got.program_vk;
        a.root_c = got.root_c;
        a.is_aggregate = got.is_aggregate;
        a.blob = blob;
        a.tool = str_or(m, "tool", str_or(st, "tool", tool_));
        a.proof_bytes = fetched;
        a.prove_ms = u64_field(m, "proveMs");
        if (!a.prove_ms) a.prove_ms = u64_field(st, "proveMs");
        a.remote_job = id;
        a.prover = cfg_.prover;
        if (m.contains("resident") && m["resident"].is_boolean()) a.resident = m["resident"].get<bool>();
        if (st.contains("gpu") && st["gpu"].is_number_integer()) a.gpu = st["gpu"].get<int64_t>();
        a.hardware_id = str_or(st, "hardwareId", hardware_id_);
        if (st.contains("stageMs") && st["stageMs"].is_object())
            for (const auto& [k, v] : st["stageMs"].items())
                if (v.is_number_unsigned()) a.remote_stage_ms[k] = v.get<uint64_t>();
        return a;
    }

    Result<void> check_static(const ProofArtifact& a) const {
        if (a.backend != "zisk") return fail("artifact belongs to backend '" + a.backend + "'");
        if (!a.prover.empty() && a.prover != cfg_.prover)
            return fail("artifact comes from prover '" + a.prover + "', this client proves with '" + cfg_.prover + "'");
        if (!is_job_id(a.remote_job)) return fail("artifact has no remote job id (made by a local prover)");
        if (auto r = artifact_range(a, cfg_.chain_id); !r) return std::unexpected(r.error());
        const Bytes32& want_vk = a.is_aggregate ? cfg_.recurser_vk : cfg_.leaf_program_vk;
        const Bytes32& want_root = a.is_aggregate ? cfg_.recurser_vk : cfg_.root_c;
        if (a.program_vk != want_vk || a.root_c != want_root) return fail("artifact keys differ from the configured keys");
        if (a.kind == ArtifactKind::leaf && a.is_aggregate) return fail("a leaf cannot be an aggregate");
        if (a.kind == ArtifactKind::fold && !a.is_aggregate) return fail("a fold must be an aggregate");
        return {};
    }

    BackendConfig cfg_;
    HttpUrl url_;
    std::string elf_sha_;
    fs::path work_;
    bool local_inspect_;
    std::string tool_;
    std::string hardware_id_;
    std::string hardware_json_;
    std::string keys_fp_;
    mutable HttpSessionPool pool_;
    bool zstd_ = false, long_poll_ = false;
    std::mutex ahead_mu_;
    std::map<uint64_t, Submitted> ahead_;
};

}  // namespace

Result<std::string> unframe_zisk_input(std::string_view framed) {
    if (framed.size() < 8 || framed.size() % 8 != 0) return fail("framed input is not a multiple of 8 bytes");
    uint64_t len = 0;
    for (size_t i = 0; i < 8; ++i) len |= uint64_t(static_cast<uint8_t>(framed[i])) << (8 * i);
    if (len == 0 || len > framed.size() - 8 || framed.size() - 8 - len >= 8) return fail("framed input length header is wrong");
    for (size_t i = 8 + len; i < framed.size(); ++i)
        if (framed[i] != '\0') return fail("framed input padding is not zero");
    return std::string(framed.substr(8, len));
}

Result<std::unique_ptr<ProofBackend>> make_remote_zisk_backend(const BackendConfig& c) {
    auto url = check_prover_url(c.prover_url, c.prover_url_allow_remote);
    if (!url) return std::unexpected(url.error());
    if (zero(c.leaf_program_vk) || zero(c.root_c) || zero(c.recurser_vk))
        return fail("zisk backend needs real keys (--keys-json or --leaf-vk, --root-c, --recurser-vk); it has no example keys");
    if (c.work_dir.empty()) return fail("zisk backend needs a work directory");
    std::string sha;
    if (!c.leaf_elf.empty()) {
        auto bytes = read_file(c.leaf_elf);
        if (!bytes) return fail("guest ELF not found: " + c.leaf_elf.string());
        const Bytes32 h = sha256_of(*bytes);
        if (c.leaf_elf_sha256 && h != *c.leaf_elf_sha256)
            return fail("guest ELF " + c.leaf_elf.string() + " sha256 differs from keys.json leafElfSha256");
        sha = to_hex(h);
    } else if (c.leaf_elf_sha256) {
        sha = to_hex(*c.leaf_elf_sha256);
    } else {
        return fail("remote zisk needs --leaf-elf or keys.json with leafElfSha256");
    }
    BackendConfig cfg = c;
    bool inspect = false;
    if (!c.remote_no_local_inspect) {
        if (cfg.zisk_host.empty() && is_executable_command("z6m_prover_zisk")) cfg.zisk_host = "z6m_prover_zisk";
        if (!cfg.zisk_host.empty() && !is_executable_command(cfg.zisk_host.string()))
            return fail("--zisk-host is not executable: " + cfg.zisk_host.string());
        inspect = !cfg.zisk_host.empty();
    }
    auto be = std::make_unique<RemoteZiskBackend>(cfg, *url, sha, inspect);
    if (auto r = be->connect(); !r) return fail("prover " + c.prover_url + ": " + r.error().message);
    return be;
}

}  // namespace zilk::rollup
