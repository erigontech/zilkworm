// SPDX-License-Identifier: Apache-2.0
#include "prove_service.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <thread>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "hardware.hpp"
#include "http.hpp"
#include "leaf_executor.hpp"
#include "leaf_input.hpp"
#include "parse_u64.hpp"
#include "proof_store.hpp"
#include "subprocess.hpp"
#include "zisk_backend.hpp"
#include "zisk_resident.hpp"
#include "zstd_codec.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;
using nlohmann::json;
using Clock = std::chrono::system_clock;

constexpr const char* kBackend = "zisk";
constexpr size_t kLogTail = 4096;
constexpr size_t kMaxJsonBody = 64 * 1024;
constexpr const char* kFakeLeafFlag = "--fake-leaf-i-understand-this-proves-nothing";
constexpr uint64_t kMaxWaitS = 30;
// Half the HTTP handler threads.
constexpr size_t kMaxLongPolls = 16;
// MFBD compresses about 2x.
constexpr size_t kServerZstdRatio = 8;
// zstd decode budget, in max bodies.
constexpr uint64_t kZstdBudgetBodies = 2;

std::string sha256_hex(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return to_hex(h);
}

std::optional<std::string> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return std::nullopt;
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::atomic<unsigned> g_seq{0};

Result<void> write_atomic(const fs::path& target, std::string_view bytes) {
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);
    const fs::path tmp = target.string() + ".tmp." + std::to_string(getpid()) + "." + std::to_string(g_seq++);
    auto bail = [&](const std::string& why) {
        std::error_code rm;
        fs::remove(tmp, rm);
        return fail(why);
    };
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return bail("cannot create " + tmp.string());
    for (size_t done = 0; done < bytes.size();) {
        const ssize_t n = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (n <= 0) {
            ::close(fd);
            return bail("cannot write " + tmp.string());
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        return bail("cannot fsync " + tmp.string());
    }
    ::close(fd);
    fs::rename(tmp, target, ec);
    if (ec) return bail("cannot rename to " + target.string());
    if (const int dfd = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return {};
}

uint64_t now_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
}

std::string iso_now() {
    const uint64_t ms = now_ms();
    const time_t secs = static_cast<time_t>(ms / 1000);
    std::tm tm{};
    gmtime_r(&secs, &tm);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(ms % 1000));
    return buf;
}

bool is_job_id(std::string_view s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// x.y.z token of a --version line.
std::string version_token(const std::string& line) {
    size_t pos = 0;
    while (pos < line.size()) {
        const size_t e = std::min(line.find(' ', pos), line.size());
        const std::string tok = line.substr(pos, e - pos);
        const size_t d = tok.starts_with('v') ? 1 : 0;
        if (tok.size() > d && std::isdigit(static_cast<unsigned char>(tok[d])) && tok.find('.') != std::string::npos) return tok;
        pos = e + 1;
    }
    return line;
}

std::string normalize_version(std::string v) {
    if (v.starts_with('v') || v.starts_with('V')) v.erase(0, 1);
    if (const auto dash = v.find('-'); dash != std::string::npos) v.resize(dash);
    return v;
}

Result<std::vector<int>> parse_gpu_list(std::string_view rest) {
    std::vector<int> gpus;
    while (!rest.empty()) {
        const auto comma = rest.find(',');
        uint64_t g = 0;
        if (!parse_u64(std::string(rest.substr(0, comma)), g) || g > 63) return fail("GPUs must be a list like 0,1");
        if (std::find(gpus.begin(), gpus.end(), static_cast<int>(g)) != gpus.end()) return fail("a GPU is repeated");
        gpus.push_back(static_cast<int>(g));
        if (comma == std::string_view::npos) break;
        rest.remove_prefix(comma + 1);
    }
    if (gpus.empty()) return fail("GPU list is empty");
    return gpus;
}

HttpResponse reply(int status, const json& j) {
    return {status, "application/json", j.dump(-1, ' ', false, json::error_handler_t::replace) + "\n"};
}
HttpResponse error(int status, const std::string& m) { return {status, "application/json", json_error(m)}; }

struct Job {
    std::string id, kind, state = "queued", stage, error, prover = "zisk";
    uint64_t chain_id = 0, from = 0, to = 0, seq = 0, queued_at_ms = 0;
    std::vector<std::string> inputs;
    std::optional<int> gpu;
    std::string tool, submitted_at, started_at, ended_at, keys, proof_sha256;
    json stage_ms = json::object();
    std::optional<uint64_t> prove_ms, proof_bytes, steps;
    std::optional<bool> ok;  // verify jobs
    std::optional<bool> resident;
    std::string verify_error;
    uint64_t ended_ms = 0;
    std::optional<uint64_t> upload_ms, upload_bytes, body_bytes;
};

json opt(const auto& o) { return o ? json(*o) : json(nullptr); }
json opt_str(const std::string& s) { return s.empty() ? json(nullptr) : json(s); }

json meta_json(const Job& j) {
    json m = {{"jobId", j.id},          {"kind", j.kind},          {"state", j.state},
              {"stage", opt_str(j.stage)}, {"chainId", j.chain_id},  {"from", j.from},
              {"to", j.to},             {"inputs", j.inputs},      {"gpu", opt(j.gpu)},
              {"tool", opt_str(j.tool)}, {"submittedAt", j.submitted_at}, {"startedAt", opt_str(j.started_at)},
              {"endedAt", opt_str(j.ended_at)}, {"stageMs", j.stage_ms}, {"proveMs", opt(j.prove_ms)},
              {"proofBytes", opt(j.proof_bytes)}, {"proofSha256", opt_str(j.proof_sha256)}, {"steps", opt(j.steps)}, {"error", opt_str(j.error)},
              {"keys", opt_str(j.keys)}, {"seq", j.seq}, {"queuedAtMs", j.queued_at_ms},
              {"prover", j.prover}, {"real", is_real_tool(j.tool)}, {"resident", opt(j.resident)},
              {"endedAtMs", j.ended_ms == 0 ? json(nullptr) : json(j.ended_ms)}, {"serverUploadMs", opt(j.upload_ms)},
              {"uploadBytes", opt(j.upload_bytes)}, {"bodyBytes", opt(j.body_bytes)}};
    if (j.kind == "verify") {
        m["ok"] = opt(j.ok);
        m["verifyError"] = opt_str(j.verify_error);
    }
    return m;
}

std::optional<Job> job_from_meta(const json& m) {
    try {
        Job j;
        j.id = m.at("jobId").get<std::string>();
        j.kind = m.at("kind").get<std::string>();
        j.state = m.at("state").get<std::string>();
        auto str = [&](const char* k) { return m.contains(k) && m[k].is_string() ? m[k].get<std::string>() : std::string(); };
        auto u64 = [&](const char* k) {
            return m.contains(k) && m[k].is_number_unsigned() ? std::optional<uint64_t>(m[k].get<uint64_t>()) : std::nullopt;
        };
        j.stage = str("stage");
        j.error = str("error");
        j.tool = str("tool");
        j.keys = str("keys");
        j.submitted_at = str("submittedAt");
        j.started_at = str("startedAt");
        j.ended_at = str("endedAt");
        j.verify_error = str("verifyError");
        j.proof_sha256 = str("proofSha256");
        if (const std::string pv = str("prover"); !pv.empty()) j.prover = pv;
        if (m.contains("resident") && m["resident"].is_boolean()) j.resident = m["resident"].get<bool>();
        j.chain_id = m.at("chainId").get<uint64_t>();
        j.from = m.at("from").get<uint64_t>();
        j.to = m.at("to").get<uint64_t>();
        j.seq = m.at("seq").get<uint64_t>();
        j.queued_at_ms = u64("queuedAtMs").value_or(0);
        j.inputs = m.at("inputs").get<std::vector<std::string>>();
        if (m.contains("gpu") && m["gpu"].is_number_integer()) j.gpu = m["gpu"].get<int>();
        if (m.contains("stageMs") && m["stageMs"].is_object()) j.stage_ms = m["stageMs"];
        if (m.contains("ok") && m["ok"].is_boolean()) j.ok = m["ok"].get<bool>();
        j.prove_ms = u64("proveMs");
        j.proof_bytes = u64("proofBytes");
        j.steps = u64("steps");
        j.ended_ms = u64("endedAtMs").value_or(0);
        j.upload_ms = u64("serverUploadMs");
        j.upload_bytes = u64("uploadBytes");
        j.body_bytes = u64("bodyBytes");
        const std::set<std::string> kinds = {"leaf", "fold", "wrap", "verify"};
        const std::set<std::string> states = {"queued", "running", "done", "failed"};
        if (!is_job_id(j.id) || !kinds.contains(j.kind) || !states.contains(j.state)) return std::nullopt;
        for (const auto& in : j.inputs)
            if (!is_job_id(in)) return std::nullopt;
        return j;
    } catch (const json::exception&) {
        return std::nullopt;
    }
}

Stage stage_of_kind(const std::string& kind) {
    return kind == "leaf" ? Stage::leaf : kind == "fold" ? Stage::fold : Stage::wrap;
}

std::string stage_of_command(const std::vector<std::string>& argv) {
    if (argv.size() < 2) return "";
    const std::string& c = argv[1];
    if (c == "export-solidity-calldata") return "export";
    for (const char* s : {"prove", "aggregate", "wrap", "verify", "inspect"})
        if (c == s) return s;
    return "";
}

bool media_type_is(const HttpRequest& r, std::string_view want) {
    const auto it = r.headers.find("content-type");
    if (it == r.headers.end()) return false;
    std::string v = lower(it->second);
    v = v.substr(0, v.find(';'));
    while (!v.empty() && v.back() == ' ') v.pop_back();
    return v == want;
}

struct ProverSpec {
    std::string name;
    std::vector<int> gpus;  // empty: one CPU worker
};

struct Options {
    std::vector<ProverSpec> provers;
    std::string host = "127.0.0.1";
    uint16_t port = 8080;
    fs::path jobs_dir;
    fs::path keys_json;
    size_t max_body = 512ull << 20;
    BackendConfig base;
    ExternalCommandOptions leaf;
};

struct Outcome {
    ProofArtifact art;
    std::optional<uint64_t> steps;
    std::optional<bool> ok;
    std::string verify_error, proof_sha256;
};

fs::path served_proof(const ProofArtifact& a, const std::string& kind) {
    if (kind != "wrap") return a.blob;
    const auto it = a.sidecars.find("snark.bin");
    return it == a.sidecars.end() ? fs::path() : it->second;
}

class Service {
public:
    explicit Service(Options o) : o_(std::move(o)) {}

    Result<void> init();
    void start_workers();
    void stop();
    HttpResponse handle(const HttpRequest& r);
    const Options& options() const { return o_; }

private:
    fs::path dir(const std::string& id) const { return o_.jobs_dir / id; }
    struct Snapshot {
        uint64_t seq;
        std::string text;
    };
    // Caller holds mu_; flush() writes after unlock.
    void save(const Job& j) {
        pending_[j.id] = {++save_seq_, meta_json(j).dump(2) + "\n"};
        changed_.notify_all();
    }
    void flush() {
        std::lock_guard io(io_mu_);
        std::map<std::string, Snapshot> p;
        {
            std::lock_guard lock(mu_);
            p.swap(pending_);
        }
        for (auto& [id, snap] : p) {
            uint64_t& w = written_[id];
            if (snap.seq <= w) continue;
            auto r = write_atomic(dir(id) / "meta.json", snap.text);
            if (!r) r = write_atomic(dir(id) / "meta.json", snap.text);
            if (!r) {
                std::cerr << "z6m_prove_server: " << r.error().message << ", job marked failed" << std::endl;
                std::lock_guard lock(mu_);
                if (auto it = jobs_.find(id); it != jobs_.end() && it->second.state != "failed") {
                    it->second.state = "failed";
                    it->second.error = "cannot write meta.json: " + r.error().message;
                }
            }
            w = snap.seq;
        }
    }
    struct FlushOnExit {
        Service* s;
        ~FlushOnExit() { s->flush(); }
    };
    bool stopping() const { return stopping_.load() || ScopedStopHandlers::stop_requested(); }
    struct Prover {
        ProverSpec spec;
        BackendConfig cfg;
        std::string tool, zisk_line, fingerprint, elf_sha;
        json keys;  // null until the prover publishes its own
        std::vector<std::shared_ptr<ZiskResidentClient>> residents;
    };
    BackendConfig backend_config(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident);
    void worker(const std::string& prover, std::optional<int> gpu, std::shared_ptr<ZiskResidentClient> resident);
    Result<void> init_prover(Prover& p, const std::string& leaf_fp);
    bool stale(const Job& j) const;
    void set_stage(const std::string& id, const std::string& stage);
    void add_stage_ms(const std::string& id, const std::string& name, uint64_t ms);
    Result<Outcome> run_job(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident);
    Result<ProofArtifact> load_artifact(const Job& j) const;
    std::string log_tail(const std::string& id) const;
    std::optional<Job> find_job(const std::string& id);

    HttpResponse health();
    struct Upload {
        uint64_t ms = 0, wire_bytes = 0;
    };
    HttpResponse submit(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id,
                        uint64_t from, uint64_t to, std::vector<std::string> inputs, const std::string& prover,
                        std::optional<Upload> upload = std::nullopt);
    HttpResponse post_leaf(const HttpRequest& r);
    HttpResponse post_fold(const HttpRequest& r);
    HttpResponse post_wrap(const HttpRequest& r);
    HttpResponse post_verify(const HttpRequest& r);
    HttpResponse get_job(const std::string& id, uint64_t wait_s);
    HttpResponse get_result(const std::string& id);
    HttpResponse get_proof(const std::string& id);
    Result<json> body_json(const HttpRequest& r) const;

    Options o_;
    std::map<std::string, Prover> provers_;
    std::string tool_, zisk_line_, elf_sha_, hardware_id_, fingerprint_;  // the zisk prover's
    json hardware_;
    std::unique_ptr<ExternalCommandLeafExecutor> leaf_;
    std::mutex leaf_mu_;  // executor tracks one process group
    std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable changed_;  // any save(); long polls wait on it
    std::atomic<size_t> long_polls_{0};
    std::atomic<uint64_t> zstd_held_{0};
    std::map<std::string, Job> jobs_;
    std::map<uint64_t, std::string> queue_;
    std::map<std::string, Snapshot> pending_;
    uint64_t save_seq_ = 0;
    std::mutex io_mu_;  // taken before mu_
    std::map<std::string, uint64_t> written_;
    std::map<std::string, std::chrono::steady_clock::time_point> stage_t0_;
    uint64_t next_seq_ = 1;
    std::atomic<bool> stopping_{false};
    std::vector<std::thread> workers_;
};

std::optional<Job> Service::find_job(const std::string& id) {
    std::lock_guard lock(mu_);
    const auto it = jobs_.find(id);
    if (it == jobs_.end()) return std::nullopt;
    return it->second;
}

bool Service::stale(const Job& j) const {
    const auto p = provers_.find(j.prover);
    if (p == provers_.end()) return false;
    if (j.keys != p->second.fingerprint) return true;
    return j.kind != "verify" && is_real_tool(p->second.tool) && !is_real_tool(j.tool);
}

Result<void> Service::init_prover(Prover& p, const std::string& leaf_fp) {
    BackendConfig c = o_.base;
    c.work_dir = o_.jobs_dir / ".server" / p.spec.name;
    c.gpu = o_.base.gpu || !p.spec.gpus.empty();
    if (p.spec.name != "zisk") {
        auto be = make_backend(p.spec.name, c);
        if (!be) return fail("prover " + p.spec.name + ": " + be.error().message);
        p.tool = std::string((*be)->tool());
        p.fingerprint = sha256_hex("prover:" + p.spec.name + "\ntool:" + p.tool + "\n" + leaf_fp);
        p.cfg = c;
        return fail("prover " + p.spec.name + ": its backend publishes no keys (line AB adds them)");
    }
    auto be = make_zisk_backend(c);
    if (!be) return std::unexpected(be.error());
    p.tool = std::string((*be)->tool());
    const fs::path ver = c.work_dir / "zisk-cli.version.txt";
    if (run_command({o_.base.zisk_cli.string(), "--version"}, c.work_dir / "zisk-cli.version.log", std::chrono::seconds(60), ver)) {
        auto t = read_file(ver);
        p.zisk_line = t ? t->substr(0, t->find('\n')) : "";
    }
    std::string fp = "vk:" + to_hex(o_.base.leaf_program_vk) + ":" + to_hex(o_.base.root_c) + ":" + to_hex(o_.base.recurser_vk);
    if (!o_.keys_json.empty()) {
        auto k = read_file(o_.keys_json);
        if (!k) return fail("cannot read --keys-json " + o_.keys_json.string());
        fp += "\nkeysJson:" + sha256_hex(*k);
    }
    const fs::path snark_vk = pilfflonk_vk_path(resolve_proving_key_snark(o_.base));
    auto svk = read_file(snark_vk);
    if (!svk) return fail("cannot read pilfflonk verkey " + snark_vk.string());
    fp += "\nsnarkVk:" + sha256_hex(*svk);
    std::string toml_sha;
    if (!o_.base.aggregation_toml.empty())
        if (auto t = read_file(o_.base.aggregation_toml)) toml_sha = sha256_hex(*t);
    fp += "\npk:" + o_.base.proving_key.string() + "\nsnark:" + o_.base.proving_key_snark.string() + "\ntoml:" + toml_sha +
          "\nzisk:" + p.zisk_line + "\nexpected:" + expected_zisk_version(o_.base) + "\n" + leaf_fp;
    p.fingerprint = sha256_hex(fp);
    p.cfg = c;
    p.keys = {{"leafProgramVK", to_hex(o_.base.leaf_program_vk)}, {"leafRootC", to_hex(o_.base.root_c)},
              {"recurserVK", to_hex(o_.base.recurser_vk)}};
    p.elf_sha = elf_sha_;
    return {};
}

Result<void> Service::init() {
    o_.base.version_cache = std::make_shared<VersionCache>();
    std::error_code ec;
    fs::create_directories(o_.jobs_dir / ".server", ec);
    if (ec) return fail("cannot create " + o_.jobs_dir.string() + ": " + ec.message());
    auto elf = read_file(o_.base.leaf_elf);
    if (!elf) return fail("cannot read --leaf-elf " + o_.base.leaf_elf.string());
    elf_sha_ = sha256_hex(*elf);
    std::string leaf_fp = "leafTag:" + o_.leaf.leaf_tag;
    for (const auto& a : o_.leaf.argv) leaf_fp += "\nleafArg:" + a;
    for (const auto& spec : o_.provers) {
        Prover p;
        p.spec = spec;
        if (auto r = init_prover(p, leaf_fp); !r) return r;
        provers_[spec.name] = std::move(p);
    }
    if (const auto z = provers_.find("zisk"); z != provers_.end()) {
        tool_ = z->second.tool;
        zisk_line_ = z->second.zisk_line;
        fingerprint_ = z->second.fingerprint;
    }
    hardware_ = probe_hardware(o_.jobs_dir / ".server" / "hardware", tool_);
    hardware_id_ = hardware_id(hardware_);
    leaf_ = std::make_unique<ExternalCommandLeafExecutor>(o_.leaf);

    for (fs::directory_iterator it(o_.jobs_dir, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (!is_job_id(name)) continue;
        auto text = read_file(it->path() / "meta.json");
        auto m = text ? json::parse(*text, nullptr, false) : json();
        auto j = (!text || m.is_discarded()) ? std::nullopt : job_from_meta(m);
        if (!j || j->id != name) {
            std::cerr << "z6m_prove_server: job " << name << ": meta.json missing or corrupt, marked failed" << std::endl;
            Job bad;
            bad.id = name;
            bad.kind = "unknown";
            bad.state = "failed";
            bad.error = "meta.json missing or corrupt";
            jobs_[name] = bad;
            continue;
        }
        if ((j->state == "queued" || j->state == "running") && !provers_.contains(j->prover)) {
            j->state = "failed";
            j->error = "prover '" + j->prover + "' is not served after the restart";
            j->ended_at = iso_now();
            save(*j);
        } else if (j->state == "running") {
            j->state = "failed";
            j->error = "server restarted";
            j->ended_at = iso_now();
            save(*j);
        } else if (j->state == "done" && stale(*j)) {
            std::cerr << "z6m_prove_server: job " << name << " is stale (server keys changed)" << std::endl;
            j->state = "failed";
            j->error = "stale: server keys changed";
            save(*j);
        }
        if (j->state == "queued") queue_[j->seq] = j->id;
        next_seq_ = std::max(next_seq_, j->seq + 1);
        jobs_[j->id] = *j;
    }
    flush();
    return {};
}

void Service::start_workers() {
    for (auto& [name, p] : provers_) {
        std::vector<std::optional<int>> slots;
        if (p.spec.gpus.empty()) slots.push_back(std::nullopt);
        for (int g : p.spec.gpus) slots.push_back(g);
        for (const auto& g : slots) {
            std::shared_ptr<ZiskResidentClient> res;
            if (name == "zisk" && !p.cfg.zisk_resident.empty()) {
                BackendConfig rc = p.cfg;
                if (g) rc.env = {"CUDA_VISIBLE_DEVICES=" + std::to_string(*g), "CUDA_DEVICE_ORDER=PCI_BUS_ID"};
                const std::string tag = g ? "gpu" + std::to_string(*g) : "cpu";
                res = std::make_shared<ZiskResidentClient>(resident_argv(rc), rc.env, rc.zisk_resident_idle,
                                                           o_.jobs_dir / ".server" / name / ("resident-" + tag + ".log"),
                                                           expected_zisk_version(rc));
                p.residents.push_back(res);
            }
            workers_.emplace_back([this, n = name, g, res] { worker(n, g, res); });
        }
    }
}

void Service::stop() {
    {
        std::lock_guard lock(mu_);
        stopping_ = true;
    }
    cv_.notify_all();
    changed_.notify_all();
    for (auto& w : workers_)
        if (w.joinable()) w.join();
    for (auto& [name, p] : provers_)
        for (auto& r : p.residents) r->stop();
}

BackendConfig Service::backend_config(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident) {
    BackendConfig c = provers_.at(j.prover).cfg;
    c.resident_client = resident;
    c.chain_id = j.chain_id;
    c.work_dir = dir(j.id) / "work";
    c.stop = [this] { return stopping(); };
    if (gpu) c.env = {"CUDA_VISIBLE_DEVICES=" + std::to_string(*gpu), "CUDA_DEVICE_ORDER=PCI_BUS_ID"};
    const std::string id = j.id;
    c.on_command = [this, id](const std::vector<std::string>& argv) {
        if (auto s = stage_of_command(argv); !s.empty()) set_stage(id, s);
    };
    return c;
}

void Service::add_stage_ms(const std::string& id, const std::string& name, uint64_t ms) {
    std::lock_guard lock(mu_);
    const auto it = jobs_.find(id);
    if (it == jobs_.end()) return;
    it->second.stage_ms[name] = it->second.stage_ms.value(name, uint64_t{0}) + ms;
}

void Service::set_stage(const std::string& id, const std::string& stage) {
    FlushOnExit f{this};
    std::lock_guard lock(mu_);
    const auto it = jobs_.find(id);
    if (it == jobs_.end()) return;
    Job& j = it->second;
    const auto now = std::chrono::steady_clock::now();
    if (!j.stage.empty() && stage_t0_.contains(id)) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - stage_t0_[id]).count();
        j.stage_ms[j.stage] = j.stage_ms.value(j.stage, uint64_t{0}) + static_cast<uint64_t>(ms);
    }
    j.stage = stage;
    stage_t0_[id] = now;
    if (!stage.empty()) save(j);
}

void Service::worker(const std::string& prover, std::optional<int> gpu, std::shared_ptr<ZiskResidentClient> resident) {
    for (;;) {
        Job job;
        {
            std::unique_lock lock(mu_);
            std::optional<uint64_t> pick;
            while (!pick) {
                if (stopping()) return;
                for (auto it = queue_.begin(); it != queue_.end() && !pick;) {
                    Job& j = jobs_.at(it->second);
                    if (j.prover != prover) {
                        ++it;
                        continue;
                    }
                    bool ready = true;
                    std::string bad;
                    for (const auto& in : j.inputs) {
                        const auto f = jobs_.find(in);
                        if (f == jobs_.end()) bad = "input job " + in + " missing";
                        else if (f->second.state == "failed") bad = "input job " + in + " failed";
                        else if (f->second.state != "done") ready = false;
                    }
                    if (!bad.empty()) {
                        j.state = "failed";
                        j.error = bad;
                        j.ended_at = iso_now();
                        save(j);
                        it = queue_.erase(it);
                        continue;
                    }
                    if (ready) pick = it->first;
                    ++it;
                }
                if (!pick && !pending_.empty()) {
                    lock.unlock();
                    flush();
                    lock.lock();
                    continue;
                }
                if (!pick) cv_.wait_for(lock, std::chrono::milliseconds(500));
            }
            Job& j = jobs_.at(queue_.at(*pick));
            queue_.erase(*pick);
            j.state = "running";
            j.gpu = gpu;
            j.started_at = iso_now();
            j.ended_at.clear();
            j.stage.clear();
            j.stage_ms = json::object();
            const uint64_t now = now_ms();
            j.stage_ms["queue"] = now > j.queued_at_ms ? now - j.queued_at_ms : 0;
            j.tool = provers_.at(prover).tool;
            j.resident.reset();
            save(j);
            job = j;
        }
        flush();
        Result<Outcome> r = fail("unset");
        try {
            r = run_job(job, gpu, resident);
        } catch (const std::exception& e) {
            r = fail(std::string("exception: ") + e.what());
        }
        if (r && job.kind != "verify") {
            const fs::path pf = served_proof(r->art, job.kind);
            auto bytes = pf.empty() ? std::nullopt : read_file(pf);
            if (bytes) r->proof_sha256 = sha256_hex(*bytes);
            else r = fail("cannot read the proof file of job " + job.id);
        }
        set_stage(job.id, "");
        {
            FlushOnExit f{this};
            std::lock_guard lock(mu_);
            Job& j = jobs_.at(job.id);
            j.ended_at = iso_now();
            j.ended_ms = now_ms();
            if (r) {
                j.state = "done";
                j.error.clear();
                j.keys = provers_.at(j.prover).fingerprint;
                if (j.kind == "verify") {
                    j.ok = r->ok;
                    j.verify_error = r->verify_error;
                } else {
                    j.prove_ms = r->art.prove_ms;
                    j.proof_bytes = r->art.proof_bytes;
                    j.proof_sha256 = r->proof_sha256;
                    if (r->steps) j.steps = r->steps;
                    if (!r->art.tool.empty()) j.tool = r->art.tool;
                    j.resident = r->art.resident;
                    // Resident start is inside the prove stage; report it apart.
                    if (const auto st = r->art.timing.find("startMs"); st != r->art.timing.end()) {
                        j.stage_ms["start"] = st->second;
                        for (const char* k : {"prove", "aggregate", "wrap"})
                            if (j.stage_ms.contains(k) && j.stage_ms[k].is_number_unsigned()) {
                                const uint64_t v = j.stage_ms[k].get<uint64_t>();
                                j.stage_ms[k] = v > st->second ? v - st->second : 0;
                                break;
                            }
                    }
                }
            } else {
                j.state = "failed";
                j.error = stopping() ? "server stopped" : r.error().message;
            }
            stage_t0_.erase(job.id);
            save(j);
        }
        cv_.notify_all();
    }
}

Result<ProofArtifact> Service::load_artifact(const Job& j) const {
    const ProofStore store(dir(j.id) / "out", j.chain_id);
    return store.load(j.prover == "zisk" ? kBackend : j.prover, stage_of_kind(j.kind), j.from, j.to);
}

Result<Outcome> Service::run_job(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident) {
    const fs::path d = dir(j.id);
    BackendConfig cfg = backend_config(j, gpu, resident);
    std::error_code ec;
    fs::create_directories(cfg.work_dir, ec);
    ProofStore store(d / "out", j.chain_id);
    Outcome out;
    if (j.kind == "leaf") {
        LeafJob lj;
        lj.mfbd = d / "input.mfbd";
        lj.witness_json = d / "witness.json";
        lj.out = cfg.work_dir / "leaf.stream";
        lj.chain_id = j.chain_id;
        std::optional<uint64_t> steps;
        lj.steps = &steps;
        std::expected<Stream256, LeafError> stream = std::unexpected(LeafError{});
        {
            const auto w0 = std::chrono::steady_clock::now();
            std::lock_guard lock(leaf_mu_);
            add_stage_ms(j.id, "executeWait",
                         static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   std::chrono::steady_clock::now() - w0)
                                                   .count()));
            if (stopping()) return fail("server stopped");
            set_stage(j.id, "execute");
            stream = leaf_->run(lj);
        }
        if (!stream) {
            const std::string m = std::string(to_string(stream.error().kind)) + ": " + stream.error().message;
            if (auto r = write_atomic(d / "log" / "execute.log", m + "\n" + stream.error().stderr_tail); !r)
                std::cerr << "z6m_prove_server: " << r.error().message << std::endl;
            return fail("leaf executor " + m);
        }
        auto range = decode(*stream, j.chain_id);
        if (!range) return fail("leaf stream does not decode: " + std::string(to_string(range.error())));
        if (range->terminal.number != j.to || range->anchor.number + 1 != j.to)
            return fail("leaf stream describes block " + std::to_string(range->terminal.number) + ", not " + std::to_string(j.to));
        const fs::path slots = cfg.work_dir / "leaf.slots";
        if (auto r = write_atomic(slots, to_hex(*stream) + "\n"); !r) return std::unexpected(r.error());
        auto mfbd = read_file(lj.mfbd);
        if (!mfbd) return fail("cannot read " + lj.mfbd.string());
        if (auto r = write_atomic(d / "zisk.input", frame_zisk_input(*mfbd)); !r) return std::unexpected(r.error());
        set_stage(j.id, "prove");
        auto be = make_backend(j.prover, cfg);
        if (!be) return std::unexpected(be.error());
        LeafInput li;
        li.block_number = j.to;
        li.slots_file = slots;
        li.input = d / "zisk.input";
        auto proved = (*be)->prove_leaf(li);
        if (!proved) return std::unexpected(proved.error());
        if (proved->publics != *stream) return fail("backend returned publics that differ from the leaf stream");
        auto saved = store.save(*proved);
        if (!saved) return std::unexpected(saved.error());
        out.art = *saved;
        out.steps = steps;
        return out;
    }
    std::vector<ProofArtifact> ins;
    for (const auto& id : j.inputs) {
        auto in = find_job(id);
        if (!in) return fail("input job " + id + " missing");
        auto a = load_artifact(*in);
        if (!a) {
            if (j.kind != "verify") return fail("input job " + id + ": " + a.error().message);
            out.ok = false;
            out.verify_error = a.error().message;
            return out;
        }
        ins.push_back(*a);
    }
    auto be = make_backend(j.prover, cfg);
    if (!be) return std::unexpected(be.error());
    if (j.kind == "verify") {
        set_stage(j.id, "verify");
        auto v = (*be)->verify(ins.at(0));
        if (!v && stopping()) return fail("server stopped");
        out.ok = v.has_value();
        if (!v) out.verify_error = v.error().message;
        return out;
    }
    if (j.kind == "fold") {
        set_stage(j.id, "aggregate");
        auto f = (*be)->fold(ins.at(0), ins.at(1));
        if (!f) return std::unexpected(f.error());
        auto saved = store.save(*f);
        if (!saved) return std::unexpected(saved.error());
        out.art = *saved;
        return out;
    }
    set_stage(j.id, "wrap");
    auto w = (*be)->wrap(ins.at(0), j.prover == "zisk" ? "pilfflonk" : j.prover);
    if (!w) return std::unexpected(w.error());
    auto saved = store.save(*w);
    if (!saved) return std::unexpected(saved.error());
    auto cd = export_calldata(*saved);
    if (!cd) return std::unexpected(cd.error());
    if (auto r = write_atomic(d / "calldata.json", calldata_to_json(*cd)); !r) return std::unexpected(r.error());
    out.art = *saved;
    return out;
}

std::string Service::log_tail(const std::string& id) const {
    fs::path newest;
    fs::file_time_type t{};
    std::error_code ec;
    for (const fs::path& sub : {dir(id) / "log", dir(id) / "work" / "zisk"})
        for (fs::directory_iterator it(sub, ec), end; !ec && it != end; it.increment(ec)) {
            if (it->path().extension() != ".log") continue;
            const auto m = fs::last_write_time(it->path(), ec);
            if (!ec && (newest.empty() || m > t)) {
                newest = it->path();
                t = m;
            }
        }
    if (newest.empty()) return "";
    auto text = read_file(newest);
    if (!text) return "";
    return text->size() > kLogTail ? text->substr(text->size() - kLogTail) : *text;
}

HttpResponse Service::health() {
    json gpus = json::array();
    const json& hw_gpus = hardware_.contains("gpus") && hardware_["gpus"].is_array() ? hardware_["gpus"] : json::array();
    std::set<int> all_gpus;
    for (const auto& [n, p] : provers_) all_gpus.insert(p.spec.gpus.begin(), p.spec.gpus.end());
    for (int g : all_gpus) {
        const bool known = g >= 0 && static_cast<size_t>(g) < hw_gpus.size();
        const json& hg = known ? hw_gpus[static_cast<size_t>(g)] : json::object();
        gpus.push_back({{"index", g}, {"model", hg.value("model", json(nullptr))}, {"memMiB", hg.value("memMiB", json(nullptr))}});
    }
    size_t queued = 0, running = 0, workers = 0;
    std::map<std::string, std::pair<size_t, size_t>> per;
    {
        std::lock_guard lock(mu_);
        for (const auto& [id, j] : jobs_) {
            queued += j.state == "queued";
            running += j.state == "running";
            per[j.prover].first += j.state == "queued";
            per[j.prover].second += j.state == "running";
        }
    }
    json provers = json::array();
    bool any_resident = false;
    for (const auto& [n, p] : provers_) {
        json pids = json::array();
        bool disabled = false;
        std::string start_error;
        for (const auto& r : p.residents) {
            if (auto pid = r->pid()) pids.push_back(*pid);
            disabled = disabled || r->disabled();
            if (auto e = r->start_error(); !e.empty()) start_error = e;
        }
        any_resident = any_resident || !pids.empty();
        workers += p.spec.gpus.empty() ? 1 : p.spec.gpus.size();
        provers.push_back({{"name", n},
                           {"tool", p.tool},
                           {"real", is_real_tool(p.tool)},
                           {"gpus", p.spec.gpus},
                           {"keysFingerprint", p.fingerprint},
                           {"keys", p.keys},
                           {"leafElfSha256", p.elf_sha.empty() ? json(nullptr) : json(p.elf_sha)},
                           {"queue", {{"queued", per[n].first}, {"running", per[n].second}}},
                           {"residentConfigured", !p.residents.empty()},
                           {"residentDisabled", disabled},
                           {"residentStartError", start_error.empty() ? json(nullptr) : json(start_error)},
                           {"gpuResident", !pids.empty()},
                           {"residentPid", pids.empty() ? json(nullptr) : pids[0]},
                           {"residentPids", pids}});
    }
    const std::string detected = version_token(zisk_line_);
    json h = {{"zisk", detected},
              {"ziskVersionLine", zisk_line_},
              {"expectedZiskVersion", expected_zisk_version(o_.base)},
              {"tool", tool_},
              {"gpus", gpus},
              {"workers", workers},
              {"provers", provers},
              {"queue", {{"queued", queued}, {"running", running}}},
              {"keys",
               {{"leafProgramVK", to_hex(o_.base.leaf_program_vk)},
                {"leafRootC", to_hex(o_.base.root_c)},
                {"recurserVK", to_hex(o_.base.recurser_vk)}}},
              {"keysFingerprint", fingerprint_},
              {"leafElfSha256", elf_sha_},
              {"provingKey", opt_str(o_.base.proving_key.string())},
              {"provingKeySnark", opt_str(o_.base.proving_key_snark.string())},
              {"hardware", hardware_},
              {"hardwareId", hardware_id_},
              {"gpuResident", any_resident},
              {"encodings", zstd_available() ? json::array({"zstd"}) : json::array()},
              {"longPoll", {{"maxWaitS", kMaxWaitS}, {"maxConcurrent", kMaxLongPolls}}},
              {"keepAlive", {{"idleMs", KeepAlive{}.idle.count()}, {"maxRequests", KeepAlive{}.max_requests}}}};
    const std::string want = expected_zisk_version(o_.base);
    if (provers_.contains("zisk") && normalize_version(detected) != normalize_version(want))
        h["warning"] = "detected ZisK " + detected + " differs from the expected " + want;
    return reply(200, h);
}

HttpResponse Service::submit(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id,
                             uint64_t from, uint64_t to, std::vector<std::string> inputs, const std::string& prover,
                             std::optional<Upload> upload) {
    std::string pre = kind;
    pre.push_back('\0');
    pre += params.dump();
    pre.push_back('\0');
    const std::string id = sha256_hex(pre + body).substr(2);
    FlushOnExit f{this};
    auto known = [&]() -> std::optional<HttpResponse> {
        auto it = jobs_.find(id);
        if (it == jobs_.end()) return std::nullopt;
        Job& j = it->second;
        if (j.kind == "unknown") {
            jobs_.erase(it);
            return std::nullopt;
        }
        const bool bad_verify = j.kind == "verify" && j.state == "done" && j.ok != true;
        if (j.state == "failed" || bad_verify || (j.state == "done" && stale(j))) {
            j.state = "queued";
            j.error.clear();
            j.stage.clear();
            j.started_at.clear();
            j.ended_at.clear();
            j.stage_ms = json::object();
            j.prove_ms.reset();
            j.proof_bytes.reset();
            j.proof_sha256.clear();
            j.steps.reset();
            j.ok.reset();
            j.verify_error.clear();
            j.gpu.reset();
            j.resident.reset();
            j.ended_ms = 0;
            if (upload) {
                j.upload_ms = upload->ms;
                j.upload_bytes = upload->wire_bytes;
                j.body_bytes = body.size();
            }
            j.seq = next_seq_++;
            j.queued_at_ms = now_ms();
            queue_[j.seq] = id;
            save(j);
            cv_.notify_all();
        }
        return reply(j.state == "done" ? 200 : 202, {{"jobId", id}, {"state", j.state}});
    };
    {
        std::lock_guard lock(mu_);
        if (auto r = known()) return *r;
    }
    if (kind == "leaf")
        if (auto r = write_atomic(dir(id) / "input.mfbd", body); !r) return error(500, r.error().message);
    std::lock_guard lock(mu_);
    if (auto r = known()) return *r;
    Job j;
    j.id = id;
    j.kind = kind;
    j.chain_id = chain_id;
    j.from = from;
    j.to = to;
    j.inputs = std::move(inputs);
    j.prover = prover;
    j.submitted_at = iso_now();
    j.queued_at_ms = now_ms();
    j.seq = next_seq_++;
    if (upload) {
        j.upload_ms = upload->ms;
        j.upload_bytes = upload->wire_bytes;
        j.body_bytes = body.size();
    }
    save(j);
    jobs_[id] = j;
    queue_[j.seq] = id;
    cv_.notify_all();
    return reply(202, {{"jobId", id}, {"state", j.state}});
}

HttpResponse Service::post_leaf(const HttpRequest& r) {
    if (!media_type_is(r, "application/octet-stream")) return error(415, "/v1/leaf needs Content-Type: application/octet-stream");
    auto q = [&](const char* k) { return r.query.contains(k) ? r.query.at(k) : std::string(); };
    uint64_t chain = 0, block = 0;
    if (!parse_u64(q("chainId"), chain) || (chain != kChiadoChainId && chain != 100))
        return error(400, "chainId must be 100 or 10200");
    if (!parse_u64(q("block"), block) || block == 0) return error(400, "block must be a positive integer");
    std::string sha = lower(q("elfSha256"));
    if (!sha.starts_with("0x")) sha = "0x" + sha;
    if (sha != elf_sha_) return error(400, "elfSha256 " + sha + " differs from the server's leaf ELF " + elf_sha_);
    const std::string prover = r.query.contains("prover") ? r.query.at("prover") : "zisk";
    if (!provers_.contains(prover)) return error(400, "prover '" + prover + "' is not served here (see /v1/health provers)");
    std::string enc = r.headers.contains("content-encoding") ? lower(r.headers.at("content-encoding")) : "";
    if (enc == "identity") enc.clear();
    std::string decoded;
    struct Held {
        std::atomic<uint64_t>* n = nullptr;
        uint64_t v = 0;
        ~Held() {
            if (n != nullptr) n->fetch_sub(v);
        }
    } held;
    if (enc == "zstd") {
        if (!zstd_available()) return error(415, "Content-Encoding zstd is not supported by this build (encodings in /v1/health)");
        const uint64_t want = std::min<uint64_t>(zstd_stated_size(r.body), o_.max_body);
        uint64_t cur = zstd_held_.load();
        do {
            if (cur + want > kZstdBudgetBodies * o_.max_body) return error(503, "zstd decode budget in use; retry");
        } while (!zstd_held_.compare_exchange_weak(cur, cur + want));
        held.n = &zstd_held_;
        held.v = want;
        auto d = zstd_decompress(r.body, o_.max_body, kServerZstdRatio);
        if (!d) return error(400, d.error().message);
        decoded = std::move(*d);
    } else if (!enc.empty()) {
        return error(415, "Content-Encoding " + enc + " is not supported");
    }
    const std::string& body = enc.empty() ? r.body : decoded;
    if (body.size() < 16 || body.compare(0, 4, "MFBD") != 0) return error(400, "body is not an MFBD witness bundle");
    const json params = {{"block", block}, {"chainId", chain}, {"elfSha256", sha}, {"prover", prover}};
    return submit("leaf", params, body, chain, block - 1, block, {}, prover, Upload{r.body_ms, r.body.size()});
}

Result<json> Service::body_json(const HttpRequest& r) const {
    if (!media_type_is(r, "application/json")) return fail("needs Content-Type: application/json");
    auto j = json::parse(r.body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("body is not a JSON object");
    return j;
}

HttpResponse Service::post_fold(const HttpRequest& r) {
    auto b = body_json(r);
    if (!b) return error(400, b.error().message);
    if (!b->contains("a") || !b->contains("b") || !(*b)["a"].is_string() || !(*b)["b"].is_string())
        return error(400, "fold needs {a: jobId, b: jobId}");
    const std::string a = (*b)["a"], c = (*b)["b"];
    const auto ja = find_job(a), jb = find_job(c);
    if (!ja || !jb) return error(400, "fold inputs must be jobs on this server");
    for (const Job* j : {&*ja, &*jb})
        if (j->kind != "leaf" && j->kind != "fold") return error(400, "fold inputs must be leaf or fold jobs");
    if (ja->chain_id != jb->chain_id) return error(400, "fold inputs belong to different chains");
    if (ja->prover != jb->prover) return error(400, "fold inputs come from different provers");
    if (!provers_.contains(ja->prover)) return error(400, "prover '" + ja->prover + "' of job " + a + " is not served here");
    if (ja->to != jb->from)
        return error(400, "fold inputs are not adjacent: a ends at " + std::to_string(ja->to) + ", b starts at " +
                              std::to_string(jb->from));
    return submit("fold", {{"a", a}, {"b", c}, {"prover", ja->prover}}, a + c, ja->chain_id, ja->from, jb->to, {a, c},
                  ja->prover);
}

HttpResponse Service::post_wrap(const HttpRequest& r) {
    auto b = body_json(r);
    if (!b) return error(400, b.error().message);
    if (!b->contains("job") || !(*b)["job"].is_string()) return error(400, "wrap needs {job: jobId}");
    const std::string id = (*b)["job"];
    const auto in = find_job(id);
    if (!in) return error(400, "wrap input must be a job on this server");
    if (in->kind != "leaf" && in->kind != "fold") return error(400, "wrap input must be a leaf or fold job");
    if (!provers_.contains(in->prover)) return error(400, "prover '" + in->prover + "' of job " + id + " is not served here");
    return submit("wrap", {{"job", id}, {"prover", in->prover}}, id, in->chain_id, in->from, in->to, {id}, in->prover);
}

HttpResponse Service::post_verify(const HttpRequest& r) {
    auto b = body_json(r);
    if (!b) return error(400, b.error().message);
    if (!b->contains("job") || !(*b)["job"].is_string()) return error(400, "verify needs {job: jobId}");
    const std::string id = (*b)["job"];
    const auto in = find_job(id);
    if (!in) return error(404, "no such job");
    if (in->kind != "leaf" && in->kind != "fold" && in->kind != "wrap")
        return error(400, "verify input must be a leaf, fold or wrap job");
    const auto p = provers_.find(in->prover);
    if (p == provers_.end()) return error(400, "prover '" + in->prover + "' of job " + id + " is not served here");
    return submit("verify", {{"job", id}, {"keys", p->second.fingerprint}, {"prover", in->prover}}, id, in->chain_id, in->from,
                  in->to, {id}, in->prover);
}

HttpResponse Service::get_job(const std::string& id, uint64_t wait_s) {
    if (wait_s > 0) {
        if (long_polls_.fetch_add(1) >= kMaxLongPolls) {
            long_polls_.fetch_sub(1);
            return error(503, "too many long polls; retry");
        }
        struct Release {
            std::atomic<size_t>& n;
            ~Release() { n.fetch_sub(1); }
        } release{long_polls_};
        std::unique_lock lock(mu_);
        const auto it = jobs_.find(id);
        if (it != jobs_.end() && (it->second.state == "queued" || it->second.state == "running")) {
            const std::string was = it->second.state;
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(std::min(wait_s, kMaxWaitS));
            while (!stopping() && std::chrono::steady_clock::now() < until) {
                const auto f = jobs_.find(id);
                if (f == jobs_.end() || f->second.state != was) break;
                changed_.wait_for(lock, std::chrono::milliseconds(200));
            }
        }
    }
    const auto j = find_job(id);
    if (!j) return error(404, "no such job");
    json m = meta_json(*j);
    for (const char* k : {"seq", "queuedAtMs", "verifyError"}) m.erase(k);
    if (j->ended_ms > 0) {
        const uint64_t now = now_ms();
        m["endedAgoMs"] = now > j->ended_ms ? now - j->ended_ms : 0;
    }
    m["hardwareId"] = hardware_id_;
    m["logTail"] = log_tail(id);
    return reply(200, m);
}

HttpResponse Service::get_result(const std::string& id) {
    const auto j = find_job(id);
    if (!j) return error(404, "no such job");
    if (j->state != "done") return error(409, "job is " + j->state);
    if (j->kind == "verify")
        return reply(200, {{"jobId", id}, {"kind", "verify"}, {"job", j->inputs.at(0)}, {"ok", opt(j->ok)},
                           {"error", opt_str(j->verify_error)}});
    const ProofStore store(dir(id) / "out", j->chain_id);
    auto text = read_file(store.manifest_path(j->prover == "zisk" ? kBackend : j->prover, stage_of_kind(j->kind), j->from, j->to));
    auto m = text ? json::parse(*text, nullptr, false) : json();
    if (!text || m.is_discarded()) return error(500, "artifact manifest missing");
    m["jobId"] = id;
    m["proofSha256"] = opt_str(j->proof_sha256);
    m["prover"] = j->prover;
    m["gpu"] = opt(j->gpu);
    m["hardwareId"] = hardware_id_;
    m["real"] = is_real_tool(j->tool);
    if (j->resident) m["resident"] = *j->resident;
    if (j->kind == "wrap") {
        auto cd = read_file(dir(id) / "calldata.json");
        auto c = cd ? json::parse(*cd, nullptr, false) : json();
        if (!cd || c.is_discarded()) return error(500, "calldata missing");
        m["calldata"] = c;
    }
    return reply(200, m);
}

HttpResponse Service::get_proof(const std::string& id) {
    const auto j = find_job(id);
    if (!j) return error(404, "no such job");
    if (j->kind == "verify") return error(404, "a verify job has no proof");
    if (j->state != "done") return error(409, "job is " + j->state);
    auto a = load_artifact(*j);
    if (!a) return error(500, a.error().message);
    const fs::path p = served_proof(*a, j->kind);
    if (p.empty()) return error(500, "wrapped artifact has no SNARK proof file");
    auto bytes = read_file(p);
    if (!bytes) return error(500, "cannot read " + p.filename().string());
    return {200, "application/octet-stream", std::move(*bytes)};
}

HttpResponse Service::handle(const HttpRequest& r) {
    const std::string& p = r.path;
    if (p == "/v1/health") return r.method == "GET" ? health() : error(405, "use GET");
    if (p == "/v1/leaf" || p == "/v1/fold" || p == "/v1/wrap" || p == "/v1/verify") {
        if (r.method != "POST") return error(405, "use POST");
        if (stopping()) return error(503, "server is stopping");
        if (p == "/v1/leaf") return post_leaf(r);
        if (!media_type_is(r, "application/json")) return error(415, p + " needs Content-Type: application/json");
        if (p == "/v1/fold") return post_fold(r);
        if (p == "/v1/wrap") return post_wrap(r);
        return post_verify(r);
    }
    if (p.starts_with("/v1/jobs/")) {
        if (r.method != "GET") return error(405, "use GET");
        std::string rest = p.substr(9);
        std::string tail;
        if (const auto slash = rest.find('/'); slash != std::string::npos) {
            tail = rest.substr(slash + 1);
            rest = rest.substr(0, slash);
        }
        if (!is_job_id(rest)) return error(404, "no such job");
        if (tail.empty()) {
            uint64_t wait = 0;
            if (r.query.contains("wait") && !parse_u64(r.query.at("wait"), wait)) return error(400, "wait must be seconds");
            return get_job(rest, wait);
        }
        if (tail == "result") return get_result(rest);
        if (tail == "proof") return get_proof(rest);
    }
    return error(404, "no route " + r.method + " " + p);
}

constexpr const char* kUsage =
    "usage: z6m_prove_server --jobs-dir DIR [--listen 127.0.0.1:8080] [--prover NAME[:GPUS]]... [--max-body-mib 512]\n"
    "                        --prover zisk:0 --prover airbender:1: one worker per listed GPU (zisk alone: GPU 0);\n"
    "                        without --prover: zisk, one worker per --gpus entry (needs --gpu; --gpu alone: GPU 0), else one CPU worker\n"
    "                        [--zisk-version V (else keys.json zisk, else env ZISK_VERSION, else the build default)]\n"
    "                        [--zisk-resident Z6M_PROVER_ZISK [--zisk-resident-idle-s N (30)]]\n"
    "                        --leaf-cmd PATH [--leaf-arg ARG]... [--allow-fake-leaf] [--leaf-timeout SECONDS]\n"
    "                        --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --leaf-elf PATH [--aggregation-toml PATH]\n"
    "                        (--keys-json FILE | --leaf-vk HEX --root-c HEX --recurser-vk HEX)\n"
    "                        [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N (3600)]\n"
    "exit codes: 0 stopped by a signal, 1 runtime error, 2 usage or configuration\n";

}  // namespace

int run_prove_server(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    static const std::set<std::string> kValueFlags = [] {
        std::set<std::string> f = {"--listen", "--jobs-dir", "--gpus", "--max-body-mib", "--zisk-version",
                                   "--leaf-cmd", "--leaf-arg", "--leaf-timeout"};
        f.insert(std::begin(kBackendValueFlags), std::end(kBackendValueFlags));
        return f;
    }();
    std::map<std::string, std::string> opt;
    std::vector<std::string> leaf_args, prover_args;
    bool fake = false;
    auto usage = [&](const std::string& m) {
        err << "error: " << m << "\n" << kUsage;
        return 2;
    };
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& k = args[i];
        if (k == "--allow-fake-leaf") fake = true;
        else if (k == "--prover" && i + 1 < args.size()) prover_args.push_back(args[++i]);
        else if (k == "--gpu") opt[k] = "1";
        else if (kValueFlags.contains(k) && i + 1 < args.size()) {
            if (k == "--leaf-arg") leaf_args.push_back(args[++i]);
            else if (opt.contains(k)) return usage(k + " given twice");
            else opt[k] = args[++i];
        } else {
            return usage("unknown or incomplete argument '" + k + "'");
        }
    }
    for (const char* req : {"--jobs-dir", "--leaf-cmd", "--leaf-elf"})
        if (!opt.contains(req)) return usage(std::string("missing ") + req);
    Options o;
    if (opt.contains("--listen")) {
        const std::string l = opt["--listen"];
        const auto colon = l.rfind(':');
        uint64_t port = 0;
        if (colon == std::string::npos || !parse_u64(l.substr(colon + 1), port) || port > 65535)
            return usage("--listen must be HOST:PORT");
        o.host = l.substr(0, colon);
        o.port = static_cast<uint16_t>(port);
    }
    if (!is_loopback_host(o.host)) return usage("--listen " + o.host + " is not a loopback address; use an SSH tunnel");
    o.jobs_dir = opt["--jobs-dir"];
    std::vector<int> legacy_gpus;
    if (opt.contains("--gpus")) {
        if (!opt.contains("--gpu")) return usage("--gpus needs --gpu (without it ZisK proves on the CPU)");
        if (!prover_args.empty()) return usage("give --prover NAME:GPUS or --gpus, not both");
        auto g = parse_gpu_list(opt["--gpus"]);
        if (!g) return usage("--gpus: " + g.error().message);
        legacy_gpus = *g;
    } else if (opt.contains("--gpu") && prover_args.empty()) {
        legacy_gpus = {0};
    }
    for (const auto& pa : prover_args) {
        ProverSpec ps;
        const auto colon = pa.find(':');
        ps.name = pa.substr(0, colon);
        if (ps.name != "zisk" && ps.name != "airbender") return usage("--prover " + pa + ": name must be zisk or airbender");
        if (colon == std::string::npos) {
            if (ps.name != "zisk") return usage("--prover " + pa + " needs :GPUS");
            ps.gpus = {0};
        } else {
            const std::string rest = pa.substr(colon + 1);
            if (rest.find(':') != std::string::npos) return usage("--prover " + pa + ": flags after GPUS are not supported");
            if (rest != "cpu") {
                auto g = parse_gpu_list(rest);
                if (!g) return usage("--prover " + pa + ": " + g.error().message);
                ps.gpus = *g;
            }
        }
        for (const auto& other : o.provers) {
            if (other.name == ps.name) return usage("--prover " + ps.name + " given twice");
            for (int g : ps.gpus)
                if (std::find(other.gpus.begin(), other.gpus.end(), g) != other.gpus.end())
                    return usage("GPU " + std::to_string(g) + " is given to both " + other.name + " and " + ps.name);
        }
        o.provers.push_back(ps);
    }
    if (o.provers.empty()) o.provers.push_back({"zisk", legacy_gpus});
    if (opt.contains("--max-body-mib")) {
        uint64_t mib = 0;
        if (!parse_u64(opt["--max-body-mib"], mib) || mib == 0 || mib > 4096) return usage("bad --max-body-mib");
        o.max_body = static_cast<size_t>(mib) << 20;
    }
    if (auto r = apply_backend_flags(opt, kBackend, o.base); !r) return usage(r.error().message);
    if (opt.contains("--keys-json")) o.keys_json = opt["--keys-json"];
    if (const char* v = std::getenv("ZISK_VERSION"); v != nullptr && *v != '\0' && !opt.contains("--zisk-version") && o.base.zisk_version != v)
        err << "warning: env ZISK_VERSION=" << v << " ignored; keys.json says " << o.base.zisk_version << "\n";
    uint64_t timeout = 600;
    if (opt.contains("--leaf-timeout") && (!parse_u64(opt["--leaf-timeout"], timeout) || timeout == 0 || timeout > 86400 * 365))
        return usage("bad --leaf-timeout");
    if (resolve_command(opt["--leaf-cmd"]).empty())
        return usage("--leaf-cmd '" + opt["--leaf-cmd"] + "' is not an executable file or a command on PATH");
    o.leaf.argv.push_back(opt["--leaf-cmd"]);
    for (auto& a : leaf_args) {
        if (a.starts_with("--fake-leaf")) return usage("--leaf-arg may not carry the fake-leaf flag; use --allow-fake-leaf");
        o.leaf.argv.push_back(a);
    }
    if (fake) {
        o.leaf.argv.push_back(kFakeLeafFlag);
        o.leaf.leaf_tag = "fake";
    }
    o.leaf.timeout = std::chrono::seconds(static_cast<int64_t>(timeout));

    ensure_sigchld_default();
    const ScopedStopHandlers handlers;
    Service svc(std::move(o));
    if (auto r = svc.init(); !r) {
        err << "error: " << r.error().message << "\n";
        return 2;
    }
    const Options& oo = svc.options();
    const size_t max_body = oo.max_body;
    HttpServer http(
        oo.host, oo.port, [max_body](const std::string& path) { return path == "/v1/leaf" ? max_body : kMaxJsonBody; },
        [&svc](const HttpRequest& r) { return svc.handle(r); });
    if (auto r = http.start(); !r) {
        err << "error: " << r.error().message << "\n";
        return 1;
    }
    svc.start_workers();
    out << "z6m_prove_server listening on " << oo.host << ":" << http.port() << std::endl;
    while (!ScopedStopHandlers::stop_requested()) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    out << "z6m_prove_server stopping" << std::endl;
    http.stop();
    svc.stop();
    return 128 + ScopedStopHandlers::stop_signal();
}

}  // namespace zilk::rollup
