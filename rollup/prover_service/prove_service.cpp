// SPDX-License-Identifier: Apache-2.0
#include "prove_service.hpp"

#include <fcntl.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <sstream>
#include <thread>
#include <tuple>

#include <nlohmann/json.hpp>

#include "file_util.hpp"
#include "gpu_pool.hpp"
#include "hardware.hpp"
#include "http.hpp"
#include "guest_executor.hpp"
#include "guest_input.hpp"
#include "parse_u64.hpp"
#include "proof_store.hpp"
#include "range_plan.hpp"
#include "subprocess.hpp"
#include "airbender_backend.hpp"
#include "airbender_policy.hpp"
#include "airbender_resident.hpp"
#include <evmone_precompiles/keccak.hpp>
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
constexpr const char* kFakeGuestFlag = "--fake-guest-i-understand-this-proves-nothing";
constexpr uint64_t kMaxWaitS = 30;
// Half the HTTP handler threads.
constexpr size_t kMaxLongPolls = 16;
constexpr uint64_t kMaxRangeSize = 10000;
// MFBD compresses about 2x.
constexpr size_t kServerZstdRatio = 8;
// zstd decode budget, in max bodies.
constexpr uint64_t kZstdBudgetBodies = 2;
constexpr int kGpuStatsPeriodS = 10;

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

// nvidia-smi csv rows "index, util, memMiB, tempC, powerW"; a field that is not a number is null.
std::map<int, json> parse_gpu_stats(const std::string& text) {
    std::map<int, json> out;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        std::vector<std::string> f;
        std::istringstream cells(line);
        for (std::string c; std::getline(cells, c, ',');) {
            const auto b = c.find_first_not_of(" \t\r"), e = c.find_last_not_of(" \t\r");
            f.push_back(b == std::string::npos ? "" : c.substr(b, e - b + 1));
        }
        uint64_t idx = 0;
        if (f.size() != 5 || !parse_u64(f[0], idx) || idx > 63) continue;
        auto num = [](const std::string& c, bool integral) -> json {
            char* end = nullptr;
            const double v = std::strtod(c.c_str(), &end);
            if (c.empty() || end != c.c_str() + c.size() || !std::isfinite(v)) return nullptr;
            return integral ? json(static_cast<int64_t>(std::llround(v))) : json(v);
        };
        out[static_cast<int>(idx)] = {{"utilizationPct", num(f[1], true)}, {"memUsedMiB", num(f[2], true)},
                                      {"temperatureC", num(f[3], true)}, {"powerW", num(f[4], false)}};
    }
    return out;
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
    std::string range;  // the range job that created it
    std::vector<std::string> members;  // batch: the block jobs it replaced
    std::string merged_into;           // block job proved inside a batch
    std::string program_elf_sha;       // program jobs: the ELF the id covers
    std::string program_stage;         // airbender program jobs: "batch" or empty
    uint64_t disk_bytes = 0;           // finished standalone jobs; not persisted
    mutable std::string logged_end;    // end_key of the last job-end log line; not persisted
};

json opt(const auto& o) { return o ? json(*o) : json(nullptr); }
json opt_str(const std::string& s) { return s.empty() ? json(nullptr) : json(s); }

constexpr size_t kLogErrorCap = 400;
constexpr size_t kInputErrorCap = 300;

// Control bytes become spaces; cut at cap bytes.
std::string one_line(std::string_view s, size_t cap) {
    std::string o;
    for (const char c : s) {
        if (o.size() >= cap) return o + "...";
        o += static_cast<unsigned char>(c) < 0x20 || c == 0x7f ? ' ' : c;
    }
    return o;
}

std::string input_failed(const std::string& id, const std::string& error) {
    return "input job " + id + " failed" + (error.empty() ? "" : ": " + one_line(error, kInputErrorCap));
}

std::string end_key(const Job& j) {
    const bool end = j.state == "done" || j.state == "failed" || j.state == "merged";
    return end ? j.state + ":" + std::to_string(j.ended_ms) : std::string();
}

std::string span_text(uint64_t first, uint64_t last) {
    return " blocks=" + std::to_string(first) + (first == last ? "" : "-" + std::to_string(last));
}

std::string job_end_line(const Job& j) {
    std::string l = iso_now() + " z6m_prove_server: job " + j.id.substr(0, 16) + " " + j.prover + " " + j.kind;
    if (j.to > j.from) l += span_text(j.from + 1, j.to);
    l += " " + j.state;
    if (j.ended_ms > 0 && j.queued_at_ms > 0 && j.ended_ms >= j.queued_at_ms) l += " total_ms=" + std::to_string(j.ended_ms - j.queued_at_ms);
    if (j.stage_ms.is_object() && !j.stage_ms.empty()) {
        l += " stage_ms=";
        bool first = true;
        for (const auto& [k, v] : j.stage_ms.items()) {
            l += (first ? "" : ",") + k + "=" + v.dump();
            first = false;
        }
    }
    if (j.gpu) l += " gpu=" + std::to_string(*j.gpu);
    if (j.state == "merged") l += " into=" + j.merged_into.substr(0, 16);
    if (j.state == "failed") l += " error: " + one_line(j.error, kLogErrorCap);
    return l;
}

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
              {"uploadBytes", opt(j.upload_bytes)}, {"bodyBytes", opt(j.body_bytes)}, {"range", opt_str(j.range)}};
    if (j.kind == "block") {
        m["firstBlock"] = j.from + 1;
        m["lastBlock"] = j.to;
        m["blocks"] = j.to - j.from;
        m["members"] = j.members;
        m["mergedInto"] = opt_str(j.merged_into);
    }
    if (j.kind == "verify") {
        m["ok"] = opt(j.ok);
        m["verifyError"] = opt_str(j.verify_error);
    }
    if (j.kind == "program") {
        m["elfSha256"] = j.program_elf_sha;
        m["programStage"] = opt_str(j.program_stage);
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
        j.range = str("range");
        j.merged_into = str("mergedInto");
        j.program_elf_sha = str("elfSha256");
        j.program_stage = str("programStage");
        if (m.contains("members") && m["members"].is_array())
            for (const auto& x : m["members"])
                if (x.is_string()) j.members.push_back(x.get<std::string>());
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
        const std::set<std::string> kinds = {"block", "fold", "wrap", "verify", "program"};
        const std::set<std::string> states = {"queued", "running", "done", "failed", "merged"};
        if (!is_job_id(j.id) || !kinds.contains(j.kind) || !states.contains(j.state)) return std::nullopt;
        for (const auto& in : j.inputs)
            if (!is_job_id(in)) return std::nullopt;
        return j;
    } catch (const json::exception&) {
        return std::nullopt;
    }
}

Stage stage_of_kind(const std::string& kind) {
    return kind == "block" ? Stage::block : kind == "fold" ? Stage::fold : Stage::wrap;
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
    ExternalCommandOptions guest;
    size_t range_retain = 64;
    uint64_t range_retain_bytes = 50ull << 30;
    uint64_t range_client_ttl_s = 1800;
    unsigned range_verify_threads = 2;
    size_t max_blocks = 10;  // blocks per block proof
    bool batch_adaptive = true;
    uint64_t batch_steps = 0;  // 0: no step budget
    size_t batch_min = 1;      // adaptive: queued blocks before a batch starts
    GpuPoolOptions pool;  // lock_dir set: cards shared with other processes
    std::string stage_guest_elf = "auto";  // auto: with a real ZisK tool
    AirbenderBlockPolicy ab_policy;
    bool airbender_shared = false;  // one prove-shared-dir per card for both job kinds
    size_t ab_block_retain = 200;   // finished airbender block jobs kept; 0 keeps all
    size_t program_retain = 32;     // finished program (range proof) jobs kept
    uint64_t orphan_age_s = 3600;   // failed jobs outside any range are removed after this; 0: keep
    fs::path disk_path;             // usage reported in health; default: the jobs dir's parent
    std::vector<std::string> gpu_stats_cmd = {"nvidia-smi", "--query-gpu=index,utilization.gpu,memory.used,temperature.gpu,power.draw",
                                              "--format=csv,noheader,nounits"};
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
    // TTL drops and retention of range and standalone jobs.
    void housekeeping();

private:
    fs::path dir(const std::string& id) const { return o_.jobs_dir / id; }
    // Caller holds mu_: a job no live range still uses.
    bool standalone(const std::string& id, const Job& j) const {
        return !job_ranges_.contains(id) && (j.range.empty() || !ranges_.contains(j.range));
    }
    struct Snapshot {
        uint64_t seq;
        std::string text;
    };
    // Caller holds mu_; flush() writes after unlock. A new end state logs one line.
    void save(const Job& j) {
        if (std::string k = end_key(j); k != j.logged_end) {
            if (!k.empty()) std::cerr << job_end_line(j) << std::endl;
            j.logged_end = std::move(k);
        }
        pending_[j.id] = {++save_seq_, meta_json(j).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"};
        changed_.notify_all();
    }
    void flush() {
        std::lock_guard io(io_mu_);
        std::map<std::string, Snapshot> p, rp;
        {
            std::lock_guard lock(mu_);
            p.swap(pending_);
            rp.swap(range_pending_);
        }
        for (auto& [id, snap] : rp) {
            uint64_t& w = written_["range:" + id];
            if (snap.seq <= w) continue;
            if (auto r = write_atomic(o_.jobs_dir / "ranges" / id / "range.json", snap.text); !r)
                std::cerr << "z6m_prove_server: " << r.error().message << std::endl;
            w = snap.seq;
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
        std::map<int, std::shared_ptr<ZiskResidentClient>> resident_on;  // by card
        std::map<int, std::shared_ptr<AirbenderResident>> airbender_on;  // by card
        std::map<int, std::shared_ptr<AirbenderResident>> airbender_range_on;  // by card: range proofs
        std::string range_elf_sha;  // airbender: the rollup guest program of range proofs
        std::shared_ptr<GpuPool> pool;
    };
    BackendConfig backend_config(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident);
    void worker(const std::string& prover);
    std::optional<uint64_t> pick_locked(const std::string& prover);
    // Airbender per-block jobs (no range): candidates, newest first pick, stale drop.
    std::vector<AirbenderBlockCandidate> ab_candidates_locked() const;
    std::optional<uint64_t> newest_block_locked() const;
    void drop_stale_blocks_locked();
    bool range_all_put(const std::string& id) const;
    bool batch_min_ready(const Job& j) const;
    struct Batched {
        Job* job = nullptr;
        bool reused = false;  // the batch was proved before
    };
    // Replaces `first` and the queued blocks of its range that follow it by one block proof job.
    std::optional<Batched> batch_locked(const Job& first);
    Result<void> init_prover(Prover& p, const std::string& block_fp);
    bool stale(const Job& j) const;
    void set_stage(const std::string& id, const std::string& stage);
    void add_stage_ms(const std::string& id, const std::string& name, uint64_t ms);
    Result<Outcome> run_job(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident);
    Result<Outcome> run_airbender_range(const Job& j, std::optional<int> gpu);
    Result<ProofArtifact> load_artifact(const Job& j) const;
    std::string log_tail(const std::string& id) const;
    std::optional<Job> find_job(const std::string& id);

    HttpResponse health();
    // Samples gpu_stats_cmd every kGpuStatsPeriodS into gpu_live_.
    void gpu_stats_loop();
    struct Upload {
        uint64_t ms = 0, wire_bytes = 0;
    };
    HttpResponse submit(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id,
                        uint64_t from, uint64_t to, std::vector<std::string> inputs, const std::string& prover,
                        std::optional<Upload> upload = std::nullopt);
    HttpResponse post_block(const HttpRequest& r);
    HttpResponse post_fold(const HttpRequest& r);
    HttpResponse post_wrap(const HttpRequest& r);
    HttpResponse post_verify(const HttpRequest& r);
    HttpResponse post_program(const HttpRequest& r);
    HttpResponse get_job(const std::string& id, uint64_t wait_s);
    HttpResponse get_result(const std::string& id);
    HttpResponse get_proof(const std::string& id);
    Result<json> body_json(const HttpRequest& r) const;

    std::string job_id(const std::string& kind, const json& params, const std::string& body) const;
    void requeue_locked(Job& j, std::optional<Upload> upload);
    void create_locked(const std::string& id, const std::string& kind, uint64_t chain_id, uint64_t from, uint64_t to,
                       std::vector<std::string> inputs, const std::string& prover, std::optional<Upload> upload, size_t body_bytes,
                       const std::string& range);
    struct Submitted {
        std::string id, state, error;
    };
    Submitted submit_job(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id, uint64_t from,
                         uint64_t to, std::vector<std::string> inputs, const std::string& prover, std::optional<Upload> upload,
                         const std::string& range);

    struct PreExec {
        Stream stream{};
        std::optional<uint64_t> steps;
        uint64_t ms = 0;
    };
    // Caller holds block_mu_.
    Result<PreExec> execute_guest(const Job& j);
    Result<void> stage_block_inputs(const Job& j, const Stream& stream);
    // Writes the batch's framed input from its members' bodies.
    Result<void> frame_batch(const Job& j);
    // Batch stream from the members' pre-executed streams; caller holds block_mu_.
    std::optional<PreExec> batch_pre_executed(const Job& j);
    void pre_execute_loop();

    struct RangeBlock {
        std::string hash, job, publics;
        uint64_t put_ms = 0;
    };
    // One block proof over blocks lo..hi (offsets) that replaced those blocks' own jobs.
    struct RangeBatch {
        size_t lo = 0, hi = 0;
        std::string job, publics;
    };
    struct Range {
        std::string id, prover, elf_sha, keys, state = "open", error, created_at;
        uint64_t chain_id = 0, first = 0, size = 0;
        std::vector<RangeBlock> blocks;
        std::vector<RangeBatch> batches;                                // in block order
        std::map<std::pair<size_t, size_t>, std::string> fold_jobs;     // by covered block offsets
        std::string wrap;
        uint64_t created_ms = 0, client_ms = 0, first_put_ms = 0, result_ms = 0, ended_ms = 0, disk_bytes = 0;
    };
    // A block proof of the range: a batch, or one block's own job.
    struct Seg {
        static constexpr size_t kNone = static_cast<size_t>(-1);
        size_t lo = 0, hi = 0, batch = kNone;
    };
    static std::vector<Seg> segments(const Range& r);
    static const std::string& seg_job(const Range& r, const Seg& s) { return s.batch != Seg::kNone ? r.batches[s.batch].job : r.blocks[s.lo].job; }
    static std::string& seg_publics(Range& r, const Seg& s) { return s.batch != Seg::kNone ? r.batches[s.batch].publics : r.blocks[s.lo].publics; }
    static const std::string& seg_publics(const Range& r, const Seg& s) {
        return s.batch != Seg::kNone ? r.batches[s.batch].publics : r.blocks[s.lo].publics;
    }
    // A proof whose job is not queued can no longer change shape.
    bool seg_final(const Range& r, const Seg& s) const;
    // Folds over the proofs that cannot change; closing folds only once every proof is final.
    RangePlan stable_plan(const Range& r, const std::vector<Seg>& segs) const;
    // The fold tree if every block still waiting proves alone.
    static RangePlan projected_plan(const std::vector<Seg>& segs);
    static std::string fold_job(const Range& r, const RangePlanNode& n) {
        const auto it = r.fold_jobs.find({n.lo, n.hi});
        return it == r.fold_jobs.end() ? std::string() : it->second;
    }
    const std::string& effective_job(const Range& r, size_t i) const;
    struct CpuVerify {
        std::string state, error;  // pending, ok, failed
        uint64_t ms = 0;
    };
    static bool finished(const Range& r) { return r.state == "done" || r.state == "failed" || r.state == "dropped"; }
    json range_meta(const Range& r) const;
    std::optional<Range> range_from_meta(const json& m);
    void save_range(const Range& r);
    std::vector<std::string> range_jobs(const Range& r) const;
    void advance_range(Range& r);
    bool advance_range_once(Range& r);
    void advance_ranges_of(const std::string& job);
    void fail_range(Range& r, const std::string& why);
    // Fails the queued jobs only this range uses; quiet: no job-end lines. Returns the count.
    size_t cancel_jobs(const Range& r, const std::vector<std::string>& ids, const std::string& why, bool quiet = false);
    void log_range_end(const Range& r, size_t cancelled);
    void invalidate_block(Range& r, size_t i, const std::string& old_job, const std::string& new_job);
    void reopen_locked(Range& r);
    // 1 ok, 0 pending, -1 failed (range failed)
    int cpu_verified(Range& r, const std::string& job, const std::string& what);
    void verify_loop();
    json job_brief(const Job& j) const;
    json range_status(const Range& r, bool live) const;
    HttpResponse post_range(const HttpRequest& r);
    HttpResponse put_range_block(const HttpRequest& r, const std::string& id, uint64_t n);
    HttpResponse get_range(const std::string& id, uint64_t wait_s, const std::string& version);
    HttpResponse get_range_result(const std::string& id);
    HttpResponse get_range_proof(const std::string& id, uint64_t n);
    HttpResponse handle_range(const HttpRequest& r);

    Options o_;
    std::map<std::string, Prover> provers_;
    std::string tool_, zisk_line_, elf_sha_, hardware_id_, fingerprint_;  // the zisk prover's
    json allow_list_elf_ = nullptr;
    json hardware_;
    std::unique_ptr<ExternalCommandGuestExecutor> guest_;
    std::mutex block_mu_;  // executor tracks one process group
    std::atomic<int> exec_waiters_{0};  // workers waiting for block_mu_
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
    std::atomic<uint64_t> store_bytes_{0}, store_scan_ms_{0};
    std::vector<std::thread> workers_;
    std::map<std::string, Range> ranges_;
    std::map<std::string, std::set<std::string>> job_ranges_;
    std::map<std::string, CpuVerify> cpu_verify_;
    std::deque<std::string> verify_q_;
    std::condition_variable verify_cv_;
    std::map<std::string, Snapshot> range_pending_;
    std::set<std::string> pre_tried_;      // mu_
    std::map<std::string, PreExec> pre_;   // block_mu_
    std::thread pre_exec_;
    std::vector<std::thread> verifiers_;
    std::mutex gpu_mu_;
    std::map<int, json> gpu_live_;  // gpu_mu_; by nvidia-smi index
    std::thread gpu_stats_;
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

Result<void> Service::init_prover(Prover& p, const std::string& block_fp) {
    BackendConfig c = o_.base;
    c.work_dir = o_.jobs_dir / ".server" / p.spec.name;
    c.gpu = o_.base.gpu || !p.spec.gpus.empty();
    if (p.spec.name == "airbender") {
        auto id = airbender_identity(c);
        if (!id) return fail("prover airbender: " + id.error().message);
        p.tool = id->tool;
        p.fingerprint = sha256_hex("prover:airbender\ntool:" + p.tool + "\nguest:" + id->guest_sha256 + "\nvk:" + id->vk_sha256 + "\n" +
                                   (id->range_guest_sha256.empty() ? "" : "rangeGuest:" + id->range_guest_sha256 + "\n") + block_fp);
        p.cfg = c;
        p.keys = {{"airbenderVkSha256", id->vk_sha256.empty() ? json(nullptr) : json(id->vk_sha256)}};
        if (!id->range_guest_sha256.empty()) p.keys["rangeGuestSha256"] = id->range_guest_sha256;
        p.elf_sha = id->guest_sha256;
        p.range_elf_sha = id->range_guest_sha256;
        return {};
    }
    auto be = make_zisk_backend(c);
    if (!be) return std::unexpected(be.error());
    p.tool = std::string((*be)->tool());
    const std::string& mode = o_.stage_guest_elf;
    if (!o_.base.aggregation_toml.empty() && (mode == "on" || (mode == "auto" && is_real_tool(p.tool)))) {
        auto st = stage_allow_list_elf(o_.base.aggregation_toml, o_.base.guest_elf, c.work_dir / "allow-list");
        if (!st) return std::unexpected(st.error());
        if (!st->program.empty()) {
            allow_list_elf_ = {{"program", st->program}, {"path", st->path.string()}, {"sha256", st->sha256}, {"staged", st->staged}};
            if (st->staged) std::cerr << "z6m_prove_server: staged the allow-list ELF at " << st->path.string() << std::endl;
        }
    }
    const fs::path ver = c.work_dir / "zisk-cli.version.txt";
    if (run_command({o_.base.zisk_cli.string(), "--version"}, c.work_dir / "zisk-cli.version.log", std::chrono::seconds(60), ver)) {
        auto t = read_file(ver);
        p.zisk_line = t ? t->substr(0, t->find('\n')) : "";
    }
    std::string fp = "vk:" + to_hex(o_.base.program_vk) + ":" + to_hex(o_.base.root_c) + ":" + to_hex(o_.base.recurser_vk);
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
          "\nzisk:" + p.zisk_line + "\nexpected:" + expected_zisk_version(o_.base) + "\n" + block_fp;
    p.fingerprint = sha256_hex(fp);
    p.cfg = c;
    p.keys = {{"programVK", to_hex(o_.base.program_vk)}, {"rootC", to_hex(o_.base.root_c)},
              {"recurserVK", to_hex(o_.base.recurser_vk)}};
    p.elf_sha = elf_sha_;
    return {};
}

Result<void> Service::init() {
    o_.base.version_cache = std::make_shared<VersionCache>();
    std::error_code ec;
    fs::create_directories(o_.jobs_dir / ".server", ec);
    if (ec) return fail("cannot create " + o_.jobs_dir.string() + ": " + ec.message());
    const bool zisk_served = std::any_of(o_.provers.begin(), o_.provers.end(), [](const ProverSpec& s) { return s.name == "zisk"; });
    if (zisk_served) {
        auto elf = read_file(o_.base.guest_elf);
        if (!elf) return fail("cannot read --guest-elf " + o_.base.guest_elf.string());
        elf_sha_ = sha256_hex(*elf);
    }
    std::string block_fp = "guestTag:" + o_.guest.guest_tag;
    for (const auto& a : o_.guest.argv) block_fp += "\nguestArg:" + a;
    for (const auto& spec : o_.provers) {
        Prover p;
        p.spec = spec;
        if (auto r = init_prover(p, block_fp); !r) return r;
        provers_[spec.name] = std::move(p);
    }
    if (const auto z = provers_.find("zisk"); z != provers_.end()) {
        tool_ = z->second.tool;
        zisk_line_ = z->second.zisk_line;
        fingerprint_ = z->second.fingerprint;
    }
    hardware_ = probe_hardware(o_.jobs_dir / ".server" / "hardware", tool_);
    hardware_id_ = hardware_id(hardware_);
    guest_ = std::make_unique<ExternalCommandGuestExecutor>(o_.guest);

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
        j->logged_end = end_key(*j);
        if ((j->state == "queued" || j->state == "running") && !provers_.contains(j->prover)) {
            j->state = "failed";
            j->error = "prover '" + j->prover + "' is not served after the restart";
            j->ended_at = iso_now();
            j->ended_ms = now_ms();
            save(*j);
        } else if (j->state == "running") {
            j->state = "failed";
            j->error = "server restarted";
            j->ended_at = iso_now();
            j->ended_ms = now_ms();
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
    for (fs::directory_iterator it(o_.jobs_dir / "ranges", ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (!is_job_id(name)) continue;
        auto text = read_file(it->path() / "range.json");
        auto m = text ? json::parse(*text, nullptr, false) : json();
        auto r = (!text || m.is_discarded()) ? std::nullopt : range_from_meta(m);
        if (!r || r->id != name) {
            std::cerr << "z6m_prove_server: range " << name << ": range.json missing or corrupt, ignored" << std::endl;
            continue;
        }
        r->client_ms = now_ms();
        ranges_[name] = std::move(*r);
    }
    {
        std::lock_guard lock(mu_);
        for (auto& [id, r] : ranges_)
            for (const auto& j : range_jobs(r)) job_ranges_[j].insert(id);
        for (auto& [id, r] : ranges_) advance_range(r);
    }
    flush();
    return {};
}

void Service::start_workers() {
    std::shared_ptr<GpuPool> shared;
    for (auto& [name, p] : provers_) {
        if (!p.spec.gpus.empty()) {
            // One pool for all provers on a shared lock dir.
            GpuPoolOptions po = o_.pool;
            po.gpus = po.lock_dir.empty() || po.gpus.empty() ? p.spec.gpus : po.gpus;
            po.work_dir = o_.jobs_dir / ".server" / "gpu_pool";
            if (!po.lock_dir.empty() && !shared) shared = std::make_shared<GpuPool>(po);
            p.pool = po.lock_dir.empty() ? std::make_shared<GpuPool>(po) : shared;
        }
        std::vector<std::optional<int>> cards;
        if (p.spec.gpus.empty()) cards.push_back(std::nullopt);
        for (int g : p.spec.gpus) cards.push_back(g);
        for (const auto& g : cards) {
            if (name == "zisk" && !p.cfg.zisk_resident.empty()) {
                BackendConfig rc = p.cfg;
                if (g) rc.env = {"CUDA_VISIBLE_DEVICES=" + std::to_string(*g), "CUDA_DEVICE_ORDER=PCI_BUS_ID"};
                const std::string tag = g ? "gpu" + std::to_string(*g) : "cpu";
                auto res = std::make_shared<ZiskResidentClient>(resident_argv(rc), rc.env, rc.zisk_resident_idle,
                                                                o_.jobs_dir / ".server" / name / ("resident-" + tag + ".log"),
                                                                expected_zisk_version(rc));
                if (g && p.pool) res->set_lifecycle([pool = p.pool, c = *g, n = name] { pool->hold(c, n); }, [pool = p.pool, c = *g] { pool->unhold(c); });
                p.residents.push_back(res);
                p.resident_on[g.value_or(-1)] = res;
            }
            if (name == "airbender") {
                BackendConfig rc = p.cfg;
                rc.env = rc.airbender_env;
                if (g) rc.env.insert(rc.env.begin(), {"CUDA_VISIBLE_DEVICES=" + std::to_string(*g), "CUDA_DEVICE_ORDER=PCI_BUS_ID"});
                const std::string tag = g ? "gpu" + std::to_string(*g) : "cpu";
                const fs::path root = o_.jobs_dir / ".server" / name / tag;
                if (o_.airbender_shared) {
                    auto res = std::make_shared<AirbenderResident>(airbender_shared_argv(rc, root / "in", root / "out", g ? std::to_string(*g) : ""),
                                                                   rc.env, rc.airbender_idle, root / "in", root / "out", root / "resident.log");
                    if (g && p.pool) res->set_lifecycle([pool = p.pool, c = *g, n = name] { pool->hold(c, n); }, [pool = p.pool, c = *g] { pool->unhold(c); });
                    p.airbender_on[g.value_or(-1)] = res;
                    p.airbender_range_on[g.value_or(-1)] = res;
                } else if (!rc.airbender_guest.empty()) {
                    auto res = std::make_shared<AirbenderResident>(airbender_argv(rc, root / "in", root / "out", g ? std::to_string(*g) : ""),
                                                                   rc.env, rc.airbender_idle, root / "in", root / "out", root / "resident.log");
                    if (g && p.pool) res->set_lifecycle([pool = p.pool, c = *g, n = name] { pool->hold(c, n); }, [pool = p.pool, c = *g] { pool->unhold(c); });
                    p.airbender_on[g.value_or(-1)] = res;
                }
                if (!o_.airbender_shared && !rc.airbender_range_guest.empty()) {
                    auto res = std::make_shared<AirbenderResident>(
                        airbender_range_argv(rc, root / "range-in", root / "range-out", g ? std::to_string(*g) : ""), rc.env, rc.airbender_idle,
                        root / "range-in", root / "range-out", root / "range-resident.log");
                    if (g && p.pool) res->set_lifecycle([pool = p.pool, c = *g, n = name] { pool->hold(c, n); }, [pool = p.pool, c = *g] { pool->unhold(c); });
                    p.airbender_range_on[g.value_or(-1)] = res;
                }
            }
            workers_.emplace_back([this, n = name] { worker(n); });
        }
    }
    pre_exec_ = std::thread([this] { pre_execute_loop(); });
    const bool any_gpu = std::any_of(provers_.begin(), provers_.end(), [](const auto& p) { return !p.second.spec.gpus.empty(); });
    if (any_gpu && !o_.gpu_stats_cmd.empty()) gpu_stats_ = std::thread([this] { gpu_stats_loop(); });
    for (unsigned i = 0; i < o_.range_verify_threads; ++i) verifiers_.emplace_back([this] { verify_loop(); });
}

void Service::stop() {
    {
        std::lock_guard lock(mu_);
        stopping_ = true;
    }
    cv_.notify_all();
    changed_.notify_all();
    verify_cv_.notify_all();
    for (auto& w : workers_)
        if (w.joinable()) w.join();
    if (pre_exec_.joinable()) pre_exec_.join();
    if (gpu_stats_.joinable()) gpu_stats_.join();
    for (auto& v : verifiers_)
        if (v.joinable()) v.join();
    for (auto& [name, p] : provers_)
        for (auto& r : p.residents) r->stop();
    for (auto& [name, p] : provers_) {
        for (auto& [card, r] : p.airbender_on) r->stop();
        for (auto& [card, r] : p.airbender_range_on) r->stop();
    }
}

BackendConfig Service::backend_config(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident) {
    BackendConfig c = provers_.at(j.prover).cfg;
    c.resident_client = resident;
    if (const auto& on = provers_.at(j.prover).airbender_on; !on.empty())
        if (const auto it = on.find(gpu.value_or(-1)); it != on.end()) c.airbender_resident = it->second;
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

// Caller holds mu_. Ready folds go before block proofs.
std::optional<uint64_t> Service::pick_locked(const std::string& prover) {
    if (prover == "airbender") drop_stale_blocks_locked();
    std::optional<uint64_t> pick, first_block;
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
            else if (f->second.state == "failed") bad = input_failed(in, f->second.error);
            else if (f->second.state != "done") ready = false;
        }
        if (!bad.empty()) {
            j.state = "failed";
            j.error = bad;
            j.ended_at = iso_now();
            j.ended_ms = now_ms();
            save(j);
            it = queue_.erase(it);
            continue;
        }
        if (ready && j.kind == "block" && !j.range.empty() && !o_.batch_adaptive && j.members.empty() && !range_all_put(j.range))
            ready = false;
        if (ready && j.kind == "block" && o_.batch_adaptive && o_.batch_min > 1 && !batch_min_ready(j)) ready = false;
        if (ready && j.kind != "block") pick = it->first;
        else if (ready && !first_block) first_block = it->first;
        ++it;
    }
    if (!pick && first_block && prover == "airbender" && o_.ab_policy.newest_first)
        if (auto n = newest_block_locked()) return n;
    return pick ? pick : first_block;
}

std::vector<AirbenderBlockCandidate> Service::ab_candidates_locked() const {
    std::vector<AirbenderBlockCandidate> c;
    for (const auto& [seq, id] : queue_) {
        const Job& j = jobs_.at(id);
        if (j.prover == "airbender" && j.kind == "block" && j.range.empty() && j.inputs.empty())
            c.push_back({seq, j.to, j.queued_at_ms});
    }
    return c;
}

std::optional<uint64_t> Service::newest_block_locked() const {
    return airbender_newest(ab_candidates_locked());
}

void Service::drop_stale_blocks_locked() {
    const auto cands = ab_candidates_locked();
    for (const uint64_t seq : airbender_stale(cands, o_.ab_policy, now_ms())) {
        Job& j = jobs_.at(queue_.at(seq));
        j.state = "failed";
        j.error = "skipped: stale per-block job (newer blocks waiting or queued too long)";
        j.ended_at = iso_now();
        j.ended_ms = now_ms();
        save(j);
        queue_.erase(seq);
    }
}

bool Service::batch_min_ready(const Job& j) const {
    if (j.range.empty() || j.prover != "zisk" || !j.members.empty() || o_.max_blocks < 2) return true;
    const auto rit = ranges_.find(j.range);
    if (rit == ranges_.end()) return true;
    const Range& rg = rit->second;
    const size_t need = std::min(o_.batch_min, o_.max_blocks);
    auto state_of = [&](size_t i) -> std::string {
        if (rg.blocks[i].job.empty()) return "missing";
        const auto it = jobs_.find(rg.blocks[i].job);
        if (it == jobs_.end()) return "missing";
        const Job& m = it->second;
        if (m.state == "queued" && m.kind == "block" && m.members.empty()) return "queued";
        return m.state;
    };
    if (j.to < rg.first || j.to >= rg.first + rg.size) return true;
    const size_t at = j.to - rg.first;
    if (rg.blocks[at].job != j.id) return false;
    size_t lo = at, hi = at;
    while (lo > 0 && state_of(lo - 1) == "queued") --lo;
    while (hi + 1 < rg.size && state_of(hi + 1) == "queued") ++hi;
    if (hi - lo + 1 >= need) return true;
    size_t remaining = 0;
    bool all_queued = true;
    for (size_t i = 0; i < rg.size; ++i) {
        const std::string st = state_of(i);
        if (st == "done" || st == "merged") continue;
        ++remaining;
        all_queued = all_queued && st == "queued";
    }
    return remaining < need && all_queued;
}

bool Service::range_all_put(const std::string& id) const {
    const auto it = ranges_.find(id);
    if (it == ranges_.end()) return true;
    for (const auto& b : it->second.blocks)
        if (b.job.empty()) return false;
    return true;
}

std::optional<Service::Batched> Service::batch_locked(const Job& first) {
    if (first.kind != "block" || first.range.empty() || first.prover != "zisk" || o_.max_blocks < 2 || !first.members.empty())
        return std::nullopt;
    const auto rit = ranges_.find(first.range);
    if (rit == ranges_.end() || rit->second.state == "failed" || rit->second.state == "dropped") return std::nullopt;
    Range& rg = rit->second;
    if (first.to < rg.first || first.to >= rg.first + rg.size || rg.blocks[first.to - rg.first].job != first.id) return std::nullopt;
    auto covered = [&](size_t i) {
        return std::any_of(rg.batches.begin(), rg.batches.end(), [&](const RangeBatch& b) { return b.lo <= i && i <= b.hi; });
    };
    auto mergeable = [&](size_t i) -> Job* {
        if (i >= rg.size || rg.blocks[i].job.empty() || covered(i)) return nullptr;
        const auto it = jobs_.find(rg.blocks[i].job);
        if (it == jobs_.end()) return nullptr;
        Job& m = it->second;
        const auto users = job_ranges_.find(m.id);
        if (users != job_ranges_.end() && (users->second.size() != 1 || !users->second.contains(rg.id))) return nullptr;
        return m.kind == "block" && m.state == "queued" && m.range == rg.id && m.prover == first.prover && m.members.empty() ? &m : nullptr;
    };
    size_t at = first.to - rg.first;
    while (at > 0 && mergeable(at - 1) != nullptr) --at;
    std::vector<Job*> run;
    uint64_t steps = 0;
    for (size_t i = at; i < rg.size && run.size() < o_.max_blocks; ++i) {
        Job* m = mergeable(i);
        if (m == nullptr) break;
        if (o_.batch_steps > 0 && !run.empty() && (!m->steps || steps + *m->steps > o_.batch_steps)) break;
        steps += m->steps.value_or(0);
        run.push_back(m);
    }
    if (run.size() < 2) return std::nullopt;
    const uint64_t lo = rg.first + at, hi = lo + run.size() - 1;
    json params = {{"block", hi}, {"chainId", rg.chain_id}, {"elfSha256", rg.elf_sha}, {"first", lo}, {"prover", rg.prover}};
    std::string ids;
    std::vector<std::string> members;
    for (const Job* m : run) {
        ids += m->id;
        members.push_back(m->id);
    }
    const std::string id = job_id("block", params, ids);
    bool reused = false;
    if (const auto old = jobs_.find(id); old != jobs_.end()) {
        if (old->second.state == "done" && !stale(old->second)) reused = true;
        else if (old->second.state == "failed" || old->second.state == "done") jobs_.erase(old);
        else return std::nullopt;
    }
    if (!reused) {
        Job b;
        b.id = id;
        b.kind = "block";
        b.chain_id = rg.chain_id;
        b.from = lo - 1;
        b.to = hi;
        b.prover = rg.prover;
        b.range = rg.id;
        b.members = members;
        b.submitted_at = iso_now();
        b.queued_at_ms = run.front()->queued_at_ms;
        b.seq = next_seq_++;
        uint64_t up_ms = 0, up_bytes = 0, body = 0;
        for (const Job* m : run) {
            up_ms += m->upload_ms.value_or(0);
            up_bytes += m->upload_bytes.value_or(0);
            body += m->body_bytes.value_or(0);
        }
        b.upload_ms = up_ms;
        b.upload_bytes = up_bytes;
        b.body_bytes = body;
        jobs_[id] = b;
    }
    for (Job* m : run) {
        queue_.erase(m->seq);
        m->state = "merged";
        m->merged_into = id;
        save(*m);
    }
    RangeBatch rb;
    rb.lo = at;
    rb.hi = at + run.size() - 1;
    rb.job = id;
    rg.batches.push_back(rb);
    std::sort(rg.batches.begin(), rg.batches.end(), [](const RangeBatch& a, const RangeBatch& b) { return a.lo < b.lo; });
    job_ranges_[id].insert(rg.id);
    save_range(rg);
    if (reused) advance_range(rg);
    return Batched{&jobs_.at(id), reused};
}

void Service::worker(const std::string& prover) {
    const std::shared_ptr<GpuPool> pool = provers_.at(prover).pool;
    for (;;) {
        {
            std::unique_lock lock(mu_);
            for (;;) {
                if (stopping()) return;
                if (pick_locked(prover)) break;
                if (!pending_.empty()) {
                    lock.unlock();
                    flush();
                    lock.lock();
                    continue;
                }
                cv_.wait_for(lock, std::chrono::milliseconds(500));
            }
        }
        // Lease the card only with work in hand.
        std::optional<GpuPool::Lease> lease;
        if (pool) {
            auto l = pool->take([this] { return stopping(); }, prover, provers_.at(prover).spec.gpus);
            if (!l) return;
            lease = *l;
        }
        const std::optional<int> gpu = lease ? std::optional<int>(lease->gpu) : std::nullopt;
        Job job;
        {
            std::unique_lock lock(mu_);
            const auto pick = stopping() ? std::nullopt : pick_locked(prover);
            if (!pick) {
                lock.unlock();
                if (lease) pool->give_back(lease->gpu);
                continue;
            }
            Job* picked = &jobs_.at(queue_.at(*pick));
            bool reused = false;
            if (const auto b = batch_locked(*picked)) {
                picked = b->job;
                reused = b->reused;
            } else {
                queue_.erase(*pick);
            }
            Job& j = *picked;
            if (reused) {
                lock.unlock();
                if (lease) pool->give_back(lease->gpu);
                flush();
                cv_.notify_all();
                continue;
            }
            j.state = "running";
            j.gpu = gpu;
            j.started_at = iso_now();
            j.ended_at.clear();
            j.stage.clear();
            j.stage_ms = json::object();
            const uint64_t now = now_ms();
            const uint64_t lock_ms = lease ? lease->wait_ms : 0;
            const uint64_t queued = now > j.queued_at_ms ? now - j.queued_at_ms : 0;
            j.stage_ms["queue"] = queued > lock_ms ? queued - lock_ms : 0;
            if (pool && pool->shared()) j.stage_ms["gpuLock"] = lock_ms;
            j.tool = provers_.at(prover).tool;
            j.resident.reset();
            save(j);
            job = j;
        }
        std::shared_ptr<ZiskResidentClient> resident;
        if (const auto& on = provers_.at(prover).resident_on; !on.empty())
            if (const auto it = on.find(gpu.value_or(-1)); it != on.end()) resident = it->second;
        flush();
        Result<Outcome> r = fail("unset");
        try {
            r = run_job(job, gpu, resident);
        } catch (const std::exception& e) {
            r = fail(std::string("exception: ") + e.what());
        }
        try {
            if (r && job.kind != "verify") {
                const fs::path pf = served_proof(r->art, job.kind);
                auto bytes = pf.empty() ? Result<std::string>(fail("")) : read_file(pf);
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
                advance_ranges_of(job.id);
            }
        } catch (const std::exception& e) {
            std::cerr << "z6m_prove_server: finishing job " << job.id << ": " << e.what() << std::endl;
        }
        if (lease) pool->give_back(lease->gpu);
        cv_.notify_all();
    }
}

// Airbender range proof: the rollup guest program's input proved to the L1 wrap by the card's prove-range-dir.
Result<Outcome> Service::run_airbender_range(const Job& j, std::optional<int> gpu) {
    const Prover& p = provers_.at("airbender");
    if (p.range_elf_sha.empty()) return fail("airbender range proofs need --airbender-range-guest");
    if (j.program_elf_sha != p.range_elf_sha) return fail("the rollup guest program differs from the one this job was submitted for");
    const auto it = p.airbender_range_on.find(gpu.value_or(-1));
    if (it == p.airbender_range_on.end()) return fail("no airbender range prover on this card");
    if (const auto b = p.airbender_on.find(gpu.value_or(-1)); b != p.airbender_on.end() && b->second != it->second) b->second->stop();
    const bool batch = j.program_stage == "batch";
    const bool second = !batch && !j.inputs.empty();
    const fs::path d = dir(j.id);
    set_stage(j.id, "prove");
    auto ev = it->second->run_job(j.id, d / "input.zin", p.cfg.airbender_timeout, [this] { return stopping(); }, batch ? "batch" : "range",
                                  second ? j.inputs.front() : "");
    if (!ev) return fail(ev.error());
    const json& e = *ev;
    auto str = [&](const char* k) { return e.contains(k) && e[k].is_string() ? e[k].get<std::string>() : std::string(); };
    if (str("event") != "proof") return fail("airbender range proof failed: " + (str("error").empty() ? std::string("no error given") : str("error")));
    auto unhex = [](std::string hex, std::string& bytes) {
        if (hex.starts_with("0x")) hex.erase(0, 2);
        bytes.clear();
        if (hex.size() % 2 != 0 || hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return false;
        auto nib = [](char ch) { return ch <= '9' ? ch - '0' : (ch | 0x20) - 'a' + 10; };
        bytes.reserve(hex.size() / 2);
        for (size_t i = 0; i < hex.size(); i += 2) bytes.push_back(static_cast<char>(nib(hex[i]) * 16 + nib(hex[i + 1])));
        return true;
    };
    const std::string pv = str("publicValues");
    std::string pv_bytes;
    if (pv.empty()) return fail("airbender proof event has no publicValues");
    if (!unhex(pv, pv_bytes) || pv_bytes.size() != 256) return fail("airbender publicValues is not 256 bytes");
    {
        std::string want;
        const auto h = ethash::keccak256(reinterpret_cast<const uint8_t*>(pv_bytes.data()), pv_bytes.size());
        if (!unhex(str("publicValuesKeccak"), want) || want.size() != 32 || std::memcmp(want.data(), h.bytes, 32) != 0)
            return fail("airbender publicValuesKeccak is not the keccak256 of publicValues");
    }
    if (!batch && lower(str("publicInput")) != lower(str("publicValuesKeccak")))
        return fail("airbender proof's public input is not the keccak256 of its publicValues");
    const fs::path src = it->second->out_dir() / j.id;
    std::error_code ec;
    fs::create_directories(d / "out", ec);
    std::string bytes, hex;
    fs::path blob;
    if (batch) {
        bytes = pv_bytes;
        blob = d / "out" / "program.batch";
    } else {
        auto calldata = read_file(src / "calldata.hex");
        if (!calldata) return fail("airbender range proof has no calldata.hex (is --airbender-calldata set?)");
        hex = *calldata;
        while (!hex.empty() && std::isspace(static_cast<unsigned char>(hex.back()))) hex.pop_back();
        if (hex.starts_with("0x")) hex.erase(0, 2);
        if (hex.empty() || !unhex(hex, bytes)) return fail("calldata.hex is not hex");
        blob = d / "out" / "program.calldata";
        fs::copy_file(src / "statement.json", d / "out" / "statement.json", fs::copy_options::overwrite_existing, ec);
    }
    if (auto w = write_atomic(blob, bytes); !w) return std::unexpected(w.error());
    const json t = e.contains("timings") && e["timings"].is_object() ? e["timings"] : json::object();
    auto ms = [&](const char* k) { return t.contains(k) && t[k].is_number_unsigned() ? t[k].get<uint64_t>() : uint64_t{0}; };
    for (const auto& [k, name] : {std::pair{"executeMs", "execute"}, std::pair{"baseMs", "base"}, std::pair{"recursionMs", "recursion"},
                                  std::pair{"batchMs", "batch"}, std::pair{"aggregationMs", "aggregation"},
                                  std::pair{"compressionMs", "compression"}, std::pair{"l1WrapMs", "l1Wrap"}, std::pair{"calldataMs", "calldata"}})
        if (t.contains(k) && t[k].is_number_unsigned()) add_stage_ms(j.id, name, t[k].get<uint64_t>());
    const std::string tool = e.value("real", true) ? p.tool : p.tool + " fake";
    json m = {{"kind", batch ? "batch" : "program"},
              {"prover", "airbender"},
              {"programVk", batch ? json(nullptr) : e.value("auxInput", json(nullptr))},
              {"publicInput", e.value("publicInput", json(nullptr))},
              {"publicValues", pv},
              {"publicValuesKeccak", e.value("publicValuesKeccak", json(nullptr))},
              {"artifactBytes", e.value("artifactBytes", json(nullptr))},
              {"blocks", e.value("blocks", json(nullptr))},
              {"cycles", e.value("cycles", json(nullptr))},
              {"proveMs", ms("proveMs")},
              {"executeMs", ms("executeMs")},
              {"setupMs", e.value("setupMs", json(nullptr))},
              {"timings", t},
              {"resident", true},
              {"tool", tool}};
    if (batch) {
        m["stage"] = "batch";
        m.erase("publicInput");
        m.erase("artifactBytes");
    } else {
        m["proofBytes"] = "0x" + hex;
        m["calldataBytes"] = bytes.size();
        m["calldataMs"] = ms("calldataMs");
    }
    if (second) {
        m["aggregated"] = true;
        m["prev"] = j.inputs.front();
        for (const char* k : {"batchBlocks", "batchPublicValues", "batchPublicValuesKeccak", "batchProveMs"})
            m[k] = e.value(k, json(nullptr));
    }
    if (auto w = write_atomic(d / "out" / "program.json", m.dump(2) + "\n"); !w) return std::unexpected(w.error());
    Outcome out;
    out.art.backend = "airbender";
    out.art.prover = "airbender";
    out.art.blob = blob;
    out.art.tool = tool;
    out.art.proof_bytes = bytes.size();
    out.art.prove_ms = ms("proveMs") + ms("calldataMs");
    out.art.resident = true;
    if (e.contains("setupMs") && e["setupMs"].is_number_unsigned()) out.art.timing["startMs"] = e["setupMs"].get<uint64_t>();
    if (e.contains("cycles") && e["cycles"].is_number_unsigned()) out.steps = e["cycles"].get<uint64_t>();
    return out;
}

Result<ProofArtifact> Service::load_artifact(const Job& j) const {
    const ProofStore store(dir(j.id) / "out", j.chain_id);
    return store.load(j.prover == "zisk" ? kBackend : j.prover, stage_of_kind(j.kind), j.from, j.to);
}

Result<Service::PreExec> Service::execute_guest(const Job& j) {
    const fs::path d = dir(j.id);
    const fs::path work = d / "work";
    std::error_code ec;
    fs::create_directories(work, ec);
    GuestRun lj;
    lj.mfbd = d / "input.mfbd";
    lj.witness_json = d / "witness.json";
    lj.out = work / "block.stream";
    lj.chain_id = j.chain_id;
    PreExec p;
    lj.steps = &p.steps;
    const auto t0 = std::chrono::steady_clock::now();
    auto stream = guest_->run(lj);
    p.ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    if (!stream) {
        const std::string m = std::string(to_string(stream.error().kind)) + ": " + stream.error().message;
        if (auto r = write_atomic(d / "log" / "execute.log", m + "\n" + stream.error().stderr_tail); !r)
            std::cerr << "z6m_prove_server: " << r.error().message << std::endl;
        return fail("guest executor " + m);
    }
    auto range = decode(*stream, j.chain_id);
    if (!range) return fail("block stream does not decode: " + std::string(to_string(range.error())));
    if (range->terminal.number != j.to || range->anchor.number != j.from) {
        if (j.to - j.from == 1)
            return fail("block stream describes block " + std::to_string(range->terminal.number) + ", not " + std::to_string(j.to));
        return fail("block stream describes blocks " + std::to_string(range->anchor.number + 1) + ".." +
                    std::to_string(range->terminal.number) + ", not " + std::to_string(j.from + 1) + ".." + std::to_string(j.to));
    }
    std::copy(stream->begin(), stream->end(), p.stream.begin());
    if (auto r = stage_block_inputs(j, p.stream); !r) return std::unexpected(r.error());
    return p;
}

Result<void> Service::stage_block_inputs(const Job& j, const Stream& stream) {
    const fs::path d = dir(j.id);
    const fs::path work = d / "work";
    std::error_code ec;
    fs::create_directories(work, ec);
    if (auto r = write_atomic(work / "block.slots", to_hex(stream) + "\n"); !r) return std::unexpected(r.error());
    auto mfbd = read_file(d / "input.mfbd");
    if (!mfbd) return fail("cannot read " + (d / "input.mfbd").string());
    if (auto r = write_atomic(d / "zisk.input", frame_zisk_input(*mfbd)); !r) return std::unexpected(r.error());
    return {};
}

Result<void> Service::frame_batch(const Job& j) {
    std::vector<std::string> files;
    for (const auto& m : j.members) {
        auto f = read_file(dir(m) / "input.mfbd");
        if (!f) return fail("cannot read the witness of block job " + m);
        files.push_back(std::move(*f));
    }
    auto framed = frame_mfbd_chain(files);
    if (!framed) return fail("batch input: " + framed.error());
    std::error_code ec;
    fs::create_directories(dir(j.id), ec);
    return write_atomic(dir(j.id) / "input.mfbd", *framed);
}

std::optional<Service::PreExec> Service::batch_pre_executed(const Job& j) {
    std::vector<PreExec> got;
    for (const auto& m : j.members)
        if (const auto it = pre_.find(m); it != pre_.end()) got.push_back(it->second);
    for (const auto& m : j.members) pre_.erase(m);
    if (got.size() != j.members.size()) return std::nullopt;
    {
        std::lock_guard lock(mu_);
        const auto rit = ranges_.find(j.range);
        if (rit == ranges_.end()) return std::nullopt;
        for (size_t i = 0; i < got.size(); ++i) {
            const auto mj = jobs_.find(j.members[i]);
            const auto dec = decode(got[i].stream, j.chain_id);
            const Range& rg = rit->second;
            if (mj == jobs_.end() || !dec || mj->second.to < rg.first || mj->second.to >= rg.first + rg.size) return std::nullopt;
            if (to_hex(dec->terminal.hash) != rg.blocks[mj->second.to - rg.first].hash) return std::nullopt;
        }
    }
    Slots acc = to_slots(got.front().stream);
    PreExec out;
    out.steps = got.front().steps;
    out.ms = got.front().ms;
    for (size_t i = 1; i < got.size(); ++i) {
        auto f = zilk::rollup::fold(acc, to_slots(got[i].stream), j.chain_id);
        if (!f) return std::nullopt;
        acc = *f;
        out.ms += got[i].ms;
        out.steps = out.steps && got[i].steps ? std::optional<uint64_t>(*out.steps + *got[i].steps) : std::nullopt;
    }
    out.stream = to_stream(acc);
    auto range = decode(out.stream, j.chain_id);
    if (!range || range->anchor.number != j.from || range->terminal.number != j.to) return std::nullopt;
    if (!stage_block_inputs(j, out.stream)) return std::nullopt;
    return out;
}

void Service::pre_execute_loop() {
    for (;;) {
        Job job;
        {
            std::unique_lock lock(mu_);
            std::optional<std::string> pick;
            while (!pick) {
                if (stopping()) return;
                for (const auto& [seq, id] : queue_) {
                    const Job& j = jobs_.at(id);
                    if (j.kind == "block" && !j.range.empty() && !pre_tried_.contains(id)) {
                        pick = id;
                        break;
                    }
                }
                if (!pick) cv_.wait_for(lock, std::chrono::milliseconds(500));
            }
            pre_tried_.insert(*pick);
            job = jobs_.at(*pick);
        }
        // A worker waiting to prove goes first.
        while (exec_waiters_.load() > 0 && !stopping()) std::this_thread::sleep_for(std::chrono::milliseconds(20));
        std::lock_guard block_lock(block_mu_);
        {
            std::lock_guard lock(mu_);
            const auto it = jobs_.find(job.id);
            if (it == jobs_.end() || it->second.state != "queued") continue;
        }
        if (stopping()) return;
        try {
            if (auto r = execute_guest(job)) {
                pre_[job.id] = *r;
                std::lock_guard lock(mu_);
                if (const auto it = jobs_.find(job.id); it != jobs_.end() && it->second.state == "queued") it->second.steps = r->steps;
            }
        } catch (const std::exception& e) {
            std::cerr << "z6m_prove_server: pre-execute of " << job.id << ": " << e.what() << std::endl;
        }
    }
}

Result<Outcome> Service::run_job(const Job& j, std::optional<int> gpu, const std::shared_ptr<ZiskResidentClient>& resident) {
    const fs::path d = dir(j.id);
    BackendConfig cfg = backend_config(j, gpu, resident);
    std::error_code ec;
    fs::create_directories(cfg.work_dir, ec);
    ProofStore store(d / "out", j.chain_id);
    Outcome out;
    if (j.kind == "program" && j.prover == "airbender") return run_airbender_range(j, gpu);
    if (j.kind == "program") {
        if (j.program_elf_sha != elf_sha_) return fail("the guest program ELF differs from the one this job was submitted for");
        auto pp = prove_program(cfg, d / "input.zin", cfg.work_dir);
        if (!pp) return std::unexpected(pp.error());
        fs::create_directories(d / "out", ec);
        const fs::path snark = d / "out" / "program.snark";
        fs::rename(pp->snark, snark, ec);
        if (ec) return fail("cannot move the SNARK proof: " + ec.message());
        const auto size = fs::file_size(snark, ec);
        const json m = {{"kind", "program"},
                        {"prover", "zisk"},
                        {"programVk", to_hex(pp->program_vk)},
                        {"rootC", to_hex(pp->root_c)},
                        {"publicValues", to_hex(pp->public_values)},
                        {"proofBytes", to_hex(pp->proof_bytes)},
                        {"snarkBytes", ec ? json(nullptr) : json(size)},
                        {"steps", opt(pp->steps)},
                        {"proveMs", pp->prove_ms},
                        {"wrapMs", pp->wrap_ms},
                        {"exportMs", pp->export_ms},
                        {"resident", pp->resident},
                        {"tool", provers_.at("zisk").tool}};
        if (auto w = write_atomic(d / "out" / "program.json", m.dump(2) + "\n"); !w) return std::unexpected(w.error());
        out.art.backend = kBackend;
        out.art.blob = snark;
        out.art.tool = provers_.at("zisk").tool;
        out.art.proof_bytes = ec ? std::nullopt : std::optional<uint64_t>(size);
        out.art.prove_ms = pp->prove_ms + pp->wrap_ms + pp->export_ms;
        if (pp->resident) out.art.resident = true;
        if (pp->start_ms) out.art.timing["startMs"] = pp->start_ms;
        out.steps = pp->steps;
        return out;
    }
    if (j.kind == "block") {
        Result<PreExec> ex = fail("unset");
        if (!j.members.empty())
            if (auto f = frame_batch(j); !f) return std::unexpected(f.error());
        {
            const auto w0 = std::chrono::steady_clock::now();
            exec_waiters_ += 1;
            std::lock_guard lock(block_mu_);
            exec_waiters_ -= 1;
            add_stage_ms(j.id, "executeWait",
                         static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   std::chrono::steady_clock::now() - w0)
                                                   .count()));
            if (stopping()) return fail("server stopped");
            if (const auto it = pre_.find(j.id); it != pre_.end()) {
                ex = it->second;
                pre_.erase(it);
                add_stage_ms(j.id, "preExecute", ex->ms);
            } else if (auto b = j.members.empty() ? std::nullopt : batch_pre_executed(j)) {
                ex = *b;
                add_stage_ms(j.id, "preExecute", ex->ms);
            } else {
                set_stage(j.id, "execute");
                ex = execute_guest(j);
            }
        }
        if (!ex) return std::unexpected(ex.error());
        const fs::path slots = cfg.work_dir / "block.slots";
        set_stage(j.id, "prove");
        auto be = make_backend(j.prover, cfg);
        if (!be) return std::unexpected(be.error());
        if (j.prover == "airbender")
            if (const auto& on = provers_.at("airbender").airbender_range_on; on.contains(gpu.value_or(-1)) && on.at(gpu.value_or(-1)) != cfg.airbender_resident)
                on.at(gpu.value_or(-1))->stop();
        BlockInput li;
        li.block_number = j.to;
        li.slots_file = slots;
        li.input = d / "zisk.input";
        li.mfbd = d / "input.mfbd";
        auto proved = (*be)->prove_block(li);
        if (!proved) return std::unexpected(proved.error());
        if (proved->publics != ex->stream) return fail("backend returned publics that differ from the block stream");
        if (j.prover == "airbender" && o_.guest.guest_tag == "fake" && proved->tool.find("fake") == std::string::npos)
            proved->tool += " fake";
        auto saved = store.save(*proved);
        if (!saved) return std::unexpected(saved.error());
        out.art = *saved;
        out.steps = ex->steps;
        return out;
    }
    std::vector<ProofArtifact> ins;
    for (const auto& id : j.inputs) {
        auto in = find_job(id);
        if (!in) return fail("input job " + id + " missing");
        if (in->state == "failed") return fail(input_failed(id, in->error));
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

json fs_usage(const fs::path& p) {
    struct statvfs sv {};
    if (statvfs(p.c_str(), &sv) != 0) return nullptr;
    const uint64_t total = uint64_t{sv.f_blocks} * sv.f_frsize;
    return {{"totalBytes", total}, {"usedBytes", total - uint64_t{sv.f_bfree} * sv.f_frsize}, {"freeBytes", uint64_t{sv.f_bavail} * sv.f_frsize}};
}

uint64_t tree_bytes(const fs::path& d) {
    uint64_t bytes = 0;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(d, ec), end; !ec && it != end; it.increment(ec))
        if (it->is_regular_file(ec)) bytes += it->file_size(ec);
    return bytes;
}

void Service::gpu_stats_loop() {
    const fs::path d = o_.jobs_dir / ".server";
    while (!stopping()) {
        std::error_code ec;
        fs::remove(d / "gpu_stats.log", ec);
        auto ran = run_command(o_.gpu_stats_cmd, d / "gpu_stats.log", std::chrono::seconds(kGpuStatsPeriodS), d / "gpu_stats.txt",
                               [this] { return stopping(); });
        auto text = ran ? read_file(d / "gpu_stats.txt") : Result<std::string>(fail(""));
        auto live = text ? parse_gpu_stats(*text) : std::map<int, json>();
        {
            std::lock_guard lock(gpu_mu_);
            gpu_live_ = std::move(live);
        }
        for (int i = 0; i < kGpuStatsPeriodS * 5 && !stopping(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

HttpResponse Service::health() {
    json gpus = json::array();
    const json& hw_gpus = hardware_.contains("gpus") && hardware_["gpus"].is_array() ? hardware_["gpus"] : json::array();
    std::set<int> all_gpus;
    for (const auto& [n, p] : provers_) all_gpus.insert(p.spec.gpus.begin(), p.spec.gpus.end());
    for (int g : all_gpus) {
        const bool known = g >= 0 && static_cast<size_t>(g) < hw_gpus.size();
        const json& hg = known ? hw_gpus[static_cast<size_t>(g)] : json::object();
        json e = {{"index", g}, {"model", hg.value("model", json(nullptr))}, {"memMiB", hg.value("memMiB", json(nullptr))}};
        for (const char* k : {"utilizationPct", "memUsedMiB", "temperatureC", "powerW"}) e[k] = nullptr;
        {
            std::lock_guard lock(gpu_mu_);
            if (const auto it = gpu_live_.find(g); it != gpu_live_.end()) e.update(it->second);
        }
        gpus.push_back(std::move(e));
    }
    size_t queued = 0, running = 0, workers = 0;
    std::map<std::string, std::pair<size_t, size_t>> per;
    json ranges = json::object();
    {
        std::lock_guard lock(mu_);
        for (const auto& [id, r] : ranges_) ranges[r.state] = ranges.value(r.state, 0) + 1;
        for (const auto& [id, j] : jobs_) {
            queued += j.state == "queued";
            running += j.state == "running";
            per[j.prover].first += j.state == "queued";
            per[j.prover].second += j.state == "running";
        }
    }
    json provers = json::array(), pool;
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
        for (const auto& [card, r] : p.airbender_on)
            if (auto pid = r->pid()) pids.push_back(*pid);
        json range_pids = json::array();
        for (const auto& [card, r] : p.airbender_range_on)
            if (auto pid = r->pid()) {
                if (std::find(pids.begin(), pids.end(), json(*pid)) == pids.end()) pids.push_back(*pid);
                range_pids.push_back(*pid);
            }
        any_resident = any_resident || !pids.empty();
        workers += p.spec.gpus.empty() ? 1 : p.spec.gpus.size();
        provers.push_back({{"name", n},
                           {"tool", p.tool},
                           {"real", is_real_tool(p.tool)},
                           {"gpus", p.spec.gpus},
                           {"keysFingerprint", p.fingerprint},
                           {"keys", p.keys},
                           {"guestElfSha256", p.elf_sha.empty() ? json(nullptr) : json(p.elf_sha)},
                           {"queue", {{"queued", per[n].first}, {"running", per[n].second}}},
                           {"residentConfigured", !p.residents.empty() || !p.airbender_on.empty() || !p.airbender_range_on.empty()},
                           {"rangeProofs", n == "airbender" ? json(!p.range_elf_sha.empty()) : json(true)},
                           {"rangeGuestSha256", p.range_elf_sha.empty() ? json(nullptr) : json(p.range_elf_sha)},
                           {"rangeResidentPids", range_pids},
                           {"sharedResident", n == "airbender" && o_.airbender_shared},
                           {"blockPolicy", n == "airbender" ? airbender_policy_json(o_.ab_policy) : json(nullptr)},
                           {"residentDisabled", disabled},
                           {"residentStartError", start_error.empty() ? json(nullptr) : json(start_error)},
                           {"gpuResident", !pids.empty()},
                           {"residentPid", pids.empty() ? json(nullptr) : pids[0]},
                           {"residentPids", pids},
                           {"gpuPool", p.pool ? p.pool->stats() : json(nullptr)}});
        if (p.pool && pool.is_null()) pool = p.pool->stats();
    }
    const std::string detected = version_token(zisk_line_);
    const fs::path usage_path = o_.disk_path.empty() ? fs::absolute(o_.jobs_dir).parent_path() : o_.disk_path;
    json h = {{"disk",
               {{"jobStoreBytes", store_bytes_.load()}, {"jobStoreScannedAtMs", store_scan_ms_.load()},
                {"jobsDir", o_.jobs_dir.string()}, {"jobsFs", fs_usage(o_.jobs_dir)},
                {"usagePath", usage_path.string()}, {"usageFs", fs_usage(usage_path)}}},
              {"zisk", detected},
              {"ziskVersionLine", zisk_line_},
              {"expectedZiskVersion", expected_zisk_version(o_.base)},
              {"tool", tool_},
              {"gpus", gpus},
              {"workers", workers},
              {"provers", provers},
              {"queue", {{"queued", queued}, {"running", running}}},
              {"keys",
               {{"programVK", to_hex(o_.base.program_vk)},
                {"rootC", to_hex(o_.base.root_c)},
                {"recurserVK", to_hex(o_.base.recurser_vk)}}},
              {"keysFingerprint", fingerprint_},
              {"guestElfSha256", elf_sha_},
              {"allowListElf", allow_list_elf_},
              {"provingKey", opt_str(o_.base.proving_key.string())},
              {"provingKeySnark", opt_str(o_.base.proving_key_snark.string())},
              {"hardware", hardware_},
              {"hardwareId", hardware_id_},
              {"gpuResident", any_resident},
              {"gpuPool", pool},
              {"encodings", zstd_available() ? json::array({"zstd"}) : json::array()},
              {"longPoll", {{"maxWaitS", kMaxWaitS}, {"maxConcurrent", kMaxLongPolls}}},
              {"keepAlive", {{"idleMs", KeepAlive{}.idle.count()}, {"maxRequests", KeepAlive{}.max_requests}}},
              {"rangeJobs",
               {{"retain", o_.range_retain}, {"retainGb", o_.range_retain_bytes >> 30}, {"clientTtlS", o_.range_client_ttl_s},
                {"verifyThreads", o_.range_verify_threads}, {"maxSize", kMaxRangeSize}, {"ranges", ranges},
                {"maxBlocksPerProof", o_.max_blocks}, {"guestMaxBlocks", kGuestMaxBlocks},
                {"batching", o_.batch_adaptive ? "adaptive" : "fixed"}, {"batchSteps", o_.batch_steps},
                {"batchMin", o_.batch_min}, {"programRetain", o_.program_retain}, {"blockRetain", o_.ab_block_retain},
                {"orphanAgeS", o_.orphan_age_s}}}};
    const std::string want = expected_zisk_version(o_.base);
    if (provers_.contains("zisk") && normalize_version(detected) != normalize_version(want))
        h["warning"] = "detected ZisK " + detected + " differs from the expected " + want;
    return reply(200, h);
}

std::string Service::job_id(const std::string& kind, const json& params, const std::string& body) const {
    std::string pre = kind;
    pre.push_back('\0');
    pre += params.dump();
    pre.push_back('\0');
    return sha256_hex(pre + body).substr(2);
}

void Service::requeue_locked(Job& j, std::optional<Upload> upload) {
    j.state = "queued";
    j.disk_bytes = 0;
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
    j.merged_into.clear();
    j.ended_ms = 0;
    if (upload) {
        j.upload_ms = upload->ms;
        j.upload_bytes = upload->wire_bytes;
    }
    j.seq = next_seq_++;
    j.queued_at_ms = now_ms();
    queue_[j.seq] = j.id;
    pre_tried_.erase(j.id);
    cpu_verify_.erase(j.id);
    save(j);
    cv_.notify_all();
}

void Service::create_locked(const std::string& id, const std::string& kind, uint64_t chain_id, uint64_t from, uint64_t to,
                            std::vector<std::string> inputs, const std::string& prover, std::optional<Upload> upload,
                            size_t body_bytes, const std::string& range) {
    if (auto it = jobs_.find(id); it != jobs_.end()) {
        Job& j = it->second;
        if (j.kind != "unknown") {
            const bool bad_verify = j.kind == "verify" && j.state == "done" && j.ok != true;
            if (j.state == "failed" || bad_verify || (j.state == "done" && stale(j))) {
                requeue_locked(j, upload);
                if (upload) j.body_bytes = body_bytes;
            }
            return;
        }
        jobs_.erase(it);
    }
    Job j;
    j.id = id;
    j.kind = kind;
    j.chain_id = chain_id;
    j.from = from;
    j.to = to;
    j.inputs = std::move(inputs);
    j.prover = prover;
    j.range = range;
    j.submitted_at = iso_now();
    j.queued_at_ms = now_ms();
    j.seq = next_seq_++;
    if (upload) {
        j.upload_ms = upload->ms;
        j.upload_bytes = upload->wire_bytes;
        j.body_bytes = body_bytes;
    }
    save(j);
    jobs_[id] = j;
    queue_[j.seq] = id;
    cv_.notify_all();
}

Service::Submitted Service::submit_job(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id,
                                       uint64_t from, uint64_t to, std::vector<std::string> inputs, const std::string& prover,
                                       std::optional<Upload> upload, const std::string& range) {
    const std::string id = job_id(kind, params, body);
    FlushOnExit f{this};
    {
        std::lock_guard lock(mu_);
        if (auto it = jobs_.find(id); it != jobs_.end() && it->second.kind != "unknown") {
            create_locked(id, kind, chain_id, from, to, inputs, prover, upload, body.size(), range);
            return {id, jobs_.at(id).state, ""};
        }
    }
    if (kind == "block")
        if (auto r = write_atomic(dir(id) / "input.mfbd", body); !r) return {id, "", r.error().message};
    if (kind == "program")
        if (auto r = write_atomic(dir(id) / "input.zin", body); !r) return {id, "", r.error().message};
    std::lock_guard lock(mu_);
    create_locked(id, kind, chain_id, from, to, std::move(inputs), prover, upload, body.size(), range);
    if (Job& j = jobs_.at(id); kind == "program" && j.program_elf_sha.empty()) {
        j.program_elf_sha = params.value("elfSha256", "");
        j.program_stage = params.value("stage", "");
        save(j);
    }
    return {id, jobs_.at(id).state, ""};
}

HttpResponse Service::submit(const std::string& kind, const json& params, const std::string& body, uint64_t chain_id,
                             uint64_t from, uint64_t to, std::vector<std::string> inputs, const std::string& prover,
                             std::optional<Upload> upload) {
    const Submitted s = submit_job(kind, params, body, chain_id, from, to, std::move(inputs), prover, upload, "");
    if (!s.error.empty()) return error(500, s.error);
    return reply(s.state == "done" ? 200 : 202, {{"jobId", s.id}, {"state", s.state}});
}

HttpResponse Service::post_block(const HttpRequest& r) {
    if (!media_type_is(r, "application/octet-stream")) return error(415, "/v1/block needs Content-Type: application/octet-stream");
    auto q = [&](const char* k) { return r.query.contains(k) ? r.query.at(k) : std::string(); };
    uint64_t chain = 0, block = 0;
    if (!parse_u64(q("chainId"), chain) || (chain != kChiadoChainId && chain != 100))
        return error(400, "chainId must be 100 or 10200");
    if (!parse_u64(q("block"), block) || block == 0) return error(400, "block must be a positive integer");
    uint64_t first = block;
    if (r.query.contains("first") && (!parse_u64(q("first"), first) || first == 0 || first > block))
        return error(400, "first must be a positive block number, at most block");
    const uint64_t span = block - first + 1;
    if (span > o_.max_blocks)
        return error(400, "a block proof of " + std::to_string(span) + " blocks is over --max-blocks-per-proof " + std::to_string(o_.max_blocks));
    std::string sha = lower(q("elfSha256"));
    if (!sha.starts_with("0x")) sha = "0x" + sha;
    const std::string prover = r.query.contains("prover") ? r.query.at("prover") : "zisk";
    const auto pit = provers_.find(prover);
    if (pit == provers_.end()) return error(400, "prover '" + prover + "' is not served here (see /v1/health provers)");
    const std::string& want_elf = prover == "zisk" ? elf_sha_ : pit->second.elf_sha;
    if (sha != want_elf) return error(400, "elfSha256 " + sha + " differs from the server's " + (prover == "zisk" ? "guest ELF " : prover + " guest ") + want_elf);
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
    json params = {{"block", block}, {"chainId", chain}, {"elfSha256", sha}, {"prover", prover}};
    if (span > 1) {
        if (prover != "zisk") return error(400, "prover '" + prover + "' proves one block per proof");
        uint64_t bundles = 0;
        std::memcpy(&bundles, body.data() + 8, sizeof bundles);
        if (bundles != span)
            return error(400, "body holds " + std::to_string(bundles) + " bundles, first.." + std::to_string(block) + " is " + std::to_string(span) + " blocks");
        params["first"] = first;
    }
    return submit("block", params, body, chain, first - 1, block, {}, prover, Upload{r.body_ms, r.body.size()});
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
        if (j->kind != "block" && j->kind != "fold") return error(400, "fold inputs must be block or fold jobs");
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
    if (in->kind != "block" && in->kind != "fold") return error(400, "wrap input must be a block or fold job");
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
    if (in->kind != "block" && in->kind != "fold" && in->kind != "wrap")
        return error(400, "verify input must be a block, fold or wrap job");
    const auto p = provers_.find(in->prover);
    if (p == provers_.end()) return error(400, "prover '" + in->prover + "' of job " + id + " is not served here");
    return submit("verify", {{"job", id}, {"keys", p->second.fingerprint}, {"prover", in->prover}}, id, in->chain_id, in->from,
                  in->to, {id}, in->prover);
}

HttpResponse Service::post_program(const HttpRequest& r) {
    if (!media_type_is(r, "application/octet-stream")) return error(415, "/v1/program needs Content-Type: application/octet-stream");
    const std::string prover = r.query.contains("prover") ? r.query.at("prover") : "zisk";
    std::string sha = lower(r.query.contains("elfSha256") ? r.query.at("elfSha256") : "");
    if (!sha.starts_with("0x")) sha = "0x" + sha;
    if (prover == "airbender") {
        const auto it = provers_.find("airbender");
        if (it == provers_.end() || it->second.range_elf_sha.empty())
            return error(400, "airbender range proofs need --prover airbender with --airbender-range-guest");
        if (sha != it->second.range_elf_sha)
            return error(400, "elfSha256 " + sha + " differs from the server's Airbender rollup guest program " + it->second.range_elf_sha);
        if (r.body.size() < 16) return error(400, "body is not an MFBD envelope or an EEZ1 batch");
        uint32_t magic = 0;
        uint64_t n = 0;
        std::memcpy(&magic, r.body.data(), 4);
        std::memcpy(&n, r.body.data() + 8, 8);
        if (magic == 0x4442464Du && (n == 0 || n > it->second.cfg.airbender_range_max_blocks))
            return error(400, "the range holds " + std::to_string(n) + " blocks; 1 to " + std::to_string(it->second.cfg.airbender_range_max_blocks) +
                                  " are allowed (--airbender-range-max-blocks)");
        if (magic != 0x4442464Du && magic != 0x315A4545u) return error(400, "body is not an MFBD envelope or an EEZ1 batch");
        json params = {{"elfSha256", sha}, {"prover", "airbender"}};
        std::vector<std::string> after;
        const bool has_stage = r.query.contains("stage"), has_after = r.query.contains("after");
        if (has_stage && has_after) return error(400, "stage and after are mutually exclusive");
        if (has_stage) {
            if (r.query.at("stage") != "batch") return error(400, "stage must be batch");
            params["stage"] = "batch";
        }
        if (has_after) {
            const std::string prev = lower(r.query.at("after"));
            const auto pj = is_job_id(prev) ? find_job(prev) : std::nullopt;
            if (!pj) return error(400, "after must name a job on this server");
            if (pj->kind != "program" || pj->prover != "airbender" || pj->program_stage != "batch")
                return error(400, "after must name an airbender program job with stage batch");
            if (pj->program_elf_sha != sha) return error(400, "after names a job of another elfSha256");
            params["after"] = prev;
            after.push_back(prev);
        }
        return submit("program", params, r.body, 0, 0, 0, std::move(after), "airbender", Upload{r.body_ms, r.body.size()});
    }
    if (prover != "zisk") return error(400, "program jobs run on prover zisk or airbender");
    if (!provers_.contains("zisk")) return error(400, "program jobs need --prover zisk");
    if (sha != elf_sha_) return error(400, "elfSha256 " + sha + " differs from the server's guest program ELF " + elf_sha_);
    if (r.body.empty()) return error(400, "body is empty; send the ZisK stdin file");
    const json params = {{"elfSha256", sha}, {"prover", "zisk"}};
    return submit("program", params, r.body, 0, 0, 0, {}, "zisk", Upload{r.body_ms, r.body.size()});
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
    if (j->kind == "program") {
        auto text = read_file(dir(id) / "out" / "program.json");
        auto m = text ? json::parse(*text, nullptr, false) : json();
        if (!text || m.is_discarded()) return error(500, "program result missing");
        m["jobId"] = id;
        m["proofSha256"] = opt_str(j->proof_sha256);
        m["gpu"] = opt(j->gpu);
        m["hardwareId"] = hardware_id_;
        m["real"] = is_real_tool(j->tool);
        m["stageMs"] = j->stage_ms;
        return reply(200, m);
    }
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
    if (j->prover == "airbender" && j->kind == "block")
        if (auto a = load_artifact(*j); a && a->sidecars.contains("airbender.json"))
            if (auto e = read_file(a->sidecars.at("airbender.json")))
                if (auto ev = json::parse(*e, nullptr, false); ev.is_object()) m["airbenderEvent"] = ev;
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
    if (j->kind == "program") {
        const std::string file = j->prover != "airbender" ? "program.snark" : j->program_stage == "batch" ? "program.batch" : "program.calldata";
        auto bytes = read_file(dir(id) / "out" / file);
        if (!bytes) return error(500, "cannot read " + file);
        return {200, "application/octet-stream", std::move(*bytes)};
    }
    auto a = load_artifact(*j);
    if (!a) return error(500, a.error().message);
    const fs::path p = served_proof(*a, j->kind);
    if (p.empty()) return error(500, "wrapped artifact has no SNARK proof file");
    auto bytes = read_file(p);
    if (!bytes) return error(500, "cannot read " + p.filename().string());
    return {200, "application/octet-stream", std::move(*bytes)};
}

// ---- range jobs ----

std::vector<Service::Seg> Service::segments(const Range& r) {
    std::vector<Seg> v;
    for (size_t i = 0; i < r.size;) {
        size_t found = Seg::kNone;
        for (size_t k = 0; k < r.batches.size() && found == Seg::kNone; ++k)
            if (r.batches[k].lo <= i && i <= r.batches[k].hi) found = k;
        if (found != Seg::kNone) {
            v.push_back({r.batches[found].lo, r.batches[found].hi, found});
            i = r.batches[found].hi + 1;
        } else {
            v.push_back({i, i, Seg::kNone});
            ++i;
        }
    }
    return v;
}

const std::string& Service::effective_job(const Range& r, size_t i) const {
    for (const auto& b : r.batches)
        if (b.lo <= i && i <= b.hi) return b.job;
    return r.blocks[i].job;
}

bool Service::seg_final(const Range& r, const Seg& s) const {
    const std::string& job = seg_job(r, s);
    if (job.empty()) return false;
    if (s.batch != Seg::kNone) return true;
    const auto it = jobs_.find(job);
    return it != jobs_.end() && it->second.state != "queued";
}

RangePlan Service::stable_plan(const Range& r, const std::vector<Seg>& segs) const {
    std::vector<RangeSpan> spans;
    for (const Seg& s : segs) {
        if (!seg_final(r, s)) break;
        spans.push_back({s.lo, s.hi});
    }
    return range_fold_plan(spans, spans.size() == segs.size());
}

RangePlan Service::projected_plan(const std::vector<Seg>& segs) {
    std::vector<RangeSpan> spans;
    for (const Seg& s : segs) spans.push_back({s.lo, s.hi});
    return range_fold_plan(spans);
}

std::vector<std::string> Service::range_jobs(const Range& r) const {
    std::vector<std::string> ids;
    for (const auto& b : r.blocks)
        if (!b.job.empty()) ids.push_back(b.job);
    for (const auto& b : r.batches)
        if (!b.job.empty()) ids.push_back(b.job);
    for (const auto& [span, f] : r.fold_jobs)
        if (!f.empty()) ids.push_back(f);
    if (!r.wrap.empty()) ids.push_back(r.wrap);
    return ids;
}

json Service::range_meta(const Range& r) const {
    json blocks = json::array(), verified = json::object(), batches = json::array(), folds = json::array();
    for (const auto& b : r.blocks)
        blocks.push_back({{"hash", b.hash}, {"job", b.job}, {"publics", b.publics}, {"putAtMs", b.put_ms}});
    for (const auto& b : r.batches) batches.push_back({{"lo", b.lo}, {"hi", b.hi}, {"job", b.job}, {"publics", b.publics}});
    for (const auto& [span, f] : r.fold_jobs)
        if (!f.empty()) folds.push_back({{"lo", span.first}, {"hi", span.second}, {"job", f}});
    for (const auto& id : range_jobs(r))
        if (const auto it = cpu_verify_.find(id); it != cpu_verify_.end() && it->second.state != "pending")
            verified[id] = {{"state", it->second.state}, {"error", it->second.error}, {"ms", it->second.ms}};
    return {{"rangeId", r.id},          {"chainId", r.chain_id},     {"first", r.first},
            {"size", r.size},           {"prover", r.prover},        {"elfSha256", r.elf_sha},
            {"keysFingerprint", r.keys}, {"state", r.state},         {"error", r.error},
            {"createdAt", r.created_at}, {"createdAtMs", r.created_ms}, {"firstPutAtMs", r.first_put_ms},
            {"resultAtMs", r.result_ms}, {"endedAtMs", r.ended_ms},  {"diskBytes", r.disk_bytes},
            {"blocks", blocks},         {"batches", batches},        {"foldJobs", folds},
            {"wrap", r.wrap},           {"verified", verified}};
}

std::optional<Service::Range> Service::range_from_meta(const json& m) {
    try {
        Range r;
        r.id = m.at("rangeId").get<std::string>();
        r.chain_id = m.at("chainId").get<uint64_t>();
        r.first = m.at("first").get<uint64_t>();
        r.size = m.at("size").get<uint64_t>();
        r.prover = m.at("prover").get<std::string>();
        r.elf_sha = m.at("elfSha256").get<std::string>();
        r.keys = m.at("keysFingerprint").get<std::string>();
        r.state = m.at("state").get<std::string>();
        r.error = m.value("error", "");
        r.created_at = m.value("createdAt", "");
        r.created_ms = m.value("createdAtMs", uint64_t{0});
        r.first_put_ms = m.value("firstPutAtMs", uint64_t{0});
        r.result_ms = m.value("resultAtMs", uint64_t{0});
        r.ended_ms = m.value("endedAtMs", uint64_t{0});
        r.disk_bytes = m.value("diskBytes", uint64_t{0});
        if (r.size == 0 || r.size > kMaxRangeSize) return std::nullopt;
        for (const auto& b : m.at("blocks")) r.blocks.push_back({b.at("hash"), b.at("job"), b.at("publics"), b.at("putAtMs")});
        if (m.contains("batches"))
            for (const auto& b : m["batches"]) r.batches.push_back({b.at("lo"), b.at("hi"), b.at("job"), b.at("publics")});
        if (m.contains("foldJobs"))
            for (const auto& f : m["foldJobs"]) r.fold_jobs[{f.at("lo").get<size_t>(), f.at("hi").get<size_t>()}] = f.at("job").get<std::string>();
        r.wrap = m.at("wrap").get<std::string>();
        if (r.blocks.size() != r.size) return std::nullopt;
        size_t next = 0;
        for (const auto& b : r.batches) {
            if (b.lo < next || b.hi <= b.lo || b.hi >= r.size) return std::nullopt;
            next = b.hi + 1;
        }
        for (const auto& id : range_jobs(r))
            if (!is_job_id(id)) return std::nullopt;
        if (m.contains("verified") && m["verified"].is_object())
            for (const auto& [id, v] : m["verified"].items())
                if (v.is_object() && v.value("state", "") != "pending")
                    cpu_verify_[id] = {v.value("state", ""), v.value("error", ""), v.value("ms", uint64_t{0})};
        return r;
    } catch (const json::exception&) {
        return std::nullopt;
    }
}

void Service::save_range(const Range& r) {
    range_pending_[r.id] = {++save_seq_, range_meta(r).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"};
    changed_.notify_all();
}

size_t Service::cancel_jobs(const Range& r, const std::vector<std::string>& ids, const std::string& why, bool quiet) {
    size_t n = 0;
    for (const auto& id : ids) {
        const auto it = jobs_.find(id);
        if (it == jobs_.end() || it->second.state != "queued" || it->second.range != r.id) continue;
        const auto users = job_ranges_.find(id);
        if (users != job_ranges_.end() && (users->second.size() > 1 || !users->second.contains(r.id))) continue;
        Job& j = it->second;
        queue_.erase(j.seq);
        j.state = "failed";
        j.error = why;
        j.ended_at = iso_now();
        j.ended_ms = now_ms();
        if (quiet) j.logged_end = end_key(j);
        save(j);
        ++n;
    }
    return n;
}

void Service::log_range_end(const Range& r, size_t cancelled) {
    std::string l = iso_now() + " z6m_prove_server: range " + r.id.substr(0, 16) + " " + r.prover;
    if (r.size > 0) l += span_text(r.first, r.first + r.size - 1);
    l += " " + r.state + " cancelled_jobs=" + std::to_string(cancelled) + " error: " + one_line(r.error, kLogErrorCap);
    std::cerr << l << std::endl;
}

void Service::fail_range(Range& r, const std::string& why) {
    r.state = "failed";
    r.error = why;
    r.ended_ms = now_ms();
    log_range_end(r, cancel_jobs(r, range_jobs(r), "range failed", true));
    save_range(r);
}

void Service::invalidate_block(Range& r, size_t i, const std::string& old_job, const std::string& new_job) {
    std::vector<std::string> drop;
    if (!old_job.empty() && old_job != new_job) drop.push_back(old_job);
    for (auto it = r.batches.begin(); it != r.batches.end();) {
        if (it->lo <= i && i <= it->hi) {
            // The other blocks of a dropped batch prove again.
            for (size_t k = it->lo; k <= it->hi; ++k) {
                const auto j = jobs_.find(r.blocks[k].job);
                if (k != i && j != jobs_.end() && j->second.state == "merged") requeue_locked(j->second, std::nullopt);
            }
            drop.push_back(it->job);
            it = r.batches.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = r.fold_jobs.begin(); it != r.fold_jobs.end();) {
        if (it->first.first <= i && i <= it->first.second) {
            if (!it->second.empty()) drop.push_back(it->second);
            it = r.fold_jobs.erase(it);
        } else {
            ++it;
        }
    }
    if (!r.wrap.empty()) {
        drop.push_back(r.wrap);
        r.wrap.clear();
    }
    cancel_jobs(r, drop, "superseded: block " + std::to_string(r.first + i) + " changed hash");
    for (const auto& id : drop) {
        if (auto it = job_ranges_.find(id); it != job_ranges_.end()) {
            it->second.erase(r.id);
            if (it->second.empty()) job_ranges_.erase(it);
        }
    }
    r.state = "open";
    r.error.clear();
    r.result_ms = 0;
    r.ended_ms = 0;
}

void Service::reopen_locked(Range& r) {
    for (const auto& j : range_jobs(r)) {
        if (auto v = cpu_verify_.find(j); v != cpu_verify_.end() && v->second.state == "failed") cpu_verify_.erase(v);
        if (auto jt = jobs_.find(j); jt != jobs_.end() && jt->second.state == "failed") requeue_locked(jt->second, std::nullopt);
    }
    r.state = "open";
    r.error.clear();
    r.ended_ms = 0;
}

int Service::cpu_verified(Range& r, const std::string& job, const std::string& what) {
    const auto it = cpu_verify_.find(job);
    if (it == cpu_verify_.end()) {
        cpu_verify_[job] = {"pending", "", 0};
        verify_q_.push_back(job);
        verify_cv_.notify_one();
        return 0;
    }
    if (it->second.state == "ok") return 1;
    if (it->second.state == "failed") {
        fail_range(r, "verify of " + what + " failed: " + it->second.error);
        return -1;
    }
    return 0;
}

void Service::advance_ranges_of(const std::string& job) {
    const auto it = job_ranges_.find(job);
    if (it == job_ranges_.end()) return;
    const std::set<std::string> ids = it->second;
    for (const auto& id : ids)
        if (auto r = ranges_.find(id); r != ranges_.end()) advance_range(r->second);
}

// Reused done jobs settle in one call.
void Service::advance_range(Range& r) {
    for (size_t pass = 0; pass < 2 * r.size + 4; ++pass)
        if (!advance_range_once(r)) break;
}

bool Service::advance_range_once(Range& r) {
    if (r.state == "failed" || r.state == "dropped") return false;
    const std::string before = range_meta(r).dump(-1, ' ', false, json::error_handler_t::replace);
    // 1 done, 0 not yet, -1 the range failed
    auto check = [&](const std::string& id, const std::string& what) {
        const auto it = jobs_.find(id);
        if (it == jobs_.end()) {
            fail_range(r, what + ": job " + id + " is gone");
            return -1;
        }
        Job& j = it->second;
        if (j.state == "failed") {
            if (j.error == "server restarted" || j.error == "server stopped") {
                requeue_locked(j, std::nullopt);
                return 0;
            }
            fail_range(r, what + " failed: " + j.error);
            return -1;
        }
        return j.state == "done" ? 1 : 0;
    };
    auto index = [&](const std::string& id) { job_ranges_[id].insert(r.id); };
    bool all_ok = true;
    const std::vector<Seg> segs = segments(r);
    for (const Seg& sg : segs) {
        const std::string& job = seg_job(r, sg);
        const uint64_t n_lo = r.first + sg.lo, n_hi = r.first + sg.hi;
        const std::string what = sg.lo == sg.hi ? "block " + std::to_string(n_lo) : "blocks " + std::to_string(n_lo) + ".." + std::to_string(n_hi);
        if (job.empty()) {
            all_ok = false;
            continue;
        }
        const int st = check(job, what);
        if (st < 0) return false;
        if (st == 0) {
            all_ok = false;
            continue;
        }
        std::string& publics = seg_publics(r, sg);
        if (publics.empty()) {
            const Job& j = jobs_.at(job);
            const ProofStore store(dir(j.id) / "out", j.chain_id);
            auto text = read_file(store.manifest_path(j.prover == "zisk" ? kBackend : j.prover, Stage::block, j.from, j.to));
            auto m = text ? json::parse(*text, nullptr, false) : json();
            auto pub = m.is_object() && m.contains("publics") && m["publics"].is_string() ? from_hex(m["publics"].get<std::string>())
                                                                                         : std::nullopt;
            auto dec = pub ? decode(*pub, r.chain_id) : std::unexpected(DecodeError::length);
            if (!dec || dec->terminal.number != n_hi || dec->anchor.number + 1 != n_lo) {
                fail_range(r, what + ": the block proof's publics do not describe " + (sg.lo == sg.hi ? what : "blocks " + std::to_string(n_lo) + ".." + std::to_string(n_hi)));
                return false;
            }
            if (to_hex(dec->terminal.hash) != r.blocks[sg.hi].hash) {
                fail_range(r, what + ": the block proof is of hash " + to_hex(dec->terminal.hash) + ", X-Block-Hash was " + r.blocks[sg.hi].hash);
                return false;
            }
            publics = m["publics"].get<std::string>();
        }
        const int v = cpu_verified(r, job, what);
        if (v < 0) return false;
        all_ok = all_ok && v == 1;
    }
    const RangePlan plan = stable_plan(r, segs);
    auto node_job = [&](size_t node) { return node < plan.size ? seg_job(r, segs[node]) : fold_job(r, plan.nodes[node]); };
    for (size_t k = plan.size; k < plan.nodes.size(); ++k) {
        const RangePlanNode& n = plan.nodes[k];
        const std::string what = "fold " + std::to_string(r.first + n.lo) + ".." + std::to_string(r.first + n.hi);
        std::string& f = r.fold_jobs[{n.lo, n.hi}];
        if (f.empty()) {
            all_ok = false;
            const std::string a = node_job(n.left);
            const std::string b = node_job(n.right);
            const auto ja = a.empty() ? jobs_.end() : jobs_.find(a);
            const auto jb = b.empty() ? jobs_.end() : jobs_.find(b);
            if (ja == jobs_.end() || jb == jobs_.end() || ja->second.state != "done" || jb->second.state != "done") continue;
            const json params = {{"a", a}, {"b", b}, {"prover", r.prover}};
            f = job_id("fold", params, a + b);
            create_locked(f, "fold", r.chain_id, ja->second.from, jb->second.to, {a, b}, r.prover, std::nullopt, 0, r.id);
            index(f);
            continue;
        }
        const int st = check(f, what);
        if (st < 0) return false;
        if (st == 0) {
            all_ok = false;
            continue;
        }
        const int v = cpu_verified(r, f, what);
        if (v < 0) return false;
        all_ok = all_ok && v == 1;
    }
    for (auto it = r.fold_jobs.begin(); it != r.fold_jobs.end();)
        it = it->second.empty() ? r.fold_jobs.erase(it) : std::next(it);
    const bool complete = plan.size > 0 && plan.root != RangePlanNode::kNone;
    if (!complete) all_ok = false;
    const std::string root = complete ? node_job(plan.root) : std::string();
    if (r.wrap.empty()) {
        const auto jr = root.empty() ? jobs_.end() : jobs_.find(root);
        if (jr != jobs_.end() && jr->second.state == "done") {
            const json params = {{"job", root}, {"prover", r.prover}};
            r.wrap = job_id("wrap", params, root);
            create_locked(r.wrap, "wrap", r.chain_id, jr->second.from, jr->second.to, {root}, r.prover, std::nullopt, 0, r.id);
            index(r.wrap);
            r.state = "wrapping";
        }
    } else {
        const int st = check(r.wrap, "wrap");
        if (st < 0) return false;
        if (st == 1 && all_ok && r.state != "done") {
            r.state = "done";
            r.result_ms = r.ended_ms = now_ms();
        } else if (st == 0 || !all_ok) {
            r.state = "wrapping";
        }
    }
    const bool changed = range_meta(r).dump(-1, ' ', false, json::error_handler_t::replace) != before;
    if (changed) save_range(r);
    return changed;
}

void Service::verify_loop() {
    for (;;) {
        Job job;
        {
            std::unique_lock lock(mu_);
            for (;;) {
                if (stopping()) return;
                if (!verify_q_.empty()) break;
                verify_cv_.wait_for(lock, std::chrono::milliseconds(500));
            }
            const std::string id = verify_q_.front();
            verify_q_.pop_front();
            const auto it = jobs_.find(id);
            if (it == jobs_.end() || it->second.state != "done") {
                cpu_verify_.erase(id);
                continue;
            }
            job = it->second;
        }
        const auto t0 = std::chrono::steady_clock::now();
        Result<void> v = fail("unset");
        try {
            auto art = load_artifact(job);
            if (!art) {
                v = std::unexpected(art.error());
            } else {
                // CPU check: no card is leased, so none is visible.
                BackendConfig c = backend_config(job, std::nullopt, nullptr);
                if (!provers_.at(job.prover).spec.gpus.empty()) c.env = {"CUDA_VISIBLE_DEVICES="};
                c.on_command = nullptr;
                c.zisk_resident.clear();
                c.work_dir = dir(job.id) / "cpu-verify";
                auto be = make_backend(job.prover, c);
                v = be ? (*be)->verify(*art) : Result<void>(std::unexpected(be.error()));
            }
        } catch (const std::exception& e) {
            v = fail(std::string("exception: ") + e.what());
        }
        const auto ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        FlushOnExit f{this};
        std::lock_guard lock(mu_);
        if (!v && stopping()) {
            cpu_verify_.erase(job.id);
            return;
        }
        cpu_verify_[job.id] = {v ? "ok" : "failed", v ? "" : v.error().message, ms};
        advance_ranges_of(job.id);
    }
}

json Service::job_brief(const Job& j) const {
    json b = {{"jobId", j.id},           {"state", j.state},        {"stage", opt_str(j.stage)},
              {"gpu", opt(j.gpu)},       {"tool", opt_str(j.tool)}, {"real", is_real_tool(j.tool)},
              {"prover", j.prover},      {"resident", opt(j.resident)}, {"proveMs", opt(j.prove_ms)},
              {"proofBytes", opt(j.proof_bytes)}, {"proofSha256", opt_str(j.proof_sha256)}, {"steps", opt(j.steps)},
              {"stageMs", j.stage_ms},   {"error", opt_str(j.error)}, {"from", j.from},
              {"to", j.to},              {"endedAtMs", j.ended_ms == 0 ? json(nullptr) : json(j.ended_ms)},
              {"startedAt", opt_str(j.started_at)}, {"endedAt", opt_str(j.ended_at)}};
    if (j.kind == "block") {
        b["serverUploadMs"] = opt(j.upload_ms);
        b["uploadBytes"] = opt(j.upload_bytes);
        b["bodyBytes"] = opt(j.body_bytes);
    }
    if (const auto v = cpu_verify_.find(j.id); v != cpu_verify_.end()) {
        b["verify"] = v->second.state;
        if (v->second.state != "pending") b["verifyMs"] = v->second.ms;
        if (!v->second.error.empty()) b["verifyError"] = v->second.error;
    } else {
        b["verify"] = nullptr;
    }
    return b;
}

json Service::range_status(const Range& r, bool live) const {
    json blocks = json::array(), folds = json::array(), proofs = json::array();
    size_t put = 0, proven = 0, folded = 0, verified = 0, pending = 0, proofs_done = 0;
    auto count_verify = [&](const std::string& id) {
        const auto v = cpu_verify_.find(id);
        if (v == cpu_verify_.end()) return;
        verified += v->second.state == "ok";
        pending += v->second.state == "pending";
    };
    const std::vector<Seg> segs = segments(r);
    for (const Seg& sg : segs) {
        const std::string& job = seg_job(r, sg);
        json span = {{"proofFirst", r.first + sg.lo}, {"proofLast", r.first + sg.hi}, {"proofBlocks", sg.hi - sg.lo + 1}};
        for (size_t i = sg.lo; i <= sg.hi; ++i) {
            const RangeBlock& b = r.blocks[i];
            json e = {{"block", r.first + i}, {"hash", opt_str(b.hash)}, {"state", "missing"}};
            if (!job.empty()) {
                ++put;
                if (const auto it = jobs_.find(job); it != jobs_.end()) {
                    e.merge_patch(job_brief(it->second));
                    proven += it->second.state == "done";
                }
                e["publics"] = opt_str(seg_publics(r, sg));
                e["putAtMs"] = b.put_ms;
            }
            e.update(span);
            blocks.push_back(std::move(e));
        }
        if (job.empty()) continue;
        json p = span;
        p["first"] = r.first + sg.lo;
        p["last"] = r.first + sg.hi;
        p["blocks"] = sg.hi - sg.lo + 1;
        p["state"] = "missing";
        if (const auto it = jobs_.find(job); it != jobs_.end()) {
            p.merge_patch(job_brief(it->second));
            proofs_done += it->second.state == "done";
            count_verify(job);
        }
        p["publics"] = opt_str(seg_publics(r, sg));
        proofs.push_back(std::move(p));
    }
    const RangePlan plan = projected_plan(segs);
    auto name = [&](size_t node) {
        const auto& n = plan.nodes[node];
        return std::to_string(r.first + n.lo - 1) + "-" + std::to_string(r.first + n.hi);
    };
    for (size_t k = plan.size; k < plan.nodes.size(); ++k) {
        const auto& n = plan.nodes[k];
        json e = {{"index", k - plan.size}, {"anchor", r.first + n.lo - 1}, {"terminal", r.first + n.hi}, {"left", name(n.left)},
                  {"right", name(n.right)}, {"level", n.level}, {"state", "waiting"}};
        const std::string f = fold_job(r, n);
        if (!f.empty())
            if (const auto it = jobs_.find(f); it != jobs_.end()) {
                e.merge_patch(job_brief(it->second));
                folded += it->second.state == "done";
                count_verify(f);
            }
        folds.push_back(std::move(e));
    }
    json wrap = {{"state", "waiting"}};
    if (!r.wrap.empty())
        if (const auto it = jobs_.find(r.wrap); it != jobs_.end()) wrap = job_brief(it->second);
    json s = {{"rangeId", r.id},
              {"state", r.state},
              {"error", opt_str(r.error)},
              {"chainId", r.chain_id},
              {"first", r.first},
              {"size", r.size},
              {"last", r.first + r.size - 1},
              {"prover", r.prover},
              {"keysFingerprint", r.keys},
              {"createdAt", r.created_at},
              {"firstPutAtMs", r.first_put_ms == 0 ? json(nullptr) : json(r.first_put_ms)},
              {"resultAtMs", r.result_ms == 0 ? json(nullptr) : json(r.result_ms)},
              {"wallMs", r.result_ms > r.first_put_ms && r.first_put_ms > 0 ? json(r.result_ms - r.first_put_ms) : json(nullptr)},
              {"blocks", blocks},
              {"proofs", proofs},
              {"folds", folds},
              {"wrap", wrap},
              {"batching",
               {{"mode", o_.batch_adaptive ? "adaptive" : "fixed"}, {"maxBlocksPerProof", o_.max_blocks}, {"stepBudget", o_.batch_steps}, {"minBlocks", o_.batch_min}}},
              {"progress",
               {{"blocksPut", put}, {"blocksDone", proven}, {"proofsDone", proofs_done}, {"foldsDone", folded},
                {"foldsTotal", plan.nodes.size() - plan.size}, {"verified", verified}, {"verifyPending", pending},
                {"verifyTotal", plan.nodes.size()}}}};
    if (live) {
        s["version"] = sha256_hex(s.dump()).substr(2, 16);
        const uint64_t now = now_ms();
        s["serverNowMs"] = now;
        s["lastClientAgoMs"] = now > r.client_ms ? now - r.client_ms : 0;
        s["clientTtlS"] = o_.range_client_ttl_s;
        s["hardwareId"] = hardware_id_;
    }
    return s;
}

HttpResponse Service::post_range(const HttpRequest& r) {
    auto b = body_json(r);
    if (!b) return error(400, b.error().message);
    auto u = [&](const char* k) -> std::optional<uint64_t> {
        return b->contains(k) && (*b)[k].is_number_unsigned() ? std::optional<uint64_t>((*b)[k].get<uint64_t>()) : std::nullopt;
    };
    auto str = [&](const char* k) { return b->contains(k) && (*b)[k].is_string() ? (*b)[k].get<std::string>() : std::string(); };
    const auto chain = u("chainId"), first = u("first"), size = u("size");
    if (!chain || (*chain != kChiadoChainId && *chain != kGnosisChainId)) return error(400, "chainId must be 100 or 10200");
    if (!first || *first == 0) return error(400, "first must be a positive block number");
    if (!size || *size == 0 || *size > kMaxRangeSize) return error(400, "size must be 1.." + std::to_string(kMaxRangeSize));
    const std::string prover = str("prover").empty() ? "zisk" : str("prover");
    if (prover == "airbender") return error(400, "airbender produces block proofs only: no range jobs");
    std::string sha = lower(str("elfSha256"));
    if (!sha.starts_with("0x")) sha = "0x" + sha;
    if (sha != elf_sha_) return error(400, "elfSha256 " + sha + " differs from the server's guest ELF " + elf_sha_);
    const auto p = provers_.find(prover);
    if (p == provers_.end()) return error(400, "prover '" + prover + "' is not served here (see /v1/health provers)");
    const std::string keys = str("keysFingerprint");
    if (keys != p->second.fingerprint)
        return error(409, "keysFingerprint " + keys + " differs from the server's " + p->second.fingerprint + " (prover " + prover + ")");
    const json params = {{"chainId", *chain}, {"elfSha256", sha}, {"first", *first}, {"keysFingerprint", keys}, {"prover", prover},
                         {"size", *size}};
    std::string pre = "range";
    pre.push_back('\0');
    const std::string id = sha256_hex(pre + params.dump()).substr(2);
    FlushOnExit f{this};
    std::lock_guard lock(mu_);
    auto it = ranges_.find(id);
    if (it == ranges_.end()) {
        Range nr;
        nr.id = id;
        nr.chain_id = *chain;
        nr.first = *first;
        nr.size = *size;
        nr.prover = prover;
        nr.elf_sha = sha;
        nr.keys = keys;
        nr.created_at = iso_now();
        nr.created_ms = nr.client_ms = now_ms();
        nr.blocks.resize(*size);
        it = ranges_.emplace(id, std::move(nr)).first;
        save_range(it->second);
        return reply(202, {{"rangeId", id}, {"state", it->second.state}});
    }
    Range& rg = it->second;
    rg.client_ms = now_ms();
    if (rg.state == "failed" || rg.state == "dropped") {
        reopen_locked(rg);
        advance_range(rg);
        save_range(rg);
    }
    return reply(rg.state == "done" ? 200 : 202, {{"rangeId", id}, {"state", rg.state}});
}

HttpResponse Service::put_range_block(const HttpRequest& r, const std::string& id, uint64_t n) {
    if (!media_type_is(r, "application/octet-stream")) return error(415, "PUT block needs Content-Type: application/octet-stream");
    std::string hash = r.headers.contains("x-block-hash") ? lower(r.headers.at("x-block-hash")) : "";
    if (!hash.starts_with("0x")) hash = "0x" + hash;
    if (hash.size() != 66 || !is_job_id(hash.substr(2))) return error(400, "X-Block-Hash must be a 32-byte hex block hash");
    Range snap;
    {
        std::lock_guard lock(mu_);
        const auto it = ranges_.find(id);
        if (it == ranges_.end()) return error(404, "no such range");
        Range& rg = it->second;
        rg.client_ms = now_ms();
        if (rg.state == "dropped") return error(409, "range dropped: " + rg.error + " (POST /v1/range again to reopen)");
        if (n < rg.first || n >= rg.first + rg.size)
            return error(400, "block " + std::to_string(n) + " is outside the range " + std::to_string(rg.first) + ".." +
                                  std::to_string(rg.first + rg.size - 1));
        const RangeBlock& b = rg.blocks[n - rg.first];
        // A new hash (reorg) may revive a failed range.
        if (rg.state == "failed" && b.hash == hash) return error(409, "range failed: " + rg.error + " (POST /v1/range again to retry)");
        if (b.hash == hash && !b.job.empty()) {
            const std::string& eff = effective_job(rg, n - rg.first);
            const auto j = jobs_.find(eff);
            const std::string st = j == jobs_.end() ? "missing" : j->second.state;
            return reply(st == "done" ? 200 : 202, {{"rangeId", id}, {"block", n}, {"jobId", eff}, {"state", st}, {"replaced", false}});
        }
        snap = rg;
    }
    std::string enc = r.headers.contains("content-encoding") ? lower(r.headers.at("content-encoding")) : "";
    if (enc == "identity") enc.clear();
    std::string decoded;
    // Same caps and decode budget as /v1/block.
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
    const json params = {{"block", n}, {"chainId", snap.chain_id}, {"elfSha256", snap.elf_sha}, {"prover", snap.prover}};
    const Submitted sub = submit_job("block", params, body, snap.chain_id, n - 1, n, {}, snap.prover, Upload{r.body_ms, r.body.size()}, id);
    if (!sub.error.empty()) return error(500, sub.error);
    FlushOnExit f{this};
    std::lock_guard lock(mu_);
    const auto it = ranges_.find(id);
    if (it == ranges_.end()) return error(404, "no such range");
    Range& rg = it->second;
    if (rg.state == "dropped") return error(409, "range dropped: " + rg.error);
    RangeBlock& b = rg.blocks[n - rg.first];
    if (rg.state == "failed") {
        if (b.hash == hash) return error(409, "range failed: " + rg.error);
        reopen_locked(rg);
    }
    const bool replaced = !b.job.empty() && (b.hash != hash || b.job != sub.id);
    const std::string old = b.job;
    if (replaced) invalidate_block(rg, n - rg.first, old, sub.id);
    b.hash = hash;
    b.job = sub.id;
    b.publics.clear();
    if (const auto jt = jobs_.find(sub.id); jt != jobs_.end() && jt->second.state == "merged" && effective_job(rg, n - rg.first) == sub.id)
        requeue_locked(jt->second, std::nullopt);
    b.put_ms = now_ms();
    if (rg.first_put_ms == 0) rg.first_put_ms = b.put_ms;
    job_ranges_[sub.id].insert(id);
    advance_range(rg);
    save_range(rg);
    const std::string& eff = effective_job(rg, n - rg.first);
    const std::string st = jobs_.at(eff).state;
    return reply(st == "done" ? 200 : 202, {{"rangeId", id}, {"block", n}, {"jobId", eff}, {"state", st}, {"replaced", replaced}});
}

HttpResponse Service::get_range(const std::string& id, uint64_t wait_s, const std::string& version) {
    if (wait_s > 0 && !version.empty()) {
        if (long_polls_.fetch_add(1) >= kMaxLongPolls) {
            long_polls_.fetch_sub(1);
            return error(503, "too many long polls; retry");
        }
        struct Release {
            std::atomic<size_t>& n;
            ~Release() { n.fetch_sub(1); }
        } release{long_polls_};
        std::unique_lock lock(mu_);
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(std::min(wait_s, kMaxWaitS));
        while (!stopping() && std::chrono::steady_clock::now() < until) {
            const auto it = ranges_.find(id);
            if (it == ranges_.end() || sha256_hex(range_status(it->second, false).dump(-1, ' ', false, json::error_handler_t::replace)).substr(2, 16) != version) break;
            changed_.wait_for(lock, std::chrono::milliseconds(200));
        }
    }
    std::lock_guard lock(mu_);
    const auto it = ranges_.find(id);
    if (it == ranges_.end()) return error(404, "no such range");
    it->second.client_ms = now_ms();
    return reply(200, range_status(it->second, true));
}

HttpResponse Service::get_range_result(const std::string& id) {
    std::string wrap;
    {
        std::lock_guard lock(mu_);
        const auto it = ranges_.find(id);
        if (it == ranges_.end()) return error(404, "no such range");
        it->second.client_ms = now_ms();
        if (it->second.state != "done")
            return error(409, "range is " + it->second.state + (it->second.error.empty() ? "" : ": " + it->second.error));
        wrap = it->second.wrap;
    }
    HttpResponse res = get_result(wrap);
    if (res.status != 200) return res;
    auto m = json::parse(res.body, nullptr, false);
    if (!m.is_object()) return error(500, "wrap result is not JSON");
    m["rangeId"] = id;
    return reply(200, m);
}

HttpResponse Service::get_range_proof(const std::string& id, uint64_t n) {
    std::string job;
    {
        std::lock_guard lock(mu_);
        const auto it = ranges_.find(id);
        if (it == ranges_.end()) return error(404, "no such range");
        Range& rg = it->second;
        rg.client_ms = now_ms();
        if (n < rg.first || n >= rg.first + rg.size) return error(404, "block " + std::to_string(n) + " is not in the range");
        job = effective_job(rg, n - rg.first);
    }
    if (job.empty()) return error(409, "block " + std::to_string(n) + " has no witness yet");
    return get_proof(job);
}

HttpResponse Service::handle_range(const HttpRequest& r) {
    const std::string& p = r.path;
    if (p == "/v1/range") {
        if (r.method != "POST") return error(405, "use POST");
        if (stopping()) return error(503, "server is stopping");
        return post_range(r);
    }
    std::vector<std::string> parts;
    for (size_t at = 10; at <= p.size();) {
        const size_t slash = std::min(p.find('/', at), p.size());
        parts.push_back(p.substr(at, slash - at));
        at = slash + 1;
    }
    if (parts.empty() || !is_job_id(parts[0])) return error(404, "no such range");
    const std::string& id = parts[0];
    uint64_t n = 0;
    const bool block = parts.size() >= 3 && parts[1] == "block" && parse_u64(parts[2], n);
    if (parts.size() == 1) {
        if (r.method != "GET") return error(405, "use GET");
        uint64_t wait = 0;
        if (r.query.contains("wait") && !parse_u64(r.query.at("wait"), wait)) return error(400, "wait must be seconds");
        return get_range(id, wait, r.query.contains("version") ? r.query.at("version") : "");
    }
    if (parts.size() == 2 && parts[1] == "result") return r.method == "GET" ? get_range_result(id) : error(405, "use GET");
    if (parts.size() == 3 && block) {
        if (r.method != "PUT") return error(405, "use PUT");
        if (stopping()) return error(503, "server is stopping");
        return put_range_block(r, id, n);
    }
    if (parts.size() == 4 && block && parts[3] == "proof") return r.method == "GET" ? get_range_proof(id, n) : error(405, "use GET");
    return error(404, "no route " + r.method + " " + p);
}

void Service::housekeeping() {
    const uint64_t now = now_ms();
    struct Sizing {
        std::string id;
        bool range;
        std::vector<fs::path> dirs;
    };
    std::vector<Sizing> sizing;
    {
        FlushOnExit f{this};
        std::lock_guard lock(mu_);
        for (auto& [id, r] : ranges_) {
            if (!finished(r) && now > r.client_ms + o_.range_client_ttl_s * 1000) {
                r.state = "dropped";
                r.error = "client silent for more than " + std::to_string(o_.range_client_ttl_s) + " s";
                r.ended_ms = now;
                log_range_end(r, cancel_jobs(r, range_jobs(r), "range dropped", true));
                save_range(r);
            }
            if (finished(r) && r.disk_bytes == 0) {
                std::vector<fs::path> dirs = {o_.jobs_dir / "ranges" / id};
                for (const auto& j : range_jobs(r))
                    if (const auto jt = jobs_.find(j); jt != jobs_.end() && jt->second.range == id) dirs.push_back(dir(j));
                sizing.push_back({id, true, std::move(dirs)});
            }
        }
        for (const auto& [id, j] : jobs_)
            if ((j.state == "done" || j.state == "failed") && j.disk_bytes == 0 && standalone(id, j)) sizing.push_back({id, false, {dir(id)}});
    }
    for (auto& s : sizing) {
        uint64_t bytes = 0;
        for (const auto& d : s.dirs) bytes += tree_bytes(d);
        std::lock_guard lock(mu_);
        if (s.range) {
            if (auto it = ranges_.find(s.id); it != ranges_.end()) it->second.disk_bytes = std::max<uint64_t>(bytes, 1);
        } else if (auto it = jobs_.find(s.id); it != jobs_.end()) {
            it->second.disk_bytes = std::max<uint64_t>(bytes, 1);
        }
    }
    std::vector<fs::path> doomed;
    {
        FlushOnExit f{this};
        std::lock_guard lock(mu_);
        auto ended_of = [&](const Job& j) {
            if (j.ended_ms != 0) return j.ended_ms;
            std::error_code ec;
            const auto t = fs::last_write_time(dir(j.id), ec);
            if (ec) return now;
            const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(fs::file_time_type::clock::now() - t).count();
            return age <= 0 ? now : now - std::min<uint64_t>(now, static_cast<uint64_t>(age));
        };
        auto drop_job = [&](const std::string& id) {
            jobs_.erase(id);
            pending_.erase(id);
            written_.erase(id);
            cpu_verify_.erase(id);
            doomed.push_back(dir(id));
        };
        std::vector<std::string> gone;
        std::vector<std::pair<uint64_t, std::string>> programs, blocks;
        for (const auto& [id, j] : jobs_) {
            if ((j.state != "done" && j.state != "failed") || !standalone(id, j)) continue;
            const uint64_t ended = ended_of(j);
            if (j.state == "failed" && o_.orphan_age_s > 0 && now > ended + o_.orphan_age_s * 1000) gone.push_back(id);
            else if (j.kind == "program") programs.emplace_back(ended, id);
            else if (o_.ab_block_retain > 0 && j.prover == "airbender" && j.kind == "block" && j.range.empty()) blocks.emplace_back(ended, id);
        }
        for (auto* v : {&programs, &blocks}) {
            std::sort(v->begin(), v->end(), std::greater<>());
            const size_t keep = v == &programs ? o_.program_retain : o_.ab_block_retain;
            for (size_t i = keep; i < v->size(); ++i) gone.push_back((*v)[i].second);
        }
        for (const auto& id : gone) drop_job(id);

        struct Entry {
            uint64_t ended, bytes;
            bool range;
            std::string id;
        };
        std::vector<Entry> all;
        for (const auto& [id, r] : ranges_)
            if (finished(r)) all.push_back({r.ended_ms, r.disk_bytes, true, id});
        for (const auto& [id, j] : jobs_)
            if ((j.state == "done" || j.state == "failed") && standalone(id, j)) all.push_back({ended_of(j), j.disk_bytes, false, id});
        std::sort(all.begin(), all.end(), [](const Entry& a, const Entry& b) { return a.ended > b.ended; });
        size_t kept = 0, kept_ranges = 0;
        uint64_t bytes = 0;
        std::vector<std::string> drop;
        for (const Entry& e : all) {
            if ((!e.range || kept_ranges < o_.range_retain) && (kept == 0 || bytes + e.bytes <= o_.range_retain_bytes)) {
                ++kept;
                kept_ranges += e.range;
                bytes += e.bytes;
            } else if (e.range) {
                drop.push_back(e.id);
            } else {
                drop_job(e.id);
            }
        }
        for (const auto& rid : drop) {
            const Range r = ranges_.at(rid);
            ranges_.erase(rid);
            doomed.push_back(o_.jobs_dir / "ranges" / rid);
            written_.erase("range:" + rid);
            range_pending_.erase(rid);
            for (const auto& j : range_jobs(r)) {
                auto users = job_ranges_.find(j);
                if (users != job_ranges_.end()) {
                    users->second.erase(rid);
                    if (!users->second.empty()) continue;
                    job_ranges_.erase(users);
                }
                const auto jt = jobs_.find(j);
                if (jt == jobs_.end() || jt->second.range != rid || jt->second.state == "queued" || jt->second.state == "running") continue;
                drop_job(j);
            }
        }
    }
    for (const auto& d : doomed) {
        std::error_code ec;
        fs::remove_all(d, ec);
    }
    if (now >= store_scan_ms_.load() + 60000) {
        store_bytes_ = tree_bytes(o_.jobs_dir);
        store_scan_ms_ = now;
    }
}

HttpResponse Service::handle(const HttpRequest& r) {
    const std::string& p = r.path;
    if (p == "/v1/health") return r.method == "GET" ? health() : error(405, "use GET");
    if (p == "/v1/block" || p == "/v1/fold" || p == "/v1/wrap" || p == "/v1/verify") {
        if (r.method != "POST") return error(405, "use POST");
        if (stopping()) return error(503, "server is stopping");
        if (p == "/v1/block") return post_block(r);
        if (!media_type_is(r, "application/json")) return error(415, p + " needs Content-Type: application/json");
        if (p == "/v1/fold") return post_fold(r);
        if (p == "/v1/wrap") return post_wrap(r);
        return post_verify(r);
    }
    if (p == "/v1/program") {
        if (r.method != "POST") return error(405, "use POST");
        if (stopping()) return error(503, "server is stopping");
        return post_program(r);
    }
    if (p == "/v1/range" || p.starts_with("/v1/range/")) return handle_range(r);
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
    "usage: z6m_prove_server --jobs-dir DIR [--listen 127.0.0.1:8080] [--prover NAME]... [--max-body-mib 512]\n"
    "                        [--gpu-pool LOCK_DIR [--gpus 0,1 (else env GPU_ORDER, else 0,1)] [--gpu-free-mib 2000]\n"
    "                         [--gpu-mem-cmd 'CMD ARG {gpu}'] [--gpu-pool-poll-ms 3000]]: one worker per card; a worker\n"
    "                         takes a free card per job through LOCK_DIR/gpu<N>.lock, as gpu_run.sh\n"
    "                        without --gpu-pool: one worker per --gpus entry (needs --gpu; --gpu alone: GPU 0), else one CPU worker;\n"
    "                        --prover NAME:GPUS: with --gpu-pool the pool cards that prover may lease; without it its own cards\n"
    "                        [--zisk-version V (else keys.json zisk, else env ZISK_VERSION, else the build default)]\n"
    "                        [--zisk-resident Z6M_PROVER_ZISK [--zisk-resident-idle-s N (30)]]\n"
    "                        --prover airbender: --airbender-bin PATH --airbender-guest PREFIX --airbender-vk FILE\n"
    "                         [--airbender-env NAME=VALUE]... [--airbender-idle-s N (60)] [--airbender-timeout-s N (900)]:\n"
    "                         block proofs only; a resident prove-dir per card; zisk flags below then apply to --prover zisk only\n"
    "                         [--airbender-range-guest PREFIX [--airbender-calldata PATH] [--airbender-range-max-blocks N (20)]]:\n"
    "                         range proofs as /v1/program jobs; [--airbender-shared]: with both guests, one prove-shared-dir per\n"
    "                         card serves both kinds, range jobs first; per-block jobs: [--airbender-block-newest-first]\n"
    "                         [--airbender-block-max-lag N (0: off)] [--airbender-block-max-age-s N (0: off)] drop stale ones\n"
    "                         as failed 'skipped: ...'; [--airbender-block-retain N (200; 0: keep all)] finished per-block jobs\n"
    "                        [--program-retain N (32)] finished program (range proof) jobs; [--orphan-age-s N (3600; 0: keep)]\n"
    "                         failed jobs outside any range; [--disk-path DIR (the jobs dir's parent)] usage shown in /v1/health\n"
    "                        [--gpu-stats-cmd 'CMD ARG' (nvidia-smi --query-gpu=index,utilization.gpu,...)]: live GPU fields\n"
    "                         in /v1/health gpus[], sampled every 10 s; null when it fails\n"
    "                        --guest-cmd PATH [--guest-arg ARG]... [--allow-fake-guest] [--guest-timeout SECONDS]\n"
    "                        --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --guest-elf PATH [--aggregation-toml PATH]\n"
    "                        (--keys-json FILE | --program-vk HEX --root-c HEX --recurser-vk HEX)\n"
    "                        [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N (3600)]\n"
    "                        [--range-retain N (64)] [--range-retain-gb N (50: whole job store)] [--range-client-ttl-s N (1800)]\n"
    "                        [--range-verify-threads N (2)]\n"
    "                        [--max-blocks-per-proof N (10, at most 64)] [--range-batching adaptive|fixed (adaptive)]\n"
    "                        [--range-batch-min N (1)]: adaptive waits for N consecutive queued blocks, or the range's tail\n"
    "                        [--range-batch-steps N (0: no budget)]: range jobs prove the pending blocks of a range together\n"
    "                        [--stage-guest-elf auto|on|off (auto: on with a real ZisK)]: put --guest-elf where cargo-zisk\n"
    "                         aggregate looks up the TOML's allow-listed program; refuse a different file there\n"
    "exit codes: 128 + signal when stopped by one, 1 runtime error, 2 usage or configuration\n";

}  // namespace

int run_prove_server(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    static const std::set<std::string> kValueFlags = [] {
        std::set<std::string> f = {"--listen", "--jobs-dir", "--gpus", "--max-body-mib", "--zisk-version",
                                   "--guest-cmd", "--guest-arg", "--guest-timeout", "--range-retain", "--range-retain-gb",
                                   "--range-client-ttl-s", "--range-verify-threads", "--gpu-pool", "--gpu-free-mib",
                                   "--gpu-mem-cmd", "--gpu-pool-poll-ms", "--stage-guest-elf", "--airbender-bin",
                                   "--airbender-guest", "--airbender-vk", "--airbender-idle-s", "--airbender-timeout-s",
                                   "--airbender-range-guest", "--airbender-calldata", "--airbender-range-max-blocks",
                                   "--airbender-block-max-lag", "--airbender-block-max-age-s", "--airbender-block-retain",
                                   "--program-retain", "--orphan-age-s", "--disk-path", "--gpu-stats-cmd", "--max-blocks-per-proof", "--range-batching", "--range-batch-steps", "--range-batch-min"};
        f.insert(std::begin(kBackendValueFlags), std::end(kBackendValueFlags));
        // Remote-client flags would make the server forward to another server.
        for (const char* c : {"--prover-url", "--prover-poll-ms", "--prover-max-proof-mib"}) f.erase(c);
        return f;
    }();
    std::map<std::string, std::string> opt;
    std::vector<std::string> guest_args, prover_args, airbender_env;
    bool fake = false;
    auto usage = [&](const std::string& m) {
        err << "error: " << m << "\n" << kUsage;
        return 2;
    };
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& k = args[i];
        if (k == "--allow-fake-guest") fake = true;
        else if (k == "--prover" && i + 1 < args.size()) prover_args.push_back(args[++i]);
        else if (k == "--airbender-env" && i + 1 < args.size()) airbender_env.push_back(args[++i]);
        else if (k == "--gpu" || k == "--airbender-shared" || k == "--airbender-block-newest-first") opt[k] = "1";
        else if (kValueFlags.contains(k) && i + 1 < args.size()) {
            if (k == "--guest-arg") guest_args.push_back(args[++i]);
            else if (opt.contains(k)) return usage(k + " given twice");
            else opt[k] = args[++i];
        } else {
            return usage("unknown or incomplete argument '" + k + "'");
        }
    }
    for (const char* req : {"--jobs-dir", "--guest-cmd"})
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
    const bool pooled = opt.contains("--gpu-pool");
    if (pooled) {
        o.pool.lock_dir = opt["--gpu-pool"];
        if (o.pool.lock_dir.empty() || !o.pool.lock_dir.is_absolute()) return usage("--gpu-pool needs an absolute directory");
        std::string order = opt.contains("--gpus") ? opt["--gpus"] : "";
        if (order.empty())
            if (const char* e = std::getenv("GPU_ORDER"); e != nullptr && *e != '\0') order = e;
        if (order.empty()) order = "0,1";
        std::replace(order.begin(), order.end(), ' ', ',');
        auto g = parse_gpu_list(order);
        if (!g) return usage("--gpus: " + g.error().message);
        o.pool.gpus = *g;
        o.pool.mem_cmd = {"nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits", "-i", "{gpu}"};
        if (opt.contains("--gpu-mem-cmd")) {
            o.pool.mem_cmd.clear();
            std::istringstream words(opt["--gpu-mem-cmd"]);
            for (std::string w; words >> w;) o.pool.mem_cmd.push_back(w);
            if (o.pool.mem_cmd.empty()) return usage("--gpu-mem-cmd is empty");
        }
        for (const char* f : {"--gpu-free-mib", "--gpu-pool-poll-ms"}) {
            if (!opt.contains(f)) continue;
            uint64_t v = 0;
            if (!parse_u64(opt[f], v) || v == 0 || v > 1000000) return usage(std::string("bad ") + f);
            if (std::string(f) == "--gpu-free-mib") o.pool.free_mib = v;
            else o.pool.poll = std::chrono::milliseconds(v);
        }
        opt["--gpu"] = "1";
    } else {
        for (const char* f : {"--gpu-free-mib", "--gpu-mem-cmd", "--gpu-pool-poll-ms"})
            if (opt.contains(f)) return usage(std::string(f) + " needs --gpu-pool");
    }
    for (const char* f : {"--gpu-pool", "--gpu-free-mib", "--gpu-mem-cmd", "--gpu-pool-poll-ms"}) opt.erase(f);
    if (opt.contains("--gpu-stats-cmd")) {
        o.gpu_stats_cmd.clear();
        std::istringstream words(opt["--gpu-stats-cmd"]);
        for (std::string w; words >> w;) o.gpu_stats_cmd.push_back(w);
        if (o.gpu_stats_cmd.empty()) return usage("--gpu-stats-cmd is empty");
        opt.erase("--gpu-stats-cmd");
    }
    if (pooled) {
        legacy_gpus = o.pool.gpus;
    } else if (opt.contains("--gpus")) {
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
            if (pooled) ps.gpus = o.pool.gpus;
            else if (ps.name != "zisk") return usage("--prover " + pa + " needs :GPUS or --gpu-pool");
            else ps.gpus = {0};
        } else if (pooled) {
            // A pooled prover may keep to some of the pool's cards.
            auto g = parse_gpu_list(pa.substr(colon + 1));
            if (!g) return usage("--prover " + pa + ": " + g.error().message);
            for (int c : *g)
                if (std::find(o.pool.gpus.begin(), o.pool.gpus.end(), c) == o.pool.gpus.end())
                    return usage("--prover " + pa + ": card " + std::to_string(c) + " is not in --gpus");
            ps.gpus = *g;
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
            if (pooled) continue;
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
    for (const auto& [flag, lo, hi] : {std::tuple{"--range-retain", 1ull, 100000ull}, std::tuple{"--range-retain-gb", 1ull, 100000ull},
                                       std::tuple{"--range-client-ttl-s", 1ull, 86400ull * 30}, std::tuple{"--range-verify-threads", 1ull, 64ull}}) {
        if (!opt.contains(flag)) continue;
        uint64_t v = 0;
        if (!parse_u64(opt[flag], v) || v < lo || v > hi) return usage(std::string("bad ") + flag);
        const std::string f = flag;
        if (f == "--range-retain") o.range_retain = v;
        else if (f == "--range-retain-gb") o.range_retain_bytes = v << 30;
        else if (f == "--range-client-ttl-s") o.range_client_ttl_s = v;
        else o.range_verify_threads = static_cast<unsigned>(v);
        opt.erase(flag);
    }
    if (opt.contains("--program-retain")) {
        uint64_t v = 0;
        if (!parse_u64(opt["--program-retain"], v) || v == 0 || v > 100000) return usage("bad --program-retain");
        o.program_retain = static_cast<size_t>(v);
        opt.erase("--program-retain");
    }
    if (opt.contains("--orphan-age-s")) {
        uint64_t v = 0;
        if (!parse_u64(opt["--orphan-age-s"], v) || v > 86400ull * 365) return usage("bad --orphan-age-s");
        o.orphan_age_s = v;
        opt.erase("--orphan-age-s");
    }
    if (opt.contains("--disk-path")) {
        o.disk_path = opt["--disk-path"];
        opt.erase("--disk-path");
    }
    if (opt.contains("--max-blocks-per-proof")) {
        uint64_t v = 0;
        if (!parse_u64(opt["--max-blocks-per-proof"], v) || v == 0 || v > kGuestMaxBlocks)
            return usage("--max-blocks-per-proof must be 1.." + std::to_string(kGuestMaxBlocks));
        o.max_blocks = static_cast<size_t>(v);
    }
    if (opt.contains("--range-batching")) {
        const std::string& m = opt["--range-batching"];
        if (m != "adaptive" && m != "fixed") return usage("--range-batching must be adaptive or fixed");
        o.batch_adaptive = m == "adaptive";
    }
    if (opt.contains("--range-batch-steps") && !parse_u64(opt["--range-batch-steps"], o.batch_steps))
        return usage("bad --range-batch-steps");
    if (opt.contains("--range-batch-min")) {
        uint64_t v = 0;
        if (!parse_u64(opt["--range-batch-min"], v) || v == 0 || v > kGuestMaxBlocks)
            return usage("--range-batch-min must be 1.." + std::to_string(kGuestMaxBlocks));
        o.batch_min = static_cast<size_t>(v);
    }
    for (const char* f : {"--max-blocks-per-proof", "--range-batching", "--range-batch-steps", "--range-batch-min"}) opt.erase(f);
    if (opt.contains("--stage-guest-elf")) {
        o.stage_guest_elf = opt["--stage-guest-elf"];
        if (o.stage_guest_elf != "auto" && o.stage_guest_elf != "on" && o.stage_guest_elf != "off")
            return usage("--stage-guest-elf must be auto, on or off");
        opt.erase("--stage-guest-elf");
    }
    const bool zisk_served = std::any_of(o.provers.begin(), o.provers.end(), [](const ProverSpec& s) { return s.name == "zisk"; });
    const bool airbender_served = std::any_of(o.provers.begin(), o.provers.end(), [](const ProverSpec& s) { return s.name == "airbender"; });
    if (zisk_served) {
        if (!opt.contains("--guest-elf")) return usage("missing --guest-elf");
        if (auto r = apply_backend_flags(opt, kBackend, o.base); !r) return usage(r.error().message);
    }
    if (airbender_served) {
        if (!opt.contains("--airbender-bin")) return usage("--prover airbender needs --airbender-bin");
        if (!opt.contains("--airbender-range-guest"))
            for (const char* req : {"--airbender-guest", "--airbender-vk"})
                if (!opt.contains(req)) return usage(std::string("--prover airbender needs ") + req + " (or --airbender-range-guest)");
        if (opt.contains("--airbender-guest") != opt.contains("--airbender-vk"))
            return usage("--airbender-guest and --airbender-vk go together");
        o.base.airbender_bin = opt["--airbender-bin"];
        if (opt.contains("--airbender-guest")) o.base.airbender_guest = opt["--airbender-guest"];
        if (opt.contains("--airbender-vk")) o.base.airbender_vk = opt["--airbender-vk"];
        if (opt.contains("--airbender-range-guest")) o.base.airbender_range_guest = opt["--airbender-range-guest"];
        if (opt.contains("--airbender-calldata")) {
            if (!opt.contains("--airbender-range-guest")) return usage("--airbender-calldata needs --airbender-range-guest");
            o.base.airbender_calldata = opt["--airbender-calldata"];
        }
        if (opt.contains("--airbender-range-max-blocks")) {
            uint64_t v = 0;
            if (!parse_u64(opt["--airbender-range-max-blocks"], v) || v == 0 || v > kGuestMaxBlocks)
                return usage("--airbender-range-max-blocks must be 1.." + std::to_string(kGuestMaxBlocks));
            o.base.airbender_range_max_blocks = v;
        }
        for (const auto& e : airbender_env)
            if (e.find('=') == std::string::npos || e.starts_with('=')) return usage("--airbender-env wants NAME=VALUE, got '" + e + "'");
        o.base.airbender_env = airbender_env;
        for (const char* f : {"--airbender-idle-s", "--airbender-timeout-s"}) {
            if (!opt.contains(f)) continue;
            uint64_t v = 0;
            if (!parse_u64(opt[f], v) || v > 86400 || (std::string(f) == "--airbender-timeout-s" && v == 0)) return usage(std::string("bad ") + f);
            if (std::string(f) == "--airbender-idle-s") o.base.airbender_idle = std::chrono::seconds(static_cast<int64_t>(v));
            else o.base.airbender_timeout = std::chrono::seconds(static_cast<int64_t>(v));
        }
        o.airbender_shared = opt.contains("--airbender-shared");
        if (o.airbender_shared && (!opt.contains("--airbender-guest") || !opt.contains("--airbender-range-guest")))
            return usage("--airbender-shared needs --airbender-guest, --airbender-vk and --airbender-range-guest");
        o.ab_policy.newest_first = opt.contains("--airbender-block-newest-first");
        for (const char* f : {"--airbender-block-max-lag", "--airbender-block-max-age-s", "--airbender-block-retain"}) {
            if (!opt.contains(f)) continue;
            uint64_t v = 0;
            if (!parse_u64(opt[f], v) || v > 1000000) return usage(std::string("bad ") + f);
            if (std::string(f) == "--airbender-block-max-lag") o.ab_policy.max_lag = v;
            else if (std::string(f) == "--airbender-block-max-age-s") o.ab_policy.max_age_s = v;
            else o.ab_block_retain = static_cast<size_t>(v);
        }
    }
    for (const char* f : {"--airbender-shared", "--airbender-block-newest-first", "--airbender-block-max-lag", "--airbender-block-max-age-s",
                          "--airbender-block-retain"})
        if (opt.contains(f) && !airbender_served) return usage(std::string(f) + " needs --prover airbender");
    if (opt.contains("--keys-json")) o.keys_json = opt["--keys-json"];
    if (const char* v = std::getenv("ZISK_VERSION"); v != nullptr && *v != '\0' && !opt.contains("--zisk-version") && o.base.zisk_version != v)
        err << "warning: env ZISK_VERSION=" << v << " ignored; keys.json says " << o.base.zisk_version << "\n";
    uint64_t timeout = 600;
    if (opt.contains("--guest-timeout") && (!parse_u64(opt["--guest-timeout"], timeout) || timeout == 0 || timeout > 86400 * 365))
        return usage("bad --guest-timeout");
    if (resolve_command(opt["--guest-cmd"]).empty())
        return usage("--guest-cmd '" + opt["--guest-cmd"] + "' is not an executable file or a command on PATH");
    o.guest.argv.push_back(opt["--guest-cmd"]);
    for (auto& a : guest_args) {
        if (a.starts_with("--fake-guest")) return usage("--guest-arg may not carry the fake-guest flag; use --allow-fake-guest");
        o.guest.argv.push_back(a);
    }
    if (fake) {
        o.guest.argv.push_back(kFakeGuestFlag);
        o.guest.guest_tag = "fake";
    }
    o.guest.timeout = std::chrono::seconds(static_cast<int64_t>(timeout));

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
        oo.host, oo.port,
        [max_body](const std::string& path) {
            const bool put = path.starts_with("/v1/range/") && path.find("/block/") != std::string::npos;
            return path == "/v1/block" || path == "/v1/program" || put ? max_body : kMaxJsonBody;
        },
        [&svc](const HttpRequest& r) { return svc.handle(r); });
    if (auto r = http.start(); !r) {
        err << "error: " << r.error().message << "\n";
        return 1;
    }
    svc.start_workers();
    out << "z6m_prove_server listening on " << oo.host << ":" << http.port() << std::endl;
    for (unsigned tick = 0; !ScopedStopHandlers::stop_requested(); ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (tick % 10 == 9) svc.housekeeping();
    }
    out << "z6m_prove_server stopping" << std::endl;
    http.stop();
    svc.stop();
    return 128 + ScopedStopHandlers::stop_signal();
}

}  // namespace zilk::rollup
