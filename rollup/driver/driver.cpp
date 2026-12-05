// SPDX-License-Identifier: Apache-2.0
#include "driver.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <cerrno>
#include <csignal>
#include <signal.h>
#include <cstring>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <thread>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "chain_defaults.hpp"
#include "dump_source.hpp"
#include "file_source.hpp"
#include "hardware.hpp"
#include "leaf_input.hpp"
#include "node_source.hpp"
#include "parse_u64.hpp"
#include "proof_store.hpp"
#include "range_plan.hpp"
#include "remote_zisk_backend.hpp"
#include "rpc_source.hpp"
#include "shaping.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;
using nlohmann::json;
using Clock = std::chrono::system_clock;

// Stop handlers must run on the main thread.
void block_stop_signals() {
    sigset_t set;
    sigemptyset(&set);
    for (const int sg : {SIGINT, SIGTERM, SIGHUP}) sigaddset(&set, sg);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
}

std::string sha256_hex(std::span<const uint8_t> bytes) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(bytes.data()),
                           bytes.size());
    return to_hex(h);
}

std::string sha256_hex(const std::string& s) {
    return sha256_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
}

std::optional<std::string> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return std::nullopt;
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::optional<json> read_json(const fs::path& p) {
    auto t = read_file(p);
    if (!t) return std::nullopt;
    auto j = json::parse(*t, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return std::nullopt;
    return j;
}

std::atomic<unsigned> g_tmp_seq{0};

// Temp name in the same directory, fsync, rename, fsync of the directory.
Result<void> write_atomic(const fs::path& target, std::string_view bytes) {
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);
    if (ec) return fail("cannot create " + target.parent_path().string() + ": " + ec.message());
    const fs::path tmp = target.string() + ".tmp." + std::to_string(getpid()) + "." + std::to_string(g_tmp_seq++);
    auto bail = [&](const std::string& why) {
        std::error_code rm;
        fs::remove(tmp, rm);
        return fail(why);
    };
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return bail("cannot create " + tmp.string());
    size_t done = 0;
    while (done < bytes.size()) {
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
    if (ec) return bail("cannot rename to " + target.string() + ": " + ec.message());
    const int dfd = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return {};
}

Result<void> write_framed_input(const fs::path& mfbd, const fs::path& out) {
    auto raw = read_file(mfbd);
    if (!raw) return fail("cannot read " + mfbd.string());
    return write_atomic(out, frame_zisk_input(*raw));
}

std::string iso_time(Clock::time_point t) {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count();
    const time_t secs = static_cast<time_t>(ms / 1000);
    std::tm tm{};
    gmtime_r(&secs, &tm);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(ms % 1000));
    return buf;
}

struct Span {
    Clock::time_point start = Clock::now();
    std::chrono::steady_clock::time_point s0 = std::chrono::steady_clock::now();
};

class Events {
public:
    Result<void> open(const fs::path& file) {
        std::error_code ec;
        fs::create_directories(file.parent_path(), ec);
        fd_ = ::open(file.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd_ < 0) return fail("cannot open " + file.string());
        struct stat st {};
        char last = '\n';
        if (::fstat(fd_, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && ::pread(fd_, &last, 1, st.st_size - 1) == 1 &&
            last != '\n')
            if (::write(fd_, "\n", 1) != 1) return fail("cannot repair a torn last line of " + file.string());
        return {};
    }
    ~Events() {
        if (fd_ >= 0) ::close(fd_);
    }
    void set_err(std::ostream* err) { err_ = err; }
    bool failed() const { return failed_.load(); }
    void emit(json j) {
        const std::string line = j.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
        std::lock_guard lock(mu_);
        const ssize_t n = ::write(fd_, line.data(), line.size());
        if (n == static_cast<ssize_t>(line.size())) return;
        if (!failed_.exchange(true) && err_ != nullptr)
            *err_ << "error: cannot write events.jsonl: " << (n < 0 ? std::strerror(errno) : "short write") << "\n";
    }

private:
    std::ostream* err_ = nullptr;
    std::atomic<bool> failed_{false};
    int fd_ = -1;
    std::mutex mu_;
};

struct JobFacts {
    BlockFacts facts;
    std::string witness_sha, mfbd_sha;
    uint64_t witness_bytes = 0, mfbd_bytes = 0, raw_block_bytes = 0;
};

json ref_json(const BlockRef& r) {
    return {{"number", r.number}, {"hash", to_hex(r.hash)}, {"stateRoot", to_hex(r.state_root)}};
}

constexpr size_t kNone = static_cast<size_t>(-1);

struct TNode {
    uint64_t a = 0, b = 0;  // anchor and terminal block numbers of the aggregate
    size_t left = kNone, right = kNone;
};

std::string range_name(uint64_t a, uint64_t b) { return std::to_string(a) + "-" + std::to_string(b); }

class Driver {
public:
    Driver(const DriverOptions& o, WitnessSource& s, LeafExecutor& l, std::ostream& out, std::ostream& err)
        : o_(o), source_(s), leaf_(l), out_(out), err_(err), chain_dir_(o.store / std::to_string(o.chain_id)),
          tag_(std::string(l.tag())), pstore_(o.store, o.chain_id) {}

    int run();

private:
    int run_locked();
    int finish(int code, const std::string& note);
    std::optional<std::string> check_reorg();
    std::optional<BlockRef> first_anchor(const JobFacts& jf, std::string* why);
    void clear_tag(Stage s, uint64_t a, uint64_t b) const {
        std::error_code rm;
        fs::remove(sidecar(s, a, b), rm);
    }

    fs::path job_dir(uint64_t n) const { return chain_dir_ / "jobs" / "block" / std::to_string(n); }
    fs::path range_dir() const { return chain_dir_ / "ranges" / range_name(o_.from, o_.to); }
    fs::path sidecar(Stage s, uint64_t a, uint64_t b) const {
        return pstore_.dir(o_.backend, s) / (range_name(a, b) + ".driver.json");
    }

    json base_event(std::string_view kind, std::string_view result, const Span& sp) const {
        const auto end = Clock::now();
        json e;
        e["event"] = "job";
        e["kind"] = std::string(kind);
        e["result"] = std::string(result);
        e["chainId"] = o_.chain_id;
        e["from"] = o_.from;
        e["to"] = o_.to;
        e["backend"] = o_.backend;
        e["prover"] = o_.backend == "mock" ? "mock" : o_.keys.prover;
        e["leaf"] = tag_;
        e["startedAt"] = iso_time(sp.start);
        e["endedAt"] = iso_time(end);
        e["durationMs"] = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - sp.s0).count();
        if (!hardware_id_.empty()) e["hardwareId"] = hardware_id_;
        if (backend_ && (kind == "leaf" || kind == "fold" || kind == "wrap" || kind == "calldata"))
            e["tool"] = std::string(backend_->tool());
        if (e.contains("tool")) e["real"] = is_real_tool(e["tool"].get<std::string>());
        return e;
    }
    static void size_fields(json& e, const ProofArtifact& a) {
        if (!a.tool.empty()) e["tool"] = a.tool;
        if (e.contains("tool")) e["real"] = is_real_tool(e["tool"].get<std::string>());
        if (!a.prover.empty()) e["prover"] = a.prover;
        if (a.resident) e["resident"] = *a.resident;
        remote_fields(e, a);
        std::error_code sz;
        if (a.proof_bytes) e["proofBytes"] = *a.proof_bytes;
        else if (const auto n = fs::file_size(a.blob, sz); !sz) e["proofBytes"] = n;
    }
    static void proof_fields(json& e, const ProofArtifact& a) {
        size_fields(e, a);
        if (a.prove_ms) e["proveMs"] = *a.prove_ms;
        timing_fields(e, a);
    }
    static void timing_fields(json& e, const ProofArtifact& a) {
        for (const auto& [k, v] : a.timing) e[k] = v;
        for (const auto& [stage, key] : {std::pair{"queue", "queueMs"}, std::pair{"start", "startMs"}, std::pair{"execute", "executeMs"},
                                         std::pair{"executeWait", "executeWaitMs"}})
            if (const auto it = a.remote_stage_ms.find(stage); it != a.remote_stage_ms.end() && !e.contains(key)) e[key] = it->second;
        if (a.timing.contains("uploadMs") && a.timing.contains("uploadBytes") && a.timing.at("uploadMs") > 0)
            e["uploadMBps"] = std::round(static_cast<double>(a.timing.at("uploadBytes")) / 1e3 / static_cast<double>(a.timing.at("uploadMs")) * 100) / 100;
    }
    static void remote_fields(json& e, const ProofArtifact& a) {
        if (a.remote_job.empty()) return;
        e["remoteJob"] = a.remote_job;
        if (a.gpu) e["gpu"] = *a.gpu;
        if (!a.hardware_id.empty()) e["hardwareId"] = a.hardware_id;
        if (!a.remote_stage_ms.empty()) e["remoteStageMs"] = a.remote_stage_ms;
        if (a.local_inspect) e["localInspect"] = *a.local_inspect;
    }

    // Server range job fields of one blocks[] or folds[] entry.
    static void remote_entry_fields(json& e, const json& j, const json& status) {
        for (const char* k : {"tool", "prover"})
            if (j.contains(k) && j[k].is_string()) e[k] = j[k];
        if (e.contains("tool")) e["real"] = is_real_tool(e["tool"].get<std::string>());
        if (j.contains("resident") && j["resident"].is_boolean()) e["resident"] = j["resident"];
        for (const char* k : {"proveMs", "proofBytes", "verifyMs"})
            if (j.contains(k) && j[k].is_number_unsigned()) e[k] = j[k];
        if (j.contains("verify") && j["verify"].is_string()) e["verify"] = j["verify"];
        if (j.contains("jobId") && j["jobId"].is_string()) e["remoteJob"] = j["jobId"];
        if (j.contains("gpu") && j["gpu"].is_number_integer()) e["gpu"] = j["gpu"];
        if (status.contains("hardwareId") && status["hardwareId"].is_string()) e["hardwareId"] = status["hardwareId"];
        if (!j.contains("stageMs") || !j["stageMs"].is_object()) return;
        e["remoteStageMs"] = j["stageMs"];
        for (const auto& [stage, key] : {std::pair{"queue", "queueMs"}, std::pair{"start", "startMs"}, std::pair{"execute", "executeMs"},
                                         std::pair{"preExecute", "preExecuteMs"}, std::pair{"executeWait", "executeWaitMs"},
                                         std::pair{"gpuLock", "gpuLockMs"}})
            if (j["stageMs"].contains(stage) && j["stageMs"][stage].is_number_unsigned()) e[key] = j["stageMs"][stage];
    }
    static bool earlier_than(const json& j, std::optional<uint64_t> t) {
        return t && j.is_object() && j.contains("endedAtMs") && j["endedAtMs"].is_number_unsigned() && j["endedAtMs"].get<uint64_t>() < *t;
    }
    struct LocalLeaf {
        Stream stream{};
        std::optional<uint64_t> steps;
        uint64_t ms = 0;
        bool cached = false;
        std::string error, result;
    };
    LocalLeaf local_leaf(uint64_t n, const JobFacts& jf, const BlockRef* anchor);
    int range_job_run();
    int calldata_stage(const ProofArtifact& wrapped, const BlockRef& anchor_ref, bool aggregate, uint64_t ra, uint64_t rb);

    void sweep_stray_temps();
    json drop_outputs() const {
        json removed = json::array();
        for (const char* name : {"calldata.json", "anchor.json"}) {
            std::error_code rm;
            if (fs::remove(range_dir() / name, rm)) removed.push_back(name);
        }
        std::error_code rm;
        const fs::path copy = pstore_.manifest_path(o_.backend, Stage::calldata, o_.from - 1, o_.to);
        if (fs::remove(copy, rm)) removed.push_back(o_.backend + "/calldata/" + copy.filename().string());
        fs::remove(sidecar(Stage::calldata, o_.from - 1, o_.to), rm);
        return removed;
    }
    std::optional<JobFacts> load_witness_job(uint64_t n, std::string* why) const;
    Result<JobFacts> do_witness(uint64_t n, bool* skipped, const Span& sp, json& ev);
    void witness_phase(std::vector<std::optional<JobFacts>>& facts, std::vector<std::string>& errors);
    bool leaf_valid(uint64_t n, const JobFacts& jf, const BlockRef* anchor, ProofArtifact* art, std::string* why,
                    std::optional<uint64_t>* steps) const;
    struct LeafPrep {
        bool skipped = false;
        ProofArtifact art;
        std::optional<uint64_t> steps;
        std::string stop_result, stop_reason;
        Stream stream{};
        RangePublics range{};
        LeafInput li;
        std::map<std::string, uint64_t> timing;
    };
    LeafPrep prepare_leaf(uint64_t n, const JobFacts& jf, const BlockRef* anchor);
    bool leaf_phase(const std::vector<JobFacts>& facts, std::vector<ProofArtifact>& arts);
    bool tag_ok(Stage s, uint64_t a, uint64_t b) const;
    Result<void> write_tag(Stage s, uint64_t a, uint64_t b);
    bool fold_valid(const TNode& n, const ProofArtifact& l, const ProofArtifact& r, ProofArtifact* art) const;
    Result<json> calldata_json(const ProofArtifact& wrapped) const;
    void set_terminal_hash(json& e, const ProofArtifact& a) const {
        if (auto r = artifact_range(a, o_.chain_id)) e["terminalHash"] = to_hex(r->terminal.hash);
    }

    const DriverOptions& o_;
    WitnessSource& source_;
    LeafExecutor& leaf_;
    std::ostream& out_;
    std::ostream& err_;
    fs::path chain_dir_;
    std::string tag_;
    ProofStore pstore_;
    Events events_;
    std::unique_ptr<ProofBackend> backend_;
    Span run_span_;
    bool events_open_ = false;
    std::atomic<bool> cancel_ahead_{false};
    std::string hardware_id_;
    std::string range_id_;
};

void Driver::sweep_stray_temps() {
    std::error_code ec;
    if (!fs::exists(chain_dir_, ec)) return;
    for (fs::recursive_directory_iterator it(chain_dir_, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const std::string name = it->path().filename().string();
        const size_t at = name.rfind(".tmp.");
        if (at == std::string::npos) continue;
        const long owner = std::strtol(name.c_str() + at + 5, nullptr, 10);
        if (owner > 0 && owner != getpid() && (::kill(static_cast<pid_t>(owner), 0) == 0 || errno == EPERM)) continue;
        std::error_code rm;
        fs::remove(it->path(), rm);
    }
}

std::optional<JobFacts> Driver::load_witness_job(uint64_t n, std::string* why) const {
    const fs::path d = job_dir(n);
    auto j = read_json(d / "facts.json");
    if (!j) {
        *why = "facts.json missing or not a JSON object";
        return std::nullopt;
    }
    try {
        JobFacts f;
        f.facts.number = j->at("number").get<uint64_t>();
        auto h = bytes32_from_hex(j->at("hash").get<std::string>());
        auto ph = bytes32_from_hex(j->at("parentHash").get<std::string>());
        auto sr = bytes32_from_hex(j->at("stateRoot").get<std::string>());
        if (!h || !ph || !sr) {
            *why = "facts.json hash is not 32 bytes";
            return std::nullopt;
        }
        f.facts.hash = *h;
        f.facts.parent_hash = *ph;
        f.facts.state_root = *sr;
        f.facts.gas_used = j->at("gasUsed").get<uint64_t>();
        f.facts.timestamp = j->at("timestamp").get<uint64_t>();
        f.facts.tx_count = j->at("txCount").get<uint64_t>();
        f.witness_sha = j->at("witnessSha256").get<std::string>();
        f.mfbd_sha = j->at("mfbdSha256").get<std::string>();
        f.witness_bytes = j->at("witnessBytes").get<uint64_t>();
        f.mfbd_bytes = j->at("mfbdBytes").get<uint64_t>();
        f.raw_block_bytes = j->at("rawBlockBytes").get<uint64_t>();
        if (f.facts.number != n) {
            *why = "facts.json holds another block";
            return std::nullopt;
        }
        auto w = f.witness_bytes == 0 ? std::optional<std::string>("") : read_file(d / "witness.json");
        auto m = read_file(d / "block.mfbd");
        if (!w || !m || w->size() != f.witness_bytes || m->size() != f.mfbd_bytes || m->empty() ||
            sha256_hex(*w) != f.witness_sha || sha256_hex(*m) != f.mfbd_sha) {
            *why = "witness.json or block.mfbd missing, truncated or changed";
            return std::nullopt;
        }
        return f;
    } catch (const json::exception& e) {
        *why = std::string("facts.json field error: ") + e.what();
        return std::nullopt;
    }
}

Result<JobFacts> Driver::do_witness(uint64_t n, bool* skipped, const Span&, json& ev) {
    std::string why;
    if (auto f = load_witness_job(n, &why)) {
        *skipped = true;
        ev["inputBytes"] = f->witness_bytes;
        ev["outputBytes"] = f->mfbd_bytes;
        return *f;
    }
    *skipped = false;
    auto w = source_.fetch(n);
    if (!w) return fail(std::string(to_string(w.error().kind)) + ": " + w.error().message);
    if (w->facts.number != n) return fail("source returned block " + std::to_string(w->facts.number));
    const char* const network = chain_name_from_id(o_.chain_id);
    if (network == nullptr) return fail("unsupported chain id " + std::to_string(o_.chain_id));
    if (auto l = label_network(*w, network); !l)
        return fail(std::string(to_string(l.error().kind)) + ": " + l.error().message);
    if (w->witness_json.empty() && tag_ == "fake")
        return fail("the fake leaf needs witness JSON and this source supplies none");
    const fs::path d = job_dir(n);
    JobFacts f;
    f.facts = w->facts;
    f.witness_bytes = w->witness_json.size();
    f.mfbd_bytes = w->mfbd.size();
    f.raw_block_bytes = w->raw_block_bytes;
    f.witness_sha = sha256_hex(w->witness_json);
    f.mfbd_sha = sha256_hex(w->mfbd);
    std::error_code ec;
    fs::remove(d / "facts.json", ec);  // the final artifact goes last
    if (!w->witness_json.empty())
        if (auto r = write_atomic(d / "witness.json", w->witness_json); !r) return std::unexpected(r.error());
    if (auto r = write_atomic(d / "block.mfbd", std::string_view(reinterpret_cast<const char*>(w->mfbd.data()), w->mfbd.size())); !r)
        return std::unexpected(r.error());
    json j;
    j["number"] = f.facts.number;
    j["hash"] = to_hex(f.facts.hash);
    j["parentHash"] = to_hex(f.facts.parent_hash);
    j["stateRoot"] = to_hex(f.facts.state_root);
    j["gasUsed"] = f.facts.gas_used;
    j["timestamp"] = f.facts.timestamp;
    j["txCount"] = f.facts.tx_count;
    j["witnessSha256"] = f.witness_sha;
    j["mfbdSha256"] = f.mfbd_sha;
    j["witnessBytes"] = f.witness_bytes;
    j["mfbdBytes"] = f.mfbd_bytes;
    j["rawBlockBytes"] = f.raw_block_bytes;
    j["source"] = w->source.empty() ? std::string(source_.id()) : w->source;
    if (auto r = write_atomic(d / "facts.json", j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return std::unexpected(r.error());
    ev["inputBytes"] = f.raw_block_bytes;
    ev["outputBytes"] = f.mfbd_bytes;
    ev["witnessBytes"] = f.witness_bytes;
    ev["fetchedBytes"] = f.witness_bytes + f.mfbd_bytes;
    ev["witnessFetchMs"] = static_cast<uint64_t>(std::llround(w->fetch_seconds * 1000));
    ev["witnessWaitMs"] = static_cast<uint64_t>(std::llround(w->wait_seconds * 1000));
    ev["source"] = std::string(source_.id());
    ev["witnessSource"] = w->source.empty() ? std::string(source_.id()) : w->source;
    return f;
}

std::optional<std::string> Driver::check_reorg() {
    if (!source_.tracks_canonical_chain()) return std::nullopt;
    const size_t count = static_cast<size_t>(o_.to - o_.from + 1);
    std::vector<std::optional<JobFacts>> cached(count);
    size_t top = count;  // highest cached block
    for (size_t i = 0; i < count; ++i) {
        std::string why;
        cached[i] = load_witness_job(o_.from + i, &why);
        if (cached[i]) top = i;
    }
    if (top == count) return std::nullopt;
    auto tip = source_.header(o_.from + top);
    if (!tip)  // nothing is deleted: the cache is neither confirmed nor disproved
        return "cannot confirm the canonical chain: " + tip.error().message;
    std::optional<BlockRef> base;  // fetched only when a segment reaches <from>
    std::vector<bool> keep(count, false);
    std::string reason = "cached witnesses do not chain to the canonical chain";
    // Each run of consecutive cached blocks is anchored by one canonical header; holes split the cache.
    for (size_t i = count; i-- > 0;) {
        if (!cached[i]) continue;
        size_t lo = i;
        while (lo > 0 && cached[lo - 1]) --lo;
        BlockRef canon;
        if (i == top) {
            canon = *tip;
        } else {
            auto h = source_.header(o_.from + i);
            if (!h) return "cannot confirm the canonical chain: " + h.error().message;
            canon = *h;
        }
        if (cached[i]->facts.hash == canon.hash) {
            keep[i] = true;
            for (size_t j = i; j > lo && cached[j - 1]->facts.hash == cached[j]->facts.parent_hash; --j) keep[j - 1] = true;
            if (lo == 0 && !base) {
                auto b = source_.header(o_.from - 1);
                if (!b) return "cannot confirm the canonical chain: " + b.error().message;
                base = *b;
            }
            if (lo == 0 && keep[0] && cached[0]->facts.parent_hash != base->hash) {
                for (size_t j = lo; j <= i; ++j) keep[j] = false;
                reason = "cached block " + std::to_string(o_.from) + " does not follow the canonical block " + std::to_string(o_.from - 1);
            }
        }
        i = lo;
    }
    std::string dropped;
    for (size_t i = 0; i < count; ++i) {
        if (!cached[i] || keep[i]) continue;
        std::error_code rm;
        fs::remove(job_dir(o_.from + i) / "facts.json", rm);
        dropped += (dropped.empty() ? "" : ",") + std::to_string(o_.from + i);
    }
    if (dropped.empty()) return std::nullopt;
    const Span ws;
    json w = base_event("run", "warning", ws);
    w["event"] = "warning";
    w["code"] = "reorg_detected";
    w["message"] = "cached witnesses dropped for blocks " + dropped + ": " + reason;
    events_.emit(std::move(w));
    err_ << "warning: cached witnesses dropped for blocks " << dropped << ": " << reason << "\n";
    return std::nullopt;
}

std::optional<BlockRef> Driver::first_anchor(const JobFacts& jf, std::string* why) {
    const uint64_t n = jf.facts.number;
    std::optional<BlockRef> ref;
    if (jf.witness_bytes > 0) {
        auto text = read_file(job_dir(n) / "witness.json");
        if (!text) {
            *why = "witness.json cannot be read";
            return std::nullopt;
        }
        auto r = witness_parent_ref(*text);
        if (!r) {
            *why = "parent header of the first block: " + r.error();
            return std::nullopt;
        }
        ref = *r;
    } else {
        auto h = source_.header(n - 1);
        if (!h) {
            *why = "parent header of the first block: " + h.error().message;
            return std::nullopt;
        }
        ref = *h;
    }
    if (ref->number + 1 != n || ref->hash != jf.facts.parent_hash) {
        *why = "parent header of the first block does not match its parentHash";
        return std::nullopt;
    }
    return ref;
}

void Driver::witness_phase(std::vector<std::optional<JobFacts>>& facts, std::vector<std::string>& errors) {
    const size_t count = static_cast<size_t>(o_.to - o_.from + 1);
    facts.assign(count, std::nullopt);
    errors.assign(count, "");
    std::atomic<size_t> next{0};
    auto worker = [&] {
        for (size_t i = next++; i < count; i = next++) {
            const uint64_t n = o_.from + i;
            Span sp;
            json ev;
            bool skipped = false;
            Result<JobFacts> r = fail("unset");
            try {
                if (ScopedStopHandlers::stop_requested()) r = fail("interrupted");
                else r = do_witness(n, &skipped, sp, ev);
            } catch (const std::exception& ex) {
                r = fail(std::string("exception: ") + ex.what());
            }
            const bool stopped = !r && ScopedStopHandlers::stop_requested();
            json e = base_event("witness", r ? (skipped ? "skipped" : "done") : (stopped ? "interrupted" : "failed"), sp);
            e.merge_patch(ev);
            e["block"] = n;
            if (r) {
                e["blockHash"] = to_hex(r->facts.hash);
                e["gasUsed"] = r->facts.gas_used;
                e["txCount"] = r->facts.tx_count;
                facts[i] = *r;
            } else {
                e["error"] = r.error().message;
                errors[i] = r.error().message;
            }
            events_.emit(std::move(e));
        }
        // W1: an idle pooled connection blocks the next one queued at the node.
        source_.release_connections();
    };
    std::vector<std::thread> pool;
    const unsigned threads = std::max(1u, std::min<unsigned>(o_.witness_concurrency, static_cast<unsigned>(count)));
    for (unsigned t = 0; t < threads; ++t) pool.emplace_back(worker);
    for (auto& t : pool) t.join();
    source_.release_connections();
}

bool Driver::tag_ok(Stage s, uint64_t a, uint64_t b) const {
    auto j = read_json(sidecar(s, a, b));
    return j && j->contains("leaf") && (*j)["leaf"].is_string() && (*j)["leaf"].get<std::string>() == tag_;
}

Result<void> Driver::write_tag(Stage s, uint64_t a, uint64_t b) {
    return write_atomic(sidecar(s, a, b), json{{"leaf", tag_}}.dump() + "\n");
}

bool Driver::leaf_valid(uint64_t n, const JobFacts& jf, const BlockRef* anchor, ProofArtifact* art, std::string* why,
                        std::optional<uint64_t>* steps) const {
    const fs::path d = job_dir(n);
    auto j = read_json(d / "leaf.json");
    auto stream = read_file(d / "leaf.stream");
    if (!j || !stream || stream->size() != kStreamBytes) {
        *why = "leaf.json or leaf.stream missing or wrong size";
        return false;
    }
    try {
        if (j->at("leaf").get<std::string>() != tag_ || j->at("backend").get<std::string>() != o_.backend ||
            j->at("streamSha256").get<std::string>() != sha256_hex(*stream) ||
            j->at("witnessSha256").get<std::string>() != jf.witness_sha ||
            j->at("mfbdSha256").get<std::string>() != jf.mfbd_sha || j->at("block").get<uint64_t>() != n) {
            *why = "leaf.json does not match the stream, witness, backend or leaf tag";
            return false;
        }
    } catch (const json::exception&) {
        *why = "leaf.json field error";
        return false;
    }
    Stream s;
    std::memcpy(s.data(), stream->data(), kStreamBytes);
    auto range = decode(s, o_.chain_id);
    if (!range || range->terminal.number != n || range->anchor.number + 1 != n || range->terminal.hash != jf.facts.hash ||
        range->terminal.state_root != jf.facts.state_root || range->anchor.hash != jf.facts.parent_hash) {
        *why = "leaf.stream does not decode to block " + std::to_string(n);
        return false;
    }
    if (anchor != nullptr && range->anchor != *anchor) {
        *why = "leaf.stream anchor is not the parent header of block " + std::to_string(n);
        return false;
    }
    auto a = pstore_.load(o_.backend, Stage::leaf, n - 1, n);
    if (!a || a->publics != s || !tag_ok(Stage::leaf, n - 1, n)) {
        *why = "leaf artifact missing in the proof store";
        return false;
    }
    if (auto v = backend_->verify(*a); !v) {
        *why = "leaf artifact fails verify: " + v.error().message;
        return false;
    }
    *art = *a;
    if (j->contains("steps") && (*j)["steps"].is_number_unsigned()) *steps = (*j)["steps"].get<uint64_t>();
    return true;
}

Driver::LeafPrep Driver::prepare_leaf(uint64_t n, const JobFacts& jf, const BlockRef* anchor) {
    LeafPrep p;
    std::error_code ec;
    const fs::path d = job_dir(n);
    auto stop = [&](std::string_view result, std::string reason) {
        p.stop_result = std::string(result);
        p.stop_reason = std::move(reason);
        return std::move(p);
    };
    std::string why;
    if (leaf_valid(n, jf, anchor, &p.art, &why, &p.steps)) {
        p.skipped = true;
        return p;
    }
    fs::remove(d / "leaf.json", ec);
    fs::remove(d / "leaf.stream", ec);
    LeafJob lj;
    lj.mfbd = d / "block.mfbd";
    lj.witness_json = d / "witness.json";
    if (jf.witness_bytes == 0) fs::remove(lj.witness_json, ec);  // a source without witness JSON leaves no stale file
    lj.out = d / "leaf.stream";
    lj.chain_id = o_.chain_id;
    lj.steps = &p.steps;
    lj.cancel = &cancel_ahead_;
    const auto x0 = std::chrono::steady_clock::now();
    auto stream = leaf_.run(lj);
    p.timing["localExecuteMs"] = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - x0).count());
    if (!stream)
        return stop(stream.error().kind == LeafErrorKind::interrupted ? "interrupted" : "not_provable", std::string(to_string(stream.error().kind)) + ": " + stream.error().message +
                                              (stream.error().stderr_tail.empty() ? "" : " | " + stream.error().stderr_tail));
    auto range = decode(*stream, o_.chain_id);
    if (!range) return stop("not_provable", "leaf stream does not decode: " + std::string(to_string(range.error())));
    if (range->terminal.number != n || range->anchor.number + 1 != n || range->terminal.hash != jf.facts.hash ||
        range->terminal.state_root != jf.facts.state_root || range->anchor.hash != jf.facts.parent_hash)
        return stop("not_provable", "leaf stream does not describe block " + std::to_string(n) + " of its witness");
    if (anchor && range->anchor != *anchor)
        return stop("not_provable", "leaf stream anchor is not the parent header of block " + std::to_string(n));
    p.stream = *stream;
    p.range = *range;
    clear_tag(Stage::leaf, n - 1, n);
    const auto f0 = std::chrono::steady_clock::now();
    const fs::path slots = chain_dir_ / "work" / ("leaf-" + std::to_string(n) + ".slots");
    if (auto r = write_atomic(slots, to_hex(*stream) + "\n"); !r) return stop("failed", r.error().message);
    p.li.block_number = n;
    p.li.slots_file = slots;
    if (o_.backend == "zisk") {
        p.li.elf = o_.keys.leaf_elf;
        p.li.input = d / "zisk.input";
        if (auto r = write_framed_input(d / "block.mfbd", p.li.input); !r) return stop("failed", r.error().message);
    }
    p.timing["framingMs"] = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - f0).count());
    return p;
}

bool Driver::leaf_phase(const std::vector<JobFacts>& facts, std::vector<ProofArtifact>& arts) {
    // Block i+1 uploads while block i proves.
    const bool ahead = backend_->prefetches() && !o_.no_pipeline;
    std::future<LeafPrep> next;
    for (size_t i = 0; i < facts.size(); ++i) {
        const uint64_t n = o_.from + i;
        const JobFacts& jf = facts[i];
        const fs::path d = job_dir(n);
        Span sp;
        auto stop = [&](std::string_view result, const std::string& reason) {
            json e = base_event("leaf", result, sp);
            e["block"] = n;
            e["blockHash"] = to_hex(jf.facts.hash);
            e["gasUsed"] = jf.facts.gas_used;
            e["txCount"] = jf.facts.tx_count;
            e["inputBytes"] = jf.mfbd_bytes;
            e["error"] = reason;
            events_.emit(std::move(e));
            err_ << "block " << n << " stops the range (" << result << "): " << reason << "\n";
            cancel_ahead_.store(true);  // N+1 must not prove for nothing
            return false;
        };
        LeafPrep p;
        if (next.valid()) {
            p = next.get();
            sp = Span();  // the event times the proving of this block
        } else {
            if (ScopedStopHandlers::stop_requested()) return stop("interrupted", "interrupted");
            std::optional<BlockRef> anchor;
            if (i == 0) {
                std::string why;
                anchor = first_anchor(jf, &why);
                source_.release_connections();
                if (!anchor) return stop("not_provable", why);
            }
            try {
                p = prepare_leaf(n, jf, anchor ? &*anchor : nullptr);
            } catch (const std::exception& ex) {
                return stop("failed", std::string("exception: ") + ex.what());
            }
        }
        if (ScopedStopHandlers::stop_requested() && p.stop_result.empty() && !p.skipped) return stop("interrupted", "interrupted");
        if (!p.stop_result.empty()) return stop(p.stop_result, p.stop_reason);
        if (p.skipped) {
            json e = base_event("leaf", "skipped", sp);
            e["block"] = n;
            e["blockHash"] = to_hex(jf.facts.hash);
            e["gasUsed"] = jf.facts.gas_used;
            e["txCount"] = jf.facts.tx_count;
            if (p.steps) e["steps"] = *p.steps;
            proof_fields(e, p.art);
            events_.emit(std::move(e));
            arts.push_back(p.art);
            continue;
        }
        if (ahead && i + 1 < facts.size()) {
            const uint64_t n1 = n + 1;
            const JobFacts* jf1 = &facts[i + 1];
            next = std::async(std::launch::async, [this, n1, jf1] {
                block_stop_signals();
                LeafPrep q;
                try {
                    q = prepare_leaf(n1, *jf1, nullptr);
                    if (q.stop_result.empty() && !q.skipped && !ScopedStopHandlers::stop_requested()) {
                        const auto u0 = std::chrono::steady_clock::now();
                        // A failed upload ahead is retried by prove_leaf.
                        if (backend_->prepare_leaf(q.li))
                            q.timing["aheadMs"] = static_cast<uint64_t>(
                                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - u0).count());
                    }
                } catch (const std::exception& ex) {
                    q.stop_result = "failed";
                    q.stop_reason = std::string("exception: ") + ex.what();
                }
                return q;
            });
        }
        auto proved = backend_->prove_leaf(p.li);
        if (!proved) return stop(ScopedStopHandlers::stop_requested() ? "interrupted" : "failed", proved.error().message);
        if (proved->publics != p.stream) return stop("failed", "backend returned publics that differ from the leaf stream");
        for (const auto& [k, v] : p.timing) proved->timing[k] = v;
        auto saved = pstore_.save(*proved);
        if (!saved) return stop("failed", saved.error().message);
        if (auto r = write_tag(Stage::leaf, n - 1, n); !r) return stop("failed", r.error().message);
        json lj_json;
        lj_json["block"] = n;
        lj_json["leaf"] = tag_;
        lj_json["backend"] = o_.backend;
        lj_json["streamSha256"] = sha256_hex(std::span<const uint8_t>(p.stream.data(), p.stream.size()));
        lj_json["witnessSha256"] = jf.witness_sha;
        lj_json["mfbdSha256"] = jf.mfbd_sha;
        lj_json["publics"] = to_hex(p.stream);
        lj_json["anchor"] = ref_json(p.range.anchor);
        lj_json["terminal"] = ref_json(p.range.terminal);
        if (p.steps) lj_json["steps"] = *p.steps;
        if (auto r = write_atomic(d / "leaf.json", lj_json.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return stop("failed", r.error().message);
        json e = base_event("leaf", "done", sp);
        e["block"] = n;
        e["blockHash"] = to_hex(jf.facts.hash);
        e["gasUsed"] = jf.facts.gas_used;
        e["txCount"] = jf.facts.tx_count;
        if (p.steps) e["steps"] = *p.steps;
        e["inputBytes"] = jf.mfbd_bytes;
        e["outputBytes"] = kStreamBytes;
        proof_fields(e, *saved);
        events_.emit(std::move(e));
        arts.push_back(*saved);
    }
    return true;
}

bool Driver::fold_valid(const TNode& n, const ProofArtifact& l, const ProofArtifact& r, ProofArtifact* art) const {
    auto a = pstore_.load(o_.backend, Stage::fold, n.a, n.b);
    if (!a || !tag_ok(Stage::fold, n.a, n.b)) return false;
    auto want = zilk::rollup::fold(to_slots(l.publics), to_slots(r.publics), o_.chain_id);
    if (!want || to_stream(*want) != a->publics) return false;
    if (!backend_->verify(*a)) return false;
    *art = *a;
    return true;
}

Result<json> Driver::calldata_json(const ProofArtifact& wrapped) const {
    auto c = export_calldata(wrapped);
    if (!c) return std::unexpected(c.error());
    return json::parse(calldata_to_json(*c));
}

int Driver::finish(int code, const std::string& note) {
    if (const int sig = ScopedStopHandlers::stop_signal(); code != 0 && sig > 0) code = 128 + sig;
    if (!events_open_) {
        drop_outputs();
        return code == 0 ? 1 : code;
    }
    if (code == 0 && events_.failed()) {
        drop_outputs();
        return 1;
    }
    json e = base_event("run", code == 0 ? "done" : "stopped", run_span_);
    if (!note.empty()) e["error"] = note;
    if (o_.stop_after_leaf) e["stopAfter"] = "leaf";
    if (!range_id_.empty()) e["rangeId"] = range_id_;
    if (code != 0) e["removedOutputs"] = drop_outputs();
    events_.emit(std::move(e));
    if (code == 0 && events_.failed()) {
        drop_outputs();
        return 1;
    }
    return code;
}

int Driver::run() {
    std::error_code ec;
    fs::create_directories(o_.store, ec);
    const int lock_fd = ::open((o_.store / "driver.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lock_fd < 0 || ::flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        err_ << "error: store " << o_.store.string() << " is locked by another z6m_rollup\n";
        if (lock_fd >= 0) ::close(lock_fd);
        return 3;
    }
    struct Unlock {
        int fd;
        ~Unlock() { ::close(fd); }
    } unlock{lock_fd};
    try {
        return run_locked();
    } catch (const std::exception& e) {
        err_ << "error: " << e.what() << "\n";
        return finish(1, std::string("exception: ") + e.what());
    } catch (...) {
        err_ << "error: unknown exception\n";
        return finish(1, "unknown exception");
    }
}

int Driver::run_locked() {
    std::error_code ec;
    if (auto r = events_.open(o_.store / "events.jsonl"); !r) {
        err_ << "error: " << r.error().message << "\n";
        return finish(1, r.error().message);
    }
    events_open_ = true;
    events_.set_err(&err_);
    BackendConfig cfg = o_.keys;
    cfg.chain_id = o_.chain_id;
    cfg.work_dir = chain_dir_ / "work";
    cfg.stop = [this] { return ScopedStopHandlers::stop_requested() || cancel_ahead_.load(); };
    // A hook could hide a skipped verify.
    cfg.defer_fold_verify = !o_.backend_hook && !o_.no_pipeline;
    fs::create_directories(cfg.work_dir, ec);
    auto be = make_backend(o_.backend, cfg);
    if (!be) {
        err_ << "error: " << be.error().message << "\n";
        return finish(2, be.error().message);
    }
    backend_ = std::move(*be);
    if (o_.backend_hook) backend_ = o_.backend_hook(std::move(backend_));
    json hw = probe_hardware(cfg.work_dir / "hardware", backend_->tool());
    hardware_id_ = hardware_id(hw);
    if (!backend_->hardware_id().empty()) {
        hardware_id_ = std::string(backend_->hardware_id());
        auto remote = json::parse(backend_->hardware_json(), nullptr, false);
        json local = std::move(hw);
        hw = remote.is_object() ? remote : json{{"gpus", json::array()}};
        hw["hardwareId"] = hardware_id_;
        hw["proverUrl"] = o_.keys.prover_url;
        hw["local"] = std::move(local);
    }
    if (auto r = write_atomic(o_.store / "hardware.json", hw.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r)
        err_ << "warning: " << r.error().message << "\n";
    sweep_stray_temps();

    if (o_.keys.witness_generator.empty()) {
        const Span ws;
        json w = base_event("run", "warning", ws);
        w["event"] = "warning";
        w["code"] = "no_witness_generator";
        w["message"] = "circuit cross-check of folds is skipped";
        events_.emit(std::move(w));
        err_ << "warning: no --witness-generator, circuit cross-check of folds is skipped\n";
    }

    run_span_ = Span();

    if (auto bad = check_reorg()) {
        err_ << "error: " << *bad << "\n";
        return finish(1, *bad);
    }
    if (o_.range_job) return range_job_run();
    std::vector<std::optional<JobFacts>> wf;
    std::vector<std::string> werr;
    witness_phase(wf, werr);
    std::vector<JobFacts> facts;
    for (size_t i = 0; i < wf.size(); ++i) {
        if (!wf[i]) {
            err_ << "block " << (o_.from + i) << " stops the range (witness): " << werr[i] << "\n";
            // blocks before the failing one still get their leaves
            std::vector<ProofArtifact> arts;
            leaf_phase(facts, arts);
            return finish(1, "witness for block " + std::to_string(o_.from + i) + ": " + werr[i]);
        }
        facts.push_back(*wf[i]);
    }
    std::vector<ProofArtifact> arts;
    if (!leaf_phase(facts, arts)) return finish(1, ScopedStopHandlers::stop_requested() ? "interrupted" : "a block is not provable");
    if (o_.point_hook) o_.point_hook("after_leaves");
    if (o_.stop_after_leaf) {
        out_ << "range " << o_.from << "-" << o_.to << " leaf=" << tag_ << " backend=" << o_.backend << " stopped after leaf\n";
        return finish(0, "");
    }

    // Tree
    std::vector<TNode> nodes;
    std::vector<std::vector<size_t>> levels;
    std::vector<size_t> cur;
    for (size_t i = 0; i < arts.size(); ++i) {
        nodes.push_back({o_.from + i - 1, o_.from + i, kNone, kNone});
        cur.push_back(i);
    }
    levels.push_back(cur);
    while (cur.size() > 1) {
        std::vector<size_t> next;
        for (size_t i = 0; i < cur.size(); i += 2) {
            if (i + 1 < cur.size()) {
                nodes.push_back({nodes[cur[i]].a, nodes[cur[i + 1]].b, cur[i], cur[i + 1]});
                next.push_back(nodes.size() - 1);
            } else {
                next.push_back(cur[i]);
            }
        }
        cur = next;
        levels.push_back(cur);
    }
    const size_t root = cur[0];
    std::function<json(size_t)> shape = [&](size_t i) {
        json j{{"anchor", nodes[i].a}, {"terminal", nodes[i].b}};
        if (nodes[i].left != kNone) j["children"] = json::array({shape(nodes[i].left), shape(nodes[i].right)});
        return j;
    };
    json tree;
    tree["chainId"] = o_.chain_id;
    tree["from"] = o_.from;
    tree["to"] = o_.to;
    tree["backend"] = o_.backend;
    tree["leaf"] = tag_;
    tree["levels"] = json::array();
    for (const auto& lv : levels) {
        json l = json::array();
        for (size_t i : lv) l.push_back(range_name(nodes[i].a, nodes[i].b));
        tree["levels"].push_back(l);
    }
    tree["root"] = shape(root);
    auto existing = read_json(range_dir() / "tree.json");
    if (!existing || *existing != tree)
        if (auto r = write_atomic(range_dir() / "tree.json", tree.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) {
            err_ << "error: " << r.error().message << "\n";
            return finish(1, r.error().message);
        }

    // A deferred verify overlaps the next step.
    std::vector<ProofArtifact> node_art(nodes.size());
    for (size_t i = 0; i < arts.size(); ++i) node_art[i] = arts[i];
    struct PendingVerify {
        size_t node = 0;
        json event;
        std::future<std::pair<Result<void>, uint64_t>> result;
    };
    std::optional<PendingVerify> pending;
    // Empty: fold verified, tagged and its event emitted.
    auto settle = [&]() -> std::string {
        if (!pending) return "";
        PendingVerify pv = std::move(*pending);
        pending.reset();
        const TNode& n = nodes[pv.node];
        const auto w0 = std::chrono::steady_clock::now();
        auto [v, ms] = pv.result.get();
        const auto waited = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - w0).count());
        json e = std::move(pv.event);
        std::string bad;
        const bool interrupted = !v && ScopedStopHandlers::stop_requested();
        if (interrupted) bad = "interrupted";
        else if (!v) bad = "fresh fold fails verify: " + v.error().message;
        else if (auto t = write_tag(Stage::fold, n.a, n.b); !t) bad = t.error().message;
        e["verifyMs"] = ms;
        e["verifyWaitMs"] = waited;
        if (!bad.empty()) {
            e["result"] = interrupted ? "interrupted" : "failed";
            e["error"] = bad;
            events_.emit(std::move(e));
            err_ << "fold " << range_name(n.a, n.b) << " failed: " << bad << "\n";
            return "fold " + range_name(n.a, n.b) + ": " + bad;
        }
        events_.emit(std::move(e));
        return "";
    };
    for (size_t i = arts.size(); i < nodes.size(); ++i) {
        const TNode& n = nodes[i];
        const ProofArtifact& l = node_art[n.left];
        const ProofArtifact& r = node_art[n.right];
        Span sp;
        ProofArtifact art;
        auto ev = [&](std::string_view result) {
            json e = base_event("fold", result, sp);
            e["anchorNumber"] = n.a;
            e["terminalNumber"] = n.b;
            set_terminal_hash(e, r);
            e["left"] = range_name(nodes[n.left].a, nodes[n.left].b);
            e["right"] = range_name(nodes[n.right].a, nodes[n.right].b);
            return e;
        };
        if (fold_valid(n, l, r, &art)) {
            if (auto bad = settle(); !bad.empty()) return finish(1, bad);
            json e = ev("skipped");
            proof_fields(e, art);
            events_.emit(std::move(e));
            node_art[i] = art;
            continue;
        }
        auto stop = [&](const std::string& reason) {
            settle();  // the earlier fold's event first
            json e = ev(reason == "interrupted" ? "interrupted" : "failed");
            e["error"] = reason;
            events_.emit(std::move(e));
            err_ << "fold " << range_name(n.a, n.b) << " failed: " << reason << "\n";
            return finish(1, "fold " + range_name(n.a, n.b) + ": " + reason);
        };
        if (ScopedStopHandlers::stop_requested()) return stop("interrupted");
        clear_tag(Stage::fold, n.a, n.b);
        const auto f0 = std::chrono::steady_clock::now();
        auto folded = backend_->fold(l, r);
        const auto fold_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - f0).count());
        if (auto bad = settle(); !bad.empty()) return finish(1, bad);
        if (!folded) return stop(folded.error().message);
        folded->timing["foldMs"] = folded->timing.contains("verifyMs") ? fold_ms - std::min(fold_ms, folded->timing["verifyMs"]) : fold_ms;
        auto saved = pstore_.save(*folded);
        if (!saved) return stop(saved.error().message);
        json e = ev("done");
        std::error_code sz;
        e["inputBytes"] = fs::file_size(l.blob, sz) + fs::file_size(r.blob, sz);
        e["outputBytes"] = fs::file_size(saved->blob, sz);
        proof_fields(e, *saved);
        node_art[i] = *saved;
        if (backend_->defers_fold_verify()) {
            ProofArtifact a = *saved;
            pending = PendingVerify{i, std::move(e), std::async(std::launch::async, [this, a] {
                                        block_stop_signals();
                                        const auto v0 = std::chrono::steady_clock::now();
                                        auto v = backend_->verify(a);
                                        return std::pair{std::move(v), static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                                               std::chrono::steady_clock::now() - v0)
                                                                               .count())};
                                    })};
            continue;
        }
        if (auto t = write_tag(Stage::fold, n.a, n.b); !t) return stop(t.error().message);
        events_.emit(std::move(e));
    }

    // Wrap
    const ProofArtifact& top = node_art[root];
    const bool aggregate = arts.size() > 1;
    const uint64_t ra = nodes[root].a, rb = nodes[root].b;
    const std::string wrapper = o_.backend == "mock" ? "mock" : "pilfflonk";
    ProofArtifact wrapped;
    {
        Span sp;
        auto ev = [&](std::string_view result) {
            json e = base_event("wrap", result, sp);
            e["anchorNumber"] = ra;
            e["terminalNumber"] = rb;
            e["isAggregate"] = aggregate;
            set_terminal_hash(e, top);
            return e;
        };
        auto loaded = pstore_.load(o_.backend, Stage::wrap, ra, rb);
        const bool cached = loaded && tag_ok(Stage::wrap, ra, rb) && loaded->publics == top.publics &&
                            loaded->is_aggregate == aggregate && loaded->wrapper_id == wrapper;
        if (cached)
            if (auto bad = settle(); !bad.empty()) return finish(1, bad);
        if (cached && backend_->verify(*loaded)) {
            wrapped = *loaded;
            json e = ev("skipped");
            proof_fields(e, wrapped);
            events_.emit(std::move(e));
        } else {
            auto stop = [&](const std::string& reason) {
                json e = ev("failed");
                e["error"] = reason;
                events_.emit(std::move(e));
                err_ << "wrap failed: " << reason << "\n";
                return finish(1, "wrap: " + reason);
            };
            clear_tag(Stage::wrap, ra, rb);
            const auto w0 = std::chrono::steady_clock::now();
            auto w = backend_->wrap(top, wrapper);
            const auto wrap_ms = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - w0).count());
            if (auto bad = settle(); !bad.empty()) return finish(1, bad);
            if (!w) return stop(w.error().message);
            w->timing["wrapMs"] = w->timing.contains("verifyMs") ? wrap_ms - std::min(wrap_ms, w->timing["verifyMs"]) : wrap_ms;
            auto saved = pstore_.save(*w);
            if (!saved) return stop(saved.error().message);
            if (auto t = write_tag(Stage::wrap, ra, rb); !t) return stop(t.error().message);
            wrapped = *saved;
            json e = ev("done");
            std::error_code sz;
            e["inputBytes"] = fs::file_size(top.blob, sz);
            e["outputBytes"] = fs::file_size(wrapped.blob, sz);
            proof_fields(e, wrapped);
            events_.emit(std::move(e));
        }
    }

    // Anchor and calldata
    auto anchor_range = artifact_range(arts.front(), o_.chain_id);
    if (!anchor_range) {
        err_ << "error: " << anchor_range.error().message << "\n";
        return finish(1, anchor_range.error().message);
    }
    if (const int rc = calldata_stage(wrapped, anchor_range->anchor, aggregate, ra, rb); rc != 0) return rc;
    out_ << "range " << o_.from << "-" << o_.to << " leaf=" << tag_ << " backend=" << o_.backend << "\n";
    out_ << "calldata: " << (range_dir() / "calldata.json").string() << "\n";
    out_ << "anchor: " << (range_dir() / "anchor.json").string() << "\n";
    out_ << "tree: " << (range_dir() / "tree.json").string() << "\n";
    return finish(0, "");
}

int Driver::calldata_stage(const ProofArtifact& wrapped, const BlockRef& anchor_ref, bool aggregate, uint64_t ra, uint64_t rb) {
    auto cd = calldata_json(wrapped);
    if (!cd) {
        err_ << "error: " << cd.error().message << "\n";
        return finish(1, cd.error().message);
    }
    json anchor = ref_json(anchor_ref);
    anchor["chainId"] = o_.chain_id;
    anchor["leaf"] = tag_;
    json calldata = *cd;
    calldata["leaf"] = tag_;
    {
        Span sp;
        auto ev = [&](std::string_view result) {
            json e = base_event("calldata", result, sp);
            e["anchorNumber"] = ra;
            e["terminalNumber"] = rb;
            e["isAggregate"] = aggregate;
            set_terminal_hash(e, wrapped);
            return e;
        };
        auto have = read_json(range_dir() / "calldata.json");
        auto have_anchor = read_json(range_dir() / "anchor.json");
        auto stored = pstore_.load_calldata(o_.backend, ra, rb);
        const bool anchor_ok = have_anchor && *have_anchor == anchor;
        if (have && *have == calldata && anchor_ok && stored && tag_ok(Stage::calldata, ra, rb)) {
            json e = ev("skipped");
            size_fields(e, wrapped);
            events_.emit(std::move(e));
        } else {
            auto stop = [&](const std::string& reason) {
                json e = ev("failed");
                e["error"] = reason;
                events_.emit(std::move(e));
                err_ << "calldata failed: " << reason << "\n";
                return finish(1, "calldata: " + reason);
            };
            std::error_code rm;
            fs::remove(range_dir() / "calldata.json", rm);
            clear_tag(Stage::calldata, ra, rb);
            if (!anchor_ok)
                if (auto r = write_atomic(range_dir() / "anchor.json", anchor.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return stop(r.error().message);
            auto c = export_calldata(wrapped);
            if (!c) return stop(c.error().message);
            if (auto r = pstore_.save_calldata(*c, ra, rb); !r) return stop(r.error().message);
            if (auto t = write_tag(Stage::calldata, ra, rb); !t) return stop(t.error().message);
            if (auto r = write_atomic(range_dir() / "calldata.json", calldata.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return stop(r.error().message);
            json e = ev("done");
            e["outputBytes"] = fs::file_size(range_dir() / "calldata.json", rm);
            e["calldataMs"] = e["durationMs"];
            size_fields(e, wrapped);
            events_.emit(std::move(e));
        }
    }
    return 0;
}

Driver::LocalLeaf Driver::local_leaf(uint64_t n, const JobFacts& jf, const BlockRef* anchor) {
    LocalLeaf out;
    const fs::path d = job_dir(n);
    auto valid = [&](const Stream& s) -> std::string {
        auto range = decode(s, o_.chain_id);
        if (!range) return "leaf stream does not decode: " + std::string(to_string(range.error()));
        if (range->terminal.number != n || range->anchor.number + 1 != n || range->terminal.hash != jf.facts.hash ||
            range->terminal.state_root != jf.facts.state_root || range->anchor.hash != jf.facts.parent_hash)
            return "leaf stream does not describe block " + std::to_string(n) + " of its witness";
        if (anchor && range->anchor != *anchor) return "leaf stream anchor is not the parent header of block " + std::to_string(n);
        return "";
    };
    auto j = read_json(d / "leaf.json");
    auto cached = read_file(d / "leaf.stream");
    if (j && cached && cached->size() == kStreamBytes && j->value("leaf", "") == tag_ && j->value("backend", "") == o_.backend &&
        j->value("witnessSha256", "") == jf.witness_sha && j->value("mfbdSha256", "") == jf.mfbd_sha &&
        j->value("streamSha256", "") == sha256_hex(*cached)) {
        std::memcpy(out.stream.data(), cached->data(), kStreamBytes);
        if (valid(out.stream).empty()) {
            out.cached = true;
            if (j->contains("steps") && (*j)["steps"].is_number_unsigned()) out.steps = (*j)["steps"].get<uint64_t>();
            return out;
        }
    }
    std::error_code ec;
    fs::remove(d / "leaf.json", ec);
    LeafJob lj;
    lj.mfbd = d / "block.mfbd";
    lj.witness_json = d / "witness.json";
    if (jf.witness_bytes == 0) fs::remove(lj.witness_json, ec);
    lj.out = d / "leaf.stream";
    lj.chain_id = o_.chain_id;
    lj.steps = &out.steps;
    lj.cancel = &cancel_ahead_;
    const auto x0 = std::chrono::steady_clock::now();
    auto stream = leaf_.run(lj);
    out.ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - x0).count());
    if (!stream) {
        out.result = stream.error().kind == LeafErrorKind::interrupted ? "interrupted" : "not_provable";
        out.error = std::string(to_string(stream.error().kind)) + ": " + stream.error().message +
                    (stream.error().stderr_tail.empty() ? "" : " | " + stream.error().stderr_tail);
        return out;
    }
    out.stream = *stream;
    if (auto bad = valid(out.stream); !bad.empty()) {
        out.result = "not_provable";
        out.error = bad;
    }
    return out;
}

int Driver::range_job_run() {
    auto* rp = dynamic_cast<RangeProver*>(backend_.get());
    if (rp == nullptr) return finish(2, "--range-job needs the remote zisk backend (--prover-url)");
    const size_t count = static_cast<size_t>(o_.to - o_.from + 1);
    const auto run_t0 = std::chrono::steady_clock::now();
    auto ms_since = [](std::chrono::steady_clock::time_point t) {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t).count());
    };
    auto range_event = [&](std::string_view result, const Span& sp) {
        json e = base_event("range", result, sp);
        e["rangeId"] = range_id_;
        e["size"] = count;
        return e;
    };
    const Span open_span;
    auto opened = rp->open_range(o_.from, count);
    if (!opened) {
        json e = range_event("failed", open_span);
        e["error"] = opened.error().message;
        events_.emit(std::move(e));
        err_ << "error: " << opened.error().message << "\n";
        return finish(1, opened.error().message);
    }
    range_id_ = *opened;
    if (auto r = write_atomic(range_dir() / "range_job.json", json{{"rangeId", range_id_}, {"from", o_.from}, {"to", o_.to}}.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r)
        err_ << "warning: " << r.error().message << "\n";
    events_.emit(range_event("open", open_span));

    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::optional<JobFacts>> facts(count);
    std::vector<std::optional<LocalLeaf>> local(count);
    std::vector<std::map<std::string, uint64_t>> put_timing(count);
    std::vector<Span> put_span(count);
    std::string fatal, fatal_result, fatal_kind;
    std::atomic<bool> abort{false};
    auto set_fatal = [&](std::string_view kind, std::string_view result, const std::string& why) {
        {
            std::lock_guard lock(mu);
            if (fatal.empty()) {
                fatal = why;
                fatal_result = std::string(result);
                fatal_kind = std::string(kind);
            }
        }
        abort = true;
        cancel_ahead_.store(true);
        cv.notify_all();
    };
    uint64_t first_put_wall = 0;
    std::optional<std::chrono::steady_clock::time_point> first_put;

    std::thread feeder([&] {
        block_stop_signals();
        for (size_t i = 0; i < count && !abort; ++i) {
            const uint64_t n = o_.from + i;
            Span sp;
            json ev;
            bool skipped = false;
            Result<JobFacts> r = fail("unset");
            try {
                r = ScopedStopHandlers::stop_requested() ? Result<JobFacts>(fail("interrupted")) : do_witness(n, &skipped, sp, ev);
            } catch (const std::exception& ex) {
                r = fail(std::string("exception: ") + ex.what());
            }
            const bool stopped = !r && ScopedStopHandlers::stop_requested();
            json e = base_event("witness", r ? (skipped ? "skipped" : "done") : (stopped ? "interrupted" : "failed"), sp);
            e.merge_patch(ev);
            e["block"] = n;
            e["rangeId"] = range_id_;
            if (r) {
                e["blockHash"] = to_hex(r->facts.hash);
                e["gasUsed"] = r->facts.gas_used;
                e["txCount"] = r->facts.tx_count;
            } else {
                e["error"] = r.error().message;
            }
            events_.emit(std::move(e));
            if (!r) {
                err_ << "block " << n << " stops the range (witness): " << r.error().message << "\n";
                set_fatal("witness", stopped ? "interrupted" : "failed", "witness for block " + std::to_string(n) + ": " + r.error().message);
                break;
            }
            auto mfbd = read_file(job_dir(n) / "block.mfbd");
            const Span ps;
            auto put = mfbd ? rp->put_range_block(range_id_, n, r->facts.hash, *mfbd) : Result<RangeProver::Put>(fail("cannot read block.mfbd"));
            if (!put) {
                set_fatal("leaf", ScopedStopHandlers::stop_requested() ? "interrupted" : "failed",
                          "upload of block " + std::to_string(n) + ": " + put.error().message);
                break;
            }
            std::lock_guard lock(mu);
            if (!first_put) {
                first_put = std::chrono::steady_clock::now();
                first_put_wall = ms_since(run_t0);
            }
            facts[i] = *r;
            put_timing[i] = put->timing;
            put_span[i] = ps;
            cv.notify_all();
        }
        source_.release_connections();
    });
    std::thread executor([&] {
        block_stop_signals();
        for (size_t i = 0; i < count; ++i) {
            JobFacts jf;
            {
                std::unique_lock lock(mu);
                cv.wait(lock, [&] { return abort.load() || facts[i].has_value(); });
                if (abort) return;
                jf = *facts[i];
            }
            const uint64_t n = o_.from + i;
            std::optional<BlockRef> anchor;
            if (i == 0) {
                std::string why;
                anchor = first_anchor(jf, &why);
                if (!anchor) {
                    set_fatal("leaf", "not_provable", "block " + std::to_string(n) + ": " + why);
                    return;
                }
            }
            LocalLeaf l;
            try {
                l = local_leaf(n, jf, anchor ? &*anchor : nullptr);
            } catch (const std::exception& ex) {
                l.result = "failed";
                l.error = std::string("exception: ") + ex.what();
            }
            if (!l.error.empty()) {
                set_fatal("leaf", l.result, "block " + std::to_string(n) + ": " + l.error);
                return;
            }
            std::lock_guard lock(mu);
            local[i] = l;
        }
    });

    // Lazy block proof fetch into the local proof store; lo..hi are the blocks one proof covers.
    struct FetchItem {
        size_t lo = 0, hi = 0;
        std::string entry;
        Stream want{};
    };
    std::deque<FetchItem> fetch_q;
    bool fetch_done = false;
    std::string fetch_error;
    std::thread fetcher([&] {
        block_stop_signals();
        for (;;) {
            FetchItem job;
            {
                std::unique_lock lock(mu);
                cv.wait(lock, [&] { return fetch_done || !fetch_q.empty(); });
                if (fetch_q.empty()) return;
                job = std::move(fetch_q.front());
                fetch_q.pop_front();
            }
            const size_t i = job.hi;
            const uint64_t n = o_.from + i, anchor_n = o_.from + job.lo - 1;
            const size_t k_blocks = job.hi - job.lo + 1;
            const Stream& want = job.want;
            const Span sp;
            const json entry = json::parse(job.entry);
            auto have = pstore_.load(o_.backend, Stage::leaf, anchor_n, n);
            if (have && have->remote_job == entry.value("jobId", "") && have->publics == want && tag_ok(Stage::leaf, anchor_n, n)) continue;
            clear_tag(Stage::leaf, anchor_n, n);
            auto art = rp->fetch_range_block(range_id_, job.entry, want);
            Result<ProofArtifact> saved = art ? pstore_.save(*art) : Result<ProofArtifact>(std::unexpected(art.error()));
            Result<void> tagged = saved ? write_tag(Stage::leaf, anchor_n, n) : Result<void>(std::unexpected(saved.error()));
            for (size_t k = job.lo; tagged && k <= job.hi; ++k) {
                const uint64_t bn = o_.from + k;
                const bool top = k == job.hi;
                const Stream& bs = top ? want : local[k]->stream;
                auto range = decode(bs, o_.chain_id);
                json lj;
                lj["block"] = bn;
                lj["leaf"] = tag_;
                lj["backend"] = o_.backend;
                lj["streamSha256"] = sha256_hex(std::span<const uint8_t>(bs.data(), bs.size()));
                lj["witnessSha256"] = facts[k]->witness_sha;
                lj["mfbdSha256"] = facts[k]->mfbd_sha;
                lj["publics"] = to_hex(bs);
                if (range) {
                    lj["anchor"] = ref_json(range->anchor);
                    lj["terminal"] = ref_json(range->terminal);
                }
                if (local[k]->steps) lj["steps"] = *local[k]->steps;
                if (k_blocks > 1) {
                    lj["proofFirst"] = o_.from + job.lo;
                    lj["proofLast"] = n;
                    lj["proofBlocks"] = k_blocks;
                }
                lj["rangeId"] = range_id_;
                tagged = write_atomic(job_dir(bn) / "leaf.json", lj.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n");
            }
            json e = base_event("proof_fetch", tagged ? "done" : "failed", sp);
            e["event"] = "proof_fetch";
            e["block"] = n;
            e["firstBlock"] = o_.from + job.lo;
            e["lastBlock"] = n;
            e["blocks"] = k_blocks;
            e["rangeId"] = range_id_;
            if (entry.contains("gpu") && entry["gpu"].is_number_integer()) e["gpu"] = entry["gpu"];
            if (art) {
                e["remoteJob"] = art->remote_job;
                for (const auto& [k, v] : art->timing) e[k] = v;
                if (art->local_inspect) e["localInspect"] = *art->local_inspect;
            }
            if (!tagged) {
                e["error"] = tagged.error().message;
                std::lock_guard lock(mu);
                if (fetch_error.empty()) fetch_error = "block " + std::to_string(n) + " proof fetch: " + tagged.error().message;
            }
            events_.emit(std::move(e));
        }
    });
    auto join_all = [&] {
        {
            std::lock_guard lock(mu);
            fetch_done = true;
        }
        cv.notify_all();
        if (feeder.joinable()) feeder.join();
        if (executor.joinable()) executor.join();
        if (fetcher.joinable()) fetcher.join();
    };
    auto stop_range = [&](std::string_view kind, std::string_view result, const std::string& why) {
        abort = true;
        cancel_ahead_.store(true);
        join_all();
        const Span sp;
        json e = base_event(kind, result, sp);
        e["rangeId"] = range_id_;
        e["error"] = why;
        events_.emit(std::move(e));
        json r = range_event(result == "interrupted" ? "interrupted" : "failed", run_span_);
        r["error"] = why;
        events_.emit(std::move(r));
        err_ << "range " << o_.from << "-" << o_.to << " stops (" << kind << " " << result << "): " << why << "\n";
        return finish(1, why);
    };

    std::vector<bool> leaf_seen(count, false);
    std::set<std::string> fold_seen;
    std::string version;
    std::optional<uint64_t> server_t0;  // server clock at this run's first status
    json last;
    const auto deadline = std::chrono::steady_clock::now() + o_.keys.zisk_timeout * static_cast<int64_t>(count + 2);
    bool waiting_local = false;
    for (;;) {
        if (ScopedStopHandlers::stop_requested()) return stop_range("range", "interrupted", "interrupted");
        std::string f_why, f_res, f_kind;
        {
            std::lock_guard lock(mu);
            f_why = fatal;
            f_res = fatal_result;
            f_kind = fatal_kind;
        }
        // join_all takes mu, so act outside it.
        if (!f_why.empty()) {
            if (f_kind == "witness") {
                abort = true;
                join_all();
                json r = range_event("failed", run_span_);
                r["error"] = f_why;
                events_.emit(std::move(r));
                return finish(1, f_why);
            }
            return stop_range(f_kind, f_res, f_why);
        }
        if (std::chrono::steady_clock::now() > deadline) return stop_range("range", "failed", "range job timed out");
        auto st = rp->range_status(range_id_, version, waiting_local ? 1 : 20);
        if (!st) {
            if (ScopedStopHandlers::stop_requested()) continue;
            err_ << "warning: range status: " << st.error().message << " (retrying)\n";
            std::this_thread::sleep_for(std::chrono::seconds(1));
            continue;
        }
        last = json::parse(*st, nullptr, false);
        if (!last.is_object()) continue;
        version = last.value("version", "");
        if (!server_t0 && last.contains("serverNowMs") && last["serverNowMs"].is_number_unsigned())
            server_t0 = last["serverNowMs"].get<uint64_t>();
        waiting_local = false;
        const json& blocks = last["blocks"];
        for (size_t i = 0; i < count && i < blocks.size(); ++i) {
            const json& b = blocks[i];
            if (leaf_seen[i] || b.value("state", "") != "done") continue;
            const uint64_t pf = b.value("proofFirst", o_.from + i), pl = b.value("proofLast", o_.from + i);
            if (pf < o_.from || pl < pf || pl > o_.to || o_.from + i < pf || o_.from + i > pl)
                return stop_range("leaf", "failed", "block " + std::to_string(o_.from + i) + ": the block proof span is malformed");
            const size_t lo = static_cast<size_t>(pf - o_.from), hi = static_cast<size_t>(pl - o_.from);
            std::vector<LocalLeaf> ls;
            std::vector<JobFacts> jfs;
            Span sp;
            {
                std::lock_guard lock(mu);
                for (size_t k = lo; k <= hi && local[k] && facts[k]; ++k) {
                    ls.push_back(*local[k]);
                    jfs.push_back(*facts[k]);
                }
                sp = put_span[hi];
            }
            if (ls.size() != hi - lo + 1) {
                waiting_local = true;
                continue;
            }
            const size_t k_blocks = hi - lo + 1;
            const uint64_t n = o_.from + hi;
            Slots acc = to_slots(ls.front().stream);
            for (size_t k = 1; k < k_blocks; ++k) {
                auto f = zilk::rollup::fold(acc, to_slots(ls[k].stream), o_.chain_id);
                if (!f) return stop_range("leaf", "failed", "blocks " + std::to_string(pf) + ".." + std::to_string(pl) + ": the emulator streams do not chain at block " + std::to_string(pf + k));
                acc = *f;
            }
            const Stream want = to_stream(acc);
            if (b.value("publics", "") != to_hex(want))
                return stop_range("leaf", "failed", (k_blocks == 1 ? "block " + std::to_string(n) : "blocks " + std::to_string(pf) + ".." + std::to_string(pl)) +
                                                        ": block proof publics differ from the emulator stream");
            for (size_t k = lo; k <= hi; ++k)
                if (blocks[k].value("hash", "") != to_hex(jfs[k - lo].facts.hash))
                    return stop_range("leaf", "failed", "block " + std::to_string(o_.from + k) + ": the server holds another block hash");
            for (size_t k = lo; k <= hi; ++k) leaf_seen[k] = true;
            json e = base_event("leaf", earlier_than(b, server_t0) ? "skipped" : "done", sp);
            e["block"] = n;
            e["firstBlock"] = pf;
            e["lastBlock"] = pl;
            e["blocks"] = k_blocks;
            e["blockHash"] = to_hex(jfs.back().facts.hash);
            uint64_t gas = 0, txs = 0, in_bytes = 0, local_ms = 0, local_steps = 0;
            bool all_steps = true, any_uncached = false;
            json block_steps = json::array();
            for (size_t k = 0; k < k_blocks; ++k) {
                gas += jfs[k].facts.gas_used;
                txs += jfs[k].facts.tx_count;
                in_bytes += jfs[k].mfbd_bytes;
                if (!ls[k].cached) {
                    local_ms += ls[k].ms;
                    any_uncached = true;
                }
                all_steps = all_steps && ls[k].steps.has_value();
                local_steps += ls[k].steps.value_or(0);
                block_steps.push_back(ls[k].steps ? json(*ls[k].steps) : json(nullptr));
            }
            e["gasUsed"] = gas;
            e["txCount"] = txs;
            e["inputBytes"] = in_bytes;
            e["outputBytes"] = kStreamBytes;
            e["rangeId"] = range_id_;
            if (b.contains("steps") && b["steps"].is_number_unsigned()) e["steps"] = b["steps"];
            else if (all_steps) e["steps"] = local_steps;
            if (k_blocks > 1) e["blockSteps"] = block_steps;
            remote_entry_fields(e, b, last);
            if (any_uncached) e["localExecuteMs"] = local_ms;
            for (size_t k = lo; k <= hi; ++k)
                for (const auto& [key, v] : put_timing[k]) e[key] = e.contains(key) && k > lo ? json(e[key].get<uint64_t>() + v) : json(v);
            if (e.contains("uploadMs") && e.contains("uploadBytes") && e["uploadMs"].get<uint64_t>() > 0)
                e["uploadMBps"] = std::round(static_cast<double>(e["uploadBytes"].get<uint64_t>()) / 1e3 / e["uploadMs"].get<double>() * 100) / 100;
            events_.emit(std::move(e));
            {
                std::lock_guard lock(mu);
                fetch_q.push_back({lo, hi, b.dump(), want});
            }
            cv.notify_all();
        }
        const json& folds = last["folds"];
        for (size_t k = 0; k < folds.size(); ++k) {
            const json& f = folds[k];
            // Wait for the CPU check so the event carries verifyMs.
            const std::string key = std::to_string(f.value("anchor", uint64_t{0})) + "-" + std::to_string(f.value("terminal", uint64_t{0}));
            if (fold_seen.contains(key) || f.value("state", "") != "done" || f.value("verify", "") == "pending") continue;
            fold_seen.insert(key);
            const Span sp;
            json e = base_event("fold", earlier_than(f, server_t0) ? "skipped" : "done", sp);
            e["anchorNumber"] = f.value("anchor", uint64_t{0});
            e["terminalNumber"] = f.value("terminal", uint64_t{0});
            e["left"] = f.value("left", "");
            e["right"] = f.value("right", "");
            e["level"] = f.value("level", 0u);
            e["rangeId"] = range_id_;
            remote_entry_fields(e, f, last);
            e["localInspect"] = false;
            if (f.contains("stageMs") && f["stageMs"].is_object()) e["foldMs"] = f["stageMs"].value("aggregate", uint64_t{0});
            events_.emit(std::move(e));
        }
        const std::string state = last.value("state", "");
        if (state == "failed" || state == "dropped") {
            const std::string why = "server range " + state + ": " + last.value("error", std::string("no reason"));
            std::string kind = "range";
            if (why.find("verify of ") != std::string::npos) kind = "verify";
            return stop_range(kind, "failed", why);
        }
        if (state == "done") {
            bool all = true;
            for (bool s : leaf_seen) all = all && s;
            if (all) break;
            waiting_local = true;
        }
    }
    if (source_.tracks_canonical_chain()) {
        JobFacts top;
        {
            std::lock_guard lock(mu);
            top = *facts.back();
        }
        auto h = source_.header(o_.to);
        if (h && h->hash != top.facts.hash)
            return stop_range("range", "failed", "reorg_detected: block " + std::to_string(o_.to) + " is now " + to_hex(h->hash) +
                                                     "; rerun to prove the new chain");
    }
    {
        std::lock_guard lock(mu);
        fetch_done = true;
    }
    cv.notify_all();
    join_all();
    if (!fetch_error.empty()) return stop_range("leaf", "failed", fetch_error);

    std::vector<Stream> streams;
    for (const auto& l : local) streams.push_back(l->stream);
    Slots acc = to_slots(streams.front());
    for (size_t i = 1; i < streams.size(); ++i) {
        auto f = zilk::rollup::fold(acc, to_slots(streams[i]), o_.chain_id);
        if (!f) return stop_range("range", "failed", "expected range publics: fold rule rejects block " + std::to_string(o_.from + i));
        acc = *f;
    }
    const Stream expected = to_stream(acc);
    bool aggregate = count > 1;
    const uint64_t ra = o_.from - 1, rb = o_.to;
    ProofArtifact wrapped;
    {
        const Span sp;
        auto ev = [&](std::string_view result) {
            json e = base_event("wrap", result, sp);
            e["anchorNumber"] = ra;
            e["terminalNumber"] = rb;
            e["isAggregate"] = aggregate;
            e["rangeId"] = range_id_;
            return e;
        };
        auto w = rp->range_result(range_id_, expected, aggregate);
        if (w) aggregate = w->is_aggregate;
        if (!w) {
            json e = ev("failed");
            e["error"] = w.error().message;
            events_.emit(std::move(e));
            err_ << "range result refused: " << w.error().message << "\n";
            return finish(1, "range result: " + w.error().message);
        }
        clear_tag(Stage::wrap, ra, rb);
        auto saved = pstore_.save(*w);
        if (!saved) return finish(1, saved.error().message);
        if (auto t = write_tag(Stage::wrap, ra, rb); !t) return finish(1, t.error().message);
        wrapped = *saved;
        const json& wj = last["wrap"];
        json e = ev(earlier_than(wj, server_t0) ? "skipped" : "done");
        proof_fields(e, wrapped);
        set_terminal_hash(e, wrapped);
        if (wj.contains("stageMs") && wj["stageMs"].is_object()) {
            e["wrapMs"] = wj["stageMs"].value("wrap", uint64_t{0});
            e["verifyMs"] = wj["stageMs"].value("verify", uint64_t{0});
            if (wj["stageMs"].contains("gpuLock")) e["gpuLockMs"] = wj["stageMs"].value("gpuLock", uint64_t{0});
        }
        if (wj.contains("gpu") && wj["gpu"].is_number_integer()) e["gpu"] = wj["gpu"];
        events_.emit(std::move(e));
    }
    json tree = {{"chainId", o_.chain_id}, {"from", o_.from}, {"to", o_.to}, {"backend", o_.backend}, {"leaf", tag_},
                 {"rangeId", range_id_}, {"order", "binary-counter"}, {"leaves", json::array()}, {"folds", json::array()}};
    for (const auto& p : last["proofs"])
        tree["leaves"].push_back({{"anchor", p.value("first", uint64_t{0}) - 1}, {"terminal", p.value("last", uint64_t{0})},
                                  {"blocks", p.value("blocks", uint64_t{1})}});
    for (const auto& f : last["folds"])
        tree["folds"].push_back({{"anchor", f.value("anchor", uint64_t{0})}, {"terminal", f.value("terminal", uint64_t{0})},
                                 {"left", f.value("left", "")}, {"right", f.value("right", "")}});
    if (auto r = write_atomic(range_dir() / "tree.json", tree.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"); !r) return finish(1, r.error().message);
    auto anchor_range = decode(streams.front(), o_.chain_id);
    if (!anchor_range) return finish(1, "first block stream does not decode");
    if (const int rc = calldata_stage(wrapped, anchor_range->anchor, aggregate, ra, rb); rc != 0) return rc;
    json done = range_event("done", run_span_);
    for (const char* k : {"wallMs", "firstPutAtMs", "resultAtMs"})
        if (last.contains(k)) done[k == std::string("wallMs") ? "serverWallMs" : k] = last[k];
    done["firstPutMs"] = first_put_wall;
    done["clientWallMs"] = first_put ? ms_since(*first_put) : 0;
    uint64_t gpu = 0, lock_wait = 0;
    std::set<int64_t> cards;
    auto add_gpu = [&](const json& j) {
        if (j.contains("gpu") && j["gpu"].is_number_integer()) cards.insert(j["gpu"].get<int64_t>());
        if (!j.contains("stageMs") || !j["stageMs"].is_object()) return;
        for (const char* k : {"prove", "aggregate", "wrap", "start"}) gpu += j["stageMs"].value(k, uint64_t{0});
        lock_wait += j["stageMs"].value("gpuLock", uint64_t{0});
    };
    for (const auto& p : last["proofs"]) add_gpu(p);
    for (const auto& f : last["folds"]) add_gpu(f);
    add_gpu(last["wrap"]);
    done["gpuMs"] = gpu;
    done["gpuLockMs"] = lock_wait;
    done["gpus"] = cards;
    events_.emit(std::move(done));
    out_ << "range " << o_.from << "-" << o_.to << " leaf=" << tag_ << " backend=" << o_.backend << " rangeId=" << range_id_ << "\n";
    out_ << "calldata: " << (range_dir() / "calldata.json").string() << "\n";
    out_ << "anchor: " << (range_dir() / "anchor.json").string() << "\n";
    out_ << "tree: " << (range_dir() / "tree.json").string() << "\n";
    return finish(0, "");
}

constexpr const char* kUsage =
    "usage: z6m_rollup --chain chiado|gnosis --from A --to B --backend mock|zisk --store DIR\n"
    "                  [--witness-source node|rpc|dir] [--node URL | --rpc URL | --witness-dir DIR]\n"
    "                  (a --witness-dir holding index.jsonl is a node witness dump; --node is then its fallback)\n"
    "                  --leaf-cmd PATH [--leaf-arg ARG]... [--allow-fake-leaf]\n"
    "                  [--leaf-timeout SECONDS] [--rpc-concurrency N<=4] [--witness-generator PATH]\n"
    "                  [--stop-after leaf|calldata (default calldata; leaf: no fold, wrap or calldata)]\n"
    "                  (--keys-json FILE | --leaf-vk HEX --root-c HEX --recurser-vk HEX | --test-keys (mock))\n"
    "  zisk backend:    --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --leaf-elf PATH --aggregation-toml PATH\n"
    "                  [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N (3600)]\n"
    "                   [--zisk-version V (else keys.json zisk, else env ZISK_VERSION, else the build default)] [--zisk-resident Z6M_PROVER_ZISK [--zisk-resident-idle-s N (30)]]\n"
    "  remote zisk:     --prover-url http://127.0.0.1:PORT [--prover-poll-ms N (2000)] [--prover-url-allow-remote]\n"
    "                   [--prover-max-proof-mib N (64)] [--remote-no-local-inspect]\n"
    "                   [--prover zisk (zisk): the server's prover; Airbender is reached through the HTTP API only]\n"
    "                   [--no-pipeline: no upload ahead, fold verify not overlapped]\n"
    "                   [--range-job: one server-side range job (block proofs, folds, wrap on the server)]\n"
    "                  (no local ZisK tools; --zisk-timeout-s bounds each remote job)\n"
    "       z6m_rollup stage-report STORE [--from A --to B]\n"
    "exit codes: 0 done, 1 range not completed, 2 usage, 3 store locked\n";

}  // namespace

int run_slice(const DriverOptions& options, WitnessSource& source, LeafExecutor& leaf, std::ostream& out,
              std::ostream& err) {
    if (options.from == 0 || options.to < options.from) {
        err << "error: need 1 <= from <= to\n";
        return 2;
    }
    if (options.to - options.from >= kMaxRangeBlocks) {
        err << "error: range longer than " << kMaxRangeBlocks << " blocks\n";
        return 2;
    }
    if (chain_name_from_id(options.chain_id) == nullptr) {
        err << "error: unsupported chain id " << options.chain_id << "\n";
        return 2;
    }
    ensure_sigchld_default();
    const ScopedStopHandlers handlers;
    try {
        return Driver(options, source, leaf, out, err).run();
    } catch (const std::exception& e) {
        err << "error: " << e.what() << "\n";
        const int sig = ScopedStopHandlers::stop_signal();
        return sig > 0 ? 128 + sig : 1;
    }
}

namespace {

int run_cli_impl(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    static const std::set<std::string> kValueFlags = [] {
        std::set<std::string> f = {"--chain",          "--from",         "--to",          "--backend",
                                   "--store",          "--rpc",          "--witness-dir", "--leaf-cmd",
                                   "--node",           "--witness-source", "--leaf-arg",  "--leaf-timeout",
                                   "--rpc-concurrency", "--witness-generator", "--stop-after"};
        f.insert(std::begin(kBackendValueFlags), std::end(kBackendValueFlags));
        return f;
    }();
    std::map<std::string, std::string> opt;
    std::vector<std::string> leaf_args;
    bool fake = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& k = args[i];
        if (k == "--allow-fake-leaf" || k == "--test-keys" || k == "--gpu" || k == "--prover-url-allow-remote" ||
            k == "--remote-no-local-inspect" || k == "--no-pipeline" || k == "--range-job") {
            const bool given = k == "--allow-fake-leaf" ? fake : opt.contains(k);
            if (given) {
                err << "error: " << k << " given twice\n" << kUsage;
                return 2;
            }
            if (k == "--allow-fake-leaf") fake = true;
            else opt[k] = "1";
        } else if (kValueFlags.contains(k) && i + 1 < args.size()) {
            if (k == "--leaf-arg") {
                leaf_args.push_back(args[++i]);
            } else if (opt.contains(k)) {
                err << "error: " << k << " given twice\n" << kUsage;
                return 2;
            } else {
                opt[k] = args[++i];
            }
        } else {
            err << "error: unknown or incomplete argument '" << k << "'\n" << kUsage;
            return 2;
        }
    }
    auto usage = [&](const std::string& m) {
        err << "error: " << m << "\n" << kUsage;
        return 2;
    };
    for (const char* req : {"--chain", "--from", "--to", "--store", "--leaf-cmd"})
        if (!opt.contains(req)) return usage(std::string("missing ") + req);
    DriverOptions o;
    o.chain_id = chain_id_from_name(opt["--chain"]);
    if (o.chain_id == 0) return usage("--chain must be chiado or gnosis, got '" + opt["--chain"] + "'");
    if (!parse_u64(opt["--from"], o.from) || !parse_u64(opt["--to"], o.to)) return usage("bad --from or --to");
    if (o.from == 0 || o.to < o.from) return usage("need 1 <= --from <= --to");
    if (o.to - o.from >= kMaxRangeBlocks) return usage("range longer than " + std::to_string(kMaxRangeBlocks) + " blocks");
    o.backend = opt.contains("--backend") ? opt["--backend"] : "mock";
    if (o.backend != "mock" && o.backend != "zisk") return usage("--backend must be mock or zisk");
    o.store = opt["--store"];
    const bool dump = opt.contains("--witness-dir") && DumpWitnessSource::is_dump_dir(opt["--witness-dir"]);
    const int urls = static_cast<int>(opt.contains("--node") && !dump) + static_cast<int>(opt.contains("--rpc")) + static_cast<int>(opt.contains("--witness-dir"));
    if (urls > 1) return usage("give at most one of --node, --rpc and --witness-dir (a dump dir may add --node as its fallback)");
    std::string wsrc = opt.contains("--witness-source") ? opt["--witness-source"] : "";
    if (!wsrc.empty() && wsrc != "node" && wsrc != "rpc" && wsrc != "dir") return usage("--witness-source must be node, rpc or dir");
    const std::string implied = opt.contains("--rpc") ? "rpc" : opt.contains("--witness-dir") ? "dir" : opt.contains("--node") ? "node" : "";
    if (!wsrc.empty() && !implied.empty() && wsrc != implied) return usage("--witness-source " + wsrc + " contradicts --" + (implied == "dir" ? "witness-dir" : implied));
    if (wsrc.empty()) wsrc = implied.empty() ? "node" : implied;  // the live z6m_node is the default
    if (wsrc == "dir" && !opt.contains("--witness-dir")) return usage("--witness-source dir needs --witness-dir");
    if (opt.contains("--stop-after")) {
        const std::string& s = opt["--stop-after"];
        if (s != "leaf" && s != "calldata") return usage("--stop-after must be leaf or calldata, got '" + s + "'");
        o.stop_after_leaf = s == "leaf";
    }

    o.no_pipeline = opt.contains("--no-pipeline");
    opt.erase("--no-pipeline");
    o.range_job = opt.contains("--range-job");
    opt.erase("--range-job");
    if (o.range_job && (o.backend != "zisk" || !opt.contains("--prover-url")))
        return usage("--range-job needs --backend zisk and --prover-url");
    if (o.range_job && o.stop_after_leaf) return usage("--range-job proves the whole range; --stop-after leaf does not apply");
    BackendConfig& k = o.keys;
    if (auto r = apply_backend_flags(opt, o.backend, k); !r) return usage(r.error().message);
    if (o.backend == "zisk" && !k.prover_url.empty()) {
        if (!opt.contains("--leaf-elf") && !k.leaf_elf_sha256) return usage("--prover-url needs --leaf-elf or --keys-json with leafElfSha256");
    } else if (o.backend == "zisk") {
        if (!opt.contains("--leaf-elf")) return usage("--backend zisk needs --leaf-elf");
        if (o.to > o.from && !opt.contains("--aggregation-toml")) return usage("--backend zisk needs --aggregation-toml for a range of more than one block");
    }
    if (opt.contains("--witness-generator")) {
        k.witness_generator = opt["--witness-generator"];
        if (!fs::is_regular_file(k.witness_generator)) return usage("--witness-generator is not a file");
    }

    uint64_t timeout = 600, conc = 4;
    if (opt.contains("--leaf-timeout") && (!parse_u64(opt["--leaf-timeout"], timeout) || timeout == 0 || timeout > 86400 * 365))
        return usage("bad --leaf-timeout");
    if (opt.contains("--rpc-concurrency") && (!parse_u64(opt["--rpc-concurrency"], conc) || conc == 0 || conc > kMaxRpcInFlight))
        return usage("--rpc-concurrency must be 1..4");

    ExternalCommandOptions lo;
    if (resolve_command(opt["--leaf-cmd"]).empty())
        return usage("--leaf-cmd '" + opt["--leaf-cmd"] + "' is not an executable file or a command on PATH");
    lo.argv.push_back(opt["--leaf-cmd"]);
    for (auto& a : leaf_args) {
        if (a.starts_with("--fake-leaf") && !fake) return usage("--leaf-arg may not carry the fake-leaf flag; use --allow-fake-leaf");
        if (a == kFakeLeafFlag) continue;  // the driver adds it itself
        lo.argv.push_back(a);
    }
    if (fake) {
        lo.argv.push_back(kFakeLeafFlag);
        lo.leaf_tag = "fake";
    }
    lo.timeout = std::chrono::seconds(static_cast<int64_t>(timeout));
    ExternalCommandLeafExecutor leaf(lo);

    std::unique_ptr<WitnessSource> source;
    if (wsrc == "node") {
        NodeSourceOptions no;
        no.url = opt.contains("--node") ? opt["--node"] : default_node_url(o.chain_id);
        auto r = NodeWitnessSource::open(no);
        if (!r) {
            err << "error: " << r.error().message << "\n";
            return 1;
        }
        source = std::move(*r);
        o.witness_concurrency = static_cast<unsigned>(conc);
    } else if (wsrc == "rpc") {
        RpcSourceOptions ro;
        ro.url = opt.contains("--rpc") ? opt["--rpc"] : default_rpc_url(o.chain_id);
        auto r = RpcWitnessSource::open(ro);
        if (!r) {
            err << "error: " << r.error().message << "\n";
            return 1;
        }
        source = std::move(*r);
        o.witness_concurrency = static_cast<unsigned>(conc);
    } else if (dump) {
        DumpSourceOptions d;
        d.dir = opt["--witness-dir"];
        const std::string url = opt.contains("--node") ? opt["--node"] : default_node_url(o.chain_id);
        source = std::make_unique<DumpWitnessSource>(d, [url]() -> WitnessResult<std::unique_ptr<WitnessSource>> {
            NodeSourceOptions no;
            no.url = url;
            auto r = NodeWitnessSource::open(no);
            if (!r) return std::unexpected(r.error());
            return std::unique_ptr<WitnessSource>(std::move(*r));
        });
        o.witness_concurrency = static_cast<unsigned>(conc);
    } else {
        source = std::make_unique<FileWitnessSource>(opt["--witness-dir"]);
        o.witness_concurrency = 1;
    }
    return run_slice(o, *source, leaf, out, err);
}

}  // namespace

int run_cli(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    try {
        if (!args.empty() && args[0] == "stage-report") return run_stage_report({args.begin() + 1, args.end()}, out, err);
        return run_cli_impl(args, out, err);
    } catch (const std::exception& e) {
        err << "error: " << e.what() << "\n";
        return 1;
    }
}

}  // namespace zilk::rollup
