// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <thread>

#include <cstdlib>
#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <sstream>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "circom_witness.hpp"
#include "driver.hpp"
#include "file_source.hpp"
#include "live_rpc.hpp"
#include "proof_store.hpp"
#include "rpc_source.hpp"
#include "stub_prove_server.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

constexpr uint64_t kA = 24294601;  // samples hold 24294600..24295852

struct Run {
    int code;
    std::string out, err;
};

fs::path samples() {
    const char* env = std::getenv("ROLLUP_SAMPLES_DIR");
    const std::string dir = env != nullptr && *env != '\0' ? env : ROLLUP_SAMPLES_DIR;
    INFO("set -DZILK_ROLLUP_SAMPLES_DIR=<L4/samples> at configure time, or env ROLLUP_SAMPLES_DIR");
    REQUIRE_FALSE(dir.empty());
    return dir;
}

fs::path fresh(const std::string& name) {
    const fs::path d = fs::path(ROLLUP_DRIVER_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

fs::path script(const fs::path& dir, const std::string& name, const std::string& body) {
    const fs::path p = dir / name;
    std::ofstream(p) << "#!/bin/sh\n" << body << "\n";
    chmod(p.c_str(), 0755);
    return p;
}

std::vector<std::string> base_args(const fs::path& store, uint64_t from, uint64_t to, const std::string& leaf = ROLLUP_FAKE_LEAF,
                                   bool fake = true) {
    std::vector<std::string> a = {"--chain", "chiado", "--from", std::to_string(from), "--to", std::to_string(to), "--backend",
                                  "mock", "--store", store.string(), "--witness-dir", samples().string(), "--leaf-cmd", leaf,
                                  "--test-keys", "--witness-generator", ROLLUP_WITNESS_GENERATOR};
    if (fake) a.push_back("--allow-fake-leaf");
    return a;
}

Run run(const std::vector<std::string>& args) {
    std::ostringstream o, e;
    const int code = run_cli(args, o, e);
    return {code, o.str(), e.str()};
}

json read_json(const fs::path& p) {
    std::ifstream in(p);
    REQUIRE(in.good());
    return json::parse(in);
}

std::vector<json> events(const fs::path& store) {
    std::vector<json> v;
    std::ifstream in(store / "events.jsonl");
    std::string line;
    while (std::getline(in, line)) v.push_back(json::parse(line));
    return v;
}

size_t count(const std::vector<json>& ev, const std::string& kind, const std::string& result) {
    size_t n = 0;
    for (const auto& e : ev) n += e["kind"] == kind && e["result"] == result;
    return n;
}

// Proof job events carry tool, sizes, times and the host; returns how many were checked.
size_t check_proof_events(const fs::path& store, const std::string& tool) {
    const json hw = read_json(store / "hardware.json");
    for (const char* k : {"hostname", "cpuModel", "cpuCores", "memGiB", "gpus", "cuda", "zisk"}) CHECK(hw.contains(k));
    CHECK(hw["zisk"] == tool);
    size_t n = 0;
    std::map<std::string, json> done;
    for (const auto& e : events(store)) {
        const std::string kind = e["kind"];
        if (e["event"] != "job" || (e["result"] != "done" && e["result"] != "skipped") ||
            (kind != "leaf" && kind != "fold" && kind != "wrap" && kind != "calldata"))
            continue;
        INFO(e.dump());
        CHECK(e["tool"] == tool);
        CHECK(e["real"] == false);
        CHECK(e["prover"] == (tool == "mock" ? "mock" : "zisk"));
        CHECK(e["proofBytes"].get<uint64_t>() > 0);
        if (kind == "calldata") CHECK_FALSE(e.contains("proveMs"));
        else CHECK(e["proveMs"].is_number_unsigned());
        CHECK(e["hardwareId"].get<std::string>().starts_with("host:"));
        const std::string key = kind + ":" + (e.contains("block") ? e["block"].dump() : e["anchorNumber"].dump() + "-" + e["terminalNumber"].dump());
        if (e["result"] == "done") done[key] = e["proofBytes"];
        else if (done.contains(key)) CHECK(e["proofBytes"] == done[key]);
        ++n;
    }
    return n;
}

fs::path range_dir(const fs::path& store, uint64_t a, uint64_t b) {
    return store / "10200" / "ranges" / (std::to_string(a) + "-" + std::to_string(b));
}

fs::path job_dir(const fs::path& store, uint64_t n) { return store / "10200" / "jobs" / "block" / std::to_string(n); }

BlockFacts facts_of(uint64_t n) {
    FileWitnessSource src(samples());
    auto w = src.fetch(n);
    REQUIRE(w.has_value());
    return w->facts;
}

void check_calldata(const fs::path& store, uint64_t a, uint64_t b) {
    const json cd = read_json(range_dir(store, a, b) / "calldata.json");
    auto parsed = calldata_from_json(cd.dump());
    REQUIRE(parsed.has_value());
    auto r = decode(parsed->public_values, kChiadoChainId);
    REQUIRE(r.has_value());
    const BlockFacts first = facts_of(a), last = facts_of(b);
    CHECK(r->anchor.number == a - 1);
    CHECK(r->anchor.hash == first.parent_hash);
    CHECK(r->terminal.number == b);
    CHECK(r->terminal.number == last.number);
    CHECK(r->terminal.hash == last.hash);
    CHECK(r->terminal.state_root == last.state_root);
    CHECK(parsed->is_aggregate == (b > a));
    CHECK(cd["leaf"] == "fake");
    const json anchor = read_json(range_dir(store, a, b) / "anchor.json");
    const BlockFacts prev = facts_of(a - 1);
    CHECK(anchor["number"] == prev.number);
    CHECK(anchor["hash"] == to_hex(prev.hash));
    CHECK(anchor["stateRoot"] == to_hex(prev.state_root));
    CHECK(r->anchor.hash == prev.hash);
    CHECK(r->anchor.state_root == prev.state_root);
    CHECK(anchor["leaf"] == "fake");
}

std::vector<size_t> level_sizes(const fs::path& store, uint64_t a, uint64_t b) {
    std::vector<size_t> v;
    for (const auto& l : read_json(range_dir(store, a, b) / "tree.json")["levels"]) v.push_back(l.size());
    return v;
}

DriverOptions slice_opts(const fs::path& store, uint64_t from, uint64_t to) {
    DriverOptions o;
    o.from = from;
    o.to = to;
    o.store = store;
    o.keys.witness_generator = ROLLUP_WITNESS_GENERATOR;
    o.keys.leaf_program_vk = *bytes32_from_hex("0xe750ad0a415e87749048607583b2d8826082e8517d98eacf97e27a499873dfe4");
    o.keys.root_c = *bytes32_from_hex("0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d");
    o.keys.recurser_vk = *bytes32_from_hex("0x83ed6067e3c172f3ab69524144b7f0f5f43192e2b471545120a01182a1864c31");
    return o;
}

ExternalCommandLeafExecutor fake_leaf(const std::string& cmd = ROLLUP_FAKE_LEAF) {
    ExternalCommandOptions lo;
    lo.argv = {cmd, kFakeLeafFlag};
    lo.leaf_tag = "fake";
    lo.timeout = std::chrono::seconds(60);
    return ExternalCommandLeafExecutor(lo);
}

Run run_slice_in(const DriverOptions& o, WitnessSource& src, LeafExecutor& leaf) {
    std::ostringstream out, err;
    const int code = run_slice(o, src, leaf, out, err);
    return {code, out.str(), err.str()};
}

bool alive(long pid) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    if (!std::getline(in, line)) return false;
    const auto close = line.rfind(')');
    return close != std::string::npos && close + 2 < line.size() && line[close + 2] != 'Z';
}

bool gone_within(long pid, int ms) {
    for (int waited = 0; waited < ms; waited += 20) {
        if (!alive(pid)) return true;
        usleep(20000);
    }
    return !alive(pid);
}

std::string wait_text(const fs::path& p, int ms = 20000) {
    for (int waited = 0; waited < ms; waited += 20) {
        std::ifstream in(p);
        std::string t((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (!t.empty() && t.back() == '\n') return t;
        usleep(20000);
    }
    return {};
}

// A pid that existed and is gone.
long dead_pid() {
    const pid_t c = fork();
    if (c == 0) _exit(0);
    int st = 0;
    waitpid(c, &st, 0);
    return c;
}

// Serves the samples, optionally without witness JSON, with injected headers and reorg detection.
class DoubleSource final : public WitnessSource {
public:
    explicit DoubleSource(fs::path dir) : file_(std::move(dir)) {}
    bool mfbd_only = false;
    bool canonical = false;
    bool fail_header = false;
    std::map<uint64_t, uint8_t> flip_hash;       // header(n).hash byte 0 xor
    std::map<uint64_t, uint8_t> flip_state_root;  // header(n).stateRoot byte 0 xor
    std::string_view id() const override { return "double"; }
    WitnessResult<BlockWitness> fetch(uint64_t n) override {
        auto w = file_.fetch(n);
        if (w && mfbd_only) w->witness_json.clear();
        return w;
    }
    WitnessResult<BlockRef> header(uint64_t n) override {
        if (fail_header) return witness_fail(WitnessErrorKind::unreachable, "injected header failure");
        auto h = file_.header(n);
        if (!h) return h;
        if (flip_hash.contains(n)) h->hash[0] ^= flip_hash[n];
        if (flip_state_root.contains(n)) h->state_root[0] ^= flip_state_root[n];
        return h;
    }
    bool tracks_canonical_chain() const override { return canonical; }

private:
    FileWitnessSource file_;
};

// Delegates to the mock backend with injected faults.
class FaultyBackend final : public ProofBackend {
public:
    explicit FaultyBackend(std::unique_ptr<ProofBackend> inner) : inner_(std::move(inner)) {}
    bool bad_leaf_publics = false, fail_fold = false;
    std::string_view id() const override { return inner_->id(); }
    std::string_view tool() const override { return inner_->tool(); }
    Result<ProofArtifact> prove_leaf(const LeafInput& i) override {
        auto r = inner_->prove_leaf(i);
        if (r && bad_leaf_publics) r->publics[100] ^= 1;
        return r;
    }
    Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) override {
        if (fail_fold) return fail("injected fold failure");
        return inner_->fold(a, b);
    }
    Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view w) override { return inner_->wrap(p, w); }
    Result<void> verify(const ProofArtifact& a) override { return inner_->verify(a); }

private:
    std::unique_ptr<ProofBackend> inner_;
};

}  // namespace

TEST_CASE("driver ranges produce decodable calldata", "[driver][cli]") {
    for (uint64_t len : {1u, 2u, 3u, 5u, 8u}) {
        const fs::path store = fresh("range" + std::to_string(len));
        const uint64_t b = kA + len - 1;
        const Run r = run(base_args(store, kA, b));
        INFO(r.err);
        REQUIRE(r.code == 0);
        check_calldata(store, kA, b);
        const auto ev = events(store);
        CHECK(count(ev, "witness", "done") == len);
        CHECK(count(ev, "leaf", "done") == len);
        CHECK(count(ev, "fold", "done") == len - 1);
        CHECK(count(ev, "wrap", "done") == 1);
        CHECK(count(ev, "calldata", "done") == 1);
        for (const auto& e : ev) CHECK(e["leaf"] == "fake");
        const std::map<uint64_t, std::vector<size_t>> shapes = {
            {1, {1}}, {2, {2, 1}}, {3, {3, 2, 1}}, {5, {5, 3, 2, 1}}, {8, {8, 4, 2, 1}}};
        CHECK(level_sizes(store, kA, b) == shapes.at(len));
    }
}

TEST_CASE("driver job events carry tool, proof size, prove time and hardware", "[driver][cli][events]") {
    const fs::path store = fresh("events_mock");
    REQUIRE(run(base_args(store, kA, kA + 1)).code == 0);
    // 2 leaves, 1 fold, wrap, calldata
    CHECK(check_proof_events(store, "mock") == 5);
    REQUIRE(run(base_args(store, kA, kA + 1)).code == 0);
    CHECK(check_proof_events(store, "mock") == 10);
    const auto ev = events(store);
    for (const auto& e : ev)
        if (e["kind"] == "leaf" && e["result"] == "done") CHECK(e["proofBytes"] == 64);
    std::map<std::string, json> done;
    for (const auto& e : ev)
        if (e["result"] == "done" && e["kind"] == "wrap") done["wrap"] = e;
    for (const auto& e : ev)
        if (e["result"] == "skipped" && e["kind"] == "wrap") {
            CHECK(e["proofBytes"] == done["wrap"]["proofBytes"]);
            CHECK(e["proveMs"] == done["wrap"]["proveMs"]);
        }
}

TEST_CASE("driver tree carries an odd node up", "[driver][cli]") {
    const fs::path store = fresh("shape5");
    REQUIRE(run(base_args(store, kA, kA + 4)).code == 0);
    const json root = read_json(range_dir(store, kA, kA + 4) / "tree.json")["root"];
    CHECK(root["anchor"] == kA - 1);
    CHECK(root["terminal"] == kA + 4);
    // root = (A-1..A+2) + leaf A+4 carried through two levels: its sibling covers A-1..A+3
    CHECK(root["children"][0]["terminal"] == kA + 3);
    CHECK(root["children"][1]["terminal"] == kA + 4);
    CHECK_FALSE(root["children"][1].contains("children"));
}

TEST_CASE("driver restart redoes only damaged jobs", "[driver][cli]") {
    const fs::path store = fresh("restart");
    const uint64_t b = kA + 4;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    const std::string calldata_before = read_json(range_dir(store, kA, b) / "calldata.json").dump();

    std::map<fs::path, fs::file_time_type> mtimes;
    for (const auto& e : fs::recursive_directory_iterator(store / "10200"))
        if (e.is_regular_file()) mtimes[e.path()] = fs::last_write_time(e.path());

    // Identical rerun: nothing is redone, nothing is rewritten.
    {
        const size_t before = events(store).size();
        REQUIRE(run(base_args(store, kA, b)).code == 0);
        const auto ev = events(store);
        size_t done = 0;
        for (size_t i = before; i < ev.size(); ++i) done += ev[i]["result"] == "done" && ev[i]["kind"] != "run";
        CHECK(done == 0);
        CHECK(count(ev, "leaf", "skipped") == 5);
        CHECK(count(ev, "fold", "skipped") == 4);
        CHECK(count(ev, "wrap", "skipped") == 1);
        CHECK(count(ev, "calldata", "skipped") == 1);
        for (const auto& [p, t] : mtimes) CHECK(fs::last_write_time(p) == t);
    }

    // Kill points: truncated leaf stream, deleted fold manifest, truncated witness mfbd, stray temp file.
    const uint64_t leaf_hit = kA + 2, mfbd_hit = kA + 4;
    fs::resize_file(job_dir(store, leaf_hit) / "leaf.stream", 100);
    fs::resize_file(job_dir(store, mfbd_hit) / "block.mfbd", 10);
    const fs::path fold_dir = store / "10200" / "mock" / "fold";
    fs::remove(fold_dir / (std::to_string(kA - 1) + "-" + std::to_string(kA + 1) + ".json"));
    const std::string stray = "leaf.stream.leaf.tmp." + std::to_string(dead_pid()) + ".0";
    std::ofstream(job_dir(store, kA) / stray) << "partial";
    const std::string live_name = "leaf.stream.tmp." + std::to_string(getppid()) + ".0";  // owner is alive
    std::ofstream(job_dir(store, kA) / live_name) << "partial";
    fs::remove(range_dir(store, kA, b) / "calldata.json");

    const size_t before = events(store).size();
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    const auto ev = events(store);
    std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
    CHECK(count(second, "witness", "done") == 1);   // block with the truncated mfbd
    CHECK(count(second, "witness", "skipped") == 4);
    CHECK(count(second, "leaf", "done") == 1);      // the damaged stream; the redone witness is byte-identical
    CHECK(count(second, "leaf", "skipped") == 4);
    CHECK(count(second, "fold", "done") == 1);
    CHECK(count(second, "fold", "skipped") == 3);
    CHECK(count(second, "wrap", "skipped") == 1);  // the root publics are unchanged
    CHECK(count(second, "wrap", "done") == 0);
    CHECK(count(second, "calldata", "done") == 1);
    CHECK(read_json(range_dir(store, kA, b) / "calldata.json").dump() == calldata_before);
    CHECK_FALSE(fs::exists(job_dir(store, kA) / stray));
    CHECK(fs::exists(job_dir(store, kA) / live_name));
    fs::remove(job_dir(store, kA) / live_name);
    // Untouched jobs keep their mtimes.
    CHECK(fs::last_write_time(job_dir(store, kA) / "leaf.json") == mtimes[job_dir(store, kA) / "leaf.json"]);
    CHECK(fs::last_write_time(job_dir(store, kA + 1) / "facts.json") == mtimes[job_dir(store, kA + 1) / "facts.json"]);
    CHECK(fs::file_size(job_dir(store, leaf_hit) / "leaf.stream") == 256);
    CHECK(fs::file_size(job_dir(store, mfbd_hit) / "block.mfbd") > 10);
}

TEST_CASE("driver stops the range at a block the leaf cannot prove", "[driver][cli]") {
    const fs::path store = fresh("failleaf");
    const uint64_t bad = kA + 2;
    const fs::path leaf = script(store, "leaf.sh",
                                 "case \"$*\" in *\"/block/" + std::to_string(bad) + "/\"*) echo boom >&2; exit 3;; esac\nexec " +
                                     std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    const Run r = run(base_args(store, kA, kA + 4, leaf.string()));
    CHECK(r.code != 0);
    CHECK(fs::exists(job_dir(store, kA) / "leaf.json"));
    CHECK(fs::exists(job_dir(store, kA + 1) / "leaf.json"));
    CHECK_FALSE(fs::exists(job_dir(store, bad) / "leaf.json"));
    CHECK_FALSE(fs::exists(job_dir(store, bad + 1) / "leaf.json"));
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 4) / "calldata.json"));
    const auto ev = events(store);
    CHECK(count(ev, "fold", "done") == 0);
    bool named = false;
    for (const auto& e : ev)
        if (e["kind"] == "leaf" && e["result"] == "not_provable" && e["block"] == bad && e["error"].get<std::string>().find("boom") != std::string::npos)
            named = true;
    CHECK(named);
    CHECK(r.err.find(std::to_string(bad)) != std::string::npos);
}

TEST_CASE("driver refuses the fake leaf without --allow-fake-leaf", "[driver][cli]") {
    const fs::path store = fresh("nofake");
    const Run r = run(base_args(store, kA, kA + 1, ROLLUP_FAKE_LEAF, false));
    CHECK(r.code == 1);
    bool refused = false;
    for (const auto& e : events(store))
        if (e["kind"] == "leaf" && e["result"] == "not_provable" && e["leaf"] == "external" &&
            e["error"].get<std::string>().find("refusing") != std::string::npos)
            refused = true;
    CHECK(refused);
    CHECK_FALSE(fs::exists(job_dir(store, kA) / "leaf.json"));
}

TEST_CASE("driver rejects bad arguments", "[driver][cli]") {
    const fs::path store = fresh("args");
    auto a = base_args(store, kA, kA);
    a[1] = "mainnet";
    CHECK(run(a).code == 2);
    CHECK(run({"--chain", "chiado"}).code == 2);
    auto b = base_args(store, kA, kA);
    b.insert(b.end(), {"--rpc-concurrency", "5"});
    CHECK(run(b).code == 2);
    auto c = base_args(store, kA + 1, kA);
    CHECK(run(c).code == 2);
}

TEST_CASE("driver store lock excludes a second driver", "[driver][cli]") {
    const fs::path store = fresh("lock");
    const int fd = ::open((store / "driver.lock").c_str(), O_RDWR | O_CREAT, 0644);
    REQUIRE(fd >= 0);
    REQUIRE(::flock(fd, LOCK_EX | LOCK_NB) == 0);
    const Run r = run(base_args(store, kA, kA));
    CHECK(r.code == 3);
    ::close(fd);
    CHECK(run(base_args(store, kA, kA)).code == 0);
}

namespace {

std::string sha_hex(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return to_hex(h);
}

// Driver args with every zisk role on z6m_fake_zisk and z6m_fake_leaf as its executor.
std::vector<std::string> zisk_args(const fs::path& store, uint64_t from, uint64_t to) {
    fs::create_directories(store);
    std::ofstream(store / "leaf.elf") << "fake leaf elf";
    std::ofstream(store / "gnosis.toml") << "n-publics-agg = 64\n";
    const json keys = {{"zisk", "1.4.0-alpha"},
                       {"hash", "blake3"},
                       {"leafElfSha256", sha_hex("fake leaf elf")},
                       {"leafProgramVK", sha_hex("fake leaf elf")},
                       {"leafRootC", sha_hex("z6m-fake-rootc")},
                       {"recurserVK", sha_hex("z6m-fake-recurser")}};
    std::ofstream(store / "keys.json") << keys.dump();
    setenv("ZISK_HOME", (store / "zisk_home").c_str(), 1);
    fs::create_directories(store / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
    std::ofstream(store / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json") << "{}";
    setenv("Z6M_FAKE_ZISK_EXEC",
           (std::string(ROLLUP_FAKE_LEAF) + " " + kFakeLeafFlag +
            " --mfbd {input} --witness-json {dir}/witness.json --out {out} --chain-id 10200")
               .c_str(),
           1);
    auto a = base_args(store, from, to);
    a[7] = "zisk";
    a.erase(std::find(a.begin(), a.end(), "--test-keys"));
    for (const auto& [k, v] : std::vector<std::pair<std::string, std::string>>{
             {"--keys-json", (store / "keys.json").string()},
             {"--zisk-cli", ROLLUP_FAKE_ZISK},
             {"--zisk-dev-cli", ROLLUP_FAKE_ZISK},
             {"--zisk-host", ROLLUP_FAKE_ZISK},
             {"--leaf-elf", (store / "leaf.elf").string()},
             {"--aggregation-toml", (store / "gnosis.toml").string()}})
        a.insert(a.end(), {k, v});
    return a;
}

}  // namespace

TEST_CASE("driver zisk backend proves a range with the fake toolchain", "[driver][cli][zisk]") {
    const fs::path store = fresh("zisk");
    const Run r = run(zisk_args(store, kA, kA + 2));
    INFO(r.err);
    REQUIRE(r.code == 0);
    check_calldata(store, kA, kA + 2);
    const json cd = read_json(range_dir(store, kA, kA + 2) / "calldata.json");
    CHECK(cd["backend"] == "zisk");
    CHECK(cd["wrapperId"] == "pilfflonk");
    CHECK(cd["proof"].size() == 211);
    CHECK(cd["proofBytes"].get<std::string>().size() == 2 + 64 * 211);
    const fs::path chain = store / "10200" / "zisk";
    const std::string top = std::to_string(kA - 1) + "-" + std::to_string(kA + 2);
    const json wm = read_json(chain / "wrap" / (top + ".json"));
    CHECK(wm["tool"] == "fake");
    CHECK(wm["prover"] == "zisk");
    CHECK(wm["real"] == false);
    CHECK(wm["proofBytes"].get<uint64_t>() == fs::file_size(chain / "wrap" / (top + ".snark.bin")));
    CHECK(wm.contains("proveMs"));
    CHECK(fs::exists(chain / "wrap" / (top + ".export.json")));
    const std::string leaf0 = std::to_string(kA - 1) + "-" + std::to_string(kA);
    CHECK(read_json(chain / "leaf" / (leaf0 + ".json"))["tool"] == "fake");
    CHECK(fs::exists(job_dir(store, kA) / "zisk.input"));

    // A rerun reuses every artifact after verifying it.
    // 3 leaves, 2 folds, wrap, calldata
    CHECK(check_proof_events(store, "fake") == 7);
    for (const auto& e : events(store))
        if (e["kind"] == "leaf" && e["result"] == "done" && e["block"] == kA)
            CHECK(e["proofBytes"].get<uint64_t>() == fs::file_size(chain / "leaf" / (leaf0 + ".bin")));
    const Run again = run(zisk_args(store, kA, kA + 2));
    REQUIRE(again.code == 0);
    CHECK(check_proof_events(store, "fake") == 14);
    const auto ev = events(store);
    CHECK(count(ev, "leaf", "skipped") == 3);
    CHECK(count(ev, "wrap", "skipped") == 1);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("driver --stop-after leaf proves the leaves only", "[driver][cli]") {
    const fs::path store = fresh("stop_after_leaf");
    auto args = base_args(store, kA, kA + 1);
    args.insert(args.end(), {"--stop-after", "leaf"});
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    CHECK(r.out.find("stopped after leaf") != std::string::npos);
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
    auto ev = events(store);
    CHECK(count(ev, "leaf", "done") == 2);
    CHECK(count(ev, "fold", "done") + count(ev, "wrap", "done") + count(ev, "calldata", "done") == 0);
    CHECK(count(ev, "run", "done") == 1);
    for (const auto& e : ev)
        if (e["kind"] == "run" && e["result"] == "done") CHECK(e["stopAfter"] == "leaf");

    // The full range afterwards reuses both leaves.
    const Run full = run(base_args(store, kA, kA + 1));
    REQUIRE(full.code == 0);
    check_calldata(store, kA, kA + 1);
    ev = events(store);
    CHECK(count(ev, "leaf", "skipped") == 2);
    CHECK(count(ev, "wrap", "done") == 1);

    auto bad = base_args(store, kA, kA);
    bad.insert(bad.end(), {"--stop-after", "fold"});
    const Run b = run(bad);
    CHECK(b.code == 2);
    CHECK(b.err.find("--stop-after must be leaf or calldata") != std::string::npos);
}

TEST_CASE("driver zisk backend with --stop-after leaf runs no wrap", "[driver][cli][zisk]") {
    const fs::path store = fresh("zisk_stop_after_leaf");
    auto args = zisk_args(store, kA, kA);
    args.insert(args.end(), {"--stop-after", "leaf"});
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    const auto ev = events(store);
    CHECK(count(ev, "leaf", "done") == 1);
    CHECK(count(ev, "wrap", "done") + count(ev, "calldata", "done") == 0);
    const fs::path chain = store / "10200" / "zisk";
    CHECK(fs::exists(chain / "leaf" / (std::to_string(kA - 1) + "-" + std::to_string(kA) + ".json")));
    CHECK_FALSE(fs::exists(chain / "wrap"));
    CHECK_FALSE(fs::exists(store / "10200" / "work" / "zisk" / ("wrap-" + std::to_string(kA - 1) + "-" + std::to_string(kA) + ".log")));
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("a range of 10 is one fold tree, one wrap and one calldata", "[driver][cli][zisk][range10]") {
    const fs::path store = fresh("zisk_range10");
    const uint64_t b = kA + 9;
    // Tip proving: one block job per block, leaves only.
    for (uint64_t n = kA; n <= b; ++n) {
        auto args = zisk_args(store, n, n);
        args.insert(args.end(), {"--stop-after", "leaf"});
        const Run r = run(args);
        INFO(r.err);
        REQUIRE(r.code == 0);
    }
    auto ev = events(store);
    CHECK(count(ev, "leaf", "done") == 10);
    CHECK(count(ev, "fold", "done") + count(ev, "wrap", "done") + count(ev, "calldata", "done") == 0);

    const Run r = run(zisk_args(store, kA, b));
    INFO(r.err);
    REQUIRE(r.code == 0);
    ev = events(store);
    CHECK(count(ev, "leaf", "skipped") == 10);
    CHECK(count(ev, "fold", "done") == 9);
    CHECK(count(ev, "wrap", "done") == 1);
    CHECK(count(ev, "calldata", "done") == 1);
    CHECK(level_sizes(store, kA, b) == std::vector<size_t>{10, 5, 3, 2, 1});
    const json root = read_json(range_dir(store, kA, b) / "tree.json")["root"];
    CHECK(root["anchor"] == kA - 1);
    CHECK(root["terminal"] == b);
    check_calldata(store, kA, b);
    const json cd = read_json(range_dir(store, kA, b) / "calldata.json");
    CHECK(cd["isAggregate"] == true);
    CHECK(cd["proof"].size() == 211);
    const fs::path chain = store / "10200" / "zisk";
    size_t wraps = 0;
    for (const auto& f : fs::directory_iterator(chain / "wrap")) wraps += f.path().string().ends_with(".snark.bin");
    CHECK(wraps == 1);
    CHECK(fs::exists(chain / "wrap" / (std::to_string(kA - 1) + "-" + std::to_string(b) + ".snark.bin")));
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("driver zisk backend refuses test keys and a wrong ELF", "[driver][cli][zisk]") {
    const fs::path store = fresh("zisk_refuse");
    auto args = zisk_args(store, kA, kA);
    auto with_test_keys = args;
    with_test_keys.push_back("--test-keys");
    CHECK(run(with_test_keys).code == 2);
    std::ofstream(store / "leaf.elf") << "another elf";
    const Run r = run(args);
    CHECK(r.code == 2);
    CHECK(r.err.find("leafElfSha256") != std::string::npos);
    auto drop = [](std::vector<std::string> v, const std::string& flag) {
        const auto it = std::find(v.begin(), v.end(), flag);
        v.erase(it, it + 2);
        return v;
    };
    const Run no_elf = run(drop(args, "--leaf-elf"));
    CHECK(no_elf.code == 2);
    CHECK(no_elf.err.find("--leaf-elf") != std::string::npos);
    const Run no_toml = run(drop(zisk_args(store, kA, kA + 1), "--aggregation-toml"));
    CHECK(no_toml.code == 2);
    CHECK(no_toml.err.find("--aggregation-toml") != std::string::npos);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("driver remote zisk proves a range through the stub prover", "[driver][cli][zisk][remote]") {
    const fs::path local_store = fresh("zisk_remote_local");
    REQUIRE(run(zisk_args(local_store, kA, kA + 2)).code == 0);
    const fs::path store = fresh("zisk_remote");
    auto args = zisk_args(store, kA, kA + 2);
    BackendConfig sc;
    sc.chain_id = kChiadoChainId;
    sc.zisk_cli = sc.zisk_dev_cli = sc.zisk_host = ROLLUP_FAKE_ZISK;
    sc.leaf_elf = store / "leaf.elf";
    sc.aggregation_toml = store / "gnosis.toml";
    REQUIRE(load_keys_json(store / "keys.json", sc).has_value());
    stubtest::StubOptions so;
    so.prepare_leaf = [&](uint64_t n, const fs::path& dir) { fs::copy_file(job_dir(store, n) / "witness.json", dir / "witness.json"); };
    stubtest::StubServer server(sc, store / "server", so);
    for (const char* flag : {"--zisk-cli", "--zisk-dev-cli", "--zisk-host", "--aggregation-toml"}) {
        const auto it = std::find(args.begin(), args.end(), flag);
        args.erase(it, it + 2);
    }
    args.insert(args.end(), {"--prover-url", server.url(), "--prover-poll-ms", "10"});
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    check_calldata(store, kA, kA + 2);
    CHECK(read_json(range_dir(store, kA, kA + 2) / "calldata.json") == read_json(range_dir(local_store, kA, kA + 2) / "calldata.json"));
    const json hw = read_json(store / "hardware.json");
    CHECK(hw["hostname"] == "stub");
    CHECK(hw["proverUrl"] == server.url());
    CHECK(hw["local"].contains("cpuModel"));
    size_t n = 0;
    for (const auto& e : events(store)) {
        if (e["event"] != "job" || e["result"] != "done") continue;
        const std::string kind = e["kind"];
        if (kind != "leaf" && kind != "fold" && kind != "wrap" && kind != "calldata") continue;
        INFO(e.dump());
        CHECK(e["tool"] == "fake");
        CHECK(e["hardwareId"] == "host:stub/gpu:TestGPUx2/cuda:12.8");
        CHECK(e["remoteJob"].get<std::string>().size() == 64);
        CHECK(e["gpu"] == 1);
        CHECK(e["proofBytes"].get<uint64_t>() > 0);
        if (kind != "calldata") CHECK(e["proveMs"].is_number_unsigned());
        ++n;
    }
    CHECK(n == 7);
    const std::string leaf0 = std::to_string(kA - 1) + "-" + std::to_string(kA);
    CHECK(read_json(store / "10200" / "zisk" / "leaf" / (leaf0 + ".json"))["remoteJob"].get<std::string>().size() == 64);
    const Run again = run(args);
    REQUIRE(again.code == 0);
    CHECK(count(events(store), "leaf", "skipped") == 3);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("driver refuses a non-loopback or misplaced --prover-url", "[driver][cli][remote]") {
    const fs::path store = fresh("remote_refuse");
    auto args = zisk_args(store, kA, kA);
    args.insert(args.end(), {"--prover-url", "http://10.0.0.1:8080"});
    const Run r = run(args);
    CHECK(r.code == 2);
    CHECK(r.err.find("not loopback") != std::string::npos);
    auto mock = base_args(store, kA, kA);
    mock.insert(mock.end(), {"--prover-url", "http://127.0.0.1:8080"});
    const Run m = run(mock);
    CHECK(m.code == 2);
    CHECK(m.err.find("--prover-url needs --backend zisk") != std::string::npos);
    auto allow = base_args(store, kA, kA);
    allow.push_back("--prover-url-allow-remote");
    CHECK(run(allow).code == 2);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("driver fold step rejects non-contiguous leaves", "[driver][cli]") {
    const fs::path store = fresh("gap");
    const uint64_t bad = kA + 1;
    // The second leaf's anchor state root is corrupted: each stream still decodes, the fold must reject.
    const fs::path leaf = script(store, "leaf.sh",
                                 std::string(ROLLUP_FAKE_LEAF) + " \"$@\" || exit $?\nprev=\nfor a in \"$@\"; do [ \"$prev\" = --out ] && out=$a; prev=$a; done\n"
                                 "case \"$*\" in *\"/block/" + std::to_string(bad) +
                                     "/\"*) printf '\\377' | dd of=\"$out\" bs=1 seek=60 conv=notrunc 2>/dev/null;; esac");
    const Run r = run(base_args(store, kA, kA + 1, leaf.string()));
    CHECK(r.code == 1);
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "anchor.json"));
    const auto ev = events(store);
    CHECK(count(ev, "leaf", "done") == 2);
    CHECK(count(ev, "fold", "done") == 0);
    bool named = false;
    for (const auto& e : ev)
        if (e["kind"] == "fold" && e["result"] == "failed" && e["error"].get<std::string>().find("reject") != std::string::npos)
            named = true;
    CHECK(named);
    CHECK(r.err.find("fold") != std::string::npos);
}

TEST_CASE("driver refuses the fake-leaf flag smuggled through --leaf-arg", "[driver][cli]") {
    const fs::path store = fresh("smuggle");
    auto args = base_args(store, kA, kA, ROLLUP_FAKE_LEAF, false);
    args.insert(args.end(), {"--leaf-arg", kFakeLeafFlag});
    const Run r = run(args);
    CHECK(r.code == 2);
    CHECK(r.err.find("--allow-fake-leaf") != std::string::npos);
    CHECK_FALSE(fs::exists(store / "events.jsonl"));
    CHECK_FALSE(fs::exists(store / "10200"));
    // With the acknowledgement the duplicate is dropped; the run works.
    auto ok = base_args(fresh("smuggle_ok"), kA, kA);
    ok.insert(ok.end(), {"--leaf-arg", kFakeLeafFlag});
    CHECK(run(ok).code == 0);
}

TEST_CASE("driver rejects unknown and repeated flags", "[driver][cli]") {
    const fs::path store = fresh("flags");
    auto a = base_args(store, kA, kA);
    a.insert(a.end(), {"--bogus", "1"});
    const Run ra = run(a);
    CHECK(ra.code == 2);
    CHECK(ra.err.find("--bogus") != std::string::npos);
    auto b = base_args(store, kA, kA);
    b.insert(b.end(), {"--from", "5"});
    CHECK(run(b).code == 2);
    auto c = base_args(store, kA, kA);
    c.push_back("--allow-fake-leaf");
    CHECK(run(c).code == 2);
    auto d = base_args(store, kA, kA);
    d.insert(d.end(), {"--leaf-arg", "x", "--leaf-arg", "y"});  // repeatable, reaches the leaf
    CHECK(run(d).code != 2);
}

TEST_CASE("driver warns when no witness generator is given", "[driver][cli]") {
    const fs::path store = fresh("nogen");
    auto args = base_args(store, kA, kA + 1);
    const auto it = std::find(args.begin(), args.end(), "--witness-generator");
    args.erase(it, it + 2);
    const Run r = run(args);
    CHECK(r.code == 0);
    CHECK(r.err.find("cross-check") != std::string::npos);
    size_t warnings = 0;
    for (const auto& e : events(store))
        if (e["event"] == "warning") {
            ++warnings;
            CHECK(e["code"] == "no_witness_generator");
            CHECK(e["message"].get<std::string>().find("skipped") != std::string::npos);
        }
    CHECK(warnings == 1);
    // With the generator there is no warning.
    const fs::path store2 = fresh("withgen");
    REQUIRE(run(base_args(store2, kA, kA)).code == 0);
    for (const auto& e : events(store2)) CHECK(e["event"] == "job");
}

TEST_CASE("driver rejects an absurd range before allocating", "[driver][cli]") {
    const fs::path store = fresh("huge");
    auto a = base_args(store, 1, 18446744073709551615ULL);
    const Run r = run(a);
    CHECK(r.code == 2);
    CHECK(r.err.find("range longer") != std::string::npos);
    CHECK(run(base_args(store, 1, kMaxRangeBlocks + 1)).code == 2);
    CHECK_FALSE(fs::exists(store / "events.jsonl"));
}

TEST_CASE("driver does not leak its fds into the leaf child", "[driver][cli]") {
    const fs::path store = fresh("cloexec");
    const fs::path marker = store / "fds.txt";
    const fs::path leaf = script(store, "leaf.sh",
                                 "for f in /proc/$$/fd/*; do readlink \"$f\"; done > " + marker.string() + "\nexec " +
                                     std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    REQUIRE(run(base_args(store, kA, kA, leaf.string())).code == 0);
    std::ifstream in(marker);
    std::string line, all;
    while (std::getline(in, line)) all += line + "\n";
    CHECK_FALSE(all.empty());
    CHECK(all.find("driver.lock") == std::string::npos);
    CHECK(all.find("events.jsonl") == std::string::npos);
    CHECK(all.find(store.string() + "/10200") == std::string::npos);
}

TEST_CASE("leaf.json binds the MFBD", "[driver][cli]") {
    const fs::path store = fresh("mfbdbind");
    const uint64_t b = kA + 3, hit = kA + 1;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    // A different MFBD of the same size, with facts.json following it, as after a witness redo.
    const fs::path mf = job_dir(store, hit) / "block.mfbd";
    std::string bytes;
    {
        std::ifstream in(mf, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    bytes[bytes.size() / 2] ^= 0x01;
    std::ofstream(mf, std::ios::binary | std::ios::trunc).write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    json f = read_json(job_dir(store, hit) / "facts.json");
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(bytes.data()), bytes.size());
    f["mfbdSha256"] = to_hex(h);
    std::ofstream(job_dir(store, hit) / "facts.json") << f.dump(2) << "\n";
    const size_t before = events(store).size();
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    const auto ev = events(store);
    std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
    CHECK(count(second, "witness", "skipped") == 4);
    CHECK(count(second, "leaf", "done") == 1);
    CHECK(count(second, "leaf", "skipped") == 3);
    for (const auto& e : second)
        if (e["kind"] == "leaf" && e["result"] == "done") CHECK(e["block"] == hit);
    // The leaf output is the same stream, so the folds above it validate by content.
    CHECK(count(second, "fold", "done") == 0);
    CHECK(read_json(job_dir(store, hit) / "leaf.json")["mfbdSha256"] == to_hex(h));
}

TEST_CASE("fake-tagged artifacts are not reused by another leaf tag", "[driver][cli]") {
    const fs::path store = fresh("tagswitch");
    const uint64_t b = kA + 2;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    // Same fake binary behind a script that acknowledges the flag and hides the banner: tag "external".
    const fs::path leaf = script(store, "leaf.sh",
                                 "exec " + std::string(ROLLUP_FAKE_LEAF) + " \"$@\" " + kFakeLeafFlag + " 2>/dev/null");
    const size_t before = events(store).size();
    const Run r = run(base_args(store, kA, b, leaf.string(), false));
    INFO(r.err);
    REQUIRE(r.code == 0);
    const auto ev = events(store);
    std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
    CHECK(count(second, "leaf", "done") == 3);
    CHECK(count(second, "leaf", "skipped") == 0);
    CHECK(count(second, "fold", "done") == 2);
    CHECK(count(second, "fold", "skipped") == 0);
    CHECK(count(second, "wrap", "done") == 1);
    CHECK(count(second, "calldata", "done") == 1);
    for (const auto& e : second) CHECK(e["leaf"] == "external");
    CHECK(read_json(range_dir(store, kA, b) / "calldata.json")["leaf"] == "external");
    CHECK(read_json(range_dir(store, kA, b) / "anchor.json")["leaf"] == "external");
}

TEST_CASE("a failed rerun removes the previous calldata and anchor", "[driver][cli]") {
    const fs::path store = fresh("stale");
    const uint64_t b = kA + 1;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    REQUIRE(fs::exists(range_dir(store, kA, b) / "calldata.json"));
    REQUIRE(fs::exists(range_dir(store, kA, b) / "anchor.json"));
    // No acknowledgement: the fake leaf refuses, the range stops.
    const Run r = run(base_args(store, kA, b, ROLLUP_FAKE_LEAF, false));
    CHECK(r.code == 1);
    CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "calldata.json"));
    CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "anchor.json"));
    const auto ev = events(store);
    CHECK(ev.back()["kind"] == "run");
    CHECK(ev.back()["result"] == "stopped");
    CHECK(ev.back()["removedOutputs"].size() == 3);
    CHECK_FALSE(fs::exists(store / "10200" / "mock" / "calldata" / (std::to_string(kA - 1) + "-" + std::to_string(b) + ".json")));
}

TEST_CASE("a failing events write makes the run fail", "[driver][cli]") {
    const fs::path store = fresh("fullevents");
    fs::create_symlink("/dev/full", store / "events.jsonl");
    const Run r = run(base_args(store, kA, kA));
    CHECK(r.code == 1);
    CHECK(r.err.find("events.jsonl") != std::string::npos);
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA) / "calldata.json"));
}

TEST_CASE("driver runs a 3-block range live against Erigon", "[driver][rpc]") {
    const auto live = test::live_rpc_or_skip();
    const uint64_t from = live.head - 200, to = from + 2;
    const fs::path store = fresh("rpc");
    auto args = base_args(store, from, to);
    args[1] = chain_name_from_id(live.chain_id);
    args[10] = "--rpc";
    args[11] = live.url;
    args.insert(args.end(), {"--rpc-concurrency", "4"});
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    const json cd = read_json(range_dir(store, from, to) / "calldata.json");
    auto parsed = calldata_from_json(cd.dump());
    REQUIRE(parsed.has_value());
    auto rp = decode(parsed->public_values, live.chain_id);
    REQUIRE(rp.has_value());
    CHECK(rp->anchor.number == from - 1);
    CHECK(rp->terminal.number == to);
    CHECK(count(events(store), "witness", "done") == 3);
}

TEST_CASE("the first leaf's anchor is checked against the parent header", "[driver][cli][anchor]") {
    for (uint64_t len : {1u, 2u}) {
        const fs::path store = fresh("anchor" + std::to_string(len));
        // Flip one byte of the anchor stateRoot (slots 13..20) in block A's stream only.
        const fs::path leaf = script(store, "leaf.sh",
                                     std::string(ROLLUP_FAKE_LEAF) + " \"$@\" || exit $?\nprev=\nfor a in \"$@\"; do [ \"$prev\" = --out ] && out=$a; prev=$a; done\n"
                                     "case \"$*\" in *\"/block/" + std::to_string(kA) +
                                         "/\"*) printf '\\377' | dd of=\"$out\" bs=1 seek=60 conv=notrunc 2>/dev/null;; esac");
        const Run r = run(base_args(store, kA, kA + len - 1, leaf.string()));
        CHECK(r.code == 1);
        CHECK_FALSE(fs::exists(range_dir(store, kA, kA + len - 1) / "calldata.json"));
        CHECK_FALSE(fs::exists(range_dir(store, kA, kA + len - 1) / "anchor.json"));
        bool named = false;
        for (const auto& e : events(store))
            if (e["kind"] == "leaf" && e["result"] == "not_provable" && e["block"] == kA &&
                e["error"].get<std::string>().find("parent header") != std::string::npos)
                named = true;
        CHECK(named);
    }
}

TEST_CASE("run_slice refuses an unsupported chain id", "[driver][chain]") {
    for (const uint64_t id : {uint64_t{0}, uint64_t{1}, uint64_t{11155111}}) {
        const fs::path store = fresh("bad_chain_" + std::to_string(id));
        DoubleSource src(samples());
        auto leaf = fake_leaf();
        DriverOptions o = slice_opts(store, kA, kA + 1);
        o.chain_id = id;
        const Run r = run_slice_in(o, src, leaf);
        CHECK(r.code == 2);
        CHECK(r.err.find("unsupported chain id " + std::to_string(id)) != std::string::npos);
        CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
    }
}

TEST_CASE("a source without witness JSON supplies the parent header", "[driver][anchor]") {
    const std::string leaf_body =
        "n=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_LEAF) + " --mfbd \"$2\" --witness-json " + samples().string() +
        "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeLeafFlag + " 2>/dev/null";
    auto leaf_for = [&](const fs::path& store) {
        ExternalCommandOptions lo;
        lo.argv = {script(store, "leaf.sh", leaf_body).string()};
        lo.timeout = std::chrono::seconds(60);
        return ExternalCommandLeafExecutor(lo);
    };
    {
        const fs::path store = fresh("mfbdonly_ok");
        DoubleSource src(samples());
        src.mfbd_only = true;
        auto leaf = leaf_for(store);
        const Run r = run_slice_in(slice_opts(store, kA, kA + 1), src, leaf);
        INFO(r.err);
        CHECK(r.code == 0);
    }
    {
        const fs::path store = fresh("mfbdonly_root");
        DoubleSource src(samples());
        src.mfbd_only = true;
        src.flip_state_root[kA - 1] = 1;
        auto leaf = leaf_for(store);
        const Run r = run_slice_in(slice_opts(store, kA, kA + 1), src, leaf);
        CHECK(r.code == 1);
        CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
        CHECK(r.err.find("anchor is not the parent header") != std::string::npos);
    }
    {
        const fs::path store = fresh("mfbdonly_hash");
        DoubleSource src(samples());
        src.mfbd_only = true;
        src.flip_hash[kA - 1] = 1;
        auto leaf = leaf_for(store);
        const Run r = run_slice_in(slice_opts(store, kA, kA + 1), src, leaf);
        CHECK(r.code == 1);
        CHECK(r.err.find("does not match its parentHash") != std::string::npos);
    }
}

TEST_CASE("a stop signal ends the run through the failure path", "[driver][cli][signal]") {
    const int sig = GENERATE(SIGINT, SIGTERM);
    const fs::path store = fresh("sig" + std::to_string(sig));
    const fs::path pids = store / "pids.txt";
    const fs::path leaf = script(store, "leaf.sh", "sleep 60 &\necho $$ $! > " + pids.string() + "\nwait");
    std::thread t([&] {
        wait_text(pids);
        kill(getpid(), sig);
    });
    const auto t0 = std::chrono::steady_clock::now();
    const Run r = run(base_args(store, kA, kA + 1, leaf.string()));
    t.join();
    CHECK(r.code == 128 + sig);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(30));
    std::istringstream in(wait_text(pids));
    long sh = 0, sleeper = 0;
    in >> sh >> sleeper;
    REQUIRE(sh > 0);
    CHECK(gone_within(sh, 3000));
    CHECK(gone_within(sleeper, 3000));
    const auto ev = events(store);
    REQUIRE_FALSE(ev.empty());
    CHECK(ev.back()["kind"] == "run");
    CHECK(ev.back()["result"] == "stopped");
    CHECK(ev.back().contains("removedOutputs"));
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
    CHECK(count(ev, "leaf", "not_provable") == 0);  // an interrupt is not a block verdict
    CHECK(count(ev, "leaf", "interrupted") == 1);
}

TEST_CASE("an ignored SIGHUP stays ignored and the run completes", "[driver][cli][signal]") {
    const fs::path store = fresh("nohup");
    const fs::path pid = store / "pid.txt";
    const fs::path leaf = script(store, "leaf.sh", "echo $$ > " + pid.string() + "\nsleep 1\nexec " + std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    const auto args = base_args(store, kA, kA, leaf.string());
    const pid_t driver = fork();
    REQUIRE(driver >= 0);
    if (driver == 0) {
        signal(SIGHUP, SIG_IGN);
        std::ostringstream o, e;
        _exit(run_cli(args, o, e));
    }
    REQUIRE_FALSE(wait_text(pid).empty());
    kill(driver, SIGHUP);
    int st = 0;
    waitpid(driver, &st, 0);
    REQUIRE(WIFEXITED(st));
    CHECK(WEXITSTATUS(st) == 0);
    CHECK(fs::exists(range_dir(store, kA, kA) / "calldata.json"));
}

TEST_CASE("killing the driver kills the direct leaf child", "[driver][cli][signal]") {
    const fs::path store = fresh("sigkill");
    const fs::path pids = store / "pid.txt";
    const fs::path leaf = script(store, "leaf.sh", "echo $$ > " + pids.string() + "\nexec sleep 60");
    const auto args = base_args(store, kA, kA, leaf.string());
    const pid_t driver = fork();
    REQUIRE(driver >= 0);
    if (driver == 0) {
        std::ostringstream o, e;
        (void)run_cli(args, o, e);
        _exit(0);
    }
    const long child = std::stol(wait_text(pids));
    REQUIRE(child > 0);
    CHECK(alive(child));
    kill(driver, SIGKILL);
    int st = 0;
    waitpid(driver, &st, 0);
    CHECK(gone_within(child, 3000));
}

TEST_CASE("the driver passes the chain id to the leaf", "[driver][cli]") {
    const fs::path store = fresh("chainarg");
    const fs::path seen = store / "argv.txt";
    const fs::path leaf = script(store, "leaf.sh", "echo \"$@\" > " + seen.string() + "\nexec " + std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    REQUIRE(run(base_args(store, kA, kA, leaf.string())).code == 0);
    std::ifstream in(seen);
    std::string line;
    std::getline(in, line);
    CHECK(line.find("--chain-id 10200") != std::string::npos);
}

TEST_CASE("a leaf behind a non-fake tag cannot pass as external", "[driver][cli]") {
    const fs::path store = fresh("spoof");
    const fs::path leaf = script(store, "leaf.sh", "exec " + std::string(ROLLUP_FAKE_LEAF) + " \"$@\" " + kFakeLeafFlag);
    const Run r = run(base_args(store, kA, kA, leaf.string(), false));
    CHECK(r.code == 1);
    bool named = false;
    for (const auto& e : events(store))
        if (e["kind"] == "leaf" && e["result"] == "not_provable" && e["error"].get<std::string>().find("fake_untagged") != std::string::npos)
            named = true;
    CHECK(named);
    CHECK_FALSE(fs::exists(job_dir(store, kA) / "leaf.json"));
}

TEST_CASE("the backend's publics must equal the leaf stream", "[driver][backend]") {
    const fs::path store = fresh("badpublics");
    FaultyBackend* faulty = nullptr;
    auto o = slice_opts(store, kA, kA + 1);
    o.backend_hook = [&](std::unique_ptr<ProofBackend> inner) {
        auto f = std::make_unique<FaultyBackend>(std::move(inner));
        f->bad_leaf_publics = true;
        faulty = f.get();
        return f;
    };
    FileWitnessSource src(samples());
    auto leaf = fake_leaf();
    const Run r = run_slice_in(o, src, leaf);
    CHECK(faulty != nullptr);
    CHECK(r.code == 1);
    CHECK_FALSE(fs::exists(job_dir(store, kA) / "leaf.json"));
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 1) / "calldata.json"));
    bool named = false;
    for (const auto& e : events(store))
        if (e["kind"] == "leaf" && e["result"] == "failed" && e["error"].get<std::string>().find("differ from the leaf stream") != std::string::npos)
            named = true;
    CHECK(named);
}

TEST_CASE("a failed fold removes its old tag sidecar", "[driver][backend]") {
    const fs::path store = fresh("sidecar");
    const uint64_t b = kA + 1;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    const fs::path fold_dir = store / "10200" / "mock" / "fold";
    const std::string name = std::to_string(kA - 1) + "-" + std::to_string(b);
    REQUIRE(fs::exists(fold_dir / (name + ".driver.json")));
    fs::remove(fold_dir / (name + ".json"));
    auto o = slice_opts(store, kA, b);
    o.backend_hook = [&](std::unique_ptr<ProofBackend> inner) {
        auto f = std::make_unique<FaultyBackend>(std::move(inner));
        f->fail_fold = true;
        return f;
    };
    FileWitnessSource src(samples());
    auto leaf = fake_leaf();
    CHECK(run_slice_in(o, src, leaf).code == 1);
    CHECK_FALSE(fs::exists(fold_dir / (name + ".driver.json")));
}

TEST_CASE("every non-zero exit after the lock drops outputs and reports them", "[driver][cli][exit]") {
    const uint64_t b = kA + 1;
    FileWitnessSource src(samples());
    auto leaf = fake_leaf();
    SECTION("uncaught exception") {
        const fs::path store = fresh("exc");
        REQUIRE(run(base_args(store, kA, b)).code == 0);
        auto o = slice_opts(store, kA, b);
        o.point_hook = [](std::string_view) { throw std::runtime_error("injected"); };
        const Run r = run_slice_in(o, src, leaf);
        CHECK(r.code == 1);
        CHECK(r.err.find("injected") != std::string::npos);
        CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "calldata.json"));
        CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "anchor.json"));
        CHECK_FALSE(fs::exists(store / "10200" / "mock" / "calldata" / (std::to_string(kA - 1) + "-" + std::to_string(b) + ".json")));
        const auto ev = events(store);
        CHECK(ev.back()["kind"] == "run");
        CHECK(ev.back()["result"] == "stopped");
        CHECK(ev.back()["removedOutputs"].size() == 3);
        CHECK(ev.back()["error"].get<std::string>().find("injected") != std::string::npos);
    }
    SECTION("events file cannot be opened") {
        const fs::path store = fresh("evopen");
        REQUIRE(run(base_args(store, kA, b)).code == 0);
        fs::remove(store / "events.jsonl");
        fs::create_directory(store / "events.jsonl");
        const Run r = run_slice_in(slice_opts(store, kA, b), src, leaf);
        CHECK(r.code == 1);
        CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "calldata.json"));
        CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "anchor.json"));
        CHECK_FALSE(fs::exists(store / "10200" / "mock" / "calldata" / (std::to_string(kA - 1) + "-" + std::to_string(b) + ".json")));
    }
    SECTION("backend cannot be built") {
        const fs::path store = fresh("nobackend");
        REQUIRE(run(base_args(store, kA, b)).code == 0);
        auto o = slice_opts(store, kA, b);
        o.backend = "nonesuch";
        const Run r = run_slice_in(o, src, leaf);
        CHECK(r.code == 2);
        CHECK_FALSE(fs::exists(range_dir(store, kA, b) / "calldata.json"));
        const auto ev = events(store);
        CHECK(ev.back()["kind"] == "run");
        CHECK(ev.back()["result"] == "stopped");
        CHECK(ev.back().contains("removedOutputs"));
    }
}

TEST_CASE("a torn last events line is closed before new events", "[driver][cli]") {
    const fs::path store = fresh("torn");
    REQUIRE(run(base_args(store, kA, kA)).code == 0);
    std::string text;
    {
        std::ifstream in(store / "events.jsonl");
        text.assign(std::istreambuf_iterator<char>(in), {});
    }
    const size_t first_lines = static_cast<size_t>(std::count(text.begin(), text.end(), '\n'));
    text.resize(text.size() - 20);
    const std::string fragment = text.substr(text.rfind('\n') + 1);
    REQUIRE_FALSE(fragment.empty());
    std::ofstream(store / "events.jsonl", std::ios::binary | std::ios::trunc) << text;
    REQUIRE(run(base_args(store, kA, kA)).code == 0);
    std::ifstream in(store / "events.jsonl");
    std::string line;
    size_t bad = 0, good_after = 0, lines = 0;
    while (std::getline(in, line)) {
        ++lines;
        if (lines == first_lines) CHECK(line == fragment);  // the torn fragment stays alone on its line
        if (json::parse(line, nullptr, false).is_discarded()) ++bad;
        else if (lines > first_lines) ++good_after;
    }
    CHECK(bad == 1);
    // The second run emits witness, leaf, wrap, calldata (skipped) and run (done), each on its own line.
    CHECK(good_after == lines - first_lines);
    CHECK(good_after == 5);
}

TEST_CASE("cached witnesses are dropped when the canonical chain moved", "[driver][reorg]") {
    const uint64_t b = kA + 2;
    const fs::path store = fresh("reorg");
    DoubleSource src(samples());
    src.canonical = true;
    auto leaf = fake_leaf();
    REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
    auto warnings = [&] {
        size_t n = 0;
        for (const auto& e : events(store)) n += e["event"] == "warning" && e["code"] == "reorg_detected";
        return n;
    };
    SECTION("unchanged chain keeps the cache") {
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 3);
        CHECK(warnings() == 0);
    }
    SECTION("block B moved") {
        src.flip_hash[b] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "done") == 3);
        CHECK(count(second, "witness", "skipped") == 0);
        CHECK(warnings() == 1);
    }
    SECTION("block A-1 moved") {
        src.flip_hash[kA - 1] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "done") == 3);
        CHECK(warnings() == 1);
    }
    SECTION("a cache that does not reach block B is anchored at its highest block") {
        fs::remove(job_dir(store, b) / "facts.json");
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 2);
        CHECK(count(second, "witness", "done") == 1);
        CHECK(warnings() == 0);
    }
    SECTION("the highest cached block moved: only the blocks that do not chain are dropped") {
        fs::remove(job_dir(store, b) / "facts.json");
        src.flip_hash[b - 1] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "done") == 3);
        CHECK(warnings() == 1);
    }
    SECTION("a header error deletes nothing and fails the run") {
        src.fail_header = true;
        const Run r = run_slice_in(slice_opts(store, kA, b), src, leaf);
        CHECK(r.code == 1);
        CHECK(r.err.find("cannot confirm the canonical chain") != std::string::npos);
        for (uint64_t n = kA; n <= b; ++n) CHECK(fs::exists(job_dir(store, n) / "facts.json"));
        const auto ev = events(store);
        CHECK(ev.back()["kind"] == "run");
        CHECK(ev.back()["result"] == "stopped");
    }
    SECTION("a file source never checks") {
        FileWitnessSource plain(samples());
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), plain, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 3);
    }
}

TEST_CASE("driver does not leak sockets into the leaf child live", "[driver][rpc]") {
    const auto live = test::live_rpc_or_skip();
    const uint64_t from = live.head - 220;
    const fs::path store = fresh("rpcfds");
    const fs::path marker = store / "fds.txt";
    const fs::path leaf = script(store, "leaf.sh",
                                 "for f in /proc/$$/fd/*; do readlink \"$f\"; done > " + marker.string() + "\nexec " +
                                     std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    auto args = base_args(store, from, from, leaf.string());
    args[1] = chain_name_from_id(live.chain_id);
    args[10] = "--rpc";
    args[11] = live.url;
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    std::ifstream in(marker);
    std::string all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK_FALSE(all.empty());
    CHECK(all.find("socket:") == std::string::npos);
}

TEST_CASE("an unusable --leaf-cmd is a usage error before the lock", "[driver][cli]") {
    const fs::path store = fresh("badleafcmd");
    const Run missing = run(base_args(store, kA, kA, (store / "no_such_leaf").string()));
    CHECK(missing.code == 2);
    CHECK(missing.err.find("--leaf-cmd") != std::string::npos);
    CHECK_FALSE(fs::exists(store / "driver.lock"));
    CHECK_FALSE(fs::exists(store / "events.jsonl"));
    const fs::path plain = store / "plain.txt";
    std::ofstream(plain) << "x";
    chmod(plain.c_str(), 0644);
    CHECK(run(base_args(store, kA, kA, plain.string())).code == 2);
    CHECK_FALSE(fs::exists(store / "driver.lock"));
}

TEST_CASE("a source without witness JSON leaves no stale witness.json for the leaf", "[driver][anchor]") {
    const fs::path store = fresh("stalewitness");
    const fs::path seen = store / "seen.txt";
    const std::string body = "if [ -e \"$4\" ]; then echo present >> " + seen.string() + "; else echo absent >> " + seen.string() +
                             "; fi\nn=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_LEAF) +
                             " --mfbd \"$2\" --witness-json " + samples().string() + "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeLeafFlag + " 2>/dev/null";
    ExternalCommandOptions lo;
    lo.argv = {script(store, "leaf.sh", body).string()};
    lo.timeout = std::chrono::seconds(60);
    ExternalCommandLeafExecutor leaf(lo);
    fs::create_directories(job_dir(store, kA));
    std::ofstream(job_dir(store, kA) / "witness.json") << "stale";
    DoubleSource src(samples());
    src.mfbd_only = true;
    const Run r = run_slice_in(slice_opts(store, kA, kA), src, leaf);
    INFO(r.err);
    CHECK(r.code == 0);
    std::ifstream in(seen);
    std::string line;
    std::getline(in, line);
    CHECK(line == "absent");
}

TEST_CASE("a hole in the witness cache splits it into separately anchored segments", "[driver][reorg]") {
    const uint64_t b = kA + 4;
    const fs::path store = fresh("reorghole");
    DoubleSource src(samples());
    src.canonical = true;
    auto leaf = fake_leaf();
    REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
    fs::remove(job_dir(store, kA + 2) / "facts.json");
    auto warnings = [&] {
        size_t n = 0;
        for (const auto& e : events(store)) n += e["event"] == "warning" && e["code"] == "reorg_detected";
        return n;
    };
    SECTION("both segments canonical: nothing dropped, only the hole refetched") {
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 4);
        CHECK(count(second, "witness", "done") == 1);
        CHECK(warnings() == 0);
    }
    SECTION("the lower segment moved: only it is dropped") {
        src.flip_hash[kA + 1] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 2);
        CHECK(count(second, "witness", "done") == 3);
        CHECK(warnings() == 1);
    }
}

TEST_CASE("the segment anchors are each checked", "[driver][reorg]") {
    const uint64_t b = kA + 4;
    const fs::path store = fresh("reorgseg");
    DoubleSource src(samples());
    src.canonical = true;
    auto leaf = fake_leaf();
    REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
    fs::remove(job_dir(store, kA + 2) / "facts.json");  // lower segment kA..kA+1, upper segment kA+3..kA+4
    auto warnings = [&] {
        size_t n = 0;
        for (const auto& e : events(store)) n += e["event"] == "warning" && e["code"] == "reorg_detected";
        return n;
    };
    SECTION("the upper segment moved: only it is dropped") {
        src.flip_hash[kA + 4] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 2);
        CHECK(count(second, "witness", "done") == 3);
        CHECK(warnings() == 1);
    }
    SECTION("block A-1 moved: the lower segment is dropped, the upper stays") {
        src.flip_hash[kA - 1] = 1;
        const size_t before = events(store).size();
        REQUIRE(run_slice_in(slice_opts(store, kA, b), src, leaf).code == 0);
        const auto ev = events(store);
        std::vector<json> second(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end());
        CHECK(count(second, "witness", "skipped") == 2);
        CHECK(count(second, "witness", "done") == 3);
        CHECK(warnings() == 1);
    }
}

TEST_CASE("fold, wrap and calldata events carry the terminal hash", "[driver][cli]") {
    const fs::path store = fresh("terminalhash");
    const uint64_t b = kA + 2;
    REQUIRE(run(base_args(store, kA, b)).code == 0);
    const std::string want = to_hex(facts_of(b).hash);
    size_t seen = 0;
    for (const auto& e : events(store)) {
        if (e["kind"] != "wrap" && e["kind"] != "calldata" && e["kind"] != "fold") continue;
        REQUIRE(e.contains("terminalHash"));
        if (e["terminalNumber"] == b) {
            CHECK(e["terminalHash"] == want);
            ++seen;
        }
    }
    CHECK(seen >= 3);
}

TEST_CASE("witness and leaf events carry txCount, and leaf events the steps line", "[driver][cli]") {
    const fs::path store = fresh("txsteps");
    const std::string fake = ROLLUP_FAKE_LEAF;
    const fs::path leaf = script(store, "leaf.sh", "echo 'z6m_zisk_leaf: steps 123456'\nexec " + fake + " \"$@\"");
    const uint64_t b = kA + 1;
    auto check = [&](const std::vector<json>& ev, const std::string& witness, const std::string& leaf_result, bool steps) {
        size_t seen = 0;
        for (const auto& e : ev) {
            if (e["kind"] != "witness" && e["kind"] != "leaf") continue;
            if (e["result"] != (e["kind"] == "witness" ? witness : leaf_result)) continue;
            REQUIRE(e.contains("txCount"));
            CHECK(e["txCount"].get<uint64_t>() == facts_of(e["block"].get<uint64_t>()).tx_count);
            if (e["kind"] == "leaf") {
                CHECK(e.contains("steps") == steps);
                if (steps) CHECK(e["steps"].get<uint64_t>() == 123456);
            } else {
                CHECK_FALSE(e.contains("steps"));
            }
            ++seen;
        }
        CHECK(seen == 4);
    };
    REQUIRE(run(base_args(store, kA, b, leaf.string())).code == 0);
    check(events(store), "done", "done", true);
    CHECK(read_json(job_dir(store, kA) / "leaf.json")["steps"] == 123456);
    const size_t before = events(store).size();
    REQUIRE(run(base_args(store, kA, b, leaf.string())).code == 0);
    auto ev = events(store);
    check(std::vector<json>(ev.begin() + static_cast<std::ptrdiff_t>(before), ev.end()), "skipped", "skipped", true);

    const fs::path plain = fresh("txsteps_plain");
    REQUIRE(run(base_args(plain, kA, kA)).code == 0);
    for (const auto& e : events(plain)) {
        if (e["kind"] == "leaf") CHECK_FALSE(e.contains("steps"));
        CHECK_FALSE(read_json(job_dir(plain, kA) / "leaf.json").contains("steps"));
    }

    const fs::path bad = fresh("txsteps_bad");
    const fs::path fail = script(bad, "leaf.sh", "exit 3");
    REQUIRE(run(base_args(bad, kA, kA, fail.string())).code == 1);
    size_t failed = 0;
    for (const auto& e : events(bad))
        if (e["kind"] == "leaf" && e["result"] == "not_provable") {
            CHECK(e["txCount"].get<uint64_t>() == facts_of(kA).tx_count);
            ++failed;
        }
    CHECK(failed == 1);
}

TEST_CASE("a leaf.json without steps still skips on rerun", "[driver][cli]") {
    const fs::path store = fresh("nosteps_skip");
    REQUIRE(run(base_args(store, kA, kA)).code == 0);
    json lj = read_json(job_dir(store, kA) / "leaf.json");
    lj.erase("steps");
    std::ofstream(job_dir(store, kA) / "leaf.json", std::ios::trunc) << lj.dump(2) << "\n";
    const size_t before = events(store).size();
    REQUIRE(run(base_args(store, kA, kA)).code == 0);
    const auto ev = events(store);
    size_t skipped = 0;
    for (size_t i = before; i < ev.size(); ++i)
        if (ev[i]["kind"] == "leaf") {
            CHECK(ev[i]["result"] == "skipped");
            CHECK_FALSE(ev[i].contains("steps"));
            CHECK(ev[i].contains("txCount"));
            ++skipped;
        }
    CHECK(skipped == 1);
}

namespace {

std::vector<std::string> gnosis_args(const fs::path& store, uint64_t from, uint64_t to, const std::string& leaf) {
    auto a = base_args(store, from, to, leaf);
    a[1] = "gnosis";
    return a;
}

}  // namespace

TEST_CASE("--chain gnosis runs the slice under chain id 100 with the one fold circuit", "[driver][cli][chain]") {
    const fs::path store = fresh("gnosis");
    const fs::path seen = store / "argv.txt";
    const fs::path leaf = script(store, "leaf.sh", "echo \"$@\" > " + seen.string() + "\nexec " + std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    const Run r = run(gnosis_args(store, kA, kA + 2, leaf.string()));
    INFO(r.err);
    REQUIRE(r.code == 0);
    std::ifstream in(seen);
    std::string line;
    std::getline(in, line);
    CHECK(line.find("--chain-id 100") != std::string::npos);
    CHECK_FALSE(fs::exists(store / "10200"));
    const fs::path dir = store / "100" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 2));
    auto parsed = calldata_from_json(read_json(dir / "calldata.json").dump());
    REQUIRE(parsed.has_value());
    auto ok = decode(parsed->public_values, kGnosisChainId);
    REQUIRE(ok.has_value());
    CHECK(ok->chain_id == kGnosisChainId);
    CHECK(ok->terminal.number == kA + 2);
    CHECK_FALSE(decode(parsed->public_values, kChiadoChainId).has_value());
    CHECK(read_json(dir / "tree.json")["chainId"] == kGnosisChainId);
}

TEST_CASE("a leaf of the other chain stops a range", "[driver][cli][chain]") {
    const fs::path store = fresh("gnosis_wrong_leaf");
    // Leaf pinned to chain 10200.
    const fs::path pin = script(store, "pin.sh", std::string("exec ") + ROLLUP_FAKE_LEAF + " \"$@\" --chain-id 10200");
    const Run r = run(gnosis_args(store, kA, kA + 2, pin.string()));
    CHECK(r.code == 1);
    CHECK_FALSE(fs::exists(store / "100" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 2)) / "calldata.json"));
}

TEST_CASE("--chain accepts only chiado and gnosis", "[driver][cli][chain]") {
    const fs::path store = fresh("chainname");
    for (const char* bad : {"Gnosis", "gnosis-mainnet", "100", ""}) {
        auto a = base_args(store, kA, kA);
        a[1] = bad;
        CHECK(run(a).code == 2);
    }
}

TEST_CASE("stage-report reads the live loop's settle event after the run", "[driver][cli][stage]") {
    const fs::path store = fresh("stage_report_settle");
    std::ofstream(store / "events.jsonl")
        << R"({"event":"job","kind":"settle","result":"done","from":5,"to":6,"submitMs":7000,"confirmMs":8000})" "\n"
        << R"({"event":"job","kind":"run","result":"done","from":5,"to":6,"durationMs":1000})" "\n"
        << R"({"event":"job","kind":"calldata","result":"done","from":5,"to":6,"calldataMs":9})" "\n"
        << R"({"event":"job","kind":"settle","result":"done","from":5,"to":6,"submitMs":40,"confirmMs":1200})" "\n"
        << R"({"event":"job","kind":"settle","result":"done","from":7,"to":8,"submitMs":50,"confirmMs":60})" "\n";
    std::ostringstream out, err;
    REQUIRE(run_cli({"stage-report", store.string()}, out, err) == 0);
    const std::string s = out.str();
    CHECK(s.find("| submit | range | 1 | 0.04 |") != std::string::npos);
    CHECK(s.find("| confirm | range | 1 | 1.20 |") != std::string::npos);
    CHECK(s.find("| calldata | range | 0 |") != std::string::npos);
}

namespace {

std::unique_ptr<stubtest::StubServer> remote_stub(const fs::path& store, std::vector<std::string>& args, stubtest::StubOptions so = {}) {
    BackendConfig sc;
    sc.chain_id = kChiadoChainId;
    sc.zisk_cli = sc.zisk_dev_cli = sc.zisk_host = ROLLUP_FAKE_ZISK;
    sc.leaf_elf = store / "leaf.elf";
    sc.aggregation_toml = store / "gnosis.toml";
    REQUIRE(load_keys_json(store / "keys.json", sc).has_value());
    so.prepare_leaf = [store](uint64_t n, const fs::path& dir) { fs::copy_file(job_dir(store, n) / "witness.json", dir / "witness.json"); };
    auto server = std::make_unique<stubtest::StubServer>(sc, store / "server", so);
    for (const char* flag : {"--zisk-cli", "--zisk-dev-cli", "--zisk-host", "--aggregation-toml"}) {
        const auto it = std::find(args.begin(), args.end(), flag);
        args.erase(it, it + 2);
    }
    args.insert(args.end(), {"--prover-url", server->url(), "--prover-poll-ms", "10"});
    return server;
}

std::optional<size_t> event_at(const std::vector<json>& ev, const std::string& kind, const std::string& result, uint64_t block) {
    for (size_t i = 0; i < ev.size(); ++i)
        if (ev[i]["kind"] == kind && ev[i]["result"] == result && ev[i].value("block", uint64_t{0}) == block) return i;
    return std::nullopt;
}

}  // namespace

TEST_CASE("remote leaves upload ahead, and --no-pipeline does not", "[driver][cli][zisk][remote][pipeline]") {
    for (const bool pipeline : {true, false}) {
        const fs::path store = fresh(pipeline ? "pipeline_on" : "pipeline_off");
        auto args = zisk_args(store, kA, kA + 2);
        auto server = remote_stub(store, args);
        if (!pipeline) args.push_back("--no-pipeline");
        const Run r = run(args);
        INFO(r.err);
        REQUIRE(r.code == 0);
        const auto ev = events(store);
        for (uint64_t n = kA; n <= kA + 2; ++n) {
            const auto i = event_at(ev, "leaf", "done", n);
            REQUIRE(i.has_value());
            INFO(n << " " << ev[*i].dump());
            CHECK(ev[*i].contains("uploadAhead") == (pipeline && n > kA));
        }
    }
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("a block N+1 that fails while N proves stops the range after N's done", "[driver][cli][zisk][remote][pipeline]") {
    const fs::path store = fresh("pipeline_fail_next");
    auto args = zisk_args(store, kA, kA + 2);
    const fs::path leaf = script(store, "fail_next.sh",
                                 "case \"$*\" in *\"/" + std::to_string(kA + 1) + "/block.mfbd\"*) echo refused >&2; exit 3;; esac\nexec " +
                                     std::string(ROLLUP_FAKE_LEAF) + " \"$@\"");
    *std::next(std::find(args.begin(), args.end(), "--leaf-cmd")) = leaf.string();
    auto server = remote_stub(store, args);
    const Run r = run(args);
    CHECK(r.code == 1);
    const auto ev = events(store);
    const auto done_n = event_at(ev, "leaf", "done", kA);
    const auto fail_n1 = event_at(ev, "leaf", "not_provable", kA + 1);
    REQUIRE(done_n.has_value());
    REQUIRE(fail_n1.has_value());
    CHECK(*done_n < *fail_n1);
    CHECK_FALSE(event_at(ev, "leaf", "done", kA + 2).has_value());
    CHECK(count(ev, "fold", "done") == 0);
    CHECK(count(ev, "run", "done") == 0);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("a failed deferred fold verify stops the run before wrap", "[driver][cli][zisk][remote][pipeline]") {
    const fs::path store = fresh("deferred_verify_fail");
    auto args = zisk_args(store, kA, kA + 2);
    stubtest::StubOptions so;
    so.verify_reply = "fail";
    auto server = remote_stub(store, args, so);
    const Run r = run(args);
    CHECK(r.code == 1);
    const auto ev = events(store);
    CHECK(count(ev, "leaf", "done") == 3);
    CHECK(count(ev, "fold", "failed") == 1);
    CHECK(count(ev, "fold", "done") == 0);
    CHECK(count(ev, "wrap", "done") + count(ev, "wrap", "failed") == 0);
    CHECK(count(ev, "calldata", "done") == 0);
    CHECK(count(ev, "run", "done") == 0);
    CHECK_FALSE(fs::exists(range_dir(store, kA, kA + 2) / "calldata.json"));
    CHECK(r.err.find("verify") != std::string::npos);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("a stop signal during a deferred fold verify reports the fold interrupted", "[driver][cli][zisk][remote][pipeline][signal]") {
    const fs::path store = fresh("deferred_verify_sig");
    auto args = zisk_args(store, kA, kA + 2);
    stubtest::StubOptions so;
    so.verify_never_done = true;
    auto server = remote_stub(store, args, so);
    std::thread t([&] {
        for (int i = 0; i < 6000 && server->verifies.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (server->verifies.load() > 0) kill(getpid(), SIGTERM);
    });
    const Run r = run(args);
    t.join();
    INFO(r.err);
    REQUIRE(server->verifies.load() > 0);
    CHECK(r.code == 128 + SIGTERM);
    const auto ev = events(store);
    CHECK(count(ev, "fold", "failed") == 0);
    CHECK(count(ev, "fold", "interrupted") >= 1);
    REQUIRE_FALSE(ev.empty());
    CHECK(ev.back()["kind"] == "run");
    CHECK(ev.back()["result"] == "stopped");
    CHECK(r.err.find("fails verify") == std::string::npos);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

TEST_CASE("a cached fold's event follows the pending fresh fold's", "[driver][cli][zisk][remote][pipeline]") {
    const fs::path store = fresh("cached_after_fresh");
    auto args = zisk_args(store, kA, kA + 2);
    auto server = remote_stub(store, args);
    REQUIRE(run(args).code == 0);
    const fs::path tag = store / "10200" / "zisk" / "fold" / (std::to_string(kA - 1) + "-" + std::to_string(kA + 1) + ".driver.json");
    REQUIRE(fs::exists(tag));
    fs::remove(tag);
    fs::remove(store / "events.jsonl");
    const Run r = run(args);
    INFO(r.err);
    REQUIRE(r.code == 0);
    const auto ev = events(store);
    auto fold_at = [&](const std::string& result, uint64_t b) -> std::optional<size_t> {
        for (size_t i = 0; i < ev.size(); ++i)
            if (ev[i]["kind"] == "fold" && ev[i]["result"] == result && ev[i]["terminalNumber"] == b) return i;
        return std::nullopt;
    };
    const auto fresh_done = fold_at("done", kA + 1), cached = fold_at("skipped", kA + 2);
    REQUIRE(fresh_done.has_value());
    REQUIRE(cached.has_value());
    CHECK(*fresh_done < *cached);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    unsetenv("ZISK_HOME");
}

namespace {

struct ThrowingTagLeaf final : LeafExecutor {
    std::expected<Stream256, LeafError> run(const LeafJob&) override {
        return std::unexpected(LeafError{LeafErrorKind::spawn_failed, "unused"});
    }
    std::string_view tag() const override {
        kill(getpid(), SIGTERM);
        throw std::runtime_error("tag injected");
    }
};

}  // namespace

TEST_CASE("an exception under a pending stop signal exits 128 + signal", "[driver][cli][signal][exit]") {
    const fs::path store = fresh("exc_sig");
    FileWitnessSource src(samples());
    ThrowingTagLeaf leaf;
    const Run r = run_slice_in(slice_opts(store, kA, kA + 1), src, leaf);
    CHECK(r.code == 128 + SIGTERM);
    CHECK(r.err.find("tag injected") != std::string::npos);
}
