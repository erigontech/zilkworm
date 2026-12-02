// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// newPayload request parse cost over captured bodies (tools/loop/np_bodies.py).
// Hidden: zilkworm.tests "[np-bench]". Z6M_NP_BODIES = body dir (default ../src/testdata-np),
// Z6M_BENCH_REPS = reps per body (default 15). Per piece: median over reps per body, then the
// median and p99 over bodies, in us.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <bit>
#include <cstring>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/index_trie.hpp>
#include <zilk_core/node/np_scan.hpp>

using namespace zilkworm::host;
using nlohmann::json;

namespace {

std::vector<std::pair<std::string, std::string>> load_bodies() {
    const char* e = std::getenv("Z6M_NP_BODIES");
    std::vector<std::filesystem::path> tries;
    if (e != nullptr) tries.emplace_back(e);
    tries.emplace_back("../src/testdata-np");
    tries.emplace_back("testdata-np");
    std::vector<std::pair<std::string, std::string>> out;
    for (const auto& d : tries) {
        if (!std::filesystem::is_directory(d)) continue;
        for (const auto& f : std::filesystem::directory_iterator(d)) {
            if (f.path().extension() != ".json") continue;
            std::ifstream in(f.path(), std::ios::binary);
            std::stringstream ss;
            ss << in.rdbuf();
            out.emplace_back(f.path().filename().string(), ss.str());
        }
        break;
    }
    std::sort(out.begin(), out.end());
    return out;
}

struct TempDb {
    std::filesystem::path path;
    TempDb() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() / ("z6m_npbench_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

//! An empty mainnet node: every captured payload's parent is unknown, so handle() runs the whole
//! request path (parse, params, decode, lock, head check) and answers SYNCING.
struct Node {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;
    explicit Node(bool front, int parse_mode) {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        BlockPipeline::Config pc{};
        pc.chain = &silkworm::kMainnetConfig;
        pc.emit_witness = false;
        pc.front_overlap = front;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *db, silkworm::kMainnetConfig);
        api->set_payload_sax(parse_mode == 1);
        api->set_payload_scan(parse_mode == 2);
    }
};

int reps() {
    const char* e = std::getenv("Z6M_BENCH_REPS");
    return e != nullptr ? std::max(1, std::atoi(e)) : 15;
}

double median(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}
double pct(std::vector<double> v, double q) {
    std::sort(v.begin(), v.end());
    return v[std::min(v.size() - 1, static_cast<size_t>(q * static_cast<double>(v.size())))];
}

//! Median wall over reps of f, in us.
double time_us(const std::function<void()>& f, int n) {
    std::vector<double> t;
    t.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        const auto a = std::chrono::steady_clock::now();
        f();
        const auto b = std::chrono::steady_clock::now();
        t.push_back(std::chrono::duration<double, std::micro>(b - a).count());
    }
    return median(std::move(t));
}

}  // namespace

TEST_CASE("newPayload parse breakdown over captured bodies", "[.][np-bench]") {
    const auto bodies = load_bodies();
    REQUIRE_FALSE(bodies.empty());
    const int n = reps();
    std::map<std::string, std::vector<double>> per;  // piece -> per-body medians
    std::vector<std::string> order;
    auto rec = [&](const std::string& k, double us) {
        if (per.find(k) == per.end()) order.push_back(k);
        per[k].push_back(us);
    };
    Node dom_off(false, 0), sax_off(false, 1), scan_off(false, 2);
    Node dom_on(true, 0), sax_on(true, 1), scan_on(true, 2);
    size_t bytes = 0, ntx = 0;
    for (const auto& [name, body] : bodies) {
        bytes += body.size();
        const json req = json::parse(body);
        const json& params = req["params"];
        const json& p = params[0];
        ntx += p["transactions"].size();

        rec("json dom parse", time_us([&] { json r = json::parse(body); }, n));
        rec("json accept (lex only)", time_us([&] { (void)json::accept(body); }, n));
        rec("scan (fast path)", time_us([&] {
                NpScan s;
                (void)s.run(body);
            }, n));

        std::vector<silkworm::Bytes> raw;
        for (const auto& t : p["transactions"]) raw.push_back(*silkworm::from_hex(t.get_ref<const std::string&>()));
        rec("tx hex decode", time_us([&] {
                std::vector<silkworm::Bytes> r;
                r.reserve(raw.size());
                for (const auto& t : p["transactions"]) r.push_back(*silkworm::from_hex(t.get_ref<const std::string&>()));
            }, n));
        rec("tx rlp decode", time_us([&] {
                for (const auto& b : raw) {
                    silkworm::ByteView v{b};
                    silkworm::Transaction tx;
                    (void)silkworm::rlp::decode_transaction(v, tx, silkworm::rlp::Eip2718Wrapping::kNone);
                }
            }, n));
        rec("tx keccak", time_us([&] {
                for (const auto& b : raw) (void)silkworm::keccak256(silkworm::ByteView{b});
            }, n));
        rec("tx root", time_us([&] {
                (void)silkworm::trie::root_hash(raw, [](silkworm::Bytes& to, const silkworm::Bytes& from) {
                    to.assign(from.begin(), from.end());
                });
            }, n));
        {
            std::vector<double> t;
            for (int r = 0; r < n; ++r) {
                const auto a = std::chrono::steady_clock::now();
                FrontPass fp = scan_on.pipe->front_stream_begin(raw.size());
                const auto b = std::chrono::steady_clock::now();
                fp.abort_feed();
                t.push_back(std::chrono::duration<double, std::micro>(b - a).count());
            }
            rec("front_stream_begin (alloc + thread)", median(t));
        }
        rec("  begin: vector<Transaction>(n)", time_us([&] { std::vector<silkworm::Transaction> v(raw.size()); }, n));
        rec("  begin: thread spawn", time_us([&] { std::thread([] {}).detach(); }, n));
        rec("  count to list close", time_us([&] {
                size_t q = 0;
                (void)np_count_to_close(body.data(), body.data() + body.size(), q);
            }, n));
        rec("index trie: shape", time_us([&] { IndexTrie t{raw.size()}; }, n));
        {
            const IndexTrie t{raw.size()};
            std::vector<silkworm::Bytes> refs(raw.size());
            rec("index trie: leaves (serial)", time_us([&] {
                    for (size_t i = 0; i < raw.size(); ++i) t.leaf_ref(i, silkworm::ByteView{raw[i]}, refs[i]);
                }, n));
            rec("index trie: root from leaves", time_us([&] { (void)t.root(refs); }, n));
        }
        rec("requests sha256", time_us([&] {
                silkworm::Bytes inter;
                for (const auto& e : params[3]) {
                    auto b = silkworm::from_hex(e.get_ref<const std::string&>());
                    inter.append(silkworm::precompile::sha256_run(*b).value());
                }
                (void)silkworm::precompile::sha256_run(inter);
            }, n));
        rec("payload_to_block (inline decode)", time_us([&] {
                evmc::bytes32 claimed{};
                bool ok = false;
                size_t sz = 0;
                (void)payload_to_block(p, evmc::bytes32{}, evmc::bytes32{}, claimed, nullptr, nullptr, &ok, &sz, 4);
            }, n));
        {
            // The captured block's own hash: the body generator is faithful.
            evmc::bytes32 claimed{};
            bool ok = false;
            size_t sz = 0;
            const auto pbbr = silkworm::from_hex(params[2].get_ref<const std::string&>());
            evmc::bytes32 pb{};
            std::memcpy(pb.bytes, pbbr->data(), 32);
            silkworm::Bytes inter;
            for (const auto& e : params[3]) {
                inter.append(silkworm::precompile::sha256_run(*silkworm::from_hex(e.get_ref<const std::string&>())).value());
            }
            const auto rh = std::bit_cast<evmc::bytes32>(silkworm::Hash{silkworm::precompile::sha256_run(inter).value()});
            REQUIRE(payload_to_block(p, pb, rh, claimed, nullptr, nullptr, &ok, &sz, 4).has_value());
            INFO(name);
            REQUIRE(ok);
        }
        for (auto* nd : {&dom_off, &sax_off, &scan_off, &dom_on, &sax_on, &scan_on}) {
            const char* k = nd == &dom_off   ? "handle dom, front off"
                            : nd == &sax_off ? "handle sax, front off"
                            : nd == &scan_off ? "handle scan, front off"
                            : nd == &dom_on  ? "handle dom, front on"
                            : nd == &sax_on  ? "handle sax, front on"
                                             : "handle scan, front on";
            rec(k, time_us([&] { (void)nd->api->handle(body); }, n));
        }
        // The engine thread's two stretches as the VALID line splits them: parse (to t_arrive) and
        // decode (payload_to_block). The pass's senders run on after, as in the node: not timed.
        {
            const auto pbbr = silkworm::from_hex(params[2].get_ref<const std::string&>());
            evmc::bytes32 pb{};
            std::memcpy(pb.bytes, pbbr->data(), 32);
            silkworm::Bytes inter;
            for (const auto& e : params[3]) {
                inter.append(silkworm::precompile::sha256_run(*silkworm::from_hex(e.get_ref<const std::string&>())).value());
            }
            const auto rh = std::bit_cast<evmc::bytes32>(silkworm::Hash{silkworm::precompile::sha256_run(inter).value()});
            json p_scan = p;
            p_scan.erase("transactions");
            struct Feed final : NpScan::TxSink {
                BlockPipeline* pipe{nullptr};
                FrontPass pass;
                std::chrono::steady_clock::time_point called;
                void begin(size_t k) override {
                    called = std::chrono::steady_clock::now();
                    pass = pipe->front_stream_begin(k);
                }
                void tx(size_t i, std::string_view hex) override { pass.feed(i, hex); }
            };
            for (int mode = 0; mode < 4; ++mode) {  // dom off, dom on, scan off, scan on
                const bool scan = mode >= 2, front = (mode & 1) != 0;
                BlockPipeline* pipe = front ? (scan ? scan_on.pipe.get() : dom_on.pipe.get()) : nullptr;
                std::vector<double> tp, td, ts, t_drv, t_first, t_aend, t_scan_end, tw, t_help, t_call, t_helped, t_sized;
                for (int r = 0; r < n; ++r) {
                    // A gap, as between slots: the previous pass's background work is over (each mode alike).
                    std::this_thread::sleep_for(std::chrono::milliseconds(3));
                    std::optional<json> keep;
                    NpScan s;
                    Feed feed;
                    feed.pipe = scan_on.pipe.get();
                    std::vector<silkworm::Bytes> sraw;
                    FrontPass hold;
                    const auto t0 = std::chrono::steady_clock::now();
                    if (!scan) {
                        keep.emplace(json::parse(body));
                    } else {
                        REQUIRE(s.run(body, front ? &feed : nullptr));
                        ts.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());
                        if (front) {
                            feed.pass.help();
                            t_helped.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());
                            feed.pass.wait_hashes();
                            REQUIRE_FALSE(feed.pass.hex_bad());
                            const auto su = feed.pass.stream_us();
                            const auto ns = [](auto when) {
                                return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(when.time_since_epoch()).count());
                            };
                            const double born = (static_cast<double>(feed.pass.born_ns()) - ns(t0)) / 1000.0;
                            t_call.push_back(std::chrono::duration<double, std::micro>(feed.called - t0).count());
                            t_scan_end.push_back(born);
                            t_drv.push_back(born + static_cast<double>(su[0]));
                            t_sized.push_back(born + static_cast<double>(su[1]));
                            t_first.push_back(born + static_cast<double>(su[2]));
                            t_aend.push_back(born + static_cast<double>(su[3]));
                            t_help.push_back(static_cast<double>(su[4]));
                            tw.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());
                            hold = std::move(feed.pass);
                        } else {
                            sraw.resize(s.txs.size());
                            for (size_t i = 0; i < s.txs.size(); ++i) REQUIRE(hex_strict(s.txs[i], sraw[i]));
                        }
                    }
                    const auto t1 = std::chrono::steady_clock::now();
                    evmc::bytes32 claimed{};
                    bool ok = false;
                    size_t sz = 0;
                    auto blk = payload_to_block(scan ? p_scan : (*keep)["params"][0], pb, rh, claimed, pipe,
                                                front ? &hold : nullptr, &ok, &sz, 4, nullptr,
                                                scan && !front ? &sraw : nullptr);
                    const auto t2 = std::chrono::steady_clock::now();
                    REQUIRE((blk.has_value() && ok));
                    hold.cancel();
                    tp.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
                    td.push_back(std::chrono::duration<double, std::micro>(t2 - t1).count());
                }
                const std::string m = std::string{scan ? "scan" : "dom"} + (front ? ", front on" : ", front off");
                rec("stage parse, " + m, median(tp));
                rec("stage decode, " + m, median(td));
                if (scan) rec("  of parse: the scan itself, " + m, median(ts));
                if (scan && front) {
                    rec("  from t0: begin called", median(t_call));
                    rec("  from t0: dispatch", median(t_scan_end));
                    rec("  from t0: driver up", median(t_drv));
                    rec("  from t0: sized (driver)", median(t_sized));
                    rec("  from t0: first item", median(t_first));
                    rec("  from t0: scan done", median(ts));
                    rec("  from t0: engine's help done", median(t_helped));
                    rec("  from t0: phase A + root", median(t_aend));
                    rec("  from t0: wait_hashes back", median(tw));
                    rec("  phase A items the engine took", median(t_help));
                }
            }
        }
    }
    CHECK(sax_off.api->payloads_sax_fast() > 0);
    CHECK(scan_off.api->payloads_scan_fast() > 0);
    std::printf("np-bench: %zu bodies, %zu B mean, %zu tx mean, %d reps\n", bodies.size(), bytes / bodies.size(),
                ntx / bodies.size(), n);
    std::printf("%-36s %10s %10s\n", "piece", "median_us", "p99_us");
    for (const auto& k : order) std::printf("%-36s %10.1f %10.1f\n", k.c_str(), median(per[k]), pct(per[k], 0.99));
}
