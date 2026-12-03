// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --payload-scan: its pieces against the code they stand in for (from_hex, trie::root_hash, the
// full parser), and handle() byte for byte against the DOM parse over captured mainnet bodies
// (Z6M_NP_BODIES or ../src/testdata-np; tools/loop/np_bodies.py makes them).

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/index_trie.hpp>
#include <zilk_core/node/np_scan.hpp>

using namespace zilkworm::host;
using nlohmann::json;
using silkworm::Bytes;

namespace {

std::string rand_hex(std::mt19937_64& rng, size_t chars) {
    static constexpr char kDigits[] = "0123456789abcdefABCDEF";
    std::string s;
    for (size_t i = 0; i < chars; ++i) s.push_back(kDigits[rng() % 22]);
    return s;
}

Bytes rand_bytes(std::mt19937_64& rng, size_t n) {
    Bytes b(n, 0);
    for (auto& c : b) c = static_cast<uint8_t>(rng());
    return b;
}

struct TempDb {
    std::filesystem::path path;
    TempDb() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() / ("z6m_npscan_" + std::to_string(::getpid()) + "_" +
                                                         std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

//! An empty mainnet node: a captured payload's parent is unknown, so handle() runs the whole decode
//! and keeps the block (SYNCING), whose body getPayloadBodiesByHashV1 then answers.
struct Node {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;
    Node(bool front, bool scan) {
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
        api->set_payload_scan(scan);
    }
};

std::vector<std::pair<std::string, std::string>> load_bodies() {
    std::vector<std::filesystem::path> tries;
    if (const char* e = std::getenv("Z6M_NP_BODIES")) tries.emplace_back(e);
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

}  // namespace

TEST_CASE("hex_strict decodes what from_hex does, and refuses every other spelling", "[node][engine][scan]") {
    std::mt19937_64 rng{42};
    Bytes out;
    for (size_t len = 0; len <= 80; len += 2) {
        for (int rep = 0; rep < 20; ++rep) {
            const std::string h = "0x" + rand_hex(rng, len);
            INFO(h);
            REQUIRE(hex_strict(h, out));
            REQUIRE(out == *silkworm::from_hex(h));
            // One bad character anywhere: refused (from_hex refuses it too, or reads another spelling).
            for (size_t at = 2; at < h.size(); ++at) {
                for (const char bad : {'g', 'G', 'x', 'X', ' ', '/', ':', '@', '`', '\x80', '\xff', '\0'}) {
                    std::string b = h;
                    b[at] = bad;
                    CHECK_FALSE(hex_strict(b, out));
                    CHECK_FALSE(silkworm::from_hex(b).has_value());
                }
            }
        }
    }
    CHECK_FALSE(hex_strict("0x1", out));     // odd: from_hex reads 0x01
    CHECK_FALSE(hex_strict("12", out));      // no prefix: hex_data reads it
    CHECK_FALSE(hex_strict("0X12", out));    // capital prefix: hex_data reads it
    CHECK_FALSE(hex_strict("0x0x12", out));  // from_hex strips a second prefix
    CHECK_FALSE(hex_strict("", out));
    REQUIRE(hex_strict("0x", out));
    CHECK(out.empty());
}

TEST_CASE("np_string_end stops where a verbatim JSON string cannot go on", "[node][engine][scan]") {
    std::mt19937_64 rng{7};
    for (int rep = 0; rep < 4000; ++rep) {
        std::string s = rand_hex(rng, rng() % 70);
        if (rep % 2 == 0 && !s.empty()) s[rng() % s.size()] = "\"\\\x01\x1f\x80\xff"[rng() % 6];
        const char* e = np_string_end(s.data(), s.data() + s.size());
        size_t want = 0;
        while (want < s.size()) {
            const auto c = static_cast<unsigned char>(s[want]);
            if (c == '"' || c == '\\' || c < 0x20 || c >= 0x80) break;
            ++want;
        }
        REQUIRE(static_cast<size_t>(e - s.data()) == want);
    }
}

TEST_CASE("np_count_to_close finds the list's close and the quotes before it", "[node][engine][scan]") {
    std::mt19937_64 rng{9};
    for (int rep = 0; rep < 4000; ++rep) {
        std::string s;
        const size_t len = rng() % 90;
        for (size_t i = 0; i < len; ++i) s.push_back("ab\"]x,"[rng() % 6]);
        size_t q = 0;
        const char* c = np_count_to_close(s.data(), s.data() + s.size(), q);
        const size_t at = s.find(']');
        if (at == std::string::npos) {
            REQUIRE(c == nullptr);
        } else {
            REQUIRE(c == s.data() + at);
        }
        REQUIRE(q == static_cast<size_t>(std::count(s.begin(), at == std::string::npos ? s.end() : s.begin() + static_cast<std::ptrdiff_t>(at), '"')));
    }
}

TEST_CASE("IndexTrie's root is trie::root_hash's, for every count and leaf size", "[node][engine][scan]") {
    std::mt19937_64 rng{1};
    std::vector<size_t> counts;
    for (size_t n = 0; n <= 300; ++n) counts.push_back(n);
    for (const size_t n : {size_t{383}, size_t{511}, size_t{1000}, size_t{1024}, size_t{1100}, size_t{4097}, size_t{65535},
                           size_t{65536}, size_t{65537}})
        counts.push_back(n);  // 65536: the scan's cap, past rlp(i)'s 3-byte keys
    for (const size_t n : counts) {
        // Short values embed their leaf in the parent (< 32 bytes); long ones are hashed.
        for (const size_t max_len : {size_t{3}, size_t{40}, size_t{400}}) {
            std::vector<Bytes> vals;
            for (size_t i = 0; i < n; ++i) vals.push_back(rand_bytes(rng, rng() % (max_len + 1)));
            const IndexTrie t{n};
            std::vector<Bytes> refs(n);
            for (size_t i = 0; i < n; ++i) t.leaf_ref(i, silkworm::ByteView{vals[i]}, refs[i]);
            const auto want = silkworm::trie::root_hash(vals, [](Bytes& to, const Bytes& v) { to.assign(v); });
            INFO("n=" << n << " max_len=" << max_len);
            REQUIRE(t.root(refs) == want);
        }
    }
}

TEST_CASE("NpScan takes a CL's shape and gives up on anything else", "[node][engine][scan]") {
    const std::string z32 = "0x" + std::string(64, '0');
    const std::string pay = R"({"parentHash":")" + z32 + R"(","transactions":["0x01","0x0203"],"withdrawals":[{"index":"0x1","validatorIndex":"0x2","address":"0x00","amount":"0x3"}],"blockHash":")" + z32 + R"("})";
    auto body = [&](const std::string& method, const std::string& params, const std::string& id = "7") {
        return R"({"jsonrpc":"2.0","method":")" + method + R"(","params":)" + params + R"(,"id":)" + id + "}";
    };
    const std::string p4 = "[" + pay + R"(,[],")" + z32 + R"(",["0x0011"]])";
    {
        NpScan s;
        const std::string b = body("engine_newPayloadV4", p4);  // outlives s's views
        REQUIRE(s.run(b));
        CHECK(s.version == 4);
        CHECK(s.n_params == 4);
        CHECK(s.id == 7);
        REQUIRE(s.txs.size() == 2);
        CHECK(s.txs[1] == "0x0203");
        REQUIRE(s.wds.size() == 1);
        CHECK(*s.wds[0][1] == "0x2");
        CHECK(s.requests.size() == 1);
        CHECK(*s.f[14] == z32);
    }
    // Whitespace anywhere JSON allows it, and any key order.
    {
        NpScan s;
        const std::string b = " \n{ \"id\" : \"a\" ,\t\"params\" : [ " + pay + " ] , \"method\":\"engine_newPayloadV3\" ,\"jsonrpc\":\"2.0\" }\r\n";
        CHECK(s.run(b));
        CHECK(s.id == "a");
    }
    // At most kMaxTxs transactions: more is the full parser's (every per-tx array is sized from the count).
    for (const size_t n : {NpScan::kMaxTxs, NpScan::kMaxTxs + 1}) {
        std::string txl;
        for (size_t i = 0; i < n; ++i) txl += i == 0 ? "\"\"" : ",\"\"";
        const std::string b = body("engine_newPayloadV4", "[" + std::string{R"({"transactions":[)"} + txl + "]}]");
        NpScan s;
        INFO("n=" << n);
        CHECK(s.run(b) == (n <= NpScan::kMaxTxs));
    }
    const std::vector<std::pair<const char*, std::string>> refused{
        {"V2", body("engine_newPayloadV2", p4)},
        {"other method", body("engine_forkchoiceUpdatedV3", p4)},
        {"batch", "[" + body("engine_newPayloadV4", p4) + "]"},
        {"empty params", body("engine_newPayloadV4", "[]")},
        {"five params", body("engine_newPayloadV4", "[" + pay + R"(,[],")" + z32 + R"(",[],"x"])")},
        {"null hashes", body("engine_newPayloadV4", "[" + pay + R"(,null,")" + z32 + R"(",[]])")},
        {"id object", body("engine_newPayloadV4", p4, "{}")},
        {"id bad number", body("engine_newPayloadV4", p4, "01")},
        {"trailing", body("engine_newPayloadV4", p4) + "x"},
        {"truncated", body("engine_newPayloadV4", p4).substr(0, 100)},
        {"escape", body("engine_newPayloadV4", p4, "\"a\\u0041\"")},
        {"utf8", body("engine_newPayloadV4", p4, "\"\xc3\xa9\"")},
        {"extra top key", R"({"x":1,)" + body("engine_newPayloadV4", p4).substr(1)},
        {"repeated method", R"({"method":"engine_newPayloadV4",)" + body("engine_newPayloadV4", p4).substr(1)},
        {"no method", R"({"jsonrpc":"2.0","params":)" + p4 + "}"},
        {"unknown payload key", body("engine_newPayloadV4", "[" + pay.substr(0, pay.size() - 1) + R"(,"x":"0x"}])")},
        {"V5 field on V4", body("engine_newPayloadV4", "[" + pay.substr(0, pay.size() - 1) + R"(,"slotNumber":"0x1"}])")},
        {"repeated payload key", body("engine_newPayloadV4", "[" + pay.substr(0, pay.size() - 1) + R"(,"blockHash":"0x"}])")},
        {"tx not a string", body("engine_newPayloadV4", R"([{"transactions":[1]}])")},
        {"tx holding ]", body("engine_newPayloadV4", R"([{"transactions":["0x]"]}])")},
        {"wd extra key", body("engine_newPayloadV4", R"([{"withdrawals":[{"index":"0x1","x":"0x"}]}])")},
        {"wd repeated key", body("engine_newPayloadV4", R"([{"withdrawals":[{"index":"0x1","index":"0x1"}]}])")},
        {"field null", body("engine_newPayloadV4", R"([{"blockHash":null}])")},
    };
    for (const auto& [label, b] : refused) {
        NpScan s;
        INFO(label << ": " << b);
        CHECK_FALSE(s.run(b));
    }
}

//! Every captured body, and the edits of it a CL or an attacker could send, through the DOM node and
//! the scan nodes (front pass off, and on: the streamed pass): the same answer bytes, and the same
//! kept block (getPayloadBodiesByHashV1: its transactions and withdrawals).
TEST_CASE("--payload-scan answers captured bodies byte for byte as the DOM parse", "[node][engine][scan]") {
    const auto bodies = load_bodies();
    if (bodies.empty()) {
        WARN("no captured bodies (tools/loop/np_bodies.py -> testdata-np): skipped");
        return;
    }
    Node dom(false, false), scan_off(false, true), scan_on(true, true), dom_on(true, false);
    size_t cases = 0;
    auto same = [&](const std::string& label, const std::string& b) {
        const std::string r = dom.api->handle(b);
        INFO(label << " dom said: " << r.substr(0, 300));
        for (Node* n : {&scan_off, &scan_on, &dom_on}) {
            const std::string r2 = n->api->handle(b);
            INFO((n == &scan_off ? "scan, front off" : n == &scan_on ? "scan, front on" : "dom, front on") << " said: " << r2.substr(0, 300));
            REQUIRE(r == r2);
        }
        ++cases;
        return r;
    };
    auto bodies_of = [&](Node& n, const std::string& hash) {
        return n.api->handle(json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_getPayloadBodiesByHashV1"},
                                  {"params", json::array({json::array({hash})})}}.dump());
    };
    const uint64_t scanned_before = scan_on.api->payloads_scan_fast();
    for (size_t k = 0; k < bodies.size(); ++k) {
        const auto& [name, body] = bodies[k];
        INFO(name);
        const json req = json::parse(body);
        const json& p = req["params"][0];
        const std::string hash = p["blockHash"];
        const json r = json::parse(same("as captured", body));
        REQUIRE(r["result"]["status"] == "SYNCING");  // the hash matched: every header field and list decoded right
        const std::string kept = bodies_of(dom, hash);
        for (Node* n : {&scan_off, &scan_on}) REQUIRE(bodies_of(*n, hash) == kept);
        const json kj = json::parse(kept)["result"][0];
        REQUIRE(kj["transactions"] == p["transactions"]);
        REQUIRE(kj["withdrawals"].size() == p["withdrawals"].size());

        if (k % 10 != 0) continue;  // the edits: every tenth body
        auto edit = [&](const char* label, auto&& f) {
            json q = req;
            f(q);
            same(label, q.dump());
        };
        same("pretty", req.dump(2));
        edit("blockHash wrong", [](json& q) { q["params"][0]["blockHash"] = "0x" + std::string(64, '1'); });
        edit("pbbr wrong", [](json& q) { q["params"][2] = "0x" + std::string(64, '2'); });
        edit("versioned hash extra", [](json& q) { q["params"][1].push_back("0x01" + std::string(62, '3')); });
        edit("request dropped", [](json& q) { q["params"][3] = json::array(); });
        edit("withdrawal dropped", [](json& q) { q["params"][0]["withdrawals"].erase(0); });
        edit("tx dropped", [](json& q) { q["params"][0]["transactions"].erase(0); });
        edit("txs empty", [](json& q) { q["params"][0]["transactions"] = json::array(); });
        edit("txs absent", [](json& q) { q["params"][0].erase("transactions"); });
        edit("tx odd hex", [](json& q) { q["params"][0]["transactions"][0] = q["params"][0]["transactions"][0].get<std::string>() + "0"; });
        edit("tx bad hex", [](json& q) {
            std::string t = q["params"][0]["transactions"][1];
            t[t.size() / 2] = 'z';
            q["params"][0]["transactions"][1] = t;
        });
        edit("tx no prefix", [](json& q) { q["params"][0]["transactions"][0] = q["params"][0]["transactions"][0].get<std::string>().substr(2); });
        edit("tx capital prefix", [](json& q) {
            std::string t = q["params"][0]["transactions"][0];
            t[1] = 'X';
            q["params"][0]["transactions"][0] = t;
        });
        edit("tx uppercase hex", [](json& q) {
            std::string t = q["params"][0]["transactions"][0];
            for (size_t i = 2; i < t.size(); ++i) t[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(t[i])));
            q["params"][0]["transactions"][0] = t;
        });
        edit("tx not rlp", [](json& q) { q["params"][0]["transactions"][0] = "0xdeadbeef"; });
        edit("tx truncated", [](json& q) {
            const std::string t = q["params"][0]["transactions"].back();
            q["params"][0]["transactions"].back() = t.substr(0, t.size() - 2);
        });
        edit("tx empty", [](json& q) { q["params"][0]["transactions"][0] = "0x"; });
        edit("tx a number", [](json& q) { q["params"][0]["transactions"][0] = 5; });
        edit("timestamp before Osaka", [](json& q) { q["params"][0]["timestamp"] = "0x60000000"; });
        edit("gasUsed a number", [](json& q) { q["params"][0]["gasUsed"] = 5; });
        edit("extra payload field", [](json& q) { q["params"][0]["x"] = "0x"; });
        edit("V5 method", [](json& q) { q["method"] = "engine_newPayloadV5"; });
        edit("V3 method", [](json& q) { q["method"] = "engine_newPayloadV3"; });
        edit("three params", [](json& q) { q["params"].erase(3); });
        edit("id string", [](json& q) { q["id"] = "x"; });
        edit("id float", [](json& q) { q["id"] = 1.25; });
        edit("id absent", [](json& q) { q.erase("id"); });
        {
            // Repeated keys and escapes, as raw text.
            std::string b = body;
            same("repeated blockHash", b.insert(b.find("\"transactions\""), "\"blockHash\":\"0x00\","));
            b = body;
            const auto at = b.find("0x", b.find("\"transactions\"")) + 2;
            same("escaped hex digit", b.substr(0, at) + "\\u0030" + b.substr(at + 1));
            same("truncated", body.substr(0, body.size() / 2));
            same("batch", "[" + body + "]");
        }
    }
    CHECK(scan_on.api->payloads_scan_fast() - scanned_before >= bodies.size());
    CHECK(dom.api->payloads_scan_fast() == 0);
    std::printf("np-scan differential: %zu bodies, %zu cases, scan taken %llu times\n", bodies.size(), cases,
                static_cast<unsigned long long>(scan_on.api->payloads_scan_fast()));
}
