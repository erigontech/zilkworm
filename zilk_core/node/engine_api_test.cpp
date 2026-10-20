// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API dispatch (impl unit 11). The payload *conversion* is checked
// against real mainnet blocks by z6m_payload_check; what is covered here is the
// answers the node gives, which is where a wrong reply is a consensus fault
// rather than a parse error.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/node/engine_api.hpp>

using namespace zilkworm::host;
using nlohmann::json;

namespace {

struct TempDb {
    std::filesystem::path path;
    TempDb() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_engine_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

struct Fixture {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;

    Fixture() {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        BlockPipeline::Config pc{};
        pc.chain = &silkworm::kMainnetConfig;
        pc.emit_witness = false;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *db, silkworm::kMainnetConfig);
    }

    json call(std::string_view method, json params = json::array()) {
        json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", std::string{method}},
                 {"params", std::move(params)}};
        return json::parse(api->handle(req.dump()));
    }
};

//! A syntactically complete payload whose blockHash is deliberately wrong.
json bogus_payload() {
    const std::string z32 = "0x" + std::string(64, '0');
    const std::string z20 = "0x" + std::string(40, '0');
    return json{{"parentHash", z32},
                {"feeRecipient", z20},
                {"stateRoot", z32},
                {"receiptsRoot", z32},
                {"logsBloom", "0x" + std::string(512, '0')},
                {"prevRandao", z32},
                {"blockNumber", "0x1"},
                {"gasLimit", "0x1c9c380"},
                {"gasUsed", "0x0"},
                {"timestamp", "0x64"},
                {"extraData", "0x"},
                {"baseFeePerGas", "0x7"},
                {"blockHash", "0x" + std::string(63, '0') + "1"},  // cannot be right
                {"transactions", json::array()},
                {"withdrawals", json::array()},
                {"blobGasUsed", "0x0"},
                {"excessBlobGas", "0x0"}};
}

}  // namespace

TEST_CASE("getBlobs is advertised only with a passthrough, and never errors",
          "[node][engine]") {
    Fixture f;

    // Off by default: not advertised, and calling it is method-not-found -- the
    // honest answer, and what makes the CL fall back to p2p without logging an
    // EL reconstruction failure.
    {
        const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
        for (const auto& c : caps["result"]) CHECK(c != "engine_getBlobsV1");
        const auto r = f.call("engine_getBlobsV1", json::array({json::array({"0x01"})}));
        CHECK(r.contains("error"));
    }

    // Configure a passthrough to a dead port. Now it is advertised, and a call
    // degrades to one null per requested hash -- never an error, which is the
    // property that keeps it from reintroducing the failure it removes.
    f.api->set_blob_passthrough("127.0.0.1", 1, Bytes(32, 0x11));
    {
        const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
        bool has = false;
        for (const auto& c : caps["result"]) has = has || c == "engine_getBlobsV1";
        CHECK(has);

        const std::string h = "0x" + std::string(64, '0');
        const auto r = f.call("engine_getBlobsV1", json::array({json::array({h, h})}));
        REQUIRE(r.contains("result"));
        REQUIRE(r["result"].is_array());
        CHECK(r["result"].size() == 2);
        CHECK(r["result"][0].is_null());
        CHECK(r["result"][1].is_null());
    }
}

TEST_CASE("EngineApi reports its capabilities and refuses to propose", "[node][engine]") {
    Fixture f;

    const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
    REQUIRE(caps.contains("result"));
    const auto list = caps["result"];
    REQUIRE(list.is_array());
    bool has_np = false;
    for (const auto& c : list) {
        if (c == "engine_newPayloadV3") has_np = true;
    }
    CHECK(has_np);

    // This node validates; it does not build. Answering an error is what tells
    // the CL to stop asking, where a null payloadId would have it wait.
    for (const char* m : {"engine_getPayloadV3", "engine_getPayloadV4"}) {
        const auto r = f.call(m, json::array({"0x0000000000000000"}));
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == -38004);
    }

    // A forkchoice carrying payloadAttributes is also a build request.
    const auto fcu = f.call("engine_forkchoiceUpdatedV3",
                            json::array({json{{"headBlockHash", "0x" + std::string(64, '0')},
                                              {"safeBlockHash", "0x" + std::string(64, '0')},
                                              {"finalizedBlockHash", "0x" + std::string(64, '0')}},
                                         json{{"timestamp", "0x64"}}}));
    REQUIRE(fcu.contains("error"));
    CHECK(fcu["error"]["code"] == -38004);
}

TEST_CASE("EngineApi answers INVALID when a payload's blockHash is wrong", "[node][engine]") {
    Fixture f;
    const auto r = f.call("engine_newPayloadV3",
                          json::array({bogus_payload(), json::array(),
                                       "0x" + std::string(64, '0')}));
    REQUIRE(r.contains("result"));
    CHECK(r["result"]["status"] == "INVALID");
    // A payload that never got executed cannot name a latest valid hash.
    CHECK(r["result"]["latestValidHash"].is_null());
    CHECK(f.api->payloads_invalid() == 1);
    CHECK(f.api->payloads_valid() == 0);
}

TEST_CASE("EngineApi answers SYNCING, never VALID, for a block it cannot extend",
          "[node][engine]") {
    Fixture f;
    // Empty database: head is zero, so nothing can extend it. The payload below
    // is well formed apart from its hash, but the parent check comes first --
    // and claiming VALID for a block we did not execute is the one answer a node
    // must never give.
    auto p = bogus_payload();
    // Make the hash self-consistent is not possible here without the real
    // encoder, so assert the weaker but still meaningful property: whatever it
    // answers, it is not VALID.
    const auto r = f.call("engine_newPayloadV3",
                          json::array({p, json::array(), "0x" + std::string(64, '0')}));
    REQUIRE(r.contains("result"));
    CHECK(r["result"]["status"] != "VALID");
    CHECK(f.api->payloads_valid() == 0);
}

TEST_CASE("EngineApi handles malformed requests without dying", "[node][engine]") {
    Fixture f;

    CHECK(json::parse(f.api->handle("not json"))["error"]["code"] == -32700);
    CHECK(json::parse(f.api->handle("{}"))["error"]["code"] == -32600);
    CHECK(f.call("engine_nonsense")["error"]["code"] == -32601);
    CHECK(f.call("engine_newPayloadV3", json::array())["error"]["code"] == -32602);
    CHECK(f.call("engine_forkchoiceUpdatedV3", json::array())["error"]["code"] == -32602);

    // Batches are part of JSON-RPC and a CL may use them.
    const auto batch = json::parse(f.api->handle(
        R"([{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},)"
        R"({"jsonrpc":"2.0","id":2,"method":"eth_blockNumber"}])"));
    REQUIRE(batch.is_array());
    REQUIRE(batch.size() == 2);
    CHECK(batch[0]["result"] == "0x1");
    CHECK(batch[1]["id"] == 2);
}

TEST_CASE("engine_getPayloadBodies answers nulls for unknown blocks and cuts the range",
          "[node][engine]") {
    Fixture f;
    const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
    bool by_hash = false, by_range = false;
    for (const auto& c : caps["result"]) {
        if (c == "engine_getPayloadBodiesByHashV1") by_hash = true;
        if (c == "engine_getPayloadBodiesByRangeV1") by_range = true;
    }
    CHECK(by_hash);
    CHECK(by_range);

    const std::string z32 = "0x" + std::string(64, '0');
    const auto h = f.call("engine_getPayloadBodiesByHashV1", json::array({json::array({z32, z32})}));
    REQUIRE(h.contains("result"));
    REQUIRE(h["result"].is_array());
    CHECK(h["result"].size() == 2);
    CHECK(h["result"][0].is_null());

    // Nothing is in the database, so a range past the head is cut to empty.
    const auto r = f.call("engine_getPayloadBodiesByRangeV1", json::array({"0x1", "0x10"}));
    REQUIRE(r.contains("result"));
    CHECK(r["result"].is_array());
    CHECK(r["result"].empty());

    CHECK(f.call("engine_getPayloadBodiesByRangeV1", json::array({"0x1", "0x0"}))["error"]["code"] == -32602);
    CHECK(f.call("engine_getPayloadBodiesByRangeV1", json::array({"0x1", "0x401"}))["error"]["code"] == -38004);
    CHECK(f.call("engine_getPayloadBodiesByHashV1", json::array())["error"]["code"] == -32602);
}

TEST_CASE("The serial pass's meter is written as the tail of the VALID line's parts, each figure under its own name",
          "[node][engine][meter]") {
    BlockPipeline::Outcome out;
    auto& s = out.us.ser;
    // Every figure gets a value of its own, so that one written under another's name, or twice, or not at all, shows.
    const std::vector<std::pair<std::string, uint32_t*>> fields = {
        {"block", &s.block},       {"loop", &s.loop},         {"validate", &s.validate},   {"wait", &s.wait},
        {"acc", &s.acc},           {"slot", &s.slot},         {"code", &s.code},           {"rebase", &s.rebase},
        {"receipt", &s.receipt},   {"apply", &s.apply},       {"drop", &s.drop},           {"reexec", &s.reexec},
        {"shadow", &s.shadow},     {"nocap", &s.nocap},       {"validate_db", &s.validate_db}, {"acc_db", &s.acc_db},
        {"slot_db", &s.slot_db},   {"code_db", &s.code_db},   {"reexec_db", &s.reexec_db}, {"nocap_db", &s.nocap_db},
        {"acc_keys", &s.acc_keys}, {"acc_first", &s.acc_first}, {"acc_mdbx", &s.acc_mdbx},
        {"slot_keys", &s.slot_keys}, {"slot_first", &s.slot_first}, {"slot_mdbx", &s.slot_mdbx},
        {"code_keys", &s.code_keys}, {"code_first", &s.code_first}, {"code_mdbx", &s.code_mdbx},
        {"validate_first", &s.validate_first}, {"validate_mdbx", &s.validate_mdbx},
        {"reexec_n", &s.reexec_n}, {"reexec_first", &s.reexec_first}, {"reexec_mdbx", &s.reexec_mdbx},
        {"nocap_n", &s.nocap_n},   {"nocap_first", &s.nocap_first}, {"nocap_mdbx", &s.nocap_mdbx}, {"marks", &s.marks},
        {"mark_ns", &s.mark_ns},
    };
    SECTION("an empty outcome: every member there, all zero") {
        const std::string tail = serial_parts_json(out);
        REQUIRE(tail.starts_with(",\"ser_block\":0,"));
        const json parts = json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("ser_" << name);
            REQUIRE(parts.contains("ser_" + name));
            CHECK(parts["ser_" + name] == 0);
        }
    }
    SECTION("distinct figures, written in the order they are declared, the last being the cost of a mark") {
        uint32_t next = 1000;
        for (const auto& f : fields) *f.second = next++;
        s.acc = 4'000'000'000u;  // the largest a figure can be
        const std::string tail = serial_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("ser_" + name);
            REQUIRE(parts.contains("ser_" + name));
            CHECK(parts["ser_" + name] == *field);
        }
        CHECK(tail.ends_with("\"ser_mark_ns\":" + std::to_string(s.mark_ns)));
        // In a line they are the last members of "parts": the member before them and the braces that close it are the caller's.
        const std::string line = "{\"parts\":{\"commit\":7" + tail + "}}";
        const json whole = json::parse(line);
        CHECK(whole["parts"]["commit"] == 7);
        CHECK(whole["parts"].size() == fields.size() + 1);
    }
}

TEST_CASE("The re-speculation's figures are written as members of the VALID line's parts, each under its own name",
          "[node][engine][respec]") {
    BlockPipeline::Outcome out;
    auto& r = out.us.respec;
    // Every figure gets a value of its own, so that one written under another's name, or twice, or not at all, shows.
    const std::vector<std::pair<std::string, uint32_t*>> fields = {
        {"mode", &r.mode},     {"chain", &r.chain},         {"predicted", &r.predicted}, {"queued", &r.queued}, {"run", &r.run},
        {"held", &r.held},     {"failed", &r.failed},       {"missed", &r.missed},       {"false", &r.false_pred}, {"stolen", &r.stolen},
        {"late", &r.late},     {"fed", &r.fed},             {"dead", &r.dead},           {"map_us", &r.map_us},    {"wait_us", &r.wait_us},
        {"check_us", &r.check_us},
    };
    SECTION("an empty outcome: every member there, all zero") {
        const std::string tail = respec_parts_json(out);
        REQUIRE(tail.starts_with(",\"respec_mode\":0,"));
        const json parts = json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("respec_" << name);
            REQUIRE(parts.contains("respec_" + name));
            CHECK(parts["respec_" + name] == 0);
        }
        // A block that ran no third round carries none of its members (respec.hpp: r3 is 1 only then).
        for (const char* name : {"r3", "r3_predicted", "r3_clean", "r3_queued", "r3_run", "r3_held", "r3_applied",
                                 "r3_failed", "r3_stolen", "r3_late", "r3_missed", "r3_skipped", "r3_wait_us",
                                 "r3_check_us"}) {
            INFO("respec_" << name);
            CHECK_FALSE(parts.contains(std::string{"respec_"} + name));
        }
    }
    SECTION("distinct figures, in the order they are declared") {
        uint32_t next = 1000;
        for (const auto& f : fields) *f.second = next++;
        r.map_us = 4'000'000'000u;  // the largest a figure can be
        const std::string tail = respec_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("respec_" + name);
            REQUIRE(parts.contains("respec_" + name));
            CHECK(parts["respec_" + name] == *field);
        }
        CHECK(tail.ends_with("\"respec_check_us\":" + std::to_string(r.check_us)));
        // In a line they sit between the last of the warming's and the first of the meter's: the caller's commas.
        const std::string meter = serial_parts_json(out);
        const json whole = json::parse("{\"parts\":{\"warm_peak\":7" + tail + meter + "}}");
        CHECK(whole["parts"]["warm_peak"] == 7);
        CHECK(whole["parts"].size() == fields.size() + 1 + json::parse("{" + meter.substr(1) + "}").size());
    }
    SECTION("the third round's figures, when the block ran one (--respec-rounds 3)") {
        // The members of the third round follow the second's, each under its own name, only when the block ran one.
        r.r3 = 1;
        const std::vector<std::pair<std::string, uint32_t*>> r3_fields = {
            {"r3", &r.r3},           {"r3_predicted", &r.r3_predicted}, {"r3_clean", &r.r3_clean},
            {"r3_queued", &r.r3_queued}, {"r3_run", &r.r3_run},         {"r3_held", &r.r3_held},
            {"r3_applied", &r.r3_applied}, {"r3_failed", &r.r3_failed}, {"r3_stolen", &r.r3_stolen},
            {"r3_late", &r.r3_late}, {"r3_missed", &r.r3_missed},       {"r3_skipped", &r.r3_skipped},
            {"r3_wait_us", &r.r3_wait_us}, {"r3_check_us", &r.r3_check_us},
        };
        uint32_t next = 2000;
        for (const auto& [name, field] : r3_fields) *field = next++;
        const std::string tail = respec_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size() + r3_fields.size());
        for (const auto& [name, field] : r3_fields) {
            INFO("respec_" + name);
            REQUIRE(parts.contains("respec_" + name));
            CHECK(parts["respec_" + name] == *field);
        }
        // The second round's are still there, and last of all the figures is the third round's own check time.
        for (const auto& [name, field] : fields) {
            INFO("respec_" + name);
            REQUIRE(parts.contains("respec_" + name));
            CHECK(parts["respec_" + name] == *field);
        }
        CHECK(tail.ends_with("\"respec_r3_check_us\":" + std::to_string(r.r3_check_us)));
    }
}

TEST_CASE("The commit thread's phases are written as members of the VALID line's parts, each under its own name",
          "[node][engine][commit]") {
    BlockPipeline::Outcome out;
    auto& u = out.us;
    // Every figure gets a value of its own, so that one written under another's name, or twice, or not at all, shows.
    const std::vector<std::pair<std::string, uint32_t*>> fields = {
        {"begin_write", &u.commit_begin_write}, {"block", &u.commit_block}, {"txn", &u.commit_txn},
        {"shared", &u.commit_shared},           {"flat", &u.commit_flat},   {"after", &u.commit_after},
        {"persist", &u.commit_persist},         {"flush", &u.commit_flush},
    };
    SECTION("an empty outcome: every member there, all zero") {
        const std::string tail = commit_parts_json(out);
        REQUIRE(tail.starts_with(",\"commit_begin_write\":0,"));
        const json parts = json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("commit_" << name);
            REQUIRE(parts.contains("commit_" + name));
            CHECK(parts["commit_" + name] == 0);
        }
    }
    SECTION("distinct figures, written in the order they are declared, the last being the witness write") {
        uint32_t next = 1000;
        for (const auto& f : fields) *f.second = next++;
        u.commit_persist = 4'000'000'000u;  // the largest a figure can be
        const std::string tail = commit_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size());
        for (const auto& [name, field] : fields) {
            INFO("commit_" + name);
            REQUIRE(parts.contains("commit_" + name));
            CHECK(parts["commit_" + name] == *field);
        }
        CHECK(tail.ends_with("\"commit_flush\":" + std::to_string(u.commit_flush)));
        // In a line they follow the wait that joined the commit, and the setup's figures come after them: the
        // two members and the commas between them are the caller's, the eight in between are ours.
        const json whole = json::parse("{\"parts\":{\"commit_wait\":7" + tail + ",\"begin_read\":3}}");
        CHECK(whole["parts"]["commit_wait"] == 7);
        CHECK(whole["parts"]["begin_read"] == 3);
        CHECK(whole["parts"].size() == fields.size() + 2);
    }
}

TEST_CASE("The io_stall figures name the three kinds of slow block, and the old one still means only the two it meant",
          "[node][engine][commit]") {
    BlockPipeline::Outcome out;
    auto flags = [&out] {
        const std::string tail = io_stall_json(out);
        REQUIRE(tail.starts_with(",\"io_stall\":"));
        return json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
    };
    SECTION("a clean block: no flag of any kind") {
        const json j = flags();
        CHECK(j.size() == 4);
        CHECK(j["io_stall"] == 0);
        CHECK(j["io_stall_prefetch"] == 0);
        CHECK(j["io_stall_prewarm"] == 0);
        CHECK(j["io_stall_commit"] == 0);
    }
    SECTION("the two it always had, at the same strict thresholds the windows were built on") {
        out.prefetch_ms = 101;
        CHECK(flags()["io_stall"] == 1);
        CHECK(flags()["io_stall_prefetch"] == 1);
        CHECK(flags()["io_stall_prewarm"] == 0);
        out.prefetch_ms = 100;  // the threshold itself is not stalled
        CHECK(flags()["io_stall"] == 0);
        out.prewarm_ms = 151;
        CHECK(flags()["io_stall"] == 1);
        CHECK(flags()["io_stall_prewarm"] == 1);
        CHECK(flags()["io_stall_prefetch"] == 0);
        out.prewarm_ms = 150;
        CHECK(flags()["io_stall"] == 0);
        out.prefetch_ms = 101;
        CHECK(flags()["io_stall"] == 1);  // either one alone
    }
    SECTION("a block held up by the last commit is stalled, but not by the old name") {
        out.us.sync = 50'001;
        CHECK(flags()["io_stall_commit"] == 1);
        // What the windows compare across runs must not move: a block the two old thresholds call clean
        // reads clean now too, or every window before this one is compared against a different rule.
        CHECK(flags()["io_stall"] == 0);
        CHECK(flags()["io_stall_prefetch"] == 0);
        CHECK(flags()["io_stall_prewarm"] == 0);
        out.us.sync = 50'000;  // the threshold itself is not stalled
        CHECK(flags()["io_stall_commit"] == 0);
        out.us.sync = 50'001;
        out.prefetch_ms = 101;
        const json both = flags();
        CHECK(both["io_stall"] == 1);  // the two kinds at once: both named, the old flag as it was
        CHECK(both["io_stall_prefetch"] == 1);
        CHECK(both["io_stall_commit"] == 1);
    }
    SECTION("what the commit thread spends after its own figure is taken is not a flag of its own") {
        // The witness write the new figures exist to make visible: it shows in the next block's sync, not
        // here, and nothing about this block's commit makes it stalled.
        out.us.commit_persist = 8'000'000;
        out.us.commit_flush = 60'000'000;
        const json j = flags();
        CHECK(j["io_stall"] == 0);
        CHECK(j["io_stall_commit"] == 0);
    }
}
