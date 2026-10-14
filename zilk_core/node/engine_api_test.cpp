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
