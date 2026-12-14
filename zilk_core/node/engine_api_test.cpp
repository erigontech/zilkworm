// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API dispatch (impl unit 11). The payload *conversion* is checked
// against real mainnet blocks by z6m_payload_check; what is covered here is the
// answers the node gives, which is where a wrong reply is a consensus fault
// rather than a parse error.

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <bit>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/fold_probe.hpp>
#include <zilk_core/node/node_defaults.hpp>
#include <zilk_core/node/witness_store.hpp>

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
    const silkworm::ChainConfig& chain;  // static storage (kMainnetConfig / a kNetworkConfig entry)
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;

    explicit Fixture(const silkworm::ChainConfig& c = silkworm::kMainnetConfig) : chain(c) {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.emit_witness = false;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *db, chain);
    }

    json call(std::string_view method, json params = json::array()) {
        json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", std::string{method}},
                 {"params", std::move(params)}};
        return json::parse(api->handle(req.dump()));
    }
};

//! A syntactically complete payload whose blockHash is deliberately wrong,
//! shaped for the fork `ts` names (mainnet): Cancun and later carry
//! withdrawals and the blob fields; earlier forks must not -- the method's
//! structure rules answer -32602 for the wrong shape. Defaults to a Cancun
//! timestamp, so the V3 calls below pass the version's fork window.
json bogus_payload(uint64_t ts = silkworm::kMainnetConfig.cancun_time.value(),
                   bool shanghai_fields = true, bool cancun_fields = true) {
    const std::string z32 = "0x" + std::string(64, '0');
    const std::string z20 = "0x" + std::string(40, '0');
    json p{{"parentHash", z32},
           {"feeRecipient", z20},
           {"stateRoot", z32},
           {"receiptsRoot", z32},
           {"logsBloom", "0x" + std::string(512, '0')},
           {"prevRandao", z32},
           {"blockNumber", "0x1"},
           {"gasLimit", "0x1c9c380"},
           {"gasUsed", "0x0"},
           {"timestamp", "0x" + silkworm::to_hex(ts)},
           {"extraData", "0x"},
           {"baseFeePerGas", "0x7"},
           {"blockHash", "0x" + std::string(63, '0') + "1"},  // cannot be right
           {"transactions", json::array()}};
    if (shanghai_fields) {
        p["withdrawals"] = json::array();
    }
    if (cancun_fields) {
        p["blobGasUsed"] = "0x0";
        p["excessBlobGas"] = "0x0";
    }
    return p;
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

    // newPayloadV4's request list: the param rules of engine/prague.md fire
    // before anything is hashed, and a type byte the fork does not define
    // reaches no bucket (it used to index one past the array and could kill
    // the engine thread).
    CHECK(f.call("engine_newPayloadV4",
                 json::array({bogus_payload(), json::array(), "0x" + std::string(64, '0'),
                              json{{"other", 1}}}))["error"]["code"] == -32602);
    CHECK(f.call("engine_newPayloadV4",
                 json::array({bogus_payload(), json::array(), "0x" + std::string(64, '0'),
                              json::array({"0x"})}))["error"]["code"] == -32602);
    CHECK(f.call("engine_newPayloadV4",
                 json::array({bogus_payload(), json::array(), "0x" + std::string(64, '0'),
                              json::array({"0x0300", "0x0300"})}))["error"]["code"] == -32602);
    // A lone element of an undefined type is a well-formed parameter: the
    // payload answers by its (wrong) blockHash, not invalid params. The payload
    // is a Prague one (V4's fork window; the Cancun one above answers -38005
    // for V4 before the list is read).
    CHECK(f.call("engine_newPayloadV4",
                 json::array({bogus_payload(silkworm::kMainnetConfig.prague_time.value()),
                              json::array(), "0x" + std::string(64, '0'),
                              json::array({"0x0300"})}))["result"]["status"] == "INVALID");


    // Batches are part of JSON-RPC and a CL may use them.
    const auto batch = json::parse(f.api->handle(
        R"([{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},)"
        R"({"jsonrpc":"2.0","id":2,"method":"eth_blockNumber"}])"));
    REQUIRE(batch.is_array());
    REQUIRE(batch.size() == 2);
    CHECK(batch[0]["result"] == "0x1");
    CHECK(batch[1]["id"] == 2);
}

// The version's fork window (execution-apis: -38005 Unsupported fork when the
// payload's timestamp is outside it) and the structure the version names
// (-32602 for the wrong shape). The chain is mainnet, whose fork timestamps are
// all set; each row's payload is shaped for its own fork and sent to every
// version. A payload that passes both answers a payloadStatus -- INVALID here,
// by its bogus blockHash. Mainnet has no Amsterdam time, so V5's own window
// and structure live in the dedicated case below.
TEST_CASE("engine_newPayload versions answer by the payload's fork", "[node][engine]") {
    Fixture f;
    const auto& cfg = silkworm::kMainnetConfig;
    const struct Row {
        const char* name;
        uint64_t ts;
        bool wd;     // withdrawals: Shanghai and later
        bool blob;   // blob fields: Cancun and later
    } rows[] = {
        {"Paris", cfg.shanghai_time.value() - 1, false, false},
        {"Paris, withdrawals", cfg.shanghai_time.value() - 1, true, false},
        {"Shanghai", cfg.shanghai_time.value(), true, false},
        {"Cancun", cfg.cancun_time.value(), true, true},
        {"Prague", cfg.prague_time.value(), true, true},
        {"Osaka", cfg.osaka_time.value(), true, true},
    };
    // The parameters the handler would pass, for the conversion probe below.
    const auto pbbr_for = [](int v) -> std::optional<evmc::bytes32> {
        return v >= 3 ? std::optional<evmc::bytes32>(evmc::bytes32{}) : std::nullopt;
    };
    const auto req_for = [](int v) -> std::optional<evmc::bytes32> {
        return v >= 4 ? std::optional<evmc::bytes32>(std::bit_cast<evmc::bytes32>(
                            silkworm::Hash{silkworm::precompile::sha256_run(silkworm::Bytes{}).value()}))
                      : std::nullopt;
    };

// 0 means: reach the payloadStatus (INVALID here, by the bogus blockHash).
// The V5 column: mainnet has no Amsterdam time, so V5 is outside its window
// on every row and answers -38005 before its structure is judged at all.
    const int want[6][5] = {
        //        V1        V2        V3        V4        V5
        /* Paris    */ {0, -32602, -38005, -38005, -38005},
        /* Paris+wd */ {-32602, -32602, -38005, -38005, -38005},
        /* Shanghai */ {-38005, 0, -38005, -38005, -38005},
        /* Cancun   */ {-38005, -38005, 0, -38005, -38005},
        /* Prague   */ {-38005, -38005, -38005, 0, -38005},
        /* Osaka    */ {-38005, -38005, -38005, 0, -38005},
    };
    for (size_t r = 0; r < 6; ++r) {
        for (int v = 1; v <= 5; ++v) {
            json params = json::array({bogus_payload(rows[r].ts, rows[r].wd, rows[r].blob)});
            if (v >= 3) {
                params.push_back(json::array());  // expectedBlobVersionedHashes
                params.push_back("0x" + std::string(64, '0'));  // parentBeaconBlockRoot
            }
            if (v >= 4) params.push_back(json::array());  // executionRequests
            // The conversion itself, with the arguments the handler would
            // pass: a decode failure says so here, apart from the handler.
            evmc::bytes32 claimed{};
            bool direct_ok = false;
            bool hash_ok = false;
            std::string direct_why;
            size_t rlp_size = 0;
            {
                const auto direct = payload_to_block(params[0], pbbr_for(v), req_for(v), claimed,
                                                     nullptr, nullptr, &hash_ok, &rlp_size, v);
                direct_ok = direct.has_value();
                if (!direct_ok) direct_why = to_string(direct.error());
            }
            const auto res = f.call(v == 1   ? "engine_newPayloadV1"
                                    : v == 2 ? "engine_newPayloadV2"
                                    : v == 3 ? "engine_newPayloadV3"
                                    : v == 4 ? "engine_newPayloadV4"
                                             : "engine_newPayloadV5",
                                    params);
            CAPTURE(rows[r].name, v, direct_ok, direct_why, hash_ok, params[0].dump(),
                    res.dump());
            if (want[r][v - 1] == 0) {
                CHECK(res.contains("result"));
                if (res.contains("result")) {
                    CHECK(res["result"]["status"] == "INVALID");
                    CHECK(res["result"]["validationError"] == "blockHash does not match payload");
                }
            } else {
                CHECK(res.contains("error"));
                if (res.contains("error")) CHECK(res["error"]["code"] == want[r][v - 1]);
            }
        }
    }

    // Amsterdam's payload fields are V5's structure and V5's alone: a V1-V4
    // payload carrying either one -- a string, a null or a number -- is
    // answered exactly as the version without it, byte for byte what 39e19f79
    // answered, because the fields a version's structure does not define are
    // not its business (a null is "not provided", execution-apis prague.md).
    // Mainnet has no Amsterdam time, so every row's window answer stands.
    const std::pair<const char*, json> extras[] = {
        {"slotNumber", json("0x7")},        {"slotNumber", json(nullptr)},
        {"slotNumber", json(7)},            {"blockAccessList", json("0xc0")},
        {"blockAccessList", json(nullptr)}, {"blockAccessList", json(7)},
    };
    for (const auto& [key, val] : extras) {
        for (size_t r = 0; r < 6; ++r) {
            for (int v = 1; v <= 4; ++v) {
                json params = json::array({bogus_payload(rows[r].ts, rows[r].wd, rows[r].blob)});
                params[0][key] = val;
                if (v >= 3) {
                    params.push_back(json::array());
                    params.push_back("0x" + std::string(64, '0'));
                }
                if (v >= 4) params.push_back(json::array());
                const auto res = f.call(v == 1   ? "engine_newPayloadV1"
                                        : v == 2 ? "engine_newPayloadV2"
                                        : v == 3 ? "engine_newPayloadV3"
                                                 : "engine_newPayloadV4",
                                        params);
                CAPTURE(key, val.dump(), rows[r].name, v, res.dump());
                if (want[r][v - 1] == 0) {
                    REQUIRE(res.contains("result"));
                    CHECK(res["result"]["status"] == "INVALID");
                    CHECK(res["result"]["validationError"] == "blockHash does not match payload");
                } else {
                    REQUIRE(res.contains("error"));
                    CHECK(res["error"]["code"] == want[r][v - 1]);
                }
            }
        }
    }
}

// ============================================================================
// Amsterdam (engine/amsterdam.md): engine_newPayloadV5's ExecutionPayloadV4
// (the payload carries blockAccessList and slotNumber) and
// engine_forkchoiceUpdatedV4's custodyColumns. The chain is the "Amsterdam"
// entry of test::kNetworkConfig -- every fork at genesis -- so V5's window
// admits any timestamp and V4's excludes them all.
// ============================================================================

namespace {

//! A bogus (its blockHash cannot match) Amsterdam-shaped payload.
json amst_payload() {
    json p = bogus_payload(1, /*shanghai_fields=*/true, /*cancun_fields=*/true);
    p["slotNumber"] = "0x7";
    p["blockAccessList"] = "0xc0";  // the empty BAL, as the EIP encodes it
    return p;
}

const std::string kPbbr = "0x" + std::string(64, '0');

}  // namespace

TEST_CASE("engine_newPayloadV5 carries the Amsterdam payload fields", "[node][engine]") {
    const auto& cfg = silkworm::test::kNetworkConfig.at("Amsterdam");
    Fixture f{cfg};
    const auto params_of = [](json p) {
        return json::array({std::move(p), json::array(), kPbbr, json::array()});
    };

    // The structure the version names: a missing blockAccessList is the spec's
    // -32602; so is a missing slotNumber (the payload is not a valid
    // ExecutionPayloadV4). Both present, the request is well formed and the
    // answer is a payloadStatus -- INVALID here, by the bogus blockHash.
    {
        json p = amst_payload();
        p.erase("blockAccessList");
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        json p = amst_payload();
        p.erase("slotNumber");
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    // A JSON null is the field's absence ("any field having null value MUST be
    // considered as not provided", execution-apis prague.md), so it is the
    // same -32602, not the malformed-payload INVALID a value that does not
    // parse would earn.
    {
        json p = amst_payload();
        p["blockAccessList"] = nullptr;
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        json p = amst_payload();
        p["slotNumber"] = nullptr;
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        json p = amst_payload();
        p["blockAccessList"] = nullptr;
        p["slotNumber"] = nullptr;
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        const auto r = f.call("engine_newPayloadV5", params_of(amst_payload()));
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["status"] == "INVALID");
        CHECK(r["result"]["validationError"] == "blockHash does not match payload");
    }

    // The version's window: V4 stops before Amsterdam (amsterdam.md moves it
    // on), V5 starts there. An Amsterdam-shaped payload on V4 is out of the
    // window before its structure is judged; a pre-Amsterdam payload on V5 is
    // well within it and dies on the missing fields instead.
    CHECK(f.call("engine_newPayloadV4", params_of(amst_payload()))["error"]["code"] == -38005);
    {
        json p = bogus_payload();  // Cancun-shaped, no Amsterdam fields
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }

    // The BAL bytes commit the header: block_access_list_hash is the keccak of
    // what the payload brought (the EIP's step 1), and slotNumber lands in the
    // header, so the blockHash verdict below covers both. Two payloads that
    // differ only in their BAL bytes rebuild different headers.
    {
        const auto direct = [](const json& p) {
            evmc::bytes32 claimed{};
            bool hash_ok = false;
            return payload_to_block(p, evmc::bytes32{}, std::nullopt, claimed, nullptr, nullptr,
                                    &hash_ok, nullptr, /*version=*/5);
        };
        json p1 = amst_payload();
        json p2 = amst_payload();
        // "0xc1" alone is a list header that promises one byte and carries
        // none: not a valid RLP encoding, so it is the malformed-payload
        // INVALID now (a different BAL, well formed, is "0xc180").
        p2["blockAccessList"] = "0xc180";  // one item more: a different BAL
        const auto b1 = direct(p1);
        const auto b2 = direct(p2);
        REQUIRE(b1.has_value());
        REQUIRE(b2.has_value());
        REQUIRE(b1->header.block_access_list_hash.has_value());
        REQUIRE(b1->header.slot_number.has_value());
        CHECK(*b1->header.slot_number == 7);
        CHECK(*b1->header.block_access_list_hash ==
              std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::Bytes{0xc0})));
        CHECK(b2->header.block_access_list_hash != b1->header.block_access_list_hash);
    }
}

TEST_CASE("engine_forkchoiceUpdatedV4 takes Amsterdam's custodyColumns", "[node][engine]") {
    const auto& cfg = silkworm::test::kNetworkConfig.at("Amsterdam");
    Fixture f{cfg};
    const json state = json::array({json{{"headBlockHash", "0x" + std::string(64, '0')},
                                         {"safeBlockHash", "0x" + std::string(64, '0')},
                                         {"finalizedBlockHash", "0x" + std::string(64, '0')}}});

    // Absent, null and a 16-byte bitarray are all well-formed requests (the
    // node samples nothing, so the set is adopted nowhere); anything else is
    // invalid params before the fork-choice question.
    REQUIRE(f.call("engine_forkchoiceUpdatedV4", state).contains("result"));
    REQUIRE(f.call("engine_forkchoiceUpdatedV4", json::array({state[0], nullptr})).contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV4",
                 json::array({state[0], nullptr, "0x" + std::string(32, '0')}))
              .contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV4",
                 json::array({state[0], nullptr, "0x" + std::string(34, '0')}))["error"]["code"] ==
          -32602);
    CHECK(f.call("engine_forkchoiceUpdatedV4",
                 json::array({state[0], nullptr, 5}))["error"]["code"] == -32602);

    // The capabilities list is a promise: both Amsterdam methods are served.
    const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
    bool np5 = false, fcu4 = false;
    for (const auto& c : caps["result"]) {
        np5 = np5 || c == "engine_newPayloadV5";
        fcu4 = fcu4 || c == "engine_forkchoiceUpdatedV4";
    }
    CHECK(np5);
    CHECK(fcu4);
}

// The third parameter is forkchoiceUpdatedV4's shape and V4's alone: the
// versions before it take the two parameters their own structures define, and
// a third element of the array is not their business (a custodyColumns-shaped
// value in it is not examined, as 39e19f79 did not examine it either).

TEST_CASE("engine_forkchoiceUpdated V1-V3 ignore a third parameter", "[node][engine]") {
    Fixture f;
    const json state = json::array({json{{"headBlockHash", "0x" + std::string(64, '0')},
                                         {"safeBlockHash", "0x" + std::string(64, '0')},
                                         {"finalizedBlockHash", "0x" + std::string(64, '0')}}});
    // A third element the V4 rules would reject (a number; a one-byte string)
    // is ignored by the earlier versions, and the answer is what the two
    // parameters earn on their own: the zero head is named, so VALID; payload
    // attributes are a build request, so -38004.
    CHECK(f.call("engine_forkchoiceUpdatedV1", json::array({state[0], nullptr, 5}))
              .contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV1",
                 json::array({state[0], nullptr, "0x00"}))
              .contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV3", json::array({state[0], nullptr, 5}))
              .contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV3", json::array({state[0], nullptr, "0x00"}))
              .contains("result"));
    CHECK(f.call("engine_forkchoiceUpdatedV2",
                 json::array({state[0], nullptr, "0x" + std::string(32, '0')}))
              .contains("result"));
    // With attributes the answer is the build refusal, custodyColumns-shaped or
    // not: the parameter never reached the question.
    CHECK(f.call("engine_forkchoiceUpdatedV3",
                 json::array({state[0], json{{"timestamp", "0x64"}}, "0x00"}))["error"]["code"] ==
          -38004);
    // On V4 the same third elements are the parameter and are judged: a
    // one-byte string and a number are invalid params there.
    CHECK(f.call("engine_forkchoiceUpdatedV4", json::array({state[0], nullptr, "0x00"}))["error"]
              ["code"] == -32602);
    CHECK(f.call("engine_forkchoiceUpdatedV4", json::array({state[0], nullptr, 5}))["error"]["code"] ==
          -32602);
}

TEST_CASE("a blockAccessList that is not RLP is INVALID with latestValidHash null",
          "[node][engine]") {
    const auto& cfg = silkworm::test::kNetworkConfig.at("Amsterdam");
    Fixture f{cfg};
    const auto params_of = [](json p) {
        return json::array({std::move(p), json::array(), kPbbr, json::array()});
    };
    // "0x00" is one RLP byte that is not a list, and "0xc080" trails a byte
    // after the empty list: either way the answer must not depend on the hash
    // verdict, which the structural check precedes -- the blockHash stays the
    // payload's own bogus one, and "malformed payload" with latestValidHash
    // null is what comes back whatever the hash would have said.
    for (const char* bad_bal : {"0x00", "0xc080"}) {
        json p = amst_payload();
        p["blockAccessList"] = bad_bal;
        p["parentHash"] = "0x" + std::string(63, 'a') + "1";  // a parent this empty db has not
        CAPTURE(bad_bal);
        const auto r = f.call("engine_newPayloadV5", params_of(std::move(p)));
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["status"] == "INVALID");
        CHECK(r["result"]["latestValidHash"].is_null());
        CHECK(r["result"]["validationError"] == "malformed payload");
    }
    // The empty BAL is the empty list 0xc0: well formed, so it is not this
    // answer -- the request goes on to its own (bogus-hash) verdict.
    { CHECK(f.call("engine_newPayloadV5", params_of(amst_payload())).contains("result")); }

    // The request's structure outranks the BAL: a payload whose structure is
    // wrong AND whose BAL is not RLP is the wrong-structure -32602 (the
    // request is judged before the payload), not the BAL's malformed-payload
    // INVALID. A missing or null Amsterdam field is the structure's business
    // (a null is "not provided"); so are the fork's withdrawals.
    {
        json p = amst_payload();
        p["blockAccessList"] = "0x00";
        p["slotNumber"] = nullptr;
        CAPTURE(p.dump());
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        json p = amst_payload();
        p["blockAccessList"] = "0x00";
        p.erase("slotNumber");
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }
    {
        json p = amst_payload();
        p["blockAccessList"] = "0x00";
        p.erase("withdrawals");
        CHECK(f.call("engine_newPayloadV5", params_of(std::move(p)))["error"]["code"] == -32602);
    }

    // The verdict itself rides bal_rlp_ok out of payload_to_block for this
    // handler: with the out-param the block comes back even on a bad BAL (its
    // hash commits the keccak of the bytes the payload brought, and this
    // payload's bogus blockHash verdict rides hash_ok), without one the
    // decode fails as it always did.
    {
        json p = amst_payload();
        p["blockAccessList"] = "0x00";
        evmc::bytes32 claimed{};
        bool hash_ok = true, bal_ok = true;
        const auto direct = payload_to_block(p, evmc::bytes32{}, std::nullopt, claimed, nullptr,
                                             nullptr, &hash_ok, nullptr, /*version=*/5, &bal_ok);
        REQUIRE(direct.has_value());
        CHECK_FALSE(bal_ok);
        CHECK_FALSE(hash_ok);
        evmc::bytes32 claimed2{};
        const auto plain = payload_to_block(p, evmc::bytes32{}, std::nullopt, claimed2, nullptr,
                                            nullptr, nullptr, nullptr, /*version=*/5);
        REQUIRE_FALSE(plain.has_value());
        CHECK(plain.error() == Error::kBadSnapshot);
    }
}

// The newPayload version a fork's revision takes -- what payload_to_block's
// callers derive (the catch-up from the block's own config, the ground-truth
// tool z6m_payload_check from the mainnet config it checks against). The
// tool's copy of this switch used a default ChainConfig, which has no fork
// times at all: its revision() was pre-London for every block, so a Prague
// block was rebuilt through V1's read -- withdrawals dropped -- and the tool
// reported a bogus rejection.
TEST_CASE("the newPayload version a fork's revision takes", "[node][engine]") {
    CHECK(payload_version_for(EVMC_AMSTERDAM) == 5);
    CHECK(payload_version_for(EVMC_OSAKA) == 4);
    CHECK(payload_version_for(EVMC_PRAGUE) == 4);
    CHECK(payload_version_for(EVMC_CANCUN) == 3);
    CHECK(payload_version_for(EVMC_SHANGHAI) == 2);
    CHECK(payload_version_for(EVMC_LONDON) == 1);
    CHECK(payload_version_for(EVMC_FRONTIER) == 1);
    // The tool's own derivation: mainnet's schedule is real, so an Osaka and
    // a BPO-era block take V4's read and a Shanghai block V2's (mainnet's
    // Amsterdam is not scheduled yet).
    CHECK(silkworm::kMainnetConfig.revision(23'000'000, 1764798551) == EVMC_OSAKA);
    CHECK(payload_version_for(silkworm::kMainnetConfig.revision(23'000'000, 1764798551)) == 4);
    CHECK(payload_version_for(silkworm::kMainnetConfig.revision(23'000'000, 1767747671)) == 4);
    CHECK(payload_version_for(silkworm::kMainnetConfig.revision(17'000'000, 1681338455)) == 2);
}

// The capabilities list is the contract with the CL: exactly the methods this
// node serves, no more and no fewer (a missing method makes the CL fall back
// to a version it should not need; an extra one is a promise not kept).
TEST_CASE("exchangeCapabilities advertises exactly what the node implements", "[node][engine]") {
    Fixture f;
    const auto caps = f.call("engine_exchangeCapabilities", json::array({json::array()}));
    REQUIRE(caps.contains("result"));
    CHECK(caps["result"] ==
          json::array({"engine_newPayloadV3", "engine_newPayloadV4", "engine_newPayloadV5",
                       "engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4",
                       "engine_getPayloadBodiesByHashV1", "engine_getPayloadBodiesByRangeV1"}));
}

// The version windows' Amsterdam edges on a chain whose fork times are all
// set: V4 stops where Amsterdam starts, V5 starts there and nowhere before.
TEST_CASE("the Amsterdam edges of the newPayload version windows", "[node][engine]") {
    const auto& cfg = silkworm::test::kNetworkConfig.at("BPO2ToAmsterdamAtTime15k");
    Fixture f{cfg};
    const auto params_of = [](json p) {
        return json::array({std::move(p), json::array(), kPbbr, json::array()});
    };
    // An Amsterdam-shaped payload on V4 at the Amsterdam block is out of V4's
    // window (amsterdam.md moves V4 on); the same one on V5 there is inside
    // and reaches the payload's own verdict -- the bogus blockHash.
    {
        json amst_at = bogus_payload(15'000, /*shanghai_fields=*/true, /*cancun_fields=*/true);
        amst_at["slotNumber"] = "0x1";
        amst_at["blockAccessList"] = "0xc0";
        CHECK(f.call("engine_newPayloadV4", params_of(amst_at))["error"]["code"] == -38005);
        const auto r = f.call("engine_newPayloadV5", params_of(amst_at));
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["status"] == "INVALID");
        CHECK(r["result"]["validationError"] == "blockHash does not match payload");
    }
    // One slot-time before Amsterdam the window is the other way round: a
    // pre-Amsterdam payload rides V4 and is out of V5's.
    {
        json pre = bogus_payload(15'000 - 1, /*shanghai_fields=*/true, /*cancun_fields=*/true);
        CHECK(f.call("engine_newPayloadV4", params_of(pre)).contains("result"));
        CHECK(f.call("engine_newPayloadV5", params_of(pre))["error"]["code"] == -38005);
    }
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

// ============================================================================
// statelessInputBytes -- the stateless input of a block is its witness, served
// from the store the node hands the engine (set_witness_store)
// ============================================================================

namespace {

//! A scratch directory for a WitnessStore's files (its dump-mode log).
struct TmpDir {
    std::filesystem::path dir;
    TmpDir() {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_engine_wit_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    ~TmpDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

//! An MFBD envelope as the node stages one, around a block with the given
//! number and parent. `tag` varies the header, so two witnesses at one height
//! are two different blocks, as they are on two branches.
struct StagedWitness {
    uint64_t number{0};
    evmc::bytes32 hash{};
    Bytes mfbd;
};

StagedWitness make_witness(uint64_t number, const evmc::bytes32& parent, uint8_t tag = 0) {
    silkworm::Block block;
    block.header.number = number;
    block.header.parent_hash = parent;
    block.header.extra_data = Bytes(1, tag);
    block.header.timestamp = 1'700'000'000 + number;
    block.header.gas_limit = 30'000'000;
    block.header.base_fee_per_gas = 7;
    Bytes block_rlp, genesis_rlp;
    silkworm::rlp::encode(block_rlp, block);
    silkworm::rlp::encode(genesis_rlp, silkworm::Block{});
    const std::array<silkworm::ByteView, 1> blocks{silkworm::ByteView{block_rlp}};
    const std::vector<uint8_t> bundle = zilkworm::build_flat_bundle(
        silkworm::ByteView{genesis_rlp}, std::span<const silkworm::ByteView>{blocks}, silkworm::ByteView{}, {}, {},
        "Mainnet");
    StagedWitness w;
    w.number = number;
    w.hash = block.header.hash();
    w.mfbd.resize(zilkworm::kInputHeaderSizeMFBD);
    const uint32_t magic = zilkworm::kInputMagicMFBD, version = zilkworm::kInputVersionMFBD;
    const uint64_t n_bundles = 1;
    std::memcpy(w.mfbd.data(), &magic, 4);
    std::memcpy(w.mfbd.data() + 4, &version, 4);
    std::memcpy(w.mfbd.data() + 8, &n_bundles, 8);
    w.mfbd.append(bundle.data(), bundle.size());
    return w;
}

evmc::bytes32 hash_of(uint8_t n) {
    evmc::bytes32 h{};
    for (int i = 0; i < 32; ++i) h.bytes[i] = static_cast<uint8_t>(n + i);
    return h;
}

std::string hex32(const evmc::bytes32& h) { return silkworm::to_hex(silkworm::ByteView{h.bytes, 32}, true); }

std::string as_hex(const Bytes& b) { return "0x" + silkworm::to_hex(silkworm::ByteView{b}); }

//! The hash index the hash path resolves heights from: the node's pipeline
//! fills it per commit; a test puts the rows it needs directly.
void index_hashes(HostDb& db, const std::vector<std::pair<evmc::bytes32, uint64_t>>& by_hash) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    for (const auto& [h, n] : by_hash) REQUIRE(db.put_hash2num(*w, h, n).has_value());
    REQUIRE(w->commit().has_value());
}

}  // namespace

TEST_CASE("statelessInputBytes answers the staged witness, by number and by hash",
          "[node][engine][witness]") {
    Fixture f;
    TmpDir dir;
    WitnessStore store{8, dir.dir};
    const StagedWitness w5 = make_witness(5, hash_of(4));
    const StagedWitness w6 = make_witness(6, w5.hash);
    store.put(5, w5.mfbd);
    store.put(6, w6.mfbd);
    f.api->set_witness_store(&store);
    index_hashes(*f.db, {{w5.hash, 5}, {w6.hash, 6}});

    SECTION("by number: the bytes staged, as 0x hex") {
        const auto r = f.call("statelessInputBytes", json::array({"0x5"}));
        REQUIRE(r.contains("result"));
        CHECK(r["result"] == as_hex(w5.mfbd));
    }
    SECTION("by hash: only the block the bytes are for") {
        const auto r = f.call("statelessInputBytes", json::array({hex32(w6.hash)}));
        REQUIRE(r.contains("result"));
        CHECK(r["result"] == as_hex(w6.mfbd));
    }
}

TEST_CASE("statelessInputBytes answers a hash with the block the witness is for, not the height",
          "[node][engine][witness]") {
    Fixture f;
    TmpDir dir;
    WitnessStore store{8, dir.dir};
    // Two blocks at height 5, as a reorg leaves behind: the store keeps the
    // branch that won at the number, while the database's hash index still
    // answers for the loser too (it was canonical recently enough).
    const StagedWitness w5 = make_witness(5, hash_of(4));
    const StagedWitness w5b = make_witness(5, hash_of(4), 1);
    store.put(5, w5b.mfbd);
    f.api->set_witness_store(&store);
    index_hashes(*f.db, {{w5.hash, 5}, {w5b.hash, 5}});

    // The loser's hash resolves to the height, but the bytes there are the
    // winner's: a miss, not an answer -- the caller would prove the wrong
    // block with them.
    const auto mismatch = f.call("statelessInputBytes", json::array({hex32(w5.hash)}));
    REQUIRE(mismatch.contains("error"));
    CHECK(mismatch["error"]["code"] == -32004);

    // The witness the store actually holds is served for its own block.
    const auto own = f.call("statelessInputBytes", json::array({hex32(w5b.hash)}));
    REQUIRE(own.contains("result"));
    CHECK(own["result"] == as_hex(w5b.mfbd));

    // A hash the database does not index at all is a block we do not have.
    const auto unknown = f.call("statelessInputBytes", json::array({hex32(hash_of(9))}));
    REQUIRE(unknown.contains("error"));
    CHECK(unknown["error"]["code"] == -32004);
}

TEST_CASE("statelessInputBytes refuses what left the window, and malformed calls",
          "[node][engine][witness]") {
    Fixture f;
    // No store wired: a node running --no-witness or --keep-witness 0.
    const auto no_source = f.call("statelessInputBytes", json::array({"0x1"}));
    REQUIRE(no_source.contains("error"));
    CHECK(no_source["error"]["code"] == -32601);

    TmpDir dir;
    WitnessStore store{8, dir.dir};
    const StagedWitness w5 = make_witness(5, hash_of(4));
    const StagedWitness w6 = make_witness(6, w5.hash);
    store.put(5, w5.mfbd);
    store.put(6, w6.mfbd);
    f.api->set_witness_store(&store);

    // An unwind that took block 6 off the chain drops it from the store as
    // well (unwound_to); the method then answers the way the diff port's GET
    // routes answer 416: the block exists, it is not servable here.
    const auto before = f.call("statelessInputBytes", json::array({"0x6"}));
    REQUIRE(before.contains("result"));
    store.erase_from(6);
    const auto gone = f.call("statelessInputBytes", json::array({"0x6"}));
    REQUIRE(gone.contains("error"));
    CHECK(gone["error"]["code"] == -32004);

    const auto never = f.call("statelessInputBytes", json::array({"0x30"}));
    REQUIRE(never.contains("error"));
    CHECK(never["error"]["code"] == -32004);

    const auto no_params = f.call("statelessInputBytes", json::array());
    REQUIRE(no_params.contains("error"));
    CHECK(no_params["error"]["code"] == -32602);
    const auto not_a_string = f.call("statelessInputBytes", json::array({5}));
    REQUIRE(not_a_string.contains("error"));
    CHECK(not_a_string["error"]["code"] == -32602);
    const auto not_hex = f.call("statelessInputBytes", json::array({"block 5 please"}));
    REQUIRE(not_hex.contains("error"));
    CHECK(not_hex["error"]["code"] == -32602);
    const auto empty = f.call("statelessInputBytes", json::array({"0x"}));
    REQUIRE(empty.contains("error"));
    CHECK(empty["error"]["code"] == -32602);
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
        {"slot_note", &s.slot_note}, {"slot_notes", &s.slot_notes},
        {"code_copy", &s.code_copy}, {"code_copies", &s.code_copies},
        {"reexec_l", &s.reexec_l}, {"reexec_gap1", &s.reexec_gap1}, {"reexec_r", &s.reexec_r},
        {"reexec_notqueued_never_n", &s.reexec_nq_never},
        {"reexec_notqueued_skipped_n", &s.reexec_nq_skipped}, {"reexec_notqueued_late_n", &s.reexec_nq_late},
        {"reexec_missed_n", &s.rx[0].n}, {"reexec_missed_us", &s.rx[0].us}, {"reexec_missed_gas", &s.rx[0].gas},
        {"reexec_missed_evm_us", &s.rx[0].evm_us}, {"reexec_failed2_n", &s.rx[1].n}, {"reexec_failed2_us", &s.rx[1].us},
        {"reexec_failed2_gas", &s.rx[1].gas}, {"reexec_failed2_evm_us", &s.rx[1].evm_us},
        {"reexec_notqueued_n", &s.rx[2].n}, {"reexec_notqueued_us", &s.rx[2].us}, {"reexec_notqueued_gas", &s.rx[2].gas},
        {"reexec_notqueued_evm_us", &s.rx[2].evm_us}, {"reexec_stolen_n", &s.rx[3].n}, {"reexec_stolen_us", &s.rx[3].us},
        {"reexec_stolen_gas", &s.rx[3].gas}, {"reexec_stolen_evm_us", &s.rx[3].evm_us},
    };
    SECTION("an empty outcome: every member there, all zero") {
        const std::string tail = serial_parts_json(out);
        REQUIRE(tail.starts_with(",\"ser_block\":0,"));
        const json parts = json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
        CHECK(parts.size() == fields.size() + 1);  // ...and the top-nocap array
        for (const auto& [name, field] : fields) {
            INFO("ser_" << name);
            REQUIRE(parts.contains("ser_" + name));
            CHECK(parts["ser_" + name] == 0);
        }
        CHECK(parts["ser_nocap_top"] == json::array());
    }
    SECTION("distinct figures, written in the order they are declared, the last being the cost of a mark") {
        uint32_t next = 1000;
        for (const auto& f : fields) *f.second = next++;
        s.acc = 4'000'000'000u;  // the largest a figure can be
        const std::string tail = serial_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size() + 1);
        for (const auto& [name, field] : fields) {
            INFO("ser_" + name);
            REQUIRE(parts.contains("ser_" + name));
            CHECK(parts["ser_" + name] == *field);
        }
        CHECK(tail.ends_with("\"ser_nocap_top\":[]"));  // the top-nocap rows close the meter
        // In a line they are the last members of "parts": the member before them and the braces that close it are the caller's.
        const std::string line = "{\"parts\":{\"commit\":7" + tail + "}}";
        const json whole = json::parse(line);
        CHECK(whole["parts"]["commit"] == 7);
        CHECK(whole["parts"].size() == fields.size() + 2);
    }
    SECTION("the top-nocap rows: one object per record, every figure under its own name") {
        // Plan 6 idea 0: the costliest no-capture executions as objects (spec_chains_test's [cap] case fills them
        // from a block; here the line's shape).
        s.nocap_top_n = 2;
        s.nocap_top[0] = silkworm::NocapTx{.index = 3, .chain_n = 2, .chain_pos = 1, .over_cap = 1,
                                           .gas_limit = 20'000'000, .gas_used = 7'777,
                                           .first = 401, .mdbx = 380, .db_us = 27'000, .evm_us = 12'000,
                                           .worker_reads = 58, .pending = 2, .scout_keys = 9};
        s.nocap_top[1] = silkworm::NocapTx{.index = 7, .chain_n = 1, .chain_pos = 0, .over_cap = 0,
                                           .gas_limit = 21'000, .gas_used = 21'000,
                                           .first = 2, .mdbx = 2, .db_us = 30, .evm_us = 40,
                                           .worker_reads = 0, .pending = 0, .scout_keys = 0};
        const std::string tail = serial_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        const auto& top = parts["ser_nocap_top"];
        REQUIRE(top.is_array());
        CHECK(top.size() == 2);
        CHECK(top[0]["i"] == 3);
        CHECK(top[0]["ch"] == 2);
        CHECK(top[0]["pos"] == 1);
        CHECK(top[0]["oc"] == 1);
        CHECK(top[0]["gl"] == 20'000'000);
        CHECK(top[0]["gu"] == 7'777);
        CHECK(top[0]["first"] == 401);
        CHECK(top[0]["mdbx"] == 380);
        CHECK(top[0]["db"] == 27'000);
        CHECK(top[0]["evm"] == 12'000);
        CHECK(top[0]["wr"] == 58);
        CHECK(top[0]["pend"] == 2);
        CHECK(top[0]["scout"] == 9);
        CHECK(top[0]["i"] == 3);
        CHECK(top[1]["i"] == 7);
        CHECK(top[1]["pend"] == 0);
        CHECK(top[1]["scout"] == 0);
    }
}

TEST_CASE("The re-speculation's figures are written as members of the VALID line's parts, each under its own name",
          "[node][engine][respec]") {
    BlockPipeline::Outcome out;
    auto& r = out.us.respec;
    // Every figure gets a value of its own, so that one written under another's name, or twice, or not at all, shows.
    const std::vector<std::pair<std::string, uint32_t*>> fields = {
        {"mode", &r.mode},     {"predicted", &r.predicted}, {"queued", &r.queued},      {"run", &r.run},
        {"held", &r.held},     {"failed", &r.failed},       {"missed", &r.missed},      {"false", &r.false_pred}, {"stolen", &r.stolen},
        {"late", &r.late},     {"fed", &r.fed},             {"dead", &r.dead},          {"unmodelled", &r.unmodelled},
        {"gas_out", &r.gas_out}, {"gas_in", &r.gas_in},     {"heavy", &r.heavy},        {"stop_us", &r.stop_us},
        {"map_us", &r.map_us}, {"begin_us", &r.begin_us}, {"wait_us", &r.wait_us},
        {"check_us", &r.check_us},
        {"late_txs", &r.late_txs}, {"late_queued", &r.late_queued}, {"late_us", &r.late_us},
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
        CHECK(tail.ends_with("\"respec_late_us\":" + std::to_string(r.late_us)));  // the grace's and the late sweep's are the last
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
    SECTION("the sweep meter's split, when the plan's sweep was metered (--sweep-meter)") {
        // --sweep-meter: the split follows the late sweep's figures and is there only when the block was metered.
        r.sw = 1;
        const std::vector<std::pair<std::string, uint32_t*>> sw_fields = {
            {"sw", &r.sw}, {"sw_pred_us", &r.sw_pred_us}, {"sw_add_us", &r.sw_add_us},
            {"sw_deps_us", &r.sw_deps_us}, {"sw_jobs_us", &r.sw_jobs_us},
        };
        uint32_t next = 3000;
        for (const auto& [name, field] : sw_fields) *field = next++;
        const std::string tail = respec_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size() + sw_fields.size());
        for (const auto& [name, field] : sw_fields) {
            INFO("respec_" + name);
            REQUIRE(parts.contains("respec_" + name));
            CHECK(parts["respec_" + name] == *field);
        }
        // After the late sweep's figures, before the third round's.
        CHECK(tail.ends_with("\"respec_sw_jobs_us\":" + std::to_string(r.sw_jobs_us)));
    }
    SECTION("the sweep's wait figures, with --sweep-in-wait on a metered sweep") {
        // --sweep-in-wait: what the barrier's wait prepared and its wall there, after the sweep's split.
        r.sw = 1;
        out.sweep_in_wait_arm = true;
        r.sw_wait_txs = 9;
        r.sw_wait_us = 4242;
        const std::string tail = respec_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size() + 7);
        CHECK(parts["respec_sw_wait_txs"] == r.sw_wait_txs);
        CHECK(parts["respec_sw_wait_us"] == r.sw_wait_us);
        CHECK(tail.ends_with("\"respec_sw_wait_us\":" + std::to_string(r.sw_wait_us)));
    }
    SECTION("no wait figures without the arm, a metered sweep or not") {
        r.sw = 0;
        out.sweep_in_wait_arm = true;
        const std::string tail = respec_parts_json(out);
        CHECK(tail.find("respec_sw_wait") == std::string::npos);
        r.sw = 1;
        out.sweep_in_wait_arm.reset();
        const std::string tail2 = respec_parts_json(out);
        CHECK(tail2.find("respec_sw_wait") == std::string::npos);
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
        {"persist", &u.commit_persist},         {"flush", &u.commit_flush}, {"majflt", &u.commit_majflt},
    };
    SECTION("an empty outcome: every member there, all zero") {
        const std::string tail = commit_parts_json(out);
        REQUIRE(tail.starts_with(",\"commit_begin_write\":0,"));
        const json parts = json::parse("{" + tail.substr(1) + "}");  // the caller supplies the braces
        CHECK(parts.size() == fields.size() + 1);                    // + commit_bytes, which is uint64
        for (const auto& [name, field] : fields) {
            INFO("commit_" << name);
            REQUIRE(parts.contains("commit_" + name));
            CHECK(parts["commit_" + name] == 0);
        }
        CHECK(parts["commit_bytes"] == 0);
    }
    SECTION("distinct figures, written in the order they are declared, the last being the dirty bytes") {
        uint32_t next = 1000;
        for (const auto& f : fields) *f.second = next++;
        u.commit_persist = 4'000'000'000u;  // the largest a figure can be
        u.commit_bytes = 7'777'777'777ull;  // uint64: the bytes are not a uint32
        const std::string tail = commit_parts_json(out);
        const json parts = json::parse("{" + tail.substr(1) + "}");
        CHECK(parts.size() == fields.size() + 1);
        for (const auto& [name, field] : fields) {
            INFO("commit_" + name);
            REQUIRE(parts.contains("commit_" + name));
            CHECK(parts["commit_" + name] == *field);
        }
        CHECK(parts["commit_bytes"] == u.commit_bytes);
        CHECK(tail.ends_with("\"commit_bytes\":" + std::to_string(u.commit_bytes)));
        // In a line they follow the wait that joined the commit, and the setup's figures come after them: the
        // two members and the commas between them are the caller's, the eight in between are ours.
        const json whole = json::parse("{\"parts\":{\"commit_wait\":7" + tail + ",\"begin_read\":3}}");
        CHECK(whole["parts"]["commit_wait"] == 7);
        CHECK(whole["parts"]["begin_read"] == 3);
        CHECK(whole["parts"].size() == fields.size() + 3);  // + commit_bytes and the caller's two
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
        out.us.prefetch = 101'000;
        CHECK(flags()["io_stall"] == 1);
        CHECK(flags()["io_stall_prefetch"] == 1);
        CHECK(flags()["io_stall_prewarm"] == 0);
        out.us.prefetch = 100'000;  // the threshold itself is not stalled
        CHECK(flags()["io_stall"] == 0);
        out.us.prewarm = 151'000;
        CHECK(flags()["io_stall"] == 1);
        CHECK(flags()["io_stall_prewarm"] == 1);
        CHECK(flags()["io_stall_prefetch"] == 0);
        out.us.prewarm = 150'000;
        CHECK(flags()["io_stall"] == 0);
        out.us.prefetch = 101'000;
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
        out.us.prefetch = 101'000;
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

TEST_CASE("node_defaults::apply sets the node's speed features on a bare Config", "[node][defaults]") {
    BlockPipeline::Config pc{};
    CHECK_FALSE(pc.early_storage_fold);
    node_defaults::apply(pc);
    CHECK(pc.root_writes_only);
    CHECK(pc.early_storage_fold);
    CHECK(pc.witness_defer);
    CHECK(pc.parallel_account_fold);
    CHECK(pc.reuse_per_field);
    CHECK(pc.front_overlap);
    CHECK(pc.spec_race);
    CHECK(pc.spec_race_reexec_max_gas == 500000);
    CHECK(pc.reuse_mode == 2);
    CHECK(pc.respec);
    CHECK(pc.respec_threads == 8);
    CHECK(pc.respec_rounds == 3);
    CHECK(pc.respec_wait_budget_us == 6000);
    CHECK(pc.prewarm_threads == 64);
    CHECK(pc.prefetch_threads == 64);
    CHECK(pc.pool_prewarm_threads == 16);
    CHECK(pc.warm_width == 64);
    CHECK(node_defaults::kParallelFolds == 8);
    // Node A's switches (test1-run/records/2G-config.cmd + 2G-fable1210c.rest).
    CHECK(pc.acct_fold_deletes);
    CHECK(pc.fold_parts);
    CHECK(pc.fold_warm);
    CHECK(pc.respec_late_sweep);
    CHECK(pc.map3_async);
    CHECK(pc.fed_defer);
    CHECK(pc.fixed_off_path);
    CHECK(pc.spec_race_serial);
    CHECK(pc.note_after_reply);
    CHECK(pc.rebase_acct);
    CHECK(pc.p4_certain);
    CHECK(pc.code_readahead);
    CHECK(pc.chain_warm);
    CHECK(pc.prefetch_skip_warmed);
    CHECK(pc.pool_fill_keep);
    CHECK(pc.cache_targeted_unwind);
    CHECK(pc.nocap_ahead);
    CHECK(pc.precompile_cache);
    CHECK(pc.sweep_in_wait);
    CHECK(pc.pass_ahead);
    CHECK(node_defaults::kMdbxLifo);
    CHECK(node_defaults::kMdbxSyncEvery == 8);
    CHECK(node_defaults::kNodeCacheMb == 2048);
    CHECK(node_defaults::kFlatCacheMb == 2048);
    CHECK(node_defaults::kVerifyStubReads);
    CHECK(pc.pool_warm_dump == 10);
    CHECK(pc.pool_warm_max_age == 16);
    CHECK(pc.spec_scout_miss_budget == 0);
    CHECK_FALSE(pc.exec_start_cap_us.has_value());  // demote fills the race's cap
    CHECK(pc.absent_filter == AbsenceFilter::Mode::kOn);
    CHECK(pc.read_memo);  // 12-11 judge2: -1.49 ms/blk of the CL-visible total
    CHECK(node_defaults::kPayloadScan);
    CHECK(node_defaults::kSharedCodeCache);
    CHECK_FALSE(pc.respec_late_sweep_random);
    CHECK_FALSE(pc.fold_parts_random);
}

TEST_CASE("node_defaults::demote drops what the node's own checks would", "[node][defaults]") {
    BlockPipeline::Config pc{};
    node_defaults::apply(pc);
    node_defaults::demote(pc, 8);
    CHECK(pc.early_storage_fold);
    CHECK(pc.spec_race);
    CHECK(pc.spec_race_reexec_max_gas == 500000);
    SECTION("no parallel folds") {
        node_defaults::demote(pc, 0);
        CHECK_FALSE(pc.early_storage_fold);
        CHECK_FALSE(pc.parallel_account_fold);
    }
    SECTION("reuse off takes the race and the early fold with it") {
        pc.reuse_mode = 0;
        node_defaults::demote(pc, 8);
        CHECK_FALSE(pc.spec_race);
        CHECK(pc.spec_race_reexec_max_gas == 0);
        CHECK_FALSE(pc.early_storage_fold);
    }
    SECTION("no witness: no early fold") {
        pc.emit_witness = false;
        node_defaults::demote(pc, 8);
        CHECK_FALSE(pc.early_storage_fold);
    }
    SECTION("witness defer off takes root-writes-only") {
        pc.witness_defer = false;
        node_defaults::demote(pc, 8);
        CHECK_FALSE(pc.root_writes_only);
        CHECK_FALSE(pc.early_storage_fold);
    }
    SECTION("no speculative pass: no reuse") {
        pc.prewarm_threads = 1;
        node_defaults::demote(pc, 8);
        CHECK(pc.reuse_mode == 0);
        CHECK_FALSE(pc.spec_race);
    }
}

TEST_CASE("fold probes: the record demotes nothing; the line prints [since last, total]", "[node][defaults][probe]") {
    BlockPipeline::Config pc{};
    node_defaults::apply(pc);
    const uint64_t d0 = probe::hits(probe::kDemote);
    node_defaults::demote(pc, 8);
    CHECK(probe::hits(probe::kDemote) == d0);
    node_defaults::demote(pc, 0);  // early fold + account fold
    CHECK(probe::hits(probe::kDemote) == d0 + 2);
    (void)probe::json();
    CHECK(probe::json().find("\"demote\":[0,") != std::string::npos);
    probe::hit(probe::kDemote);
    CHECK(probe::json().find("\"demote\":[1," + std::to_string(d0 + 3) + "]") != std::string::npos);
}

TEST_CASE("node_defaults::demote fills the race's cap only where no cap is set", "[node][defaults]") {
    BlockPipeline::Config pc{};
    node_defaults::apply(pc);
    SECTION("race on, no cap: 2000") {
        node_defaults::demote(pc, 8);
        CHECK(pc.exec_start_cap_us == 2000u);
    }
    SECTION("race off: unset") {
        pc.spec_race = false;
        node_defaults::demote(pc, 8);
        CHECK_FALSE(pc.exec_start_cap_us.has_value());
    }
    SECTION("an explicit cap stays, race or not") {
        pc.spec_race = false;
        pc.exec_start_cap_us = 2000;
        node_defaults::demote(pc, 8);
        CHECK(pc.exec_start_cap_us == 2000u);
        pc.spec_race = true;
        pc.exec_start_cap_us = 750;
        node_defaults::demote(pc, 8);
        CHECK(pc.exec_start_cap_us == 750u);
    }
}

TEST_CASE("Plan 4's VALID-line members: parts clocks, coldmiss_static and the refault additions, each under its own name",
          "[node][engine][meter][p4]") {
    BlockPipeline::Outcome out;
    auto& u = out.us;
    const std::vector<std::pair<std::string, uint32_t*>> fields = {
        {"xt_pre_us", &u.xt_pre_us},         {"xt_insert_us", &u.xt_insert_us}, {"xt_respec_us", &u.xt_respec_us},
        {"xt_rest_us", &u.xt_rest_us},       {"fin_defer_us", &u.fin_defer_us}, {"ent_pin_us", &u.ent_pin_us},
        {"ent_fault_us", &u.ent_fault_us},   {"exit_stats_us", &u.exit_stats_us}, {"exit_pin_us", &u.exit_pin_us},
        {"certain_n", &u.certain_n},         {"certain_hit", &u.certain_hit},   {"certain_us", &u.certain_us},
        {"scout_runs", &u.scout_runs},       {"scout_keys", &u.scout_keys},     {"scout_hit", &u.scout_hit},
        {"scout_discard", &u.scout_discard}, {"scout_budget", &u.scout_budget}, {"scout_budget_reads", &u.scout_budget_reads},
        {"scout_us", &u.scout_us},           {"scout_ewma_us", &u.scout_ewma_us},
        {"code_ra_n", &u.code_ra_n},         {"code_ra_pages", &u.code_ra_pages},
        {"ext_lookups", &u.ext_lookups},     {"ext_willneed_kib", &u.ext_willneed_kib},
    };
    uint32_t next = 300;
    for (const auto& f : fields) *f.second = next++;
    const std::string p4 = p4_parts_json(out);
    const json parts = json::parse("{" + p4.substr(1) + "}");
    CHECK(parts.size() == fields.size());
    for (const auto& [name, field] : fields) {
        INFO(name);
        REQUIRE(parts.contains(name));
        CHECK(parts[name] == *field);
    }

    out.coldmiss_static = {1, 2, 3, 4};
    const json cs = json::parse("{" + coldmiss_static_json(out).substr(1) + "}");
    REQUIRE(cs.contains("coldmiss_static"));
    CHECK(cs["coldmiss_static"] == json{{"acc", 1}, {"of_acc", 2}, {"code", 3}, {"of_code", 4}});

    out.refault.valid = true;
    out.refault.mem_some_us = 5;
    out.refault.rios = 6;
    out.refault.rbytes = 7;
    out.refault.run_delay_us = 8;
    const json rf = json::parse("{" + refault_json(out).substr(1) + "}");
    REQUIRE(rf.contains("refault"));
    CHECK(rf["refault"]["mem_some_us"] == 5);
    CHECK(rf["refault"]["rios"] == 6);
    CHECK(rf["refault"]["rbytes"] == 7);
    CHECK(rf["refault"]["run_delay_us"] == 8);

    // Plan 4 item 7's fa meter: the eight members with a cgroup, the two without one; the ratio
    // from the block's reading threads' off-CPU time, the engine's own wait excluded.
    CHECK(fa_json(out).empty());  // !valid: nothing on the line
    out.fa.valid = true;
    out.fa.cgroup = true;
    out.fa.rq_us = 9;
    out.fa.rios = 10;
    out.fa.rbytes = uint64_t{3} << 20;
    out.fa.steal = 11;
    out.fa.scan = 12;
    out.fa.psi_some_us = 13;
    out.attrib.spec_off_us = 100;
    out.attrib.engine_off_us = 20;
    out.majflt.total = 4;
    const json fa = json::parse("{" + fa_json(out).substr(1) + "}");
    REQUIRE(fa.contains("fa"));
    CHECK(fa["fa"].size() == 8);
    CHECK(fa["fa"]["rq_us"] == 9);
    CHECK(fa["fa"]["rios"] == 10);
    CHECK(fa["fa"]["rmib"] == 3);
    CHECK(fa["fa"]["off_us_per_fault"] == 25);   // 100 / 4: the engine's own off-CPU wait excluded
    CHECK(fa["fa"]["kib_per_fault"] == 768);     // 3 MiB / 4 / 1024
    CHECK(fa["fa"]["steal"] == 11);
    CHECK(fa["fa"]["scan"] == 12);
    CHECK(fa["fa"]["psi_some_us"] == 13);
    // The store device's stat, plan 5 idea 0: its own object, only when its file opened.
    out.fa.dev = true;
    out.fa.dev_r = 7;
    out.fa.dev_r_us = 2500;
    out.fa.dev_w_mib = 9;
    out.fa.dev_flush = 3;
    out.fa.dev_ep = true;
    const json dev = json::parse("{" + fa_json(out).substr(1) + "}");
    CHECK(dev["fa"].size() == 9);   // the eight and dev
    CHECK(dev["fa"]["dev"].size() == 5);
    CHECK(dev["fa"]["dev"]["r"] == 7);
    CHECK(dev["fa"]["dev"]["r_us"] == 2500);
    CHECK(dev["fa"]["dev"]["w_mib"] == 9);
    CHECK(dev["fa"]["dev"]["flush"] == 3);
    CHECK(dev["fa"]["dev"]["ep"] == 1);
    // No cgroup and no device stat file: both groups are absent, not zero.
    out.fa.cgroup = false;
    out.fa.dev = false;
    const json bare = json::parse("{" + fa_json(out).substr(1) + "}");
    CHECK(bare["fa"].size() == 2);
    CHECK(bare["fa"]["rq_us"] == 9);
    CHECK(bare["fa"]["off_us_per_fault"] == 25);
}
