// SPDX-License-Identifier: Apache-2.0
#include "shaping.hpp"

#include <cctype>
#include <cstdlib>
#include <optional>
#include <cstring>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/witness_converter.hpp>

namespace zilk::rollup {

using nlohmann::json;
using nlohmann::ordered_json;

namespace {

bool is_hex_bytes(const std::string& s) {
    if (s.size() < 4 || (s.size() % 2) != 0 || s[0] != '0' || s[1] != 'x') return false;
    for (size_t i = 2; i < s.size(); ++i) {
        if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
    }
    return true;
}

std::optional<uint64_t> parse_quantity(const json& v) {
    if (!v.is_string()) return std::nullopt;
    const std::string& s = v.get_ref<const std::string&>();
    if (s.size() < 3 || s.size() > 18 || s[0] != '0' || s[1] != 'x') return std::nullopt;
    uint64_t out = 0;
    for (size_t i = 2; i < s.size(); ++i) {
        const char c = s[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return std::nullopt;
        out = (out << 4) | static_cast<uint64_t>(d);
    }
    return out;
}

std::optional<Bytes32> hash_field(const json& o, const char* key) {
    const auto it = o.find(key);
    if (it == o.end() || !it->is_string()) return std::nullopt;
    return bytes32_from_hex(it->get_ref<const std::string&>());
}

// jq `.k // []`: missing, null and false become []
ordered_json array_or_empty(const json& o, const char* key) {
    const auto it = o.find(key);
    if (it == o.end() || it->is_null() || (it->is_boolean() && !it->get<bool>())) return ordered_json::array();
    return ordered_json::parse(it->dump());
}

}  // namespace

WitnessResult<json> parse_rpc_response(std::string_view method, std::string_view body) {
    json j = json::parse(body.begin(), body.end(), nullptr, false);
    if (j.is_discarded()) return witness_fail(WitnessErrorKind::bad_json, std::string(method) + ": non-JSON response");
    if (!j.is_object()) return witness_fail(WitnessErrorKind::bad_json, std::string(method) + ": response is not a JSON object");
    if (j.contains("error")) {
        return witness_fail(WitnessErrorKind::rpc_error, std::string(method) + ": RPC error: " + j["error"].dump());
    }
    if (!j.contains("result") || j["result"].is_null()) {
        return witness_fail(WitnessErrorKind::null_result, std::string(method) + ": null result (block unknown or out of window)");
    }
    return j;
}

WitnessResult<BlockFacts> parse_block_facts(std::string_view block_response) {
    json j = json::parse(block_response.begin(), block_response.end(), nullptr, false);
    if (j.is_discarded()) return witness_fail(WitnessErrorKind::bad_json, "block: non-JSON");
    const json* b = &j;
    if (j.is_object() && (j.contains("result") || j.contains("error"))) {
        auto r = parse_rpc_response("eth_getBlockByNumber", block_response);
        if (!r) return std::unexpected(r.error());
        j = std::move(*r);
        b = &j["result"];
    }
    if (!b->is_object()) return witness_fail(WitnessErrorKind::bad_json, "eth_getBlockByNumber: result is not an object");
    BlockFacts f;
    const auto number = b->contains("number") ? parse_quantity((*b)["number"]) : std::nullopt;
    const auto gas = b->contains("gasUsed") ? parse_quantity((*b)["gasUsed"]) : std::nullopt;
    const auto ts = b->contains("timestamp") ? parse_quantity((*b)["timestamp"]) : std::nullopt;
    const auto hash = hash_field(*b, "hash");
    const auto parent = hash_field(*b, "parentHash");
    const auto root = hash_field(*b, "stateRoot");
    if (!number || !gas || !ts || !hash || !parent || !root) {
        return witness_fail(WitnessErrorKind::bad_json, "block: missing or malformed header field");
    }
    if (!b->contains("transactions") || !(*b)["transactions"].is_array()) {
        return witness_fail(WitnessErrorKind::bad_json, "block: transactions is not an array");
    }
    f.number = *number;
    f.gas_used = *gas;
    f.timestamp = *ts;
    f.hash = *hash;
    f.parent_hash = *parent;
    f.state_root = *root;
    f.tx_count = (*b)["transactions"].size();
    return f;
}

WitnessResult<BlockFacts> facts_from_block_rlp(std::span<const uint8_t> block_rlp) {
    silkworm::Block blk;
    silkworm::ByteView v{block_rlp.data(), block_rlp.size()};
    if (!silkworm::rlp::decode(v, blk, silkworm::rlp::Leftover::kProhibit).has_value()) {
        return witness_fail(WitnessErrorKind::bad_input, "block RLP does not decode");
    }
    BlockFacts f;
    f.number = blk.header.number;
    const auto h = blk.header.hash();
    std::memcpy(f.hash.data(), h.bytes, 32);
    std::memcpy(f.parent_hash.data(), blk.header.parent_hash.bytes, 32);
    std::memcpy(f.state_root.data(), blk.header.state_root.bytes, 32);
    f.gas_used = blk.header.gas_used;
    f.timestamp = blk.header.timestamp;
    f.tx_count = blk.transactions.size();
    return f;
}

WitnessResult<std::vector<uint8_t>> parse_raw_block(std::string_view raw_block_response) {
    auto r = parse_rpc_response("raw block", raw_block_response);
    if (!r) return std::unexpected(r.error());
    const json& res = (*r)["result"];
    if (!res.is_string() || !is_hex_bytes(res.get_ref<const std::string&>())) {
        return witness_fail(WitnessErrorKind::bad_json, "raw block result is not a hex string");
    }
    auto bytes = from_hex(res.get_ref<const std::string&>());
    if (!bytes) return witness_fail(WitnessErrorKind::bad_json, "raw block result is not a hex string");
    return std::move(*bytes);
}

WitnessResult<std::string> shape_witness_json(std::string_view raw_block_response, std::string_view witness_raw_response) {
    auto raw = parse_rpc_response("raw block", raw_block_response);
    if (!raw) return std::unexpected(raw.error());
    const json& rr = (*raw)["result"];
    if (!rr.is_string() || !is_hex_bytes(rr.get_ref<const std::string&>())) {
        return witness_fail(WitnessErrorKind::bad_json, "raw block result is not a hex string");
    }
    auto w = parse_rpc_response("debug_executionWitness", witness_raw_response);
    if (!w) return std::unexpected(w.error());
    const json& wr = (*w)["result"];
    if (!wr.is_object()) return witness_fail(WitnessErrorKind::bad_json, "debug_executionWitness: result is not an object");
    ordered_json out = ordered_json::object();
    out["block"] = rr.get<std::string>();
    out["headers"] = array_or_empty(wr, "headers");
    out["state"] = array_or_empty(wr, "state");
    out["codes"] = array_or_empty(wr, "codes");
    out["keys"] = array_or_empty(wr, "keys");
    return out.dump();
}

WitnessResult<std::vector<uint8_t>> convert_to_mfbd(std::string_view witness_json) {
    uint8_t* data = nullptr;
    size_t len = 0;
    char* err = nullptr;
    const int rc = z6m_json_witness_to_mfbd(reinterpret_cast<const uint8_t*>(witness_json.data()), witness_json.size(), &data, &len, &err);
    if (rc != 0) {
        std::string msg = err != nullptr ? err : "converter: unknown error";
        z6m_mfbd_free(err);
        return witness_fail(WitnessErrorKind::convert_failed, std::move(msg));
    }
    std::vector<uint8_t> out(data, data + len);
    z6m_mfbd_free(data);
    return out;
}

WitnessResult<BlockWitness> build_block_witness_from_shaped(std::string witness_json, std::string_view block_response) {
    const json j = json::parse(witness_json, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("block") || !j["block"].is_string()) {
        return witness_fail(WitnessErrorKind::bad_json, "witness.json has no block");
    }
    auto rlp = from_hex(j["block"].get_ref<const std::string&>());
    if (!rlp) return witness_fail(WitnessErrorKind::bad_json, "witness.json block is not hex");
    auto f = facts_from_block_rlp(*rlp);
    if (!f) return std::unexpected(f.error());
    if (!block_response.empty()) {
        auto reported = parse_block_facts(block_response);
        if (!reported) return std::unexpected(reported.error());
        const BlockFacts& a = *reported;
        const BlockFacts& b = *f;
        if (a.number != b.number || a.hash != b.hash || a.parent_hash != b.parent_hash || a.state_root != b.state_root ||
            a.gas_used != b.gas_used || a.timestamp != b.timestamp || a.tx_count != b.tx_count) {
            return witness_fail(WitnessErrorKind::bad_json, "block header facts disagree with the block RLP (block " + std::to_string(a.number) + ")");
        }
    }
    BlockWitness bw;
    bw.facts = *f;
    auto mfbd = convert_to_mfbd(witness_json);
    if (!mfbd) return std::unexpected(mfbd.error());
    bw.mfbd = std::move(*mfbd);
    bw.witness_json = std::move(witness_json);
    bw.raw_block_bytes = rlp->size();
    return bw;
}

WitnessResult<void> label_network(BlockWitness& bw, std::string_view network) {
    if (bw.witness_json.empty()) return {};
    ordered_json j = ordered_json::parse(bw.witness_json, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return witness_fail(WitnessErrorKind::bad_json, "witness.json is not an object");
    if (const auto it = j.find("fork"); it != j.end()) {
        if (it->is_string() && it->get_ref<const std::string&>() == network) return {};
        return witness_fail(WitnessErrorKind::bad_input,
                            "witness names network " + it->dump() + ", the range is " + std::string(network));
    }
    j["fork"] = std::string(network);
    std::string labeled = j.dump();
    auto mfbd = convert_to_mfbd(labeled);
    if (!mfbd) return std::unexpected(mfbd.error());
    bw.mfbd = std::move(*mfbd);
    bw.witness_json = std::move(labeled);
    return {};
}

WitnessResult<BlockWitness> build_block_witness(const RpcResponses& r) {
    auto facts = parse_block_facts(r.block);
    if (!facts) return std::unexpected(facts.error());
    auto raw = parse_raw_block(r.raw_block);
    if (!raw) return std::unexpected(raw.error());
    auto shaped = shape_witness_json(r.raw_block, r.witness_raw);
    if (!shaped) return std::unexpected(shaped.error());
    auto bw = build_block_witness_from_shaped(std::move(*shaped), r.block);
    if (!bw) return std::unexpected(bw.error());
    bw->raw_block_bytes = raw->size();
    return bw;
}

}  // namespace zilk::rollup
