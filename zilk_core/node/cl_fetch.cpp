// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "cl_fetch.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <cstring>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/types/eip_7685_requests.hpp>

namespace zilkworm::host {

using nlohmann::json;

namespace {

    //! Beacon API numbers are decimal strings; the Engine API wants QUANTITY hex.
    std::string dec_to_hex(const json& j) {
        if (!j.is_string()) return "0x0";
        const auto& s = j.get_ref<const std::string&>();
        if (s.starts_with("0x")) return s;
        char* end = nullptr;
        const unsigned long long v = std::strtoull(s.c_str(), &end, 10);
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx", v);
        return buf;
    }

    //! base_fee_per_gas is a uint256 and can exceed 64 bits, so it goes through
    //! intx rather than strtoull.
    std::string dec_to_hex256(const json& j) {
        if (!j.is_string()) return "0x0";
        const auto& s = j.get_ref<const std::string&>();
        if (s.starts_with("0x")) return s;
        const auto v = intx::from_string<intx::uint256>(s);
        uint8_t be[32];
        intx::be::store(be, v);
        size_t off = 0;
        while (off < 31 && be[off] == 0) ++off;
        return "0x" + silkworm::to_hex(ByteView{be + off, 32 - off});
    }

    std::optional<evmc::bytes32> hash_of(const json& j) {
        if (!j.is_string()) return std::nullopt;
        std::string_view s = j.get_ref<const std::string&>();
        if (s.starts_with("0x")) s.remove_prefix(2);
        auto b = silkworm::from_hex(s);
        if (!b || b->size() != 32) return std::nullopt;
        evmc::bytes32 h{};
        std::memcpy(h.bytes, b->data(), 32);
        return h;
    }

    void append_hex(Bytes& out, const json& j) {
        if (!j.is_string()) return;
        std::string_view s = j.get_ref<const std::string&>();
        if (s.starts_with("0x")) s.remove_prefix(2);
        if (auto b = silkworm::from_hex(s)) out.append(b->begin(), b->end());
    }

    void append_u64_le(Bytes& out, const json& j) {
        uint64_t v = 0;
        if (j.is_string()) v = std::strtoull(j.get_ref<const std::string&>().c_str(), nullptr, 10);
        for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }

    //! EIP-7685 request lists, rebuilt from the CL's decoded objects.
    //!
    //! All three request types are fixed-size SSZ containers, so serialising a
    //! list is plain concatenation with no offset table. The CL hands these back
    //! decoded, while the Engine API carries them flat, so a node fed from the
    //! beacon API has to re-flatten them to recompute the header's requestsHash.
    std::optional<evmc::bytes32> requests_hash_of(const json& body) {
        if (!body.contains("execution_requests")) return std::nullopt;
        const auto& er = body["execution_requests"];
        silkworm::FlatRequests fr{};

        if (er.contains("deposits") && er["deposits"].is_array() && !er["deposits"].empty()) {
            Bytes b;
            for (const auto& d : er["deposits"]) {
                append_hex(b, d.value("pubkey", json{}));                  // 48
                append_hex(b, d.value("withdrawal_credentials", json{}));  // 32
                append_u64_le(b, d.value("amount", json{}));               // 8
                append_hex(b, d.value("signature", json{}));               // 96
                append_u64_le(b, d.value("index", json{}));                // 8
            }
            fr.add_request(silkworm::FlatRequestType::kDepositRequest, std::move(b));
        }
        if (er.contains("withdrawals") && er["withdrawals"].is_array() &&
            !er["withdrawals"].empty()) {
            Bytes b;
            for (const auto& w : er["withdrawals"]) {
                append_hex(b, w.value("source_address", json{}));   // 20
                append_hex(b, w.value("validator_pubkey", json{})); // 48
                append_u64_le(b, w.value("amount", json{}));        // 8
            }
            fr.add_request(silkworm::FlatRequestType::kWithdrawalRequest, std::move(b));
        }
        if (er.contains("consolidations") && er["consolidations"].is_array() &&
            !er["consolidations"].empty()) {
            Bytes b;
            for (const auto& c : er["consolidations"]) {
                append_hex(b, c.value("source_address", json{}));  // 20
                append_hex(b, c.value("source_pubkey", json{}));   // 48
                append_hex(b, c.value("target_pubkey", json{}));   // 48
            }
            fr.add_request(silkworm::FlatRequestType::kConsolidationRequest, std::move(b));
        }
        return std::bit_cast<evmc::bytes32>(fr.calculate_sha256());
    }

    //! Rewrite a beacon execution_payload into the Engine API's shape.
    json to_engine_shape(const json& p) {
        json e;
        e["parentHash"] = p.value("parent_hash", "");
        e["feeRecipient"] = p.value("fee_recipient", "");
        e["stateRoot"] = p.value("state_root", "");
        e["receiptsRoot"] = p.value("receipts_root", "");
        e["logsBloom"] = p.value("logs_bloom", "");
        e["prevRandao"] = p.value("prev_randao", "");
        e["blockNumber"] = dec_to_hex(p.value("block_number", json{}));
        e["gasLimit"] = dec_to_hex(p.value("gas_limit", json{}));
        e["gasUsed"] = dec_to_hex(p.value("gas_used", json{}));
        e["timestamp"] = dec_to_hex(p.value("timestamp", json{}));
        e["extraData"] = p.value("extra_data", "0x");
        e["baseFeePerGas"] = dec_to_hex256(p.value("base_fee_per_gas", json{}));
        e["blockHash"] = p.value("block_hash", "");
        e["transactions"] = p.value("transactions", json::array());
        if (p.contains("blob_gas_used")) e["blobGasUsed"] = dec_to_hex(p["blob_gas_used"]);
        if (p.contains("excess_blob_gas")) e["excessBlobGas"] = dec_to_hex(p["excess_blob_gas"]);
        json ws = json::array();
        for (const auto& w : p.value("withdrawals", json::array())) {
            ws.push_back(json{{"index", dec_to_hex(w.value("index", json{}))},
                              {"validatorIndex", dec_to_hex(w.value("validator_index", json{}))},
                              {"address", w.value("address", "")},
                              {"amount", dec_to_hex(w.value("amount", json{}))}});
        }
        e["withdrawals"] = ws;
        return e;
    }

}  // namespace

Result<std::string> ClFetch::get(const std::string& path) { return http_.get(path); }

Result<std::vector<ClPayload>> ClFetch::backfill_after(const evmc::bytes32& have_hash,
                                                       size_t max) {
    std::vector<ClPayload> out;
    std::string ref = "head";

    for (size_t i = 0; i < max; ++i) {
        auto raw = get("/eth/v2/beacon/blocks/" + ref);
        if (!raw) return std::unexpected(raw.error());

        json doc;
        try {
            doc = json::parse(*raw);
        } catch (...) {
            return std::unexpected(Error::kUpstream);
        }
        if (!doc.contains("data")) return std::unexpected(Error::kUpstream);
        const auto& msg = doc["data"]["message"];
        const auto& body = msg["body"];
        if (!body.contains("execution_payload")) return std::unexpected(Error::kUpstream);
        const auto& p = body["execution_payload"];

        ClPayload cp{};
        const auto ph = hash_of(p.value("parent_hash", json{}));
        const auto bh = hash_of(p.value("block_hash", json{}));
        const auto pr = hash_of(msg.value("parent_root", json{}));
        if (!ph || !bh || !pr) return std::unexpected(Error::kUpstream);
        cp.parent_hash = *ph;
        cp.block_hash = *bh;
        // The beacon block's parent_root IS the header's parentBeaconBlockRoot.
        cp.parent_beacon_block_root = *pr;
        cp.requests_hash = requests_hash_of(body);
        cp.number = std::strtoull(p.value("block_number", "0").c_str(), nullptr, 10);
        cp.engine_json = to_engine_shape(p).dump();
        out.push_back(std::move(cp));

        if (*ph == have_hash) {
            // Collected back to the block that extends what we already have.
            std::reverse(out.begin(), out.end());
            return out;
        }
        ref = "0x" + silkworm::to_hex(ByteView{pr->bytes, 32});
    }
    // Ran out of budget before reaching our head. Returning what we have would
    // be useless -- the caller can only apply a chain that starts at its head.
    return std::unexpected(Error::kWitnessIncomplete);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
