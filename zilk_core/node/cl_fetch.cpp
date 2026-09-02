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

Result<std::optional<ClPayload>> ClFetch::fetch(const std::string& id) {
    auto raw = get("/eth/v2/beacon/blocks/" + id);
    if (!raw) {
        // 404 is an empty slot: ordinary, and the caller steps forward.
        // Anything else is not, and must not be reported as one. A 500 here is
        // the CL saying it cannot rebuild that payload -- which on this stack
        // means it asked ITS execution client, and its execution client is us,
        // and we do not have the block we are trying to fetch. Reporting that as
        // an empty slot walks the probe budget out one slot at a time and then
        // claims we are at the chain head, which is how a backfill spends ten
        // minutes doing nothing without a word.
        if (last_status() == 404) return std::optional<ClPayload>{};
        return std::unexpected(Error::kUpstream);
    }
    json doc;
    try {
        doc = json::parse(*raw);
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
    if (!doc.contains("data")) return std::optional<ClPayload>{};
    const auto& msg = doc["data"]["message"];
    const auto& body = msg["body"];
    if (!body.contains("execution_payload")) return std::optional<ClPayload>{};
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
    cp.slot = std::strtoull(msg.value("slot", "0").c_str(), nullptr, 10);
    cp.engine_json = to_engine_shape(p).dump();
    return cp;
}

Result<std::pair<uint64_t, uint64_t>> ClFetch::head_block_and_slot() {
    auto h = fetch("head");
    if (!h) return std::unexpected(h.error());
    if (!h->has_value()) return std::unexpected(Error::kUpstream);
    return std::make_pair((*h)->number, (*h)->slot);
}

Result<std::optional<uint64_t>> ClFetch::slot_for_block(uint64_t number) {
    auto hs = head_block_and_slot();
    if (!hs) return std::unexpected(hs.error());
    const auto [head_num, head_slot] = *hs;
    if (number > head_num) return std::optional<uint64_t>{};

    // slot - block is the count of empty slots so far and moves slowly, so
    // correcting the estimate converges in a couple of probes.
    uint64_t slot = head_slot - (head_num - number);
    for (int probe = 0; probe < 12; ++probe) {
        auto got = payload_at_slot(slot);
        if (!got) return std::unexpected(got.error());
        if (got->has_value()) {
            const uint64_t n = (*got)->number;
            if (n == number) return slot;
            if (n < number) {
                slot += number - n;
            } else {
                if (slot < n - number) return std::optional<uint64_t>{};
                slot -= n - number;
            }
            continue;
        }
        // Empty slot: step forward one and try again. Forward rather than back,
        // so a run of empties cannot make this oscillate.
        ++slot;
        if (slot > head_slot) return std::optional<uint64_t>{};
    }
    // Out of probes. NOT the same as "at or ahead of the head", which is what
    // this used to return -- the caller reads that as "nothing to do" and sleeps
    // in a loop forever. Say we failed instead.
    return std::unexpected(Error::kUpstream);
}

Result<std::optional<ClPayload>> ClFetch::payload_at_slot(uint64_t slot) {
    return fetch(std::to_string(slot));
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
