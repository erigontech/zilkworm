// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "cl_fetch.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <bit>
#include <string>
#include <string_view>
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

    //! Fork labels whose beacon body still carries the execution payload itself; a label outside the list is read as Gloas+
    //! (payload in an envelope). The beacon-API version names the fork family, so bpo1/bpo2 are spelled out.
    bool labeled_pre_gloas(const std::string& version) {
        static const std::array<std::string_view, 9> kPreGloas{
            "phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "bpo1", "bpo2",
        };
        return std::find(kPreGloas.begin(), kPreGloas.end(), version) != kPreGloas.end();
    }

    //! EIP-7685 request lists rebuilt from the CL's decoded objects (the Engine API carries them flat): every type is a fixed-size
    //! SSZ container, so a list serialises as plain concatenation. Gloas adds builder deposit/exit lists (EIP-8282, types 0x03/0x04), so
    //! a Gloas requestsHash commits to five lists; a pre-Gloas body has neither key and stays three.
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
        // EIP-8282 builder lists: BuilderDepositRequest is a DepositRequest without the index (four fields), so the shape above is not reused.
        if (er.contains("builder_deposits") && er["builder_deposits"].is_array() &&
            !er["builder_deposits"].empty()) {
            Bytes b;
            for (const auto& d : er["builder_deposits"]) {
                append_hex(b, d.value("pubkey", json{}));                  // 48
                append_hex(b, d.value("withdrawal_credentials", json{}));  // 32
                append_u64_le(b, d.value("amount", json{}));               // 8
                append_hex(b, d.value("signature", json{}));               // 96
            }
            fr.add_request(silkworm::FlatRequestType::kBuilderDepositRequest, std::move(b));
        }
        if (er.contains("builder_exits") && er["builder_exits"].is_array() &&
            !er["builder_exits"].empty()) {
            Bytes b;
            for (const auto& e : er["builder_exits"]) {
                append_hex(b, e.value("source_address", json{}));  // 20
                append_hex(b, e.value("pubkey", json{}));          // 48
            }
            fr.add_request(silkworm::FlatRequestType::kBuilderExitRequest, std::move(b));
        }
        return std::bit_cast<evmc::bytes32>(fr.calculate_sha256());
    }

    //! Rewrites a beacon execution_payload into the Engine API's shape. Only the payload is rewritten: it delivers Amsterdam's V5 fields
    //! block_access_list (raw RLP as a hex string) and slot_number (decimal string). Absent keys stay absent (pre-Amsterdam payloads
    //! unchanged); an Amsterdam block whose CL omits them fails closed (the header cannot hash to block_hash). The envelope's
    //! execution requests are read by the caller for requestsHash, not folded in here.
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
        if (p.contains("block_access_list")) e["blockAccessList"] = p["block_access_list"];
        if (p.contains("slot_number")) e["slotNumber"] = dec_to_hex(p["slot_number"]);
        return e;
    }

}  // namespace

bool is_pre_gloas_label(const std::string& version) { return labeled_pre_gloas(version); }

Result<std::string> ClFetch::get(const std::string& path) { return http_.get(path); }

// Gloas (Amsterdam on the execution side) moves the payload out of the beacon body (which carries a signed_execution_payload_bid)
// into the signed execution payload envelope: GET /eth/v1/beacon/execution_payload_envelopes/{block_id}, data.message =
// {payload, execution_requests, builder_index, beacon_block_root, parent_beacon_block_root}; asked by the same block_id as the block.
//
// - 404 for an envelope when the block answered 200: the builder never revealed a payload ("Parent was EMPTY"), an empty-slot
//   answer the catch-up steps over.
// - An envelope that does not belong to this block is the CL's answers not adding up (never an empty slot: that would walk the
//   probe budget out and claim we are at the head). Three checks tie it to the block: parent_beacon_block_root == block parent_root;
//   when asked by root, beacon_block_root == that root; payload block_hash == the block's bid block_hash (the only thing naming WHICH
//   payload the block is about, needed for by-slot / by-head asks).
// - The BLS signature over the envelope is not verified, and a payload hashing to its own block_hash proves only self-consistency.
Result<std::optional<ClPayload>> ClFetch::fetch_envelope(const std::string& id, const json& msg,
                                                         const std::optional<evmc::bytes32>& block_root) {
    last_.on_envelope = true;  // what follows is the envelope's request, not the block's
    auto raw = get("/eth/v1/beacon/execution_payload_envelopes/" + id);
    if (!raw) {
        if (last_status() == 404) return std::optional<ClPayload>{};  // never revealed: no payload at all
        return std::unexpected(Error::kUpstream);
    }
    json doc;
    try {
        doc = json::parse(*raw);
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
    if (!doc.contains("data") || !doc["data"].is_object() || !doc["data"].contains("message"))
        return std::unexpected(Error::kUpstream);
    const auto& env = doc["data"]["message"];
    if (!env.is_object() || !env.contains("payload") || !env["payload"].is_object() ||
        !env.contains("execution_requests"))
        return std::unexpected(Error::kUpstream);

    const auto env_parent = hash_of(env.value("parent_beacon_block_root", json{}));
    const auto env_root = hash_of(env.value("beacon_block_root", json{}));
    const auto msg_parent = hash_of(msg.value("parent_root", json{}));
    if (!env_parent || !env_root || !msg_parent) return std::unexpected(Error::kUpstream);
    if (*env_parent != *msg_parent) return std::unexpected(Error::kUpstream);
    if (block_root && *env_root != *block_root) return std::unexpected(Error::kUpstream);

    const auto& p = env["payload"];
    ClPayload cp{};
    const auto ph = hash_of(p.value("parent_hash", json{}));
    const auto bh = hash_of(p.value("block_hash", json{}));
    if (!ph || !bh) return std::unexpected(Error::kUpstream);

    // The payload must be the one the block's bid committed to: a different payload for the same parent (another builder's) passes every
    // root check on a by-slot / by-head ask. The bid's block_hash is the execution head the beacon chain adopts (the next bid names it as
    // parent); a block without a bid is the CL's answer not parsing (kUpstream, never the empty-slot answer).
    std::optional<evmc::bytes32> bid_hash;
    if (msg.contains("body") && msg["body"].is_object()) {
        const auto& body = msg["body"];
        if (body.contains("signed_execution_payload_bid") && body["signed_execution_payload_bid"].is_object()) {
            const auto& signed_bid = body["signed_execution_payload_bid"];
            if (signed_bid.contains("message") && signed_bid["message"].is_object()) {
                bid_hash = hash_of(signed_bid["message"].value("block_hash", json{}));
            }
        }
    }
    if (!bid_hash || *bid_hash != *bh) return std::unexpected(Error::kUpstream);
    cp.parent_hash = *ph;
    cp.block_hash = *bh;
    cp.parent_beacon_block_root = *env_parent;  // == the block's parent_root, checked above
    cp.requests_hash = requests_hash_of(env);
    cp.number = std::strtoull(p.value("block_number", "0").c_str(), nullptr, 10);
    cp.slot = std::strtoull(msg.value("slot", "0").c_str(), nullptr, 10);
    cp.engine_json = to_engine_shape(p).dump();
    return cp;
}

Result<std::optional<ClPayload>> ClFetch::fetch(const std::string& id, const std::optional<evmc::bytes32>& block_root) {
    last_ = LastAnswer{};
    stepover_.reset();
    auto raw = get("/eth/v2/beacon/blocks/" + id);
    if (!raw) {
        // 404 is an empty slot: the caller steps forward. Anything else is not: a 500 means the CL asked its execution client (us) for
        // a block we lack, and reporting it as an empty slot would walk the probe budget out and claim we are at the head.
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
    // const operator[] on a missing key is undefined: a message without a body reads as an empty one.
    static const json kNoBody = json::object();
    const auto body_it = msg.is_object() ? msg.find("body") : msg.end();
    const bool has_body = msg.is_object() && body_it != msg.end();
    const json& body = has_body ? *body_it : kNoBody;
    // The body decides, not the label: a body carrying an execution payload is fetched whatever its version names. The label is read only
    // for a body without a payload: phase0/altair has none by design (empty-slot answer); a merged pre-Gloas body without one is the CL's
    // answer not adding up (kUpstream; the list keeps BPO-era blocks from being read as Gloas). Anything else is Gloas+: its payload rides
    // the envelope, asked next.
    const std::string version = doc.value("version", "");
    last_.version = version;
    const bool pre_gloas = labeled_pre_gloas(version);
    if (!body.contains("execution_payload")) {
        if (pre_gloas) {
            if (version == "phase0" || version == "altair") return std::optional<ClPayload>{};
            return std::unexpected(Error::kUpstream);
        }
        auto env = fetch_envelope(id, msg, block_root);
        // Kept for beacon_parent_root, so the block is not requested again.
        if (env && !env->has_value() && block_root && has_body) {
            if (const auto pr = hash_of(msg.value("parent_root", json{}))) stepover_ = std::pair{*block_root, *pr};
        }
        return env;
    }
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

Result<std::optional<ClPayload>> ClFetch::head_payload() { return fetch("head", std::nullopt); }

Result<std::optional<ClPayload>> ClFetch::payload_at_slot(uint64_t slot) {
    return fetch(std::to_string(slot), std::nullopt);
}

Result<std::optional<ClPayload>> ClFetch::payload_by_root(const evmc::bytes32& root) {
    // The root is both the block_id and the root the envelope is checked against.
    return fetch("0x" + silkworm::to_hex(ByteView{root.bytes, sizeof root.bytes}), root);
}

// Step-over ask: the block request again, read for message.parent_root. A Gloas+ block whose envelope was never revealed is an empty
// slot ("Parent was EMPTY": the child's execution parent is the last payload that WAS revealed), and the caller needs its place in the
// chain. Only that case answers: a body carrying its payload is not a slot to step over, and a pre-Gloas body without one is a block
// this source cannot read.
Result<std::optional<evmc::bytes32>> ClFetch::beacon_parent_root(const evmc::bytes32& root) {
    // Same conditions as below, from the block `fetch` just read.
    if (stepover_ && stepover_->first == root) {
        const evmc::bytes32 parent = stepover_->second;
        stepover_.reset();
        return std::optional<evmc::bytes32>{parent};
    }
    last_ = LastAnswer{};
    auto raw = get("/eth/v2/beacon/blocks/0x" + silkworm::to_hex(ByteView{root.bytes, sizeof root.bytes}));
    if (!raw) {
        if (last_status() == 404) return std::optional<evmc::bytes32>{};  // the CL has no such block
        return std::unexpected(Error::kUpstream);
    }
    json doc;
    try {
        doc = json::parse(*raw);
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
    if (!doc.contains("data") || !doc["data"].contains("message")) return std::optional<evmc::bytes32>{};
    const auto& msg = doc["data"]["message"];
    if (!msg.contains("body") || msg["body"].contains("execution_payload")) return std::optional<evmc::bytes32>{};
    last_.version = doc.value("version", "");
    if (labeled_pre_gloas(last_.version)) return std::optional<evmc::bytes32>{};
    const auto pr = hash_of(msg.value("parent_root", json{}));
    if (!pr) return std::unexpected(Error::kUpstream);
    return std::optional<evmc::bytes32>{*pr};
}

Result<std::pair<uint64_t, uint64_t>> BeaconSource::head_block_and_slot() {
    auto h = head_payload();
    if (!h) return std::unexpected(h.error());  // a Gloas+ head keeps its own error kind
    if (!h->has_value()) {
        // The CL's tip is an empty slot it says nothing else about: "at the
        // head" would idle the catch-up on a chain it cannot see past.
        return std::unexpected(Error::kUpstream);
    }
    return std::make_pair((*h)->number, (*h)->slot);
}

Result<std::optional<uint64_t>> BeaconSource::slot_for_block(uint64_t number) {
    auto hs = head_block_and_slot();
    if (!hs) return std::unexpected(hs.error());
    const auto [head_num, head_slot] = *hs;
    if (number > head_num) return std::optional<uint64_t>{};
    if (number == head_num) return std::optional<uint64_t>{head_slot};

    // Every slot holds at most one block and block numbers rise with the slot, so the blocks above `number` each took a slot
    // of their own: the slot of `number` is at most head_slot - (head_num - number). `hi` is that bound, and the search only
    // ever lowers it.
    uint64_t hi = head_slot - (head_num - number);
    constexpr int kProbes = 32;       // blocks found above the one wanted, each one a correction
    constexpr uint64_t kEmptyRun = 64;  // empty slots in a row that are walked over, below one probe
    for (int probe = 0; probe < kProbes; ++probe) {
        // The nearest block at or below `hi`: an empty slot is skipped downward, since the block wanted cannot be above hi.
        std::optional<ClPayload> found;
        uint64_t s = hi;
        for (uint64_t run = 0; run < kEmptyRun; ++run) {
            auto got = payload_at_slot(s);
            if (!got) return std::unexpected(got.error());
            if (got->has_value()) {
                found = **got;
                break;
            }
            if (s == 0) break;
            --s;
        }
        if (!found) return std::unexpected(Error::kUpstream);  // a run of empties longer than any seen: not an answer
        const uint64_t n = found->number;
        if (n == number) return std::optional<uint64_t>{found->slot};
        // A block below the one wanted, with nothing but empty slots between it and `hi`: the CL's canonical chain has no
        // such block (it changed while we looked). Not "beyond the head", which would have the caller wait; a failure.
        if (n < number) return std::unexpected(Error::kUpstream);
        // A block above it: the one wanted is at most (n - number) slots below this one.
        if (found->slot < n - number) return std::unexpected(Error::kUpstream);
        hi = found->slot - (n - number);
    }
    // Out of probes. NOT the same as "at or ahead of the head", which is what
    // this used to return -- the caller reads that as "nothing to do" and sleeps
    // in a loop forever. Say we failed instead.
    return std::unexpected(Error::kUpstream);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
