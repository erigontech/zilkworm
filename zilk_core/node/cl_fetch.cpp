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

    //! The fork labels whose beacon block body still carries the execution
    //! payload itself, so that a body without one is that fork's answer not
    //! adding up rather than a Gloas+ payload waiting in an envelope. The
    //! beacon-API's version field names the fork FAMILY (the spec's enum runs
    //! phase0..gloas; a BPO-era block is served as "fulu"), which is why bpo1
    //! and bpo2 are spelled out here: they are the names a CL has been seen to
    //! want, and a label this list does not carry is read as Gloas+.
    bool labeled_pre_gloas(const std::string& version) {
        static const std::array<std::string_view, 9> kPreGloas{
            "phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "bpo1", "bpo2",
        };
        return std::find(kPreGloas.begin(), kPreGloas.end(), version) != kPreGloas.end();
    }

    //! EIP-7685 request lists, rebuilt from the CL's decoded objects.
    //!
    //! Every request type is a fixed-size SSZ container, so serialising a list
    //! is plain concatenation with no offset table. The CL hands these back
    //! decoded, while the Engine API carries them flat, so a node fed from the
    //! beacon API has to re-flatten them to recompute the header's requestsHash.
    //!
    //! Gloas (Amsterdam) adds two lists to ExecutionRequests, both new in
    //! EIP-8282, and gloas/beacon-chain.md's modified get_execution_requests_list
    //! puts them in the commitment at request types 0x03 and 0x04 (the
    //! BUILDER_DEPOSIT_REQUEST_TYPE / BUILDER_EXIT_REQUEST_TYPE constants, and
    //! FlatRequestType's kBuilderDepositRequest / kBuilderExitRequest): the
    //! header's requestsHash of a Gloas block commits to five lists, not three.
    //! A pre-Gloas body carries neither key, so it stays a three-list
    //! commitment, as it was.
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
        // EIP-8282 (Amsterdam): the builder lists. BuilderDepositRequest is a
        // DepositRequest without the index (consensus-specs
        // gloas/beacon-chain.md #builderdepositrequest vs electra's
        // DepositRequest), so the five-field shape above is not reused here: an
        // index appended to a builder deposit would shift nothing this request
        // has after it, but it would still change the commitment, and the
        // container has four fields.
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

    //! Rewrite a beacon execution_payload into the Engine API's shape.
    //!
    // What is rewritten is the EXECUTION PAYLOAD, and only that: the payload is
    // what delivers the two fields the Engine API's Amsterdam (Gloas+) V5 shape
    // needs -- block_access_list, the RLP-encoded BAL as a hex string
    // (beacon-APIs types/gloas/execution_payload.yaml, where it is required;
    // the JSON carries the raw RLP, as the transactions do -- a progressive
    // list's continuation prefixes are SSZ-level and do not reach the JSON),
    // and slot_number, a decimal string (beacon-APIs Uint64). On that fork the
    // payload reaches us inside the execution payload envelope rather than in
    // the block body, and the envelope carries the payload ALONGSIDE the
    // execution requests and the two beacon roots (consensus-specs
    // gloas/beacon-chain.md #executionpayloadenvelope) -- the requests are read
    // off the envelope by the caller for the header's requestsHash and are
    // deliberately not folded into this shape. Absent keys stay absent, which
    // keeps the pre-Amsterdam forks' payloads exactly as they were; an Amsterdam
    // block whose CL omits them rebuilds a header that cannot hash to the stated
    // block_hash, and the rebuild fails closed.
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

// Gloas (the CL's name; Amsterdam on the execution side) moved the execution
// payload out of the beacon block's body: the body carries a
// signed_execution_payload_bid, and the payload itself, with the execution
// requests that go with it, rides the SIGNED EXECUTION PAYLOAD ENVELOPE the
// builder reveals alongside the block --
//   GET /eth/v1/beacon/execution_payload_envelopes/{block_id}
//   -> data.message = {payload, execution_requests, builder_index,
//                       beacon_block_root, parent_beacon_block_root}
// (consensus-specs gloas/beacon-chain.md #executionpayloadenvelope, and
// beacon-APIs apis/beacon/execution_payload/envelope_get.yaml, whose `data` is
// the SignedExecutionPayloadEnvelope, so the fields are under data.message).
// Same block_id as the block request, so the envelope is asked for by slot, by
// head or by root exactly as the block was.
//
// Two things the caller must not get wrong, and the two answers here are built
// so that it cannot:
//   * an envelope the CL does not have is not a block the CL does not have. The
//     block answered 200 above, so a 404 here means the builder's payload was
//     never revealed for that slot: the spec's "Parent was EMPTY" case
//     (process_parent_execution_payload, gloas/beacon-chain.md), where the slot
//     has a beacon block and no execution payload at all. That is the empty-slot
//     answer, and the catch-up steps over it like over an empty beacon slot.
//   * an envelope that does not belong to this block is the CL's answers not
//     adding up, and is never an empty slot: an empty-slot answer on a block
//     that exists walks the probe budget out one slot at a time and then claims
//     we are at the chain head.
//
// Three things tie the envelope to the block, and each covers what the others
// cannot: its parent_beacon_block_root has to be the block's parent_root (which
// pins the position, on every route); when the caller asked by root its
// beacon_block_root has to be that root (asked by slot or head, no root for this
// block is known, so this one cannot run); and its payload has to be the payload
// the block's bid named -- the bid is the only thing in the block response that
// says WHICH payload this block is about, so without that last check a by-slot
// or by-head fetch would take another builder's payload for the same parent as
// this block's. None of them is a substitute for the BLS signature over the
// envelope, which is not verified here, and neither is the rebuild: a payload
// that hashes to its own block_hash has only proved it is self-consistent, not
// that it is the block that was asked for.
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

    // And the payload has to be the one this block's BID committed to. The roots
    // above pin the envelope to this POSITION in the chain (and, asked by root,
    // to this block as well), but a by-slot or by-head request never sees the
    // envelope's beacon_block_root, so a DIFFERENT payload for the same parent --
    // another builder's, or this builder's for a slot the chain then dropped --
    // passes every root check and is taken for this block's. Its own blockHash
    // would still rebuild: that only proves the payload is self-consistent, and
    // what it proves it is the block of is itself, not the one asked for.
    //
    // The bid is the block's own promise about its payload, and it is the field
    // the beacon chain treats as the execution head it adopted:
    // process_execution_payload_bid asserts the bid against the state, and
    // apply_parent_execution_payload ends with `state.latest_block_hash =
    // parent_bid.block_hash` (gloas/beacon-chain.md) -- the next block's bid is
    // then required to name that hash as its parent. A payload that is not the
    // one bid is therefore not the block the chain built on, whoever signed it.
    // Asked by root, this is the same answer the beacon_block_root check already
    // gives; asked by slot or head, it is the only one there is.
    //
    // block_hash is a required member of ExecutionPayloadBid (beacon-APIs
    // types/gloas/execution_payload_bid.yaml), as the bid is of the body
    // (BeaconBlockBody), so a block that names no bid is the CL's answer not
    // parsing -- kUpstream, and never the empty-slot answer.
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
    // A message with no body is the CL's answer not adding up, and `operator[]` on a const object without the key is
    // undefined: read it through find, as an empty body, which the label logic below then decides about as for any
    // body without a payload.
    static const json kNoBody = json::object();
    const auto body_it = msg.is_object() ? msg.find("body") : msg.end();
    const bool has_body = msg.is_object() && body_it != msg.end();
    const json& body = has_body ? *body_it : kNoBody;
    // The body decides, not the label: a body carrying an execution payload is
    // fetched whatever the response's version field names the block -- a
    // BPO-fork block (the spec's version enum is the fork-family name, but a
    // label this list does not know is no reason to refuse a payload that is
    // right here), a fork name that arrives before this list is taught it, a
    // CL that spells its forks differently. The label is read only for the body
    // that has no payload in it, and then for two answers it already gave:
    //   * a phase0/altair body has none by design (a chain that never merged)
    //     and gets the empty-slot answer the walk wants;
    //   * a merged pre-Gloas body without its payload is the CL's answer not
    //     adding up, and stays kUpstream. That fork's payload is in the body, so
    //     there is nothing else to ask; the list is what keeps a BPO-era block
    //     (the spec labels it by fork family, "fulu"; "bpo1"/"bpo2" are the
    //     spellings a CL has been seen to want) from being read as a Gloas one.
    // Anything else is a Gloas+ body: its payload rides the payload envelope,
    // so that is asked next. A label outside the list is not a reason to refuse
    // a payload that may well be one request away, and a label inside it is not
    // a reason to skip a block whose payload the builder did reveal.
    const std::string version = doc.value("version", "");
    last_.version = version;
    const bool pre_gloas = labeled_pre_gloas(version);
    if (!body.contains("execution_payload")) {
        if (pre_gloas) {
            if (version == "phase0" || version == "altair") return std::optional<ClPayload>{};
            return std::unexpected(Error::kUpstream);
        }
        auto env = fetch_envelope(id, msg, block_root);
        // The envelope 404 on a block asked for by root is the payload-less slot the walk steps over, and it will ask for
        // this very block's parent_root next (beacon_parent_root): keep the one this response already carries, so that
        // the block is not requested a second time.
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

// The step-over ask: the same block request again, read for one field. A Gloas+
// beacon block whose envelope the builder never revealed has no execution
// payload to give (the nullopt above), and the chain does not stop there: the
// spec's "Parent was EMPTY" case is that slot (process_parent_execution_payload,
// gloas/beacon-chain.md -- a bid whose parent_block_hash is not the previous
// bid's block_hash means its parent slot carried no payload, and
// process_execution_payload_bid asserts `bid.parent_block_hash ==
// state.latest_block_hash`, so the child's execution parent is the last payload
// that WAS revealed). What a caller walking the chain needs from the empty slot
// is its place in the chain, and the block response carries exactly that in
// message.parent_root. (The block's own root is not checkable here: a beacon
// block response carries no root for the block itself, only its parent's.)
//
// Only that case answers, so that nothing a pre-Gloas CL says is read a new way:
// a body that carries its payload is not a slot to step over (its payload is
// what the caller wanted, and stepping over an execution block would lose it),
// and a pre-Gloas body without one was never a step-over either -- that fork's
// payload lives in the body, so a block missing it is a block this source
// cannot read, which is the answer the caller already gets.
Result<std::optional<evmc::bytes32>> ClFetch::beacon_parent_root(const evmc::bytes32& root) {
    // The payload request that just answered nullopt for this very root already read the block (fetch, above): its
    // parent_root, under the same conditions as below (a body without a payload, of a Gloas+ label), is what it kept.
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
