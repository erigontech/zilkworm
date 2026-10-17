// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "engine_api.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <chrono>
#include <cstring>
#include <optional>
#include <vector>

#include <ctime>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/eip_7685_requests.hpp>
#include <zilk_core/node/http_client.hpp>
#include <zilk_core/node/jwt.hpp>
#include <zilk_core/node/witness_store.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using nlohmann::json;

namespace {

    constexpr const char* kEmptyListHashHex =
        "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";

    std::optional<Bytes> hex_data(const json& j) {
        if (!j.is_string()) return std::nullopt;
        std::string_view s = j.get_ref<const std::string&>();
        if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
        if (s.empty()) return Bytes{};
        return silkworm::from_hex(s);  // decoded straight into the result: no second copy
    }

    //! JSON-RPC QUANTITY: hex, minimal digits, no leading zeros beyond "0x0".
    std::optional<uint64_t> hex_u64(const json& j) {
        if (!j.is_string()) return std::nullopt;
        std::string_view s = j.get_ref<const std::string&>();
        if (!s.starts_with("0x") && !s.starts_with("0X")) return std::nullopt;
        s.remove_prefix(2);
        if (s.empty() || s.size() > 16) return std::nullopt;
        uint64_t v = 0;
        for (char c : s) {
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return std::nullopt;
            v = (v << 4) | static_cast<uint64_t>(d);
        }
        return v;
    }

    std::optional<intx::uint256> hex_u256(const json& j) {
        auto b = hex_data(j);
        if (!b || b->size() > 32) return std::nullopt;
        uint8_t buf[32]{};
        std::memcpy(buf + (32 - b->size()), b->data(), b->size());
        return intx::be::load<intx::uint256>(buf);
    }

    std::optional<evmc::bytes32> hex_hash(const json& j) {
        auto b = hex_data(j);
        if (!b || b->size() != 32) return std::nullopt;
        evmc::bytes32 h{};
        std::memcpy(h.bytes, b->data(), 32);
        return h;
    }

    std::optional<evmc::address> hex_addr(const json& j) {
        auto b = hex_data(j);
        if (!b || b->size() != 20) return std::nullopt;
        evmc::address a{};
        std::memcpy(a.bytes, b->data(), 20);
        return a;
    }

    std::string hex_of(uint64_t v) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
        return buf;
    }
    std::string hex_of(const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(ByteView{h.bytes, 32});
    }

    json rpc_error(const json& id, int code, std::string_view msg) {
        return json{{"jsonrpc", "2.0"},
                    {"id", id},
                    {"error", {{"code", code}, {"message", std::string{msg}}}}};
    }
    json rpc_ok(const json& id, json result) {
        return json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}};
    }

    json payload_status(std::string_view status, const std::optional<evmc::bytes32>& lvh,
                        std::string_view err = {}) {
        json s{{"status", std::string{status}}};
        s["latestValidHash"] = lvh ? json(hex_of(*lvh)) : json(nullptr);
        s["validationError"] = err.empty() ? json(nullptr) : json(std::string{err});
        return s;
    }

}  // namespace

std::string serial_parts_json(const BlockPipeline::Outcome& out) {
    const auto& s = out.us.ser;
    std::string j;
    auto put = [&j](const char* name, uint32_t v) {
        j += ",\"ser_";
        j += name;
        j += "\":";
        j += std::to_string(v);
    };
    // Microseconds first, then the counts (see Outcome::Micros::Serial).
    put("block", s.block);
    put("loop", s.loop);
    put("validate", s.validate);
    put("wait", s.wait);
    put("acc", s.acc);
    put("slot", s.slot);
    put("code", s.code);
    put("rebase", s.rebase);
    put("receipt", s.receipt);
    put("apply", s.apply);
    put("drop", s.drop);
    put("reexec", s.reexec);
    put("shadow", s.shadow);
    put("nocap", s.nocap);
    put("validate_db", s.validate_db);
    put("acc_db", s.acc_db);
    put("slot_db", s.slot_db);
    put("code_db", s.code_db);
    put("reexec_db", s.reexec_db);
    put("nocap_db", s.nocap_db);
    put("acc_keys", s.acc_keys);
    put("acc_first", s.acc_first);
    put("acc_mdbx", s.acc_mdbx);
    put("slot_keys", s.slot_keys);
    put("slot_first", s.slot_first);
    put("slot_mdbx", s.slot_mdbx);
    put("code_keys", s.code_keys);
    put("code_first", s.code_first);
    put("code_mdbx", s.code_mdbx);
    put("validate_first", s.validate_first);
    put("validate_mdbx", s.validate_mdbx);
    put("reexec_n", s.reexec_n);
    put("reexec_first", s.reexec_first);
    put("reexec_mdbx", s.reexec_mdbx);
    put("nocap_n", s.nocap_n);
    put("nocap_first", s.nocap_first);
    put("nocap_mdbx", s.nocap_mdbx);
    put("marks", s.marks);
    put("mark_ns", s.mark_ns);
    return j;
}

std::string respec_parts_json(const BlockPipeline::Outcome& out) {
    const auto& r = out.us.respec;
    std::string j;
    auto put = [&j](const char* name, uint32_t v) {
        j += ",\"respec_";
        j += name;
        j += "\":";
        j += std::to_string(v);
    };
    put("mode", r.mode);
    put("chain", r.chain);
    put("predicted", r.predicted);
    put("queued", r.queued);
    put("run", r.run);
    put("held", r.held);
    put("failed", r.failed);
    put("missed", r.missed);
    put("false", r.false_pred);
    put("stolen", r.stolen);
    put("late", r.late);
    put("fed", r.fed);
    put("dead", r.dead);
    put("map_us", r.map_us);
    put("wait_us", r.wait_us);
    put("check_us", r.check_us);
    return j;
}

Result<Block> payload_to_block(const json& p,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out) {
    if (!p.is_object()) return std::unexpected(Error::kBadSnapshot);

    Block block{};
    auto& h = block.header;

    auto need_hash = [&](const char* k, evmc::bytes32& dst) {
        if (!p.contains(k)) return false;
        auto v = hex_hash(p[k]);
        if (!v) return false;
        dst = *v;
        return true;
    };
    auto need_u64 = [&](const char* k, uint64_t& dst) {
        if (!p.contains(k)) return false;
        auto v = hex_u64(p[k]);
        if (!v) return false;
        dst = *v;
        return true;
    };

    if (!need_hash("parentHash", h.parent_hash)) return std::unexpected(Error::kBadSnapshot);
    if (!need_hash("stateRoot", h.state_root)) return std::unexpected(Error::kBadSnapshot);
    if (!need_hash("receiptsRoot", h.receipts_root)) return std::unexpected(Error::kBadSnapshot);
    if (!need_hash("prevRandao", h.prev_randao)) return std::unexpected(Error::kBadSnapshot);
    if (!need_u64("blockNumber", h.number)) return std::unexpected(Error::kBadSnapshot);
    if (!need_u64("gasLimit", h.gas_limit)) return std::unexpected(Error::kBadSnapshot);
    if (!need_u64("gasUsed", h.gas_used)) return std::unexpected(Error::kBadSnapshot);
    if (!need_u64("timestamp", h.timestamp)) return std::unexpected(Error::kBadSnapshot);

    if (auto a = p.contains("feeRecipient") ? hex_addr(p["feeRecipient"]) : std::nullopt) {
        h.beneficiary = *a;
    } else {
        return std::unexpected(Error::kBadSnapshot);
    }
    if (auto b = p.contains("logsBloom") ? hex_data(p["logsBloom"]) : std::nullopt) {
        if (b->size() != h.logs_bloom.size()) return std::unexpected(Error::kBadSnapshot);
        std::memcpy(h.logs_bloom.data(), b->data(), b->size());
    } else {
        return std::unexpected(Error::kBadSnapshot);
    }
    if (auto b = p.contains("extraData") ? hex_data(p["extraData"]) : std::nullopt) {
        h.extra_data = std::move(*b);
    } else {
        return std::unexpected(Error::kBadSnapshot);
    }
    if (auto f = p.contains("baseFeePerGas") ? hex_u256(p["baseFeePerGas"]) : std::nullopt) {
        h.base_fee_per_gas = *f;
    } else {
        return std::unexpected(Error::kBadSnapshot);
    }
    if (auto c = hex_hash(json(std::string{"0x"} + kEmptyListHashHex))) h.ommers_hash = *c;

    // Post-merge constants. These are not carried in the payload because they
    // are fixed, but they are part of the header the hash is taken over.
    h.difficulty = 0;
    h.nonce = {};

    // Transactions. The trie value for a typed transaction is its raw
    // type-prefixed bytes, not a re-encoding, so the payload's bytes go in
    // verbatim -- re-encoding here would silently change the root.
    std::vector<Bytes> raw_txs;
    if (p.contains("transactions") && p["transactions"].is_array()) {
        for (const auto& t : p["transactions"]) {
            auto b = hex_data(t);
            if (!b) return std::unexpected(Error::kBadSnapshot);
            raw_txs.push_back(std::move(*b));
        }
    }
    for (const auto& raw : raw_txs) {
        ByteView v{raw.data(), raw.size()};
        silkworm::Transaction tx;
        if (!silkworm::rlp::decode_transaction(v, tx, silkworm::rlp::Eip2718Wrapping::kNone)) {
            return std::unexpected(Error::kBadSnapshot);
        }
        block.transactions.push_back(std::move(tx));
    }
    h.transactions_root = silkworm::trie::root_hash(
        raw_txs, [](Bytes& to, const Bytes& from) { to.assign(from.begin(), from.end()); });

    // Withdrawals (Shanghai). Absent means pre-Shanghai, which is not a shape
    // this node ever sees, but an absent field must stay absent rather than
    // becoming an empty root.
    if (p.contains("withdrawals") && p["withdrawals"].is_array()) {
        std::vector<silkworm::Withdrawal> ws;
        for (const auto& w : p["withdrawals"]) {
            silkworm::Withdrawal out{};
            auto idx = w.contains("index") ? hex_u64(w["index"]) : std::nullopt;
            auto vi = w.contains("validatorIndex") ? hex_u64(w["validatorIndex"]) : std::nullopt;
            auto ad = w.contains("address") ? hex_addr(w["address"]) : std::nullopt;
            auto am = w.contains("amount") ? hex_u64(w["amount"]) : std::nullopt;
            if (!idx || !vi || !ad || !am) return std::unexpected(Error::kBadSnapshot);
            out.index = *idx;
            out.validator_index = *vi;
            out.address = *ad;
            out.amount = *am;
            ws.push_back(out);
        }
        h.withdrawals_root = silkworm::trie::root_hash(
            ws, [](Bytes& to, const silkworm::Withdrawal& w) { silkworm::rlp::encode(to, w); });
        block.withdrawals = std::move(ws);
    }

    if (p.contains("blobGasUsed")) {
        auto v = hex_u64(p["blobGasUsed"]);
        if (!v) return std::unexpected(Error::kBadSnapshot);
        h.blob_gas_used = *v;
    }
    if (p.contains("excessBlobGas")) {
        auto v = hex_u64(p["excessBlobGas"]);
        if (!v) return std::unexpected(Error::kBadSnapshot);
        h.excess_blob_gas = *v;
    }
    h.parent_beacon_block_root = parent_beacon_block_root;
    h.requests_hash = requests_hash;

    if (!p.contains("blockHash")) return std::unexpected(Error::kBadSnapshot);
    auto claimed = hex_hash(p["blockHash"]);
    if (!claimed) return std::unexpected(Error::kBadSnapshot);
    claimed_hash_out = *claimed;

    // The payload's own hash must match what its contents hash to. Skipping this
    // would let the CL name a block whose contents we never agreed to.
    if (h.hash() != *claimed) return std::unexpected(Error::kRootMismatch);
    return block;
}

Result<Block> payload_to_block(const std::string& payload_json,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out) {
    json p;
    try {
        p = json::parse(payload_json);
    } catch (...) {
        return std::unexpected(Error::kBadSnapshot);
    }
    return payload_to_block(p, parent_beacon_block_root, requests_hash, claimed_hash_out);
}

namespace {

//! Hashes one engine_getBlobs call may carry: what the spec says a client must
//! support, and where Erigon answers -38004.
constexpr size_t kMaxBlobsRequest = 128;

//! BlobAndProofV2: the blob and its cell proofs, in cell order.
json blob_and_proofs_v2(const TxPool::BlobRef& b) {
    json proofs = json::array();
    for (const auto& p : b.proofs()) proofs.push_back("0x" + silkworm::to_hex(p));
    return json{{"blob", "0x" + silkworm::to_hex(b.blob())}, {"proofs", std::move(proofs)}};
}

//! BlobAndProofV1: the blob and its blob proof.
json blob_and_proof_v1(const TxPool::BlobRef& b) {
    return json{{"blob", "0x" + silkworm::to_hex(b.blob())}, {"proof", "0x" + silkworm::to_hex(b.proofs()[0])}};
}

}  // namespace

json EngineApi::get_blobs_passthrough(const json& id, const std::string& method,
                                      const json& params) {
    const bool v2 = method == "engine_getBlobsV2";
    if (!params.is_array() || params.empty() || !params[0].is_array()) {
        return rpc_error(id, -32602, "invalid params");
    }
    const json& hashes = params[0];
    if (hashes.size() > kMaxBlobsRequest) return rpc_error(id, -38004, "too large request");

    // The response the spec wants when nothing is available, which tells the CL
    // to go to p2p. V1 answers per hash: one null for each. V2 is all or
    // nothing: the whole result is null as soon as one blob is missing, and an
    // array of nulls is not that -- it does not decode as the optional list of
    // BlobAndProofV2 the CL expects, so Lighthouse failed every such answer
    // instead of falling back. This is also the fallback for every failure
    // below -- a passthrough that cannot reach the pool must degrade to "not
    // here", never to an error, or it reintroduces the exact reconstruction
    // failure it exists to remove.
    auto nothing = [&]() -> json {
        return rpc_ok(id, v2 ? json(nullptr) : json(hashes.size(), json(nullptr)));
    };
    // From our own pool first. V1 answers per hash; V2 needs every blob, so a
    // single miss falls through to the passthrough or to null.
    if (pool_ != nullptr) {
        // Looked up first, encoded after: the pool shares its sidecars, and a V2
        // miss must not have paid for megabytes of hex before it is known.
        std::vector<std::optional<TxPool::BlobRef>> held;
        held.reserve(hashes.size());
        size_t found = 0;
        for (const auto& hj : hashes) {
            std::optional<TxPool::BlobRef> b;
            if (const auto vh = hex_hash(hj)) b = pool_->blob(*vh);
            // Each version answers the proofs it defines: V2 the 128 cell proofs
            // of Osaka, V1 the one blob proof of before. A blob held with the
            // other kind is not available to this call (Erigon answers it null
            // for V1, and V2 must be null for "older version blobs").
            if (b && b->cell_proofs() != v2) b.reset();
            if (b) ++found;
            held.push_back(std::move(b));
        }
        if (found == hashes.size() || (!v2 && found > 0 && blobs_host_.empty())) {
            json out = json::array();
            for (const auto& b : held) {
                if (!b) out.push_back(nullptr);
                else out.push_back(v2 ? blob_and_proofs_v2(*b) : blob_and_proof_v1(*b));
            }
            return rpc_ok(id, std::move(out));
        }
    }
    if (blobs_host_.empty()) return nothing();

    const std::string token =
        jwt_sign(ByteView{blobs_jwt_.data(), blobs_jwt_.size()}, std::time(nullptr));
    const json fwd{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}};

    // A short-lived client per call: getBlobs arrives at most once per block and
    // from any worker thread, so isolation is simpler than sharing one socket.
    HttpClient::Options o{};
    o.host = blobs_host_;
    o.port = blobs_port_;
    o.io_timeout_s = 8;
    HttpClient up{o};
    auto resp = up.post_json(fwd.dump(), token);
    if (!resp) return nothing();
    json r;
    try {
        r = json::parse(*resp);
    } catch (...) {
        return nothing();
    }
    if (!r.is_object() || !r.contains("result")) return nothing();
    // A node that answers V2 per hash (an array with nulls in it) breaks the CL
    // the same way: only whole entries pass.
    if (v2 && r["result"].is_array()) {
        for (const auto& entry : r["result"]) {
            if (!entry.is_object()) return nothing();
        }
    }
    return rpc_ok(id, r["result"]);
}

void EngineApi::note_reads(const BlockPipeline::Outcome& o) {
    std::lock_guard lk{stats_mu_};
    reads_.path_hits += o.node_path_hits;
    reads_.path_bad += o.node_path_bad;
    reads_.hash_fallbacks += o.node_hash_fallbacks;
}

BlockPipeline::Outcome EngineApi::execute_locked(Block&& b) {
    std::lock_guard lk{mu_};
    auto out = pipe_.execute(std::move(b));
    note_reads(out);
    return out;
}

BlockPipeline::HeadInfo EngineApi::head_locked() {
    std::lock_guard lk{mu_};
    return pipe_.head();
}

std::optional<evmc::bytes32> EngineApi::wanted_head() {
    std::lock_guard lk{wanted_mu_};
    return wanted_head_;
}

Result<DiffReport> EngineApi::apply_diff_locked(const std::filesystem::path& prefix) {
    std::lock_guard lk{mu_};
    if (auto s = pipe_.sync(); !s) return std::unexpected(s.error());
    catching_up_.store(true);
    // apply_diff rewrites trie positions outside any block commit: nothing the
    // shared node cache holds may survive it, and the flat rows it rewrites with
    // them are not the cache's either. refresh_head() re-tags both below.
    pipe_.invalidate_shared_nodes();
    pipe_.invalidate_flat_cache();
    auto r = apply_diff(db_, prefix);
    pipe_.refresh_head();
    catching_up_.store(false);
    return r;
}

Result<void> EngineApi::unwind_nolock(uint64_t block) {
    if (auto s = pipe_.sync(); !s) return s;
    // unwind_to restores trie positions in place: nothing the shared node cache
    // holds may survive it, whether or not the unwind commits -- nor the flat rows
    // it puts back from the undo records.
    pipe_.invalidate_shared_nodes();
    pipe_.invalidate_flat_cache();
    auto txn = db_.begin_write();
    if (!txn) return std::unexpected(txn.error());
    if (auto r = db_.unwind_to(*txn, block); !r) return r;
    if (auto r = txn->commit(); !r) return std::unexpected(r.error());
    // The blocks above `block` are off the canonical chain. Their witnesses
    // describe a branch that is gone, and must not be served for those heights
    // (nor outlive a restart, nor be found first once the new branch's blocks are
    // stored beside them). Every path that rolls the chain back comes through
    // here: a payload on a shallow fork, and the catch-up thread's reconcile.
    WitnessStore::unwound_to(block);
    pipe_.refresh_head();
    return {};
}

Result<void> EngineApi::unwind_locked(uint64_t block) {
    std::lock_guard lk{mu_};
    return unwind_nolock(block);
}

bool EngineApi::reorg_to_parent_nolock(const evmc::bytes32& parent_hash) {
    if (!pipe_.sync()) return false;  // hash2num below reads the database
    const auto head = pipe_.head();
    auto rtxn = db_.begin_read();
    if (!rtxn) return false;

    const auto num = db_.block_number_by_hash(*rtxn, parent_hash);
    if (!num || *num >= head.number) return false;  // unknown, or not behind us

    // The index only holds canonical blocks inside the unwind window, so a hit
    // is already the guarantee we can reach it -- but re-check both, cheaply,
    // because a wrong unwind target is far worse than a missed reorg.
    if (head.number - *num > db_.options().retention) return false;
    const auto canon = db_.get_canonical(*rtxn, *num);
    if (!canon || *canon != parent_hash) return false;
    rtxn->abort();

    if (auto r = unwind_nolock(*num); !r) return false;
    return true;
}

std::string EngineApi::handle(std::string_view body) {
    const auto t_recv = std::chrono::steady_clock::now();
    json req;
    try {
        req = json::parse(body);
    } catch (...) {
        return rpc_error(nullptr, -32700, "parse error").dump();
    }

    auto one = [&](const json& r) -> json {
        const json id = r.contains("id") ? r["id"] : json(nullptr);
        if (!r.is_object() || !r.contains("method") || !r["method"].is_string()) {
            return rpc_error(id, -32600, "invalid request");
        }
        const std::string m = r["method"].get<std::string>();
        // A reference, not a copy: for newPayload, params[0] is the whole payload.
        static const json kNoParams = json::array();
        const json& params = r.contains("params") ? r["params"] : kNoParams;

        if (m == "engine_exchangeCapabilities") {
            // Only what is actually implemented. Advertising
            // engine_getPayloadBodiesBy{Hash,Range}V1 without implementing them
            // was not cosmetic: Lighthouse prunes execution payloads from older
            // beacon blocks and reconstructs them by asking the EL for the
            // bodies, so it took the advertisement at its word and every
            // historical /eth/v2/beacon/blocks/{slot} request failed with a 500
            // instead of returning a block. A capability list is a promise.
            json caps = json::array({"engine_newPayloadV3", "engine_newPayloadV4",
                                     "engine_forkchoiceUpdatedV3",
                                     "engine_getPayloadBodiesByHashV1",
                                     "engine_getPayloadBodiesByRangeV1"});
            // getBlobs is a promise we can keep only when a passthrough target is
            // configured (see the note above about advertising what is real).
            if (!blobs_host_.empty() || pool_ != nullptr) {
                caps.push_back("engine_getBlobsV1");
                caps.push_back("engine_getBlobsV2");
            }
            return rpc_ok(id, std::move(caps));
        }
        if ((m == "engine_getBlobsV1" || m == "engine_getBlobsV2") && (!blobs_host_.empty() || pool_ != nullptr)) {
            return get_blobs_passthrough(id, m, params);
        }
        // Payload bodies for the retention window, from the bodies table. The
        // CL keeps only blinded blocks once an epoch is finalized and rebuilds
        // the execution payload from these when asked for the block; without
        // them a restart gap longer than the unfinalized window could only be
        // closed by another EL. Database reads only: no pipeline lock, and a
        // block whose background commit has not landed yet reads as unknown.
        if (m == "engine_getPayloadBodiesByHashV1" || m == "engine_getPayloadBodiesByRangeV1") {
            auto rt = db_.begin_read();
            if (!rt) return rpc_error(id, -32000, "database unavailable");
            auto body_json = [&](const evmc::bytes32& h) -> json {
                auto rlp = db_.get_body_rlp(*rt, h);
                if (!rlp) return nullptr;
                silkworm::BlockBody bb;
                silkworm::ByteView v{*rlp};
                if (!silkworm::rlp::decode(v, bb)) return nullptr;
                json txs = json::array();
                for (const auto& t : bb.transactions) {
                    Bytes b;
                    silkworm::rlp::encode(b, t, /*wrap_eip2718_into_string=*/false);
                    txs.push_back("0x" + silkworm::to_hex(b));
                }
                json out{{"transactions", std::move(txs)}};
                if (bb.withdrawals) {
                    json ws = json::array();
                    for (const auto& w : *bb.withdrawals) {
                        ws.push_back({{"index", hex_of(w.index)},
                                      {"validatorIndex", hex_of(w.validator_index)},
                                      {"address", "0x" + silkworm::to_hex(silkworm::ByteView{w.address.bytes, 20})},
                                      {"amount", hex_of(w.amount)}});
                    }
                    out["withdrawals"] = std::move(ws);
                } else {
                    out["withdrawals"] = nullptr;
                }
                return out;
            };
            json result = json::array();
            if (m == "engine_getPayloadBodiesByHashV1") {
                if (!params.is_array() || params.empty() || !params[0].is_array()) {
                    return rpc_error(id, -32602, "invalid params");
                }
                if (params[0].size() > 1024) return rpc_error(id, -38004, "too large request");
                for (const auto& hj : params[0]) {
                    auto h = hex_hash(hj);
                    result.push_back(h ? body_json(*h) : json(nullptr));
                }
            } else {
                if (!params.is_array() || params.size() < 2) return rpc_error(id, -32602, "invalid params");
                auto start = hex_u64(params[0]);
                auto count = hex_u64(params[1]);
                if (!start || !count || *start == 0 || *count == 0) {
                    return rpc_error(id, -32602, "invalid params");
                }
                if (*count > 1024) return rpc_error(id, -38004, "too large request");
                for (uint64_t n = *start; n < *start + *count; ++n) {
                    auto h = db_.get_canonical(*rt, n);
                    result.push_back(h ? body_json(*h) : json(nullptr));
                }
                // Not trailing nulls past what we have: the spec wants the list
                // cut at the last known block.
                while (!result.empty() && result.back().is_null()) result.erase(result.end() - 1);
            }
            return rpc_ok(id, std::move(result));
        }
        if (m == "eth_chainId") return rpc_ok(id, hex_of(chain_.chain_id));
        if (m == "eth_syncing") return rpc_ok(id, false);
        if (m == "eth_blockNumber") {
            std::lock_guard lk{mu_};
            return rpc_ok(id, hex_of(pipe_.head().number));
        }
        if (m == "engine_getPayloadV3" || m == "engine_getPayloadV4") {
            // This node validates, it does not propose. Saying so plainly is
            // better than returning an empty payload a proposer would sign.
            return rpc_error(id, -38004, "payload building not supported");
        }

        if (m == "engine_newPayloadV3" || m == "engine_newPayloadV4") {
            if (!params.is_array() || params.empty()) {
                return rpc_error(id, -32602, "invalid params");
            }
            std::optional<evmc::bytes32> pbbr;
            if (params.size() >= 3 && params[2].is_string()) pbbr = hex_hash(params[2]);

            std::optional<evmc::bytes32> req_hash;
            if (m == "engine_newPayloadV4") {
                // EIP-7685: the CL sends the flat request list and the header
                // commits to its hash, so it must be recomputed here rather
                // than taken on trust.
                silkworm::FlatRequests fr{};
                if (params.size() >= 4 && params[3].is_array()) {
                    for (const auto& e : params[3]) {
                        auto b = hex_data(e);
                        if (!b || b->empty()) return rpc_error(id, -32602, "invalid params");
                        const auto type = static_cast<silkworm::FlatRequestType>((*b)[0]);
                        fr.add_request(type, Bytes{b->begin() + 1, b->end()});
                    }
                }
                req_hash = std::bit_cast<evmc::bytes32>(fr.calculate_sha256());
            }

            // Arrival, against the block's own timestamp: what the CL and the
            // network took to get the payload here. Execution is timed
            // separately below. Together they split the witness latency.
            const auto t_arrive = std::chrono::steady_clock::now();
            const auto parse_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t_arrive - t_recv).count();
            const auto arrival_lag_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();

            evmc::bytes32 claimed{};
            auto blk = payload_to_block(params[0], pbbr, req_hash, claimed);
            const auto decode_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_arrive).count();
            if (!blk) {
                std::lock_guard lk{mu_};
                ++invalid_;
                return rpc_ok(id, payload_status("INVALID", std::nullopt,
                                                 blk.error() == Error::kRootMismatch
                                                     ? "blockHash does not match payload"
                                                     : "malformed payload"));
            }

            if (catching_up_.load()) {
                return rpc_ok(id, payload_status("SYNCING", std::nullopt));
            }
            std::lock_guard lk{mu_};
            const auto head = pipe_.head();
            // Only the block that directly extends our head can be executed. A
            // parent that is not our head is one of two things: a shallow reorg,
            // where the CL feeds the new branch from a fork point we still hold
            // and can roll back to (handled from cache, no peer needed); or a
            // real gap, where the CL is ahead of us and the honest answer is
            // SYNCING. Claiming VALID for a block we did not execute is the one
            // thing a node must never do.
            if (blk->header.parent_hash != head.hash) {
                // A payload for a block we already hold as canonical is not a
                // reorg, it is a repeat: Lighthouse re-sends old payloads, and
                // on 2026-10-15 one such repeat for a block 32 behind the head
                // was taken for a fork and unwound 32 valid blocks. Answer
                // VALID for it and touch nothing.
                if (auto s = pipe_.sync(); s) {
                    auto rtxn = db_.begin_read();
                    if (rtxn) {
                        const auto num = db_.block_number_by_hash(*rtxn, claimed);
                        if (num) {
                            const auto canon = db_.get_canonical(*rtxn, *num);
                            if (canon && *canon == claimed) {
                                sys_println("{\"newPayload\":\"known\",\"block\":" + std::to_string(*num) + "}");
                                return rpc_ok(id, payload_status("VALID", claimed));
                            }
                        }
                    }
                }
                if (!reorg_to_parent_nolock(blk->header.parent_hash)) {
                    ++syncing_;
                    return rpc_ok(id, payload_status("SYNCING", std::nullopt));
                }
                ++shallow_reorgs_;
                sys_println("{\"reorg\":\"shallow\",\"to_parent\":" +
                            std::to_string(pipe_.head().number) + "}");
                // head is now the parent; the block extends it.
            }

            const uint64_t block_ts = blk->header.timestamp;
            const uint64_t gas_used = blk->header.gas_used;
            size_t pool_hits = 0, pool_warmed = 0;
            const size_t tx_count = blk->transactions.size();
            const auto t_note = std::chrono::steady_clock::now();
            // The pool's senders and pre-execution help this block now, but its
            // transactions leave the pool only once it is VALID: an invalid block
            // must not take valid pending transactions with it. The head is
            // re-read: a shallow reorg above may just have moved it.
            std::vector<evmc::bytes32> pool_included;
            if (pool_ != nullptr) {
                std::vector<evmc::bytes32> warmed;
                pool_hits = pool_->stamp_block(*blk, pipe_.head().number, &warmed, &pool_included);
                pool_warmed = warmed.size();
                pipe_.skip_prewarm(std::move(warmed));
            }
            const auto note_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_note).count();
            auto out = pipe_.execute(std::move(*blk));
            note_reads(out);
            switch (out.status) {
                case BlockPipeline::Outcome::Status::kValid: {
                    ++valid_;
                    const auto exec_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t_arrive).count();
                    // exec_ms and parse are cut to whole milliseconds; the "us" object below keeps the rest.
                    const auto payload_us = std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_arrive).count();
                    const auto parse_us = std::chrono::duration_cast<std::chrono::microseconds>(
                        t_arrive - t_recv).count();
                    // The engine's own stretches around the pipeline, from points already in scope:
                    // arrival to the pool's stamp (the decode, the engine lock, the head check), and
                    // what is left of the payload once that and the pipeline are taken out.
                    const auto decode_us = std::chrono::duration_cast<std::chrono::microseconds>(
                        t_note - t_arrive).count();
                    const long long note_us = static_cast<long long>(payload_us) - static_cast<long long>(decode_us) -
                                              static_cast<long long>(out.us.pipeline);
                    if (pool_ != nullptr) pool_->forget_included(pool_included);
                    const long long lag = arrival_lag_ms - static_cast<long long>(block_ts) * 1000;
                    sys_println("{\"newPayload\":\"VALID\",\"block\":" +
                                std::to_string(pipe_.head().number) +
                                ",\"arrival_lag_ms\":" + std::to_string(lag) +
                                ",\"exec_ms\":" + std::to_string(exec_ms) +
                                ",\"gas\":" + std::to_string(gas_used) +
                                ",\"witness_bytes\":" + std::to_string(out.witness_bytes) +
                                ",\"ms\":{\"exec\":" + std::to_string(out.exec_ms) +
                                ",\"prefetch\":" + std::to_string(out.prefetch_ms) +
                                ",\"root\":" + std::to_string(out.root_ms) +
                                ",\"root_storage\":" + std::to_string(out.root_storage_ms) +
                                ",\"cache_merge\":" + std::to_string(out.cache_merge_ms) +
                                ",\"root_account\":" + std::to_string(out.root_account_ms) +
                                ",\"writeset\":" + std::to_string(out.writeset_ms) +
                                ",\"undo_proj\":" + std::to_string(out.undo_ms) +
                                ",\"body_enc\":" + std::to_string(out.body_ms) +
                                ",\"witness\":" + std::to_string(out.witness_ms) +
                                ",\"wit_codes\":" + std::to_string(out.wit_codes_ms) +
                                ",\"wit_blob\":" + std::to_string(out.wit_blob_ms) +
                                ",\"wit_nodes\":" + std::to_string(out.wit_nodes_ms) +
                                ",\"wit_rest\":" + std::to_string(out.wit_rest_ms) +
                                ",\"prev_commit\":" + std::to_string(out.commit_ms) +
                                ",\"ancestors\":" + std::to_string(out.ancestors_ms) +
                                ",\"decode\":" + std::to_string(decode_ms) +
                                ",\"parse\":" + std::to_string(parse_ms) +
                                ",\"sync\":" + std::to_string(out.sync_ms) +
                                ",\"note\":" + std::to_string(note_ms) +
                                ",\"setup\":" + std::to_string(out.setup_ms) +
                                ",\"tail\":" + std::to_string(out.tail_ms) +
                                ",\"pipeline\":" + std::to_string(out.pipeline_ms) +
                                ",\"senders\":" + std::to_string(out.senders_ms) +
                                ",\"prewarm\":" + std::to_string(out.prewarm_ms) +
                                "},\"prefetched\":" + std::to_string(out.prefetched) +
                                ",\"prewarm_keys\":" + std::to_string(out.prewarm_keys) +
                                ",\"spec_left\":" + std::to_string(out.spec_left) +
                                ",\"key_prefetch\":" + std::to_string(out.key_prefetched) +
                                ",\"key_prefetch_pos\":" + std::to_string(out.key_prefetch_positions) +
                                ",\"key_prefetch_join\":" + std::to_string(out.key_prefetch_join_ms) +
                                (out.code_hits + out.code_misses > 0
                                     ? ",\"code_cache\":{\"hits\":" + std::to_string(out.code_hits) +
                                           ",\"misses\":" + std::to_string(out.code_misses) + "}"
                                     : std::string{}) +
                                (out.reuse_used
                                     ? ",\"reuse\":{\"ready\":" + std::to_string(out.reuse_ready) +
                                           (out.reuse_fallback ? ",\"fallback\":true" : "") +
                                           ",\"wait\":" + std::to_string(out.reuse_wait_ms) +
                                           ",\"valid\":" + std::to_string(out.reuse_valid) +
                                           ",\"conflict\":" + std::to_string(out.reuse_conflict) +
                                           ",\"mismatch\":" + std::to_string(out.reuse_mismatch) +
                                           ",\"applied\":" + std::to_string(out.reuse_applied) +
                                           (out.reuse_top_conflicts.empty()
                                                ? std::string{}
                                                : ",\"top\":\"" + out.reuse_top_conflicts + "\"") +
                                           (out.reuse_first_mismatch.empty()
                                                ? std::string{}
                                                : ",\"first_mismatch\":\"" + out.reuse_first_mismatch + "\"") +
                                           "}"
                                     : std::string{}) +
                                ",\"node_cache\":" + std::to_string(out.node_cache_size) +
                                ",\"cache_hits\":" + std::to_string(out.node_cache_hits) +
                                ",\"cache_misses\":" + std::to_string(out.node_cache_misses) +
                                ",\"shared_hits\":" + std::to_string(out.shared_node_hits) +
                                ",\"shared_misses\":" + std::to_string(out.shared_node_misses) +
                                ",\"shared_entries\":" + std::to_string(out.shared_node_entries) +
                                ",\"shared_bytes\":" + std::to_string(out.shared_node_bytes) +
                                ",\"txs\":" + std::to_string(tx_count) +
                                ",\"pool_hits\":" + std::to_string(pool_hits) +
                                ",\"pool_warmed\":" + std::to_string(pool_warmed) +
                                ",\"db\":{\"accounts\":" + std::to_string(out.db_accounts) +
                                ",\"slots\":" + std::to_string(out.db_slots) +
                                ",\"codes\":" + std::to_string(out.db_codes) +
                                ",\"account_ms\":" + std::to_string(out.db_account_ms) +
                                ",\"slot_ms\":" + std::to_string(out.db_slot_ms) +
                                ",\"code_ms\":" + std::to_string(out.db_code_ms) + "}" +
                                // The write-coalescing meter (write_coalescing.hpp): what share of this node's row
                                // writes a commit every K blocks would save. Its "block" is the last whose commit has
                                // landed, the previous one while the commit runs in the background; absent until one
                                // has.
                                (out.coalesce.valid ? ",\"coalesce\":" + out.coalesce.json() : std::string{}) +
                                // The two objects below come last, so that nothing before them moves.
                                // "us": the pipeline's stretches in microseconds. The sixteen up to
                                // "teardown" do not overlap: pipeline = their sum + untimed, the code
                                // no timer covers (signed: a negative one means two overlap). "payload"
                                // is exec_ms from the payload's arrival and splits into "decode" (up to the
                                // pool's stamp: the decode and the engine lock), the pipeline, and "note" (the
                                // rest: the pool's stamp); "parse" is what came before the arrival (the
                                // request's read and parse). "probe" is what the
                                // fault samples cost, inside the stretches around them. "reap" is the
                                // time the reaper thread took over the last block it had finished when this
                                // one began (the previous block's objects, which a block answered VALID no
                                // longer frees before it returns, so "teardown" is only the hand-over), and
                                // "reap_inline" is 1 if this block's own had to be freed there and then
                                // because the reaper was still busy; neither is in the sum. "parts" splits
                                // sync, setup, prewarm, exec (waits on database reads), prefetch,
                                // witness and tail; none of them is added to the sum. The "ser_*" members that
                                // end it are the serial pass's meter (microseconds, and counts where the name says:
                                // *_keys, *_first, *_mdbx, *_n, marks, mark_ns): where "exec" went, lap by lap, and what
                                // each lap asked of the database (Outcome::Micros::Serial). On a block that
                                // fell back the stretches are the re-run's and pipeline covers both runs;
                                // the "ser_*" are those of the run that had the table.
                                ",\"us\":{\"sync\":" + std::to_string(out.us.sync) +
                                ",\"setup\":" + std::to_string(out.us.setup) +
                                ",\"ancestors\":" + std::to_string(out.us.ancestors) +
                                ",\"senders\":" + std::to_string(out.us.senders) +
                                ",\"pool_note\":" + std::to_string(out.us.pool_note) +
                                ",\"prewarm\":" + std::to_string(out.us.prewarm) +
                                ",\"exec\":" + std::to_string(out.us.exec) +
                                ",\"prefetch\":" + std::to_string(out.us.prefetch) +
                                ",\"cache_merge\":" + std::to_string(out.us.cache_merge) +
                                ",\"root\":" + std::to_string(out.us.root) +
                                ",\"writeset\":" + std::to_string(out.us.writeset) +
                                ",\"undo_proj\":" + std::to_string(out.us.undo) +
                                ",\"body_enc\":" + std::to_string(out.us.body) +
                                ",\"witness\":" + std::to_string(out.us.witness) +
                                ",\"tail\":" + std::to_string(out.us.tail) +
                                ",\"teardown\":" + std::to_string(out.us.teardown) +
                                ",\"pipeline\":" + std::to_string(out.us.pipeline) +
                                ",\"untimed\":" + std::to_string(out.us.untimed()) +
                                ",\"payload\":" + std::to_string(payload_us) +
                                ",\"parse\":" + std::to_string(parse_us) +
                                ",\"decode\":" + std::to_string(decode_us) +
                                ",\"note\":" + std::to_string(note_us) +
                                ",\"probe\":" + std::to_string(out.us.probe) +
                                ",\"reap\":" + std::to_string(out.us.reap) +
                                ",\"reap_inline\":" + std::to_string(out.us.reap_inline) +
                                ",\"parts\":{\"commit_wait\":" + std::to_string(out.us.commit_wait) +
                                ",\"refresh_head\":" + std::to_string(out.us.refresh_head) +
                                ",\"begin_read\":" + std::to_string(out.us.begin_read) +
                                ",\"key_pf\":" + std::to_string(out.us.key_pf) +
                                ",\"reset\":" + std::to_string(out.us.reset) +
                                ",\"state\":" + std::to_string(out.us.state) +
                                ",\"spec_setup\":" + std::to_string(out.us.spec_setup) +
                                ",\"launch\":" + std::to_string(out.us.launch) +
                                ",\"spec_wait\":" + std::to_string(out.us.spec_wait) +
                                // The speculative pass's schedule and how it went (spec_chains.hpp), after "spec_wait" and
                                // before the database reads: "spec_sched" 1 = the transactions were claimed as sender
                                // chains, 0 = given out in fixed buckets (0 too if the block was not speculated);
                                // "spec_chains" the block's sender chains, either way; "spec_busy_ms" the time-integral of
                                // the number of workers executing, in worker-milliseconds (the sum over the workers of the
                                // time each spent in the transactions it was given), and "spec_last_ms" from the end of the
                                // launcher's creation to the last transaction any worker ran, in milliseconds (these two are
                                // the only figures of "parts" that are, as the names say); "spec_left_out" the chains (buckets:
                                // senders) the pass left out, which have no capture.
                                ",\"spec_sched\":" + std::to_string(out.us.spec_sched) +
                                ",\"spec_chains\":" + std::to_string(out.us.spec_chains) +
                                ",\"spec_busy_ms\":" + std::to_string(out.us.spec_busy_ms) +
                                ",\"spec_last_ms\":" + std::to_string(out.us.spec_last_ms) +
                                ",\"spec_left_out\":" + std::to_string(out.us.spec_left_out) +
                                ",\"db_account\":" + std::to_string(out.us.db_account) +
                                ",\"db_slot\":" + std::to_string(out.us.db_slot) +
                                ",\"db_code\":" + std::to_string(out.us.db_code) +
                                ",\"pf_join\":" + std::to_string(out.us.pf_join) +
                                ",\"pf_jobs\":" + std::to_string(out.us.pf_jobs) +
                                ",\"pf_warm\":" + std::to_string(out.us.pf_warm) +
                                ",\"wit_encode\":" + std::to_string(out.us.wit_encode) +
                                ",\"wit_assemble\":" + std::to_string(out.us.wit_assemble) +
                                // The account trie's fold on the helper pool (--parallel-account-fold), after "wit_assemble":
                                // "acct_fold_mode" 0 off for the block, 1 on and the fold ran on the workers, 2 on and it ran on
                                // the engine thread, 3 on and the workers' root was not the block's own, so the serial fold ran (a
                                // wrong split: never to be seen); "acct_fold_parts" the subtries of the root the workers folded (0: none).
                                // And the witness's first half beside the fold (--witness-overlap): "wit_overlap_mode" 0 off, 1
                                // on and a helper built it, 2 on and it was built in the witness stage; "wit_overlap_us" what it took
                                // on the helper (inside the root stretch, in no sum).
                                ",\"acct_fold_mode\":" + std::to_string(out.us.acct_fold_mode) +
                                ",\"acct_fold_parts\":" + std::to_string(out.us.acct_fold_parts) +
                                ",\"wit_overlap_mode\":" + std::to_string(out.us.wit_overlap_mode) +
                                ",\"wit_overlap_us\":" + std::to_string(out.us.wit_overlap_us) +
                                ",\"release\":" + std::to_string(out.us.release) +
                                ",\"stage\":" + std::to_string(out.us.stage) +
                                ",\"commit\":" + std::to_string(out.us.commit) +
                                // The speculative workers' trie-path warming (warm_queue.hpp), after "commit" and before the
                                // serial pass's meter, which ends "parts": "warm_jobs" paths published (repeats included,
                                // = prewarm_keys) of which "warm_distinct" differ, "warm_done" warm calls made by
                                // "warm_threads" threads, the busiest thread's time in them ("warm_max") and the mean
                                // ("warm_mean"), "warm_span" from the start of the pass to the end of the last warm and
                                // "warm_tail" from the last worker's last transaction to that end (what the join can wait
                                // for); "warm_mode" 1 = shared queue, "warm_width" its cap on threads warming at once (0:
                                // none), "warm_peak" the most paths that were being warmed at once.
                                ",\"warm_jobs\":" + std::to_string(out.us.warm_jobs) +
                                ",\"warm_distinct\":" + std::to_string(out.us.warm_distinct) +
                                ",\"warm_done\":" + std::to_string(out.us.warm_done) +
                                ",\"warm_threads\":" + std::to_string(out.us.warm_threads) +
                                ",\"warm_max\":" + std::to_string(out.us.warm_max) +
                                ",\"warm_mean\":" + std::to_string(out.us.warm_mean) +
                                ",\"warm_span\":" + std::to_string(out.us.warm_span) +
                                ",\"warm_tail\":" + std::to_string(out.us.warm_tail) +
                                ",\"warm_mode\":" + std::to_string(out.us.warm_mode) +
                                ",\"warm_width\":" + std::to_string(out.us.warm_width) +
                                ",\"warm_peak\":" + std::to_string(out.us.warm_peak) +
                                // The re-speculation (respec.hpp), after the warming's and before the serial pass's meter:
                                // "respec_mode" 0 off for the block, 1 on, 2 on but not started, "respec_chain" 1 if a
                                // transaction that reads what a predicted conflict wrote waits for it; "respec_predicted"
                                // transactions whose first capture the version map said would fail its check, of which
                                // "respec_queued" were to be run again and "respec_run" made a second capture; "respec_held" second
                                // captures the serial pass applied (shadow mode: that held), "respec_failed" ones that failed
                                // their check; "respec_missed" first captures that failed though they were not predicted, and
                                // "respec_false" ones that held though they were (and no second capture did); "respec_stolen"
                                // queued transactions that no thread had begun when the serial pass got to them, "respec_late" ones
                                // that a thread was still at after it had waited, "respec_fed" executions it reported to the
                                // transactions waiting for them; "respec_dead" queued transactions that were not run (a writer they
                                // read from made no capture, or the serial pass was past them); "respec_map_us" the sweep before
                                // the serial pass, "respec_wait_us" the serial pass waiting for second captures and "respec_check_us"
                                // its checks of them.
                                respec_parts_json(out) +
                                // The serial pass's meter, after the last of the parts: ",\"ser_*\":N" members.
                                serial_parts_json(out) +
                                "}}" +
                                // "majflt": major page faults (ru_majflt) of the whole process in each
                                // stretch, the cold reads of the mmap'd database. "rest" is what the
                                // five stretches do not cover (setup, write set, tail);
                                // "engine" is the engine thread's own, a part of the total.
                                ",\"majflt\":{\"total\":" + std::to_string(out.majflt.total) +
                                ",\"spec\":" + std::to_string(out.majflt.spec) +
                                ",\"serial\":" + std::to_string(out.majflt.serial) +
                                ",\"prefetch\":" + std::to_string(out.majflt.prefetch) +
                                ",\"fold\":" + std::to_string(out.majflt.fold) +
                                ",\"witness\":" + std::to_string(out.majflt.witness) +
                                ",\"rest\":" + std::to_string(out.majflt.rest()) +
                                ",\"engine\":" + std::to_string(out.majflt.engine) + "}}");
                    return rpc_ok(id, payload_status("VALID", claimed));
                }
                case BlockPipeline::Outcome::Status::kInvalid:
                    ++invalid_;
                    return rpc_ok(id, payload_status("INVALID", out.latest_valid_hash,
                                                     out.validation_error));
                case BlockPipeline::Outcome::Status::kSyncing:
                    ++syncing_;
                    return rpc_ok(id, payload_status("SYNCING", std::nullopt));
                case BlockPipeline::Outcome::Status::kInternalError:
                default:
                    // Our data is incomplete, which is not the block's fault.
                    // Reporting INVALID here would have the CL discard a block
                    // that may well be canonical.
                    ++syncing_;
                    return rpc_ok(id, payload_status("SYNCING", std::nullopt));
            }
        }

        if (m == "engine_forkchoiceUpdatedV3") {
            if (!params.is_array() || params.empty() || !params[0].is_object()) {
                return rpc_error(id, -32602, "invalid params");
            }
            const auto& fcs = params[0];
            auto head_hash = fcs.contains("headBlockHash") ? hex_hash(fcs["headBlockHash"])
                                                           : std::nullopt;
            if (!head_hash) return rpc_error(id, -32602, "invalid params");

            // Record what the CL wants even when we cannot serve it yet. Until
            // this existed the node had no way to learn it was on an abandoned
            // branch: forkchoice only compared and reported, so a reorg left it
            // stranded on a block the network had dropped, permanently.
            {
                std::lock_guard wl{wanted_mu_};
                wanted_head_ = *head_hash;
            }
            if (catching_up_.load()) {
                return rpc_ok(id, json{{"payloadStatus", payload_status("SYNCING", std::nullopt)},
                                       {"payloadId", nullptr}});
            }
            std::lock_guard lk{mu_};
            const auto head = pipe_.head();
            json res{{"payloadStatus", *head_hash == head.hash
                                           ? payload_status("VALID", head.hash)
                                           : payload_status("SYNCING", std::nullopt)},
                     {"payloadId", nullptr}};
            if (params.size() >= 2 && params[1].is_object()) {
                // A payloadAttributes means "start building". We do not build,
                // and the spec's way to say that is an error, not a null id
                // that the CL would wait on forever.
                return rpc_error(id, -38004, "payload building not supported");
            }
            return rpc_ok(id, res);
        }

        return rpc_error(id, -32601, "method not found: " + m);
    };

    if (req.is_array()) {
        json out = json::array();
        for (const auto& r : req) out.push_back(one(r));
        return out.dump();
    }
    return one(req).dump();
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
