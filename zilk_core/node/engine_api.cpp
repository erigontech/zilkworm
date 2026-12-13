// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "engine_api.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <memory>
#include <optional>
#include <vector>

#include <ctime>

#ifdef __linux__
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/eip_7685_requests.hpp>
#include <zilk_core/node/http_client.hpp>
#include <zilk_core/node/cl_stamps.hpp>
#include <zilk_core/node/jwt.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/prewake.hpp>
#include <zilk_core/node/np_scan.hpp>
#include <zilk_core/node/pipeline_util.hpp>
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

    //! Whether the bytes are exactly one RLP list, with no trailing data: the
    //! structural RLP check a blockAccessList must pass before its keccak
    //! commits a header (execution-apis amsterdam.md answers a payload whose
    //! blockAccessList is not a valid RLP encoding with status INVALID and
    //! latestValidHash null). The EIP's BlockAccessList is a list of
    //! AccountChanges, so the empty BAL is the empty list 0xc0 and any
    //! well-formed BAL opens with a list header spanning the whole input.
    //! Deeper structure is left to the executed rebuild: its own BAL, hashed,
    //! is what the header's commitment is judged against. The check stays
    //! top-level by decision: an inner-malformed BAL (well-formed RLP whose
    //! entries do not decode) is caught after execution, by the BAL hash
    //! verdict -- INVALID with latestValidHash = the parent, the last valid
    //! block -- a known deviation from amsterdam.md rule 3, which puts a
    //! malformed BAL before the hash.
    bool bal_is_rlp_list(const Bytes& b) {
        if (b.empty()) return false;
        ByteView in{b.data(), b.size()};
        const auto h = silkworm::rlp::decode_header(in);
        if (!h || !h->list || in.size() != h->payload_length) return false;
        return true;
    }

    //! One pass over a request body, taking only what the newPayload branch
    //! reads: the method, the id, the payload's string fields, the
    //! transactions, the withdrawals and the V4 request list. nlohmann's own
    //! parser walks it (same lexer, same strictness, same acceptance), so a
    //! body it accepts is a body json::parse would have accepted; what the
    //! handler does with the events is the only new thing, and it is built to
    //! give up: any shape the branch does not read -- a batch, another method,
    //! a value where a string should be, a nesting this does not know --
    //! returns false, the parse stops, and the caller falls back to the DOM.
    struct NewPayloadSax {
        using number_integer_t = json::number_integer_t;
        using number_unsigned_t = json::number_unsigned_t;
        using number_float_t = json::number_float_t;
        using string_t = json::string_t;
        using binary_t = json::binary_t;

        //! The shape matched end to end.
        bool ok{true};
        json id = nullptr;  // =, not {: braced would make it [null]
        std::string method;
        //! How many params elements were seen: the rebuild lays out exactly
        //! those, so an empty params stays empty (the branch answers -32602
        //! for it, not the payload's malformed).
        size_t n_params{0};
        //! The payload's string fields, in the order payload_to_block reads
        //! them; absent means the key was absent, which is what the DOM would
        //! have said too.
        std::optional<std::string> f[17];
        std::vector<std::string> txs;
        bool have_txs{false};
        std::vector<std::array<std::optional<std::string>, 4>> wds;  // index, validatorIndex, address, amount
        bool have_wds{false};
        std::optional<std::string> pbbr;  // params[2], when it is a string
        std::vector<std::string> requests;
        bool have_requests{false};
        std::vector<std::string> vhs;     // params[1], the expected blob versioned hashes
        bool have_vhs{false};

        enum Where { kRoot, kTop, kParams, kPayload, kTxs, kWdArray, kWd, kRequests, kVhs, kSkip };
        Where where{kRoot};
        std::vector<Where> saved;   // what a skip returns to
        unsigned skip_depth{0};
        std::string top_key, pay_key, wd_key;
        size_t pidx{0};             // the params element being read
        std::vector<std::string> seen_top_, seen_payload_, seen_wd_;  // their keys, for the repeat check

        bool give_up() {
            ok = false;
            return false;
        }

        //! True when k was already seen in v (a repeated key), else records it.
        //! The DOM keeps the last value of a repeated key everywhere; what this
        //! state keeps is not always the last (an array read into txs or
        //! wds cannot be replaced), so any repeat falls back to the DOM.
        static bool key_seen_(std::vector<std::string>& v, const std::string& k) {
            for (const auto& s : v) {
                if (s == k) return true;
            }
            v.push_back(k);
            return false;
        }

        static std::optional<int> payload_field(const std::string& k, const std::string& method) {
            // 15/16 are Amsterdam's payload additions (ExecutionPayloadV4):
            // both string-valued, both read by payload_to_block. They are V5's
            // structure and V5's alone, so for an earlier version they are
            // unknown names, taken as this pass has always taken unknown
            // payload fields: skipped, whatever their value, exactly as the DOM
            // and as 39e19f79 did. -1 is the method's absence deciding for
            // them: JSON keys come in any order, so a field can arrive before
            // the method that says whether it is V5's at all, and skipping it
            // would take a shape the DOM answers differently -- there the
            // whole body is re-parsed (a repeat method gave up at the key
            // already; handle() itself needs a method to take the fast path).
            static constexpr std::array<std::pair<std::string_view, int>, 15> names{{
                {"parentHash", 0}, {"stateRoot", 1}, {"receiptsRoot", 2}, {"prevRandao", 3},
                {"blockNumber", 4}, {"gasLimit", 5}, {"gasUsed", 6}, {"timestamp", 7},
                {"feeRecipient", 8}, {"logsBloom", 9}, {"extraData", 10}, {"baseFeePerGas", 11},
                {"blobGasUsed", 12}, {"excessBlobGas", 13}, {"blockHash", 14}}};
            for (const auto& [name, id] : names) {
                if (k == name) return id;
            }
            if (method == "engine_newPayloadV5") {
                if (k == "slotNumber") return 15;
                if (k == "blockAccessList") return 16;
            }
            if (method.empty() && (k == "slotNumber" || k == "blockAccessList")) return -1;
            return std::nullopt;
        }

        //! A scalar value, wherever it lands. Strings are taken by string().
        //! `idval` is what the id would be: null, a bool or a number, exactly
        //! as the DOM would have kept it.
        bool scalar_nonstring(json&& idval) {
            switch (where) {
                case kTop:
                    if (top_key == "id") { id = std::move(idval); return true; }
                    if (top_key == "method") return give_up();            // the method is a string or nothing we read
                    return true;                                          // jsonrpc and friends
                case kPayload:
                    // A known field must be a string; a V5 field the method
                    // has not named yet cannot be judged, and is the DOM's.
                    return payload_field(pay_key, method) != std::nullopt ? give_up() : true;
                case kWd:
                    if (wd_key == "index" || wd_key == "validatorIndex" || wd_key == "address" ||
                        wd_key == "amount") return give_up();
                    return true;
                case kParams:            // a scalar params element: the branch reads none
                    if (pidx == 1 || pidx >= 4) {  // a scalar params[1] is null/other: the branch
                        ++pidx;                    // answers -32602 for it, as the DOM would
                        return true;
                    }
                    return give_up();
                case kTxs:
                case kRequests:
                case kWdArray:
                case kVhs:
                    return give_up();    // their elements are strings
                default:
                    return true;         // inside a skipped subtree, or at the root (give up below)
            }
        }

        bool null() { return scalar_nonstring(json(nullptr)); }
        bool boolean(bool v) { return scalar_nonstring(json(v)); }
        bool number_integer(number_integer_t v) { return scalar_nonstring(json(v)); }
        bool number_unsigned(number_unsigned_t v) { return scalar_nonstring(json(v)); }
        bool number_float(number_float_t v, const string_t&) { return scalar_nonstring(json(v)); }
        bool binary(binary_t&) { return give_up(); }

        bool string(string_t& val) {
            switch (where) {
                case kTop:
                    if (top_key == "method") {
                        if (!method.empty()) return give_up();  // a repeat: the DOM keeps the last, this is not worth the state
                        method = std::move(val);
                        // Only the methods this reads make the fast path
                        // worth anything; anything else re-parses whole.
                        if (method != "engine_newPayloadV3" && method != "engine_newPayloadV4" &&
                            method != "engine_newPayloadV5") return give_up();
                        return true;
                    }
                    if (top_key == "id") {
                        id = json(std::move(val));
                        return true;
                    }
                    return true;
                case kPayload: {
                    const auto i = payload_field(pay_key, method);
                    if (i == -1) return give_up();  // the method is still unknown: the DOM decides
                    if (i.has_value()) {
                        f[*i] = std::move(val);  // a repeat gave up at the key already
                        return true;
                    }
                    return true;
                }
                case kWd:
                    if (wd_key == "index") { wds.back()[0] = std::move(val); return true; }
                    if (wd_key == "validatorIndex") { wds.back()[1] = std::move(val); return true; }
                    if (wd_key == "address") { wds.back()[2] = std::move(val); return true; }
                    if (wd_key == "amount") { wds.back()[3] = std::move(val); return true; }
                    return true;
                case kParams:
                    if (pidx == 2) {
                        pbbr = std::move(val);
                        ++pidx;  // the scalar completes as soon as it is read
                        return true;
                    }
                    return give_up();  // a string anywhere else in params is not a shape the branch reads
                case kTxs:
                    txs.push_back(std::move(val));
                    return true;
                case kRequests:
                    requests.push_back(std::move(val));
                    return true;
                case kVhs:
                    vhs.push_back(std::move(val));
                    return true;
                case kSkip:
                    return true;  // a string inside a skipped subtree (params[1]'s versioned hashes)
                default:
                    return give_up();
            }
        }

        bool start_object(std::size_t) {
            switch (where) {
                case kRoot:
                    where = kTop;
                    return true;
                case kTop:
                    if (top_key == "id") return give_up();  // the DOM would keep it; not worth a builder
                    if (top_key == "params") return give_up();  // params is an array or nothing the branch reads
                    saved.push_back(where);
                    where = kSkip;
                    skip_depth = 1;
                    return true;
                case kParams:
                    if (pidx == 0) { where = kPayload; return true; }
                    if (pidx == 1 || pidx >= 4) { saved.push_back(kParams); where = kSkip; skip_depth = 1; return true; }
                    return give_up();  // an object at params[2] or params[3]: the DOM answers no better
                case kWdArray:
                    wds.emplace_back();
                    seen_wd_.clear();  // the next withdrawal's keys are its own
                    where = kWd;
                    return true;
                case kPayload:
                    if (payload_field(pay_key, method) != std::nullopt) return give_up();
                    saved.push_back(where);
                    where = kSkip;
                    skip_depth = 1;
                    return true;
                case kSkip:
                    ++skip_depth;
                    return true;
                default:
                    return give_up();
            }
        }

        bool key(string_t& val) {
            switch (where) {
                case kTop:
                    if (key_seen_(seen_top_, val)) return give_up();
                    top_key = std::move(val);
                    return true;
                case kPayload:
                    if (key_seen_(seen_payload_, val)) return give_up();
                    pay_key = std::move(val);
                    return true;
                case kWd:
                    if (key_seen_(seen_wd_, val)) return give_up();
                    wd_key = std::move(val);
                    return true;
                case kSkip:
                    return true;
                default:
                    return give_up();  // no other context holds an object
            }
        }

        bool end_object() {
            switch (where) {
                case kPayload:
                    where = kParams;
                    ++pidx;
                    return true;
                case kWd:
                    where = kWdArray;
                    return true;
                case kTop:
                    where = kRoot;
                    return true;
                case kSkip:
                    if (--skip_depth == 0) {
                        where = saved.back(), saved.pop_back();
                        if (where == kParams) ++pidx;  // a skipped params element is done
                    }
                    return true;
                default:
                    return give_up();
            }
        }

        bool start_array(std::size_t) {
            switch (where) {
                case kRoot:
                    return give_up();  // a batch: parsed as always
                case kTop:
                    if (top_key != "params") return give_up();  // an array value the branch does not read
                    // The only params array there can be: a repeat of the key
                    // gave up at the key already (the DOM keeps the last value,
                    // and what this state keeps is not always the last).
                    where = kParams;
                    pidx = 0;
                    return true;
                case kPayload:
                    if (pay_key == "transactions") { have_txs = true; where = kTxs; return true; }
                    if (pay_key == "withdrawals") { have_wds = true; where = kWdArray; return true; }
                    if (payload_field(pay_key, method) != std::nullopt) return give_up();
                    saved.push_back(where);
                    where = kSkip;
                    skip_depth = 1;
                    return true;
                case kParams:
                    if (pidx == 1) { have_vhs = true; where = kVhs; return true; }
                    if (pidx == 3) { have_requests = true; where = kRequests; return true; }
                    return give_up();
                case kSkip:
                    ++skip_depth;
                    return true;
                default:
                    return give_up();
            }
        }

        bool end_array() {
            switch (where) {
                case kTxs:
                case kWdArray:
                    where = kPayload;
                    return true;
                case kRequests:
                case kVhs:
                    where = kParams;
                    ++pidx;
                    return true;
                case kParams:
                    n_params = pidx;
                    where = kTop;
                    return true;
                case kSkip:
                    if (--skip_depth == 0) {
                        where = saved.back(), saved.pop_back();
                        if (where == kParams) ++pidx;  // a skipped params element is done
                    }
                    return true;
                default:
                    return give_up();
            }
        }

        bool parse_error(std::size_t, const std::string&, const json::exception&) {
            return give_up();
        }
    };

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
    // The rebase lap's split (DirectState's probe meter; --log-detail only like the rest of "us").
    put("slot_note", s.slot_note);
    put("slot_notes", s.slot_notes);
    put("code_copy", s.code_copy);
    put("code_copies", s.code_copies);
    put("marks", s.marks);
    put("mark_ns", s.mark_ns);
    // The re-exec classes (M2): the counts of the lap's why. "none" is ser_nocap's count
    // (spec_exec_missing), printed with the pass's figures.
    put("reexec_l", s.reexec_l);
    put("reexec_gap1", s.reexec_gap1);
    put("reexec_r", s.reexec_r);
    // --log-detail: ser_reexec_notqueued by why no second capture was checked.
    put("reexec_notqueued_never_n", s.reexec_nq_never);
    put("reexec_notqueued_skipped_n", s.reexec_nq_skipped);
    put("reexec_notqueued_late_n", s.reexec_nq_late);
    // Re-execs by round-two class: ser_reexec_<class>_{n,us,gas,evm_us}.
    static constexpr const char* kRx[] = {"missed", "failed2", "notqueued", "stolen"};
    static_assert(std::size(kRx) == std::extent_v<decltype(s.rx)>);
    for (size_t c = 0; c < std::size(kRx); ++c) {
        const std::string pre = std::string{"reexec_"} + kRx[c];
        put((pre + "_n").c_str(), s.rx[c].n);
        put((pre + "_us").c_str(), s.rx[c].us);
        put((pre + "_gas").c_str(), s.rx[c].gas);
        put((pre + "_evm_us").c_str(), s.rx[c].evm_us);
    }
    // Plan 6 idea 0: the block's costliest no-capture executions (db_us + evm_us, then the gas limit), one
    // object each: i index, ch/pos its sender chain and place, oc the chain over a worker's cap, gl/gu gas
    // limit and used, first/mdbx/db the first-touch reads, the database's and their time, evm inside
    // transition(), wr the reads a worker had made when the pass arrived, pend 1 queued / 2 running / 0
    // nobody, scout the --spec-scout keys its run queued.
    j += ",\"ser_nocap_top\":[";
    const uint32_t top = std::min<uint32_t>(s.nocap_top_n, static_cast<uint32_t>(silkworm::SerialStats::kTopNocap));
    for (uint32_t k = 0; k < top; ++k) {
        const auto& t = s.nocap_top[k];
        if (k != 0) j += ',';
        j += "{\"i\":" + std::to_string(t.index) + ",\"ch\":" + std::to_string(t.chain_n) +
             ",\"pos\":" + std::to_string(t.chain_pos) + ",\"oc\":" + std::to_string(t.over_cap) +
             ",\"gl\":" + std::to_string(t.gas_limit) + ",\"gu\":" + std::to_string(t.gas_used) +
             ",\"first\":" + std::to_string(t.first) + ",\"mdbx\":" + std::to_string(t.mdbx) +
             ",\"db\":" + std::to_string(t.db_us) + ",\"evm\":" + std::to_string(t.evm_us) +
             ",\"wr\":" + std::to_string(t.worker_reads) + ",\"pend\":" + std::to_string(t.pending) +
             ",\"scout\":" + std::to_string(t.scout_keys) + "}";
    }
    j += "]";
    return j;
}

std::string p4_parts_json(const BlockPipeline::Outcome& out) {
    const auto& u = out.us;
    std::string j;
    auto put = [&j](const char* name, uint32_t v) {
        j += ",\"";
        j += name;
        j += "\":";
        j += std::to_string(v);
    };
    put("xt_pre_us", u.xt_pre_us);
    put("xt_insert_us", u.xt_insert_us);
    put("xt_respec_us", u.xt_respec_us);
    put("xt_rest_us", u.xt_rest_us);
    put("fin_defer_us", u.fin_defer_us);
    put("ent_pin_us", u.ent_pin_us);
    put("ent_fault_us", u.ent_fault_us);
    put("exit_stats_us", u.exit_stats_us);
    put("exit_pin_us", u.exit_pin_us);
    put("dbl_n", u.dbl_n);
    put("dbl_first_us", u.dbl_first_us);
    put("dbl_second_us", u.dbl_second_us);
    put("certain_n", u.certain_n);
    put("certain_hit", u.certain_hit);
    put("certain_us", u.certain_us);
    put("scout_runs", u.scout_runs);
    put("scout_keys", u.scout_keys);
    put("scout_hit", u.scout_hit);
    put("scout_discard", u.scout_discard);
    put("scout_budget", u.scout_budget);  // --scout-miss-budget random: the arm armcheck scores (0/16)
    put("scout_budget_reads", u.scout_budget_reads);
    put("scout_us", u.scout_us);
    put("scout_ewma_us", u.scout_ewma_us);
    put("code_ra_n", u.code_ra_n);
    put("code_ra_pages", u.code_ra_pages);
    put("ext_lookups", u.ext_lookups);
    put("ext_willneed_kib", u.ext_willneed_kib);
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
    put("unmodelled", r.unmodelled);
    put("gas_out", r.gas_out);
    put("gas_in", r.gas_in);
    put("heavy", r.heavy);
    put("stop_us", r.stop_us);
    put("map_us", r.map_us);
    put("begin_us", r.begin_us);
    put("wait_us", r.wait_us);
    put("check_us", r.check_us);
    put("grace_n", r.grace_n);
    put("grace_claimed", r.grace_claimed);
    put("grace_us", r.grace_us);
    put("late_txs", r.late_txs);
    put("late_queued", r.late_queued);
    put("late_us", r.late_us);
    if (r.sw != 0) {  // --sweep-meter: the plan sweep's split, before the third round's figures
        put("sw", r.sw);
        put("sw_pred_us", r.sw_pred_us);
        put("sw_add_us", r.sw_add_us);
        put("sw_deps_us", r.sw_deps_us);
        put("sw_jobs_us", r.sw_jobs_us);
        if (out.sweep_in_wait_arm) {  // --sweep-in-wait: what the barrier's wait prepared, and its wall there
            put("sw_wait_txs", r.sw_wait_txs);
            put("sw_wait_us", r.sw_wait_us);
        }
    }
    if (r.r3 != 0) {  // the third round ran for this block (--respec-rounds 3): its figures beside the second's
        put("r3", r.r3);
        put("r3_predicted", r.r3_predicted);
        put("r3_clean", r.r3_clean);
        put("r3_queued", r.r3_queued);
        put("r3_run", r.r3_run);
        put("r3_held", r.r3_held);
        put("r3_applied", r.r3_applied);
        put("r3_failed", r.r3_failed);
        put("r3_stolen", r.r3_stolen);
        put("r3_late", r.r3_late);
        put("r3_missed", r.r3_missed);
        put("r3_skipped", r.r3_skipped);
        put("r3_wait_us", r.r3_wait_us);
        put("r3_check_us", r.r3_check_us);
    }
    return j;
}

std::string commit_parts_json(const BlockPipeline::Outcome& out) {
    const auto& u = out.us;
    std::string j;
    auto put = [&j](const char* name, uint32_t v) {
        j += ",\"commit_";
        j += name;
        j += "\":";
        j += std::to_string(v);
    };
    // The six of the commit itself, in the order commit_now walks them, then the two of the witness
    // that follows it (Outcome::Micros). The steady point that commit made
    // (Options::sync_every, F11's pre-checkpoint sync) is NOT a part: the
    // parts order is a documented contract (docs/host-exec/valid-line.md),
    // and a sync rides a commit that would otherwise look the same.
    // steady_sync_json prints it at the line's top level, only when it ran.
    put("begin_write", u.commit_begin_write);
    put("block", u.commit_block);
    put("txn", u.commit_txn);
    put("shared", u.commit_shared);
    put("flat", u.commit_flat);
    put("after", u.commit_after);
    put("persist", u.commit_persist);
    put("flush", u.commit_flush);
    // The commit thread's own faults over its commit, and the block's dirty bytes (M2),
    // appended here so that the eight phases above keep their documented order.
    put("majflt", u.commit_majflt);
    j += ",\"commit_bytes\":";
    j += std::to_string(u.commit_bytes);
    return j;
}

//! The steady point of the commit behind this block, only when it ran one,
//! and the store's consecutive failed steady syncs (commit_sync_fails) only
//! while that streak is live: the line of a healthy store -- no sync made,
//! none failed -- stays byte-identical to what it was.
std::string steady_sync_json(const BlockPipeline::Outcome& out) {
    std::string j;
    if (out.us.commit_syncs != 0) {
        j += ",\"commit_syncs\":" + std::to_string(out.us.commit_syncs) +
             ",\"commit_sync_us\":" + std::to_string(out.us.commit_sync_us);
    }
    if (out.us.commit_sync_fails != 0) {
        j += ",\"commit_sync_fails\":" + std::to_string(out.us.commit_sync_fails);
    }
    return j;
}

std::string io_stall_json(const BlockPipeline::Outcome& out) {
    auto flag = [](const bool on) { return std::to_string(on ? 1 : 0); };
    // The same strict thresholds the windows were built on, in us/1000: the old
    // ms members were these two stretches cut to whole milliseconds.
    const bool prefetch = out.us.prefetch / 1000 > 100, prewarm = out.us.prewarm / 1000 > 150;
    std::string j = ",\"io_stall\":" + flag(prefetch || prewarm);
    j += ",\"io_stall_prefetch\":" + flag(prefetch);
    j += ",\"io_stall_prewarm\":" + flag(prewarm);
    // io_stall_commit: the third kind of slow block, which is neither of those
    // (glossary: docs/host-exec/valid-line.md).
    j += ",\"io_stall_commit\":" + flag(out.us.sync > 50'000);
    return j;
}

std::string tclass_json(const BlockPipeline::Outcome& out) {
    // --log-detail (redesign-r2-io.md §1.7.1): each thread class's own major page faults
    // and its off-CPU time (wall minus CLOCK_THREAD_CPUTIME_ID), per block, one sample
    // pair per task boundary, summed into per-class atomics. The classes: the executing
    // workers' first run ("spec"), the re-speculation ("respec"), the race (worker runs
    // begun beside the serial pass), the warming, the fold's workers, and the engine
    // thread -- its faults are majflt.engine (above), its off-CPU here. "_mf" counts
    // faults, "_off" is microseconds. Glossary: docs/host-exec/valid-line.md.
    std::string j = ",\"tclass\":{\"spec_mf\":" + std::to_string(out.attrib.spec_mf) +
                    ",\"spec_off\":" + std::to_string(out.attrib.spec_off_us) +
                    ",\"respec_mf\":" + std::to_string(out.attrib.respec_mf) +
                    ",\"respec_off\":" + std::to_string(out.attrib.respec_off_us) +
                    ",\"race_mf\":" + std::to_string(out.attrib.race_mf) +
                    ",\"race_off\":" + std::to_string(out.attrib.race_off_us) +
                    ",\"warm_mf\":" + std::to_string(out.attrib.warm_mf) +
                    ",\"warm_off\":" + std::to_string(out.attrib.warm_off_us) +
                    ",\"fold_mf\":" + std::to_string(out.attrib.fold_mf) +
                    ",\"fold_off\":" + std::to_string(out.attrib.fold_off_us) +
                    ",\"engine_off\":" + std::to_string(out.attrib.engine_off_us) + "}";
    return j;
}

std::string race_tx_json(const BlockPipeline::Outcome& out) {
    // --log-detail (redesign-r2-io.md §1.7.2): what each awaited capture's own run cost,
    // summed over the block's race waits (the wall and the database wait also maxed):
    // the transaction the serial pass waited for, its wall, its thread CPU, its own
    // major faults, the reads that reached mdbx for it and what they waited, and whether
    // the pool had stamped it, and the serial pass's re-executed transactions, row by row. Glossary:
    // docs/host-exec/valid-line.md.
    const auto& r = out.race_tx;
    std::string j = ",\"race_tx_n\":" + std::to_string(r.n) +
                    ",\"race_tx_stamped\":" + std::to_string(r.stamped) +
                    ",\"race_tx_wall_us\":" + std::to_string(r.wall_us) +
                    ",\"race_tx_wall_max_us\":" + std::to_string(r.wall_max_us) +
                    ",\"race_tx_cpu_us\":" + std::to_string(r.cpu_us) +
                    ",\"race_tx_majflt\":" + std::to_string(r.majflt) +
                    ",\"race_tx_db_n\":" + std::to_string(r.db_n) +
                    ",\"race_tx_db_us\":" + std::to_string(r.db_us) +
                    ",\"race_tx_db_us_max\":" + std::to_string(r.db_us_max) +
                    // M2: how late the awaited tx started, and its gas (0: nothing was awaited).
                    ",\"race_tx_start_us\":" + std::to_string(r.start_us) +
                    ",\"race_tx_gas\":" + std::to_string(r.gas) +
                    ",\"race_tx_gas_used\":" + std::to_string(r.gas_used);
    j += ",\"pub_us\":[";  // by tx index, -1: not published
    for (size_t i = 0; i < out.pub_us.size(); ++i) {
        if (i != 0) j += ',';
        j += out.pub_us[i] ? std::to_string(*out.pub_us[i]) : std::string{"-1"};
    }
    j += ']';
    // --log-detail: one object per serial re-execution, in tx order: i the tx index, c its class
    // (ReuseTable::Stats::Rx: 0 missed / 1 failed2 / 2 notqueued / 3 stolen), gu the gas it used, a
    // the loop's arrival, us after the barrier release. --never-meter's never rows add w (why no job:
    // ReuseTable::NeverWhy), ld (the plan's decision -> arrival, us) and ru (the run's wall, us).
    j += ",\"reexec_tx\":[";
    for (size_t k = 0; k < out.reexec_tx.size(); ++k) {
        if (k != 0) j += ',';
        const auto& t = out.reexec_tx[k];
        j += "{\"i\":" + std::to_string(t.i) + ",\"c\":" + std::to_string(t.cls) + ",\"gu\":" + std::to_string(t.gas) +
             ",\"a\":" + std::to_string(t.arr_us) + (t.nq != 0 ? ",\"q\":" + std::to_string(t.nq) : std::string{}) +
             (t.pa != 0 ? ",\"pa\":" + std::to_string(t.pa) : std::string{}) +
             (out.never_meter && t.nq == 1
                  ? ",\"w\":" + std::to_string(t.why) + ",\"ld\":" + std::to_string(t.lead_us) +
                        ",\"ru\":" + std::to_string(t.run_us)
                  : std::string{}) +
             "}";
    }
    j += ']';
    // --log-detail race / no-capture meter: one object per transaction the serial pass ran with no capture (c 0)
    // or waited for (c 1), in tx order: cr the cold (mdbx) reads of the run that executed it -- c 0 the serial run's,
    // c 1 the awaited worker capture's -- rus the time inside them, st the worker run's start us after the launch
    // (-1: no run), wr the worker's reads when the pass arrived, ps pool-stamped, aw waited, us its own lap or wait.
    j += ",\"race_tx\":[";
    for (size_t k = 0; k < out.race_rows.size(); ++k) {
        if (k != 0) j += ',';
        const auto& t = out.race_rows[k];
        j += "{\"i\":" + std::to_string(t.i) + ",\"c\":" + std::to_string(t.cls) + ",\"g\":" + std::to_string(t.gas) +
             ",\"cr\":" + std::to_string(t.cold) + ",\"rus\":" + std::to_string(t.read_us) + ",\"st\":" + std::to_string(t.start_us) +
             ",\"wr\":" + std::to_string(t.reads_at) + ",\"ps\":" + std::to_string(t.pool) + ",\"aw\":" + std::to_string(t.waited) +
             ",\"us\":" + std::to_string(t.us) + "}";
    }
    j += ']';
    // --spec-race-serial (--log-detail): the raced transactions, one row each: to 0 the pass's run was used
    // (sel 0 cancelled, 1 tie), to 1 the worker's capture (sel 2); st, wr, us as race_tx's; af the loop's
    // time after the row's lap (us).
    j += ",\"raced_tx\":[";
    for (size_t k = 0; k < out.raced_rows.size(); ++k) {
        if (k != 0) j += ',';
        const auto& t = out.raced_rows[k];
        j += "{\"i\":" + std::to_string(t.i) + ",\"to\":" + std::to_string(t.to) + ",\"sel\":" + std::to_string(t.sel) +
             ",\"g\":" + std::to_string(t.gas) + ",\"st\":" + std::to_string(t.start_us) + ",\"wr\":" +
             std::to_string(t.reads_at) + ",\"us\":" + std::to_string(t.us) + ",\"af\":" + std::to_string(t.after) + "}";
    }
    j += ']';
    // --log-detail chain meter (respec ran): the plan's predicted-conflict graph and its re-exec coverage.
    if (out.chain_plan) {
        const auto& c = *out.chain_plan;
        auto arr4 = [](const uint32_t (&v)[4]) {
            return "[" + std::to_string(v[0]) + "," + std::to_string(v[1]) + "," + std::to_string(v[2]) + "," +
                   std::to_string(v[3]) + "]";
        };
        auto groups = [](const std::vector<uint32_t>& label, uint32_t n) {
            std::vector<std::string> g(n);
            for (size_t t = 0; t < label.size(); ++t) {
                if (label[t] == 0) continue;
                auto& m = g[label[t] - 1];
                m += (m.empty() ? "" : ",") + std::to_string(t);
            }
            std::string lists = "[";
            for (uint32_t k = 0; k < n; ++k) lists += (k ? ",[" : "[") + g[k] + "]";
            return lists + "]";
        };
        j += ",\"chain_plan\":{\"pred\":" + std::to_string(c.pred) + ",\"unpub\":" + std::to_string(c.unpub) +
             ",\"comps\":" + std::to_string(c.comps) + ",\"members\":" + std::to_string(c.members) +
             ",\"max\":" + std::to_string(c.max) + ",\"ucomps\":" + std::to_string(c.ucomps) +
             ",\"umembers\":" + std::to_string(c.umembers) + ",\"rx_n\":" + std::to_string(c.rx_n) +
             ",\"in_n\":" + std::to_string(c.in_n) + ",\"uin_n\":" + std::to_string(c.uin_n) +
             ",\"rx_us\":" + arr4(c.rx_us) + ",\"in_us\":" + arr4(c.in_us) + ",\"uin_us\":" + arr4(c.uin_us) +
             ",\"comp\":" + groups(c.comp, c.comps) + ",\"ucomp\":" + groups(c.ucomp, c.ucomps) + "}";
    }
    return j;
}

std::string coldmiss_json(const BlockPipeline::Outcome& out) {
    // --log-detail (redesign-r2-io.md §1.7.3): the cold reads that reached mdbx, by table:
    // how many, what they waited ("us"), and "h", the histogram of the major faults one
    // read took (0, 1, 2, 3 or more) -- the drive's latency under the node's real queue
    // depth, and which tables fault. Glossary: docs/host-exec/valid-line.md.
    auto table = [](const BlockPipeline::Outcome::ColdMiss& t) {
        return "{\"n\":" + std::to_string(t.n) + ",\"us\":" + std::to_string(t.ns_us) +
               ",\"fus\":" + std::to_string(t.fns_us) + ",\"h\":[" + std::to_string(t.h0) + "," + std::to_string(t.h1) + "," +
               std::to_string(t.h2) + "," + std::to_string(t.h3) + "]}";
    };
    return ",\"coldmiss\":{\"acc\":" + table(out.coldmiss.acc) + ",\"slot\":" + table(out.coldmiss.slot) +
           ",\"code\":" + table(out.coldmiss.code) + ",\"node\":" + table(out.coldmiss.node) + "}";
}

std::string coldmiss_static_json(const BlockPipeline::Outcome& out) {
    const auto& c = out.coldmiss_static;
    return ",\"coldmiss_static\":{\"acc\":" + std::to_string(c.acc) + ",\"of_acc\":" + std::to_string(c.of_acc) +
           ",\"code\":" + std::to_string(c.code) + ",\"of_code\":" + std::to_string(c.of_code) + "}";
}

std::string flat_miss_absent_json(const BlockPipeline::Outcome& out) {
    // --log-detail (M2): the flat-cache misses whose lookup found no row, by table and by
    // who read -- engine / awaited / other, and their total. The reads an absence filter
    // (plan item 5) would skip. Glossary: docs/host-exec/valid-line.md.
    auto kind = [](const BlockPipeline::Outcome::FlatMissAbsent::Kind& k) {
        return "{\"engine\":" + std::to_string(k.engine) + ",\"awaited\":" + std::to_string(k.awaited) +
               ",\"other\":" + std::to_string(k.other) + ",\"total\":" + std::to_string(k.total) + "}";
    };
    return ",\"flat_miss_absent\":{\"acc\":" + kind(out.flat_miss_absent.acc) +
           ",\"slot\":" + kind(out.flat_miss_absent.slot) + "}";
}

std::string poolsplit_json(const BlockPipeline::Outcome& out) {
    // --log-detail (§1.7.5): the block's transactions and their speculative runs split by
    // whether the pool had pre-executed them on this head -- does the pool's warming take
    // the cold reads off the transactions it saw. Absent without the pool's marks.
    // Glossary: docs/host-exec/valid-line.md.
    const auto& p = out.poolsplit;
    if (!p.valid) return {};
    return ",\"poolsplit\":{\"pool_n\":" + std::to_string(p.pool_n) + ",\"pool_ran\":" + std::to_string(p.pool_ran) +
           ",\"pool_mf\":" + std::to_string(p.pool_mf) + ",\"pool_cold_us\":" + std::to_string(p.pool_cold_us) +
           ",\"np_n\":" + std::to_string(p.np_n) + ",\"np_ran\":" + std::to_string(p.np_ran) +
           ",\"np_mf\":" + std::to_string(p.np_mf) + ",\"np_cold_us\":" + std::to_string(p.np_cold_us) +
           ",\"pool_db_n\":" + std::to_string(p.pool_db_n) + ",\"np_db_n\":" + std::to_string(p.np_db_n) + "}";
}

std::string poolfill_json(const BlockPipeline::Outcome& out) {
    // --log-detail: the pool rounds' flat-cache fills since the previous VALID line, per table; docs/host-exec/valid-line.md.
    if (!out.poolfill.valid) return {};
    std::string s = ",\"poolfill\":{";
    const char* names[3] = {"acc", "slot", "code"};
    for (size_t i = 0; i < 3; ++i) {
        const auto& k = out.poolfill.k[i];
        s += std::string{i ? "," : ""} + "\"" + names[i] + "\":{\"land\":" + std::to_string(k.land) +
             ",\"drop\":" + std::to_string(k.drop) + ",\"kept\":" + std::to_string(k.kept) +
             ",\"rej\":" + std::to_string(k.rej) + ",\"held\":" + std::to_string(k.held) +
             ",\"hit\":" + std::to_string(k.hit) + "}";
    }
    return s + "}";
}

std::string refault_json(const BlockPipeline::Outcome& out) {
    // --log-detail (redesign-r2-io.md §1.7.4): the container's own cgroup deltas over
    // this block: working-set refaults, pages reclaimed from the cgroup, the change in
    // its file cache, its major faults, and the io.pressure "some" stall microseconds.
    // This replaces the io_stall 0/1 classifiers with a real meter. Glossary:
    // docs/host-exec/valid-line.md.
    const auto& r = out.refault;
    return ",\"refault\":{\"workingset_refault_file\":" + std::to_string(r.workingset_refault_file) +
           ",\"pgsteal\":" + std::to_string(r.pgsteal) +
           ",\"file\":" + std::to_string(r.file) +
           ",\"pgmajfault\":" + std::to_string(r.pgmajfault) +
           ",\"io_some_us\":" + std::to_string(r.io_some_us) +
           // The pressure files' remaining stall sums (M2), the same deltas.
           ",\"io_full_us\":" + std::to_string(r.io_full_us) +
           ",\"mem_some_us\":" + std::to_string(r.mem_some_us) +
           ",\"mem_full_us\":" + std::to_string(r.mem_full_us) +
           ",\"rios\":" + std::to_string(r.rios) + ",\"rbytes\":" + std::to_string(r.rbytes) +
           ",\"run_delay_us\":" + std::to_string(r.run_delay_us) + "}";
}

std::string fa_json(const BlockPipeline::Outcome& out) {
    // --log-detail (plan 4 item 7, plan 5 idea 0): what the block's faults held. rq_us: the worker
    // pools' run-queue wait; off_us_per_fault: the block's reading threads' off-CPU time (tclass's
    // spec+respec+race+warm+fold, the engine's own wait excluded) over the process's major faults
    // -- concurrent and dependent off-CPU overlap, so an upper-ish aggregate, not one fault's
    // hold time. The cgroup members (rios/rmib, kib_per_fault, steal/scan, psi_some_us) print only
    // when a cgroup file opened; dev (the store device's stat deltas) only when its stat file
    // opened: r/r_us reads and mean read await us, w_mib sectors written, flush mean ms per
    // flush, ep 1 when r_us is at or over --fa-episode-us. Glossary: docs/host-exec/valid-line.md.
    const auto& f = out.fa;
    if (!f.valid) return {};
    const uint64_t off_us = uint64_t{out.attrib.spec_off_us} + out.attrib.respec_off_us + out.attrib.race_off_us +
                            out.attrib.warm_off_us + out.attrib.fold_off_us;
    const uint64_t mf = out.majflt.total;
    std::string s = ",\"fa\":{\"rq_us\":" + std::to_string(f.rq_us) +
                    ",\"off_us_per_fault\":" + std::to_string(mf != 0 ? off_us / mf : 0);
    if (f.cgroup) {
        constexpr uint64_t kMiB = uint64_t{1} << 20;
        s += ",\"rios\":" + std::to_string(f.rios) + ",\"rmib\":" + std::to_string((f.rbytes + kMiB / 2) / kMiB) +
             ",\"kib_per_fault\":" + std::to_string(mf != 0 ? f.rbytes / mf / 1024 : 0) +
             ",\"steal\":" + std::to_string(f.steal) + ",\"scan\":" + std::to_string(f.scan) +
             ",\"psi_some_us\":" + std::to_string(f.psi_some_us);
    }
    if (f.dev)
        s += ",\"dev\":{\"r\":" + std::to_string(f.dev_r) + ",\"r_us\":" + std::to_string(f.dev_r_us) +
             ",\"w_mib\":" + std::to_string(f.dev_w_mib) + ",\"flush\":" + std::to_string(f.dev_flush) +
             ",\"ep\":" + (f.dev_ep ? "1" : "0") + "}";
    return s + "}";
}

std::string mem_json(const BlockPipeline::Outcome& out) {
    // --log-detail: the container's absolute memory levels (MiB) and memory.events deltas.
    const auto& m = out.mem;
    return ",\"mem\":{\"max_mib\":" + std::to_string(m.max_mib) + ",\"cur_mib\":" + std::to_string(m.cur_mib) +
           ",\"anon_mib\":" + std::to_string(m.anon_mib) + ",\"file_mib\":" + std::to_string(m.file_mib) +
           ",\"file_mapped_mib\":" + std::to_string(m.file_mapped_mib) +
           ",\"pagetables_mib\":" + std::to_string(m.pagetables_mib) +
           ",\"flat_mib\":" + std::to_string(m.flat_mib) + ",\"high_ev\":" + std::to_string(m.high_ev) +
           ",\"max_ev\":" + std::to_string(m.max_ev) + ",\"oom_kill\":" + std::to_string(m.oom_kill) + "}";
}

namespace {

    //! The RLP length of the full block -- header, transactions, ommers,
    //! withdrawals -- exactly what rlp::encode(Block) lays out, measured
    //! arithmetically from the transactions' raw envelope bytes instead of
    //! building the encoding. A typed transaction rides the block as an RLP
    //! string over its envelope (the type byte followed by the list -- the
    //! same bytes the transactions root commits to); a legacy one as its own
    //! RLP list. With --front-overlap on the block carries no transactions
    //! (the pass owns them), so the size check must read the raw bytes.
    size_t block_rlp_length(const BlockHeader& h, const std::vector<Bytes>& txs,
                            const std::vector<silkworm::Withdrawal>* withdrawals) {
        size_t items = 0;
        for (const auto& raw : txs) {
            items += raw[0] >= silkworm::rlp::kEmptyListCode
                         ? raw.size()  // legacy: the envelope is the list encoding
                         : silkworm::rlp::length_of_length(raw.size()) + raw.size();
        }
        // The transactions are one RLP list over those items; ommers (this node
        // never builds any) one empty list; the withdrawals their own list.
        size_t payload = silkworm::rlp::length(h) + silkworm::rlp::length_of_length(items) + items;
        static const std::vector<BlockHeader> kNoOmmers{};
        payload += silkworm::rlp::length(kNoOmmers);
        if (withdrawals != nullptr) payload += silkworm::rlp::length(*withdrawals);
        return silkworm::rlp::length_of_length(payload) + payload;
    }

}  // namespace

Result<Block> payload_to_block(const json& p,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out,
                               BlockPipeline* pipe, FrontPass* front, bool* hash_ok,
                               size_t* block_rlp_size, const int version, bool* bal_rlp_ok,
                               std::vector<Bytes>* raw_in) {
    if (hash_ok != nullptr) *hash_ok = false;
    if (block_rlp_size != nullptr) *block_rlp_size = 0;
    if (bal_rlp_ok != nullptr) *bal_rlp_ok = true;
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
    // --payload-scan: the transactions come decoded (raw_in) or in a streamed pass, not from p.
    const bool streamed = front != nullptr && front->streamed();
    std::vector<Bytes> raw_txs;
    if (raw_in != nullptr) {
        raw_txs = std::move(*raw_in);
    } else if (!streamed && p.contains("transactions") && p["transactions"].is_array()) {
        for (const auto& t : p["transactions"]) {
            auto b = hex_data(t);
            if (!b) return std::unexpected(Error::kBadSnapshot);
            raw_txs.push_back(std::move(*b));
        }
    }
    // --front-overlap: the per-transaction front work -- the RLP decode, the
    // transaction hash (keccak of the raw bytes, which stamp_block reads
    // instead of re-encoding) and the sender recovery -- goes to the front
    // pool here, while this thread goes on to the withdrawals, the root, the
    // header hash and the engine lock. The bytes the pass reads are the ones
    // below (FrontPass owns them from here; they are never written again), so
    // the root is computed beside the pass from the same vector. The pass's
    // decode is joined before the blockHash is judged: a payload with a bad
    // transaction is malformed, and must say so even when its blockHash is
    // wrong too -- the order of the answers stays as it was. Without the pass,
    // the transactions decode here, as they always did, and the block carries
    // them; with it, execute() takes them out of the pass at the senders.
    const std::vector<Bytes>* root_source = &raw_txs;
    bool passed_off = false;
    if (streamed) {
        root_source = &front->raw();
        passed_off = true;
    } else if (front != nullptr && pipe != nullptr) {
        // The bytes move into the pass only when the pipeline runs one; the
        // root below reads them from wherever they landed.
        FrontPass pass = pipe->front_begin(&raw_txs, h.number);
        if (pass.active()) {
            *front = std::move(pass);
            raw_txs.clear();
            root_source = &front->raw();
            passed_off = true;
        }
    }
    if (!passed_off) {
        for (const auto& raw : raw_txs) {
            ByteView v{raw.data(), raw.size()};
            silkworm::Transaction tx;
            if (!silkworm::rlp::decode_transaction(v, tx, silkworm::rlp::Eip2718Wrapping::kNone)) {
                return std::unexpected(Error::kBadSnapshot);
            }
            block.transactions.push_back(std::move(tx));
        }
    }
    if (streamed) {
        front->wait_hashes();  // the root is the pass's, beside its decode
        h.transactions_root = front->tx_root();
    } else {
        h.transactions_root = silkworm::trie::root_hash(
            *root_source, [](Bytes& to, const Bytes& from) { to.assign(from.begin(), from.end()); });
    }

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

    // Amsterdam (ExecutionPayloadV4, engine/amsterdam.md): the payload carries
    // the block access list bytes (EIP-7928) and the slot number (EIP-7843).
    // block_access_list_hash is the keccak of the bytes the payload brought --
    // the EIP's step 1 -- so the blockHash verdict below commits to exactly
    // what the CL sent, and the executed block's own rebuilt BAL is judged
    // against it by the processor (EVMC_AMSTERDAM's tail check).
    //
    // Both fields are V5's structure and V5's alone (engine/amsterdam.md's
    // ExecutionPayloadV4): they are read for V5 only. A V1-V4 payload carrying
    // either one is answered as its own structure says -- the fields it does
    // not define are ignored, as the earlier versions have always ignored what
    // they do not read (and as 39e19f79 did before Amsterdam existed). "Any
    // field having null value MUST be considered as not provided"
    // (execution-apis prague.md), so a JSON null here is the field's absence,
    // which the handler's structure check answers -32602 for on V5.
    if (version >= 5) {
        if (p.contains("slotNumber") && !p["slotNumber"].is_null()) {
            auto v = hex_u64(p["slotNumber"]);
            if (!v) return std::unexpected(Error::kBadSnapshot);
            h.slot_number = *v;
        }
        if (p.contains("blockAccessList") && !p["blockAccessList"].is_null()) {
            auto b = hex_data(p["blockAccessList"]);
            if (!b) return std::unexpected(Error::kBadSnapshot);
            // The bytes must be an RLP encoding of the block access list
            // (execution-apis amsterdam.md: not a valid RLP encoding of the
            // block access list -> status INVALID with latestValidHash null,
            // the malformed-payload answer, judged before the blockHash
            // verdict and before execution). Nothing in the tree decodes a
            // BAL, so the structural check is the one RLP can answer by
            // itself: the whole input is exactly one RLP list -- the EIP's
            // BlockAccessList is a list of AccountChanges, and an empty BAL
            // is the empty list 0xc0 -- consuming all of it. Whatever deeper
            // structure the bytes have, the executed rebuild's own comparison
            // against this keccak judges: a payload whose BAL is not what
            // execution builds cannot pass the hash check.
            //
            // Where that verdict is answered is the caller's: the Engine
            // API's handler judges the request's structure (-32602) before
            // the payload, so a payload whose structure is wrong AND whose
            // BAL is not RLP must be answered -32602, not this INVALID --
            // failing here whole would put the bad BAL ahead of the wrong
            // structure. The handler passes bal_rlp_ok, takes the verdict on
            // it and the block back (the hash still commits the keccak of the
            // bytes the payload brought, the EIP's step 1 -- the BAL answer
            // is judged before the hash verdict, so the header's value never
            // reaches one); every other caller passes nothing and is judged
            // here, the failure it always got.
            const bool rlp_ok = bal_is_rlp_list(*b);
            if (!rlp_ok && bal_rlp_ok == nullptr) return std::unexpected(Error::kBadSnapshot);
            if (bal_rlp_ok != nullptr) *bal_rlp_ok = rlp_ok;
            h.block_access_list_hash = std::bit_cast<evmc::bytes32>(silkworm::keccak256(*b));
        }
    }

    h.parent_beacon_block_root = parent_beacon_block_root;
    h.requests_hash = requests_hash;

    if (!p.contains("blockHash")) return std::unexpected(Error::kBadSnapshot);
    auto claimed = hex_hash(p["blockHash"]);
    if (!claimed) return std::unexpected(Error::kBadSnapshot);
    claimed_hash_out = *claimed;

    // --front-overlap: the pass's decode is joined here, so that a payload
    // with a bad transaction stays malformed whatever its blockHash says --
    // the decode was judged before the hash when the engine thread decoded
    // inline, and the answers must not change with the flag.
    if (front != nullptr && front->active()) {
        front->wait_hashes();
        if (front->failed()) return std::unexpected(Error::kBadSnapshot);
    }

    // The payload's own hash must match what its contents hash to. Skipping this
    // would let the CL name a block whose contents we never agreed to. The
    // verdict rides `hash_ok` instead of a failed result: the Engine API runs its
    // own -32602 answers first and judges the hash after them, and every other
    // caller treats a false `hash_ok` as the same rejection.
    if (block_rlp_size != nullptr) {
        *block_rlp_size = block_rlp_length(h, *root_source,
                                           block.withdrawals.has_value() ? &*block.withdrawals : nullptr);
    }
    const bool matched = h.hash() == *claimed;
    if (hash_ok != nullptr) {
        // The verdict rides the out-param: the Engine API judges the hash after
        // its own -32602 answers, so the block comes back even when it does not
        // match, and the caller answers the commitment INVALID.
        *hash_ok = matched;
        return block;
    }
    if (!matched) return std::unexpected(Error::kRootMismatch);
    return block;
}

Result<Block> payload_to_block(const std::string& payload_json,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out,
                               BlockPipeline* pipe, FrontPass* front, bool* hash_ok,
                               size_t* block_rlp_size, const int version, bool* bal_rlp_ok) {
    json p;
    try {
        p = json::parse(payload_json);
    } catch (...) {
        if (hash_ok != nullptr) *hash_ok = false;
        if (block_rlp_size != nullptr) *block_rlp_size = 0;
        return std::unexpected(Error::kBadSnapshot);
    }
    return payload_to_block(p, parent_beacon_block_root, requests_hash, claimed_hash_out, pipe, front,
                            hash_ok, block_rlp_size, version, bal_rlp_ok);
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

EngineApi::~EngineApi() {
    {
        std::lock_guard lk{note_mu_};
        note_stop_ = true;
    }
    note_cv_.notify_all();
    if (note_worker_.joinable()) note_worker_.join();
}

void EngineApi::post_note_job(NoteJob&& job) {
    job.posted = true;
    std::lock_guard lk{note_mu_};
    if (!note_started_) {
        note_worker_ = std::thread([this, engine_cpu = pipe_.config().engine_cpu] {
#ifdef __linux__
            (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 10);
#endif
            leave_engine_cpu(engine_cpu);  // not the engine's pin
            note_loop();
        });
        note_started_ = true;
    }
    note_jobs_.emplace_back(std::move(job));
    note_cv_.notify_one();
}

void EngineApi::note_loop() {
    for (;;) {
        NoteJob job;
        {
            std::unique_lock lk{note_mu_};
            note_cv_.wait(lk, [this] { return note_stop_ || !note_jobs_.empty(); });
            if (note_jobs_.empty()) return;  // stop: the queue drained
            job = std::move(note_jobs_.front());
            note_jobs_.pop_front();
        }
        note_work(job);
    }
}

// The VALID line, from the job (note_valid_tail's last print, on whichever thread ran it).
void EngineApi::print_valid_line(const NoteJob& job) {
    const auto& out = job.out;
    const auto exec_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        job.t_payload_end - job.t_arrive).count();
    // exec_ms is cut to whole milliseconds; the "us" object below keeps the rest.
    const auto payload_us = std::chrono::duration_cast<std::chrono::microseconds>(
        job.t_payload_end - job.t_arrive).count();
    const auto parse_us = std::chrono::duration_cast<std::chrono::microseconds>(
        job.t_arrive - job.t_recv).count();
    // The CL-side legs (cl_stamps.hpp). "total" ends where this line ends: the reply
    // write is not yet done, so its leg is the previous request's "reply".
    // t_pipe_in is the pipeline's entry only under --log-detail; without it the
    // engine kept no stamp, so the leg is 0, not the decode.
    const auto dispatch_us = job.detail
                                  ? std::chrono::duration_cast<std::chrono::microseconds>(
                                        job.t_pipe_in - job.t_arrive).count()
                                  : 0;
    const auto cl_total_us = std::chrono::duration_cast<std::chrono::microseconds>(
        (job.posted ? job.t_payload_end : std::chrono::steady_clock::now()) - job.t_first_byte).count();
    // The engine's own stretches around the pipeline, from points already in scope:
    // arrival to the pool's stamp (the decode, the engine lock, the head check), and
    // what is left of the payload once that and the pipeline are taken out.
    const auto decode_us = std::chrono::duration_cast<std::chrono::microseconds>(
        job.t_note - job.t_arrive).count();
    const long long note_us = static_cast<long long>(payload_us) - static_cast<long long>(decode_us) -
                              static_cast<long long>(out.us.pipeline);
    const long long lag = job.arrival_lag_ms - static_cast<long long>(job.block_ts) * 1000;
    const uint64_t gas_used = job.gas_used;
    const BlockPipeline::SharedNodesIo& sload = job.sload;
    const size_t pool_hits = job.pool_hits, pool_warmed = job.pool_warmed, tx_count = job.tx_count;
    const bool detail = job.detail, fast = job.fast, scanned = job.scanned;
    // --read-meter (--log-detail): the store device's inflight reads at the engine's sampled lookups (1 in 16), by bucket.
    const auto crit_json = [&out, detail] {
        if (!detail || !out.us.crit_meter) return std::string{};
        std::string h;
        for (unsigned k = 0; k < ReadMeter::kBuckets; ++k) {
            if (k != 0) h += ',';
            h += std::to_string(out.us.crit_inflight[k]);
        }
        return ",\"crit_samples\":" + std::to_string(out.us.crit_samples) +
               ",\"crit_inflight\":\"" + h + "\"";
    }();
    sys_println("{\"newPayload\":\"VALID\",\"block\":" +
                                std::to_string(job.head_number) +
                                ",\"arrival_lag_ms\":" + std::to_string(lag) +
                                ",\"exec_ms\":" + std::to_string(exec_ms) +
                                ",\"gas\":" + std::to_string(gas_used) +
                                ",\"witness_bytes\":" + std::to_string(job.out.witness_bytes) +
                                // Whether this payload's request was parsed by the
                                // single-pass SAX parse (--payload-sax): 1 taken,
                                // 0 the DOM parse (or the flag off).
                                ",\"sax\":" + std::to_string(fast && !scanned ? 1 : 0) +
                                (scanned ? std::string{",\"scan\":1"}
                                         : payload_scan_random_ ? std::string{",\"scan\":0"} : std::string{}) +
                                // --prewake: the request's arm (random: 0/1), the threads it woke,
                                // and the lead it had before this handler ran.
                                (job.prewake_mode != 0
                                     ? ",\"prewake\":" + std::to_string(job.prewake) +
                                           (job.prewake
                                                ? ",\"prewake_wake_us\":" + std::to_string(job.prewake_wake_us) +
                                                      ",\"prewake_lead_us\":" + std::to_string(job.prewake_lead_us) +
                                                      ",\"prewake_woken\":" + std::to_string(job.prewake_woken)
                                                : std::string{})
                                     : std::string{}) +
                                // io_stall: the slow-block classifier (glossary: docs/host-exec/valid-line.md).
                                (detail ? io_stall_json(job.out) : std::string{}) +
                                (detail
                                     ? ",\"prefetched\":" + std::to_string(job.out.prefetched) +
                                           ",\"prewarm_keys\":" + std::to_string(job.out.prewarm_keys) +
                                           ",\"spec_left\":" + std::to_string(job.out.spec_left)
                                     : std::string{}) +
                                (job.out.exec_cap_us ? ",\"cap_us\":" + std::to_string(*job.out.exec_cap_us) : std::string{}) +
                                // --exec-start-cap random|adapt|adapt-ab: the arm (1 random, 2 adapt or adapt-ab's adapt arm,
                                // 0 adapt-ab's fixed arm), the level (0..3, absent on the fixed arm) and the gas bucket (0..7).
                                (job.out.cap_arm ? ",\"cap_arm\":" + std::to_string(*job.out.cap_arm) : std::string{}) +
                                (job.out.cap_level ? ",\"cap_level\":" + std::to_string(*job.out.cap_level) : std::string{}) +
                                (job.out.cap_bucket ? ",\"cap_bucket\":" + std::to_string(*job.out.cap_bucket) : std::string{}) +
                                (job.out.io_w ? ",\"io_w\":" + std::to_string(*job.out.io_w) : std::string{}) +
                                // --warm-stream: the arm, paths queued inside runs, flushes, runs at the cap, ring keys, drops.
                                (job.out.ws ? ",\"ws\":{\"arm\":" + std::to_string(job.out.ws->arm ? 1 : 0) +
                                                  ",\"pub\":" + std::to_string(job.out.ws->pub) +
                                                  ",\"fl\":" + std::to_string(job.out.ws->fl) +
                                                  ",\"cap\":" + std::to_string(job.out.ws->cap) +
                                                  ",\"ring\":" + std::to_string(job.out.ws->ring) +
                                                  ",\"drop\":" + std::to_string(job.out.ws->drop) + "}"
                                            : std::string{}) +
                                (job.out.srace_arm ? ",\"srace\":" + std::to_string(*job.out.srace_arm ? 1 : 0) : std::string{}) +
                                // --engine-pin-first-byte random: the request's arm (1 = pinned at the first body byte).
                                (job.pin_fb != 2 ? ",\"pin_fb\":" + std::to_string(job.pin_fb) : std::string{}) +
                                (job.out.srace ? ",\"srace_n\":" + std::to_string(job.out.srace->n) +
                                                 ",\"srace_ser\":" + std::to_string(job.out.srace->ser) +
                                                 ",\"srace_wkr\":" + std::to_string(job.out.srace->wkr) +
                                                 ",\"srace_tie\":" + std::to_string(job.out.srace->tie) +
                                                 ",\"srace_drop\":" + std::to_string(job.out.srace->dropped) +
                                                 ",\"srace_ser_us\":" + std::to_string(job.out.srace->ser_us) +
                                                 ",\"srace_wkr_us\":" + std::to_string(job.out.srace->wkr_us)
                                           : std::string{}) +
                                (job.out.pa_arm ? ",\"pa\":" + std::to_string(*job.out.pa_arm ? 1 : 0) : std::string{}) +
                                (job.out.pa ? ",\"pa_walks\":" + std::to_string(job.out.pa->walks) +
                                                  ",\"pa_ran\":" + std::to_string(job.out.pa->ran) +
                                                  ",\"pa_kept\":" + std::to_string(job.out.pa->kept) +
                                                  ",\"pa_gas\":" + std::to_string(job.out.pa->gas) +
                                                  ",\"pa_late\":" + std::to_string(job.out.pa->late) +
                                                  ",\"pa_behind\":" + std::to_string(job.out.pa->behind) +
                                                  ",\"pa_held\":" + std::to_string(job.out.pa->held) +
                                                  ",\"pa_failed\":" + std::to_string(job.out.pa->failed) +
                                                  ",\"pa_us\":" + std::to_string(job.out.pa->busy_us)
                                            : std::string{}) +
                                (job.out.wn_arm ? ",\"wn\":" + std::to_string(*job.out.wn_arm ? 1 : 0) : std::string{}) +
                                (job.out.wn ? ",\"wn_run\":" + std::to_string(job.out.wn->run) +
                                                  ",\"wn_held\":" + std::to_string(job.out.wn->held) +
                                                  ",\"wn_failed\":" + std::to_string(job.out.wn->failed) +
                                                  ",\"wn_late\":" + std::to_string(job.out.wn->late) +
                                                  ",\"wn_redo\":" + std::to_string(job.out.wn->redo) +
                                                  ",\"wn_us\":" + std::to_string(job.out.wn->us) +
                                                  ",\"wn_gas\":" + std::to_string(job.out.wn->gas)
                                            : std::string{}) +
                                (job.out.late_sweep_arm ? ",\"late_sweep\":" + std::to_string(*job.out.late_sweep_arm ? 1 : 0)
                                                    : std::string{}) +
                                (job.out.plan_begin_early_arm
                                     ? ",\"respec_plan_early\":" + std::to_string(*job.out.plan_begin_early_arm ? 1 : 0)
                                     : std::string{}) +
                                (job.out.map3_async_arm ? ",\"map3_async\":" + std::to_string(*job.out.map3_async_arm ? 1 : 0)
                                                    : std::string{}) +
                                (job.out.fed_defer_arm ? ",\"fed_defer\":" + std::to_string(*job.out.fed_defer_arm ? 1 : 0)
                                                   : std::string{}) +
                                (job.out.fixed_off_arm ? ",\"fixed_off\":" + std::to_string(*job.out.fixed_off_arm ? 1 : 0)
                                                   : std::string{}) +
                                (job.out.job_gas_arm ? ",\"job_gas\":" + std::to_string(*job.out.job_gas_arm ? 1 : 0)
                                                   : std::string{}) +
                                (job.out.fold_parts_arm ? ",\"fold_parts\":" + std::to_string(*job.out.fold_parts_arm ? 1 : 0) +
                                                              ",\"fold_parts_n\":" + std::to_string(job.out.us.fold_parts_n) +
                                                              ",\"fold_parts_engine\":" + std::to_string(job.out.us.fold_parts_engine)
                                                        : std::string{}) +
                                (job.out.fold_warm_arm ? ",\"fold_warm\":" + std::to_string(*job.out.fold_warm_arm ? 1 : 0)
                                                        : std::string{}) +
                                (job.out.warm_yield_arm ? ",\"warm_yield\":" + std::to_string(*job.out.warm_yield_arm ? 1 : 0)
                                                        : std::string{}) +
                                (job.out.rebase_acct_arm ? ",\"rebase_acct\":" + std::to_string(*job.out.rebase_acct_arm ? 1 : 0)
                                                         : std::string{}) +
                                (job.out.loop_code_ref_arm ? ",\"loop_code_ref\":" +
                                                              std::to_string(*job.out.loop_code_ref_arm ? 1 : 0)
                                                        : std::string{}) +
                                (job.out.certain_arm ? ",\"certain\":" + std::to_string(*job.out.certain_arm ? 1 : 0)
                                                     : std::string{}) +
                                (job.out.scout_arm ? ",\"scout\":" + std::to_string(*job.out.scout_arm ? 1 : 0)
                                                   : std::string{}) +
                                (job.out.code_ra_arm ? ",\"code_ra\":" + std::to_string(*job.out.code_ra_arm ? 1 : 0)
                                                    : std::string{}) +
                                (job.out.extent_pf_arm ? ",\"extent_prefault\":" + std::to_string(*job.out.extent_pf_arm)
                                                       : std::string{}) +
                                (job.out.overcap_arm ? ",\"overcap\":" + std::to_string(*job.out.overcap_arm ? 1 : 0)
                                                    : std::string{}) +
                                (job.out.chain_warm_arm ? ",\"chain_warm\":" + std::to_string(*job.out.chain_warm_arm ? 1 : 0)
                                                       : std::string{}) +
                                (job.out.nocap_ahead_arm ? ",\"nocap_ahead\":" + std::to_string(*job.out.nocap_ahead_arm ? 1 : 0)
                                                        : std::string{}) +
                                (job.out.nocap_adapt_arm ? ",\"nocap_adapt\":" + std::to_string(*job.out.nocap_adapt_arm ? 1 : 0)
                                                        : std::string{}) +
                                (job.out.pcache_arm ? ",\"pcache\":" + std::to_string(*job.out.pcache_arm ? 1 : 0)
                                                    : std::string{}) +
                                (job.out.sweep_in_wait_arm ? ",\"sweep_in_wait\":" +
                                                             std::to_string(*job.out.sweep_in_wait_arm ? 1 : 0)
                                                       : std::string{}) +
                                (job.out.pool_senders_arm ? ",\"pool_senders\":" + std::to_string(*job.out.pool_senders_arm ? 1 : 0)
                                                         : std::string{}) +
                                (job.out.warm_reads_arm ? ",\"warm_reads\":" + std::to_string(*job.out.warm_reads_arm ? 1 : 0)
                                                        : std::string{}) +
                                // --note-after-reply: 1 when the note work ran after the reply (the worker's wall is us.note_after_us).
                                ",\"note_after\":" + std::to_string(job.out.us.note_after) +
                                (job.out.code_hits + job.out.code_misses > 0
                                     ? ",\"code_cache\":{\"hits\":" + std::to_string(job.out.code_hits) +
                                           ",\"misses\":" + std::to_string(job.out.code_misses) + "}"
                                     : std::string{}) +
                                (job.out.reuse_used
                                     ? ",\"reuse\":{\"ready\":" + std::to_string(job.out.reuse_ready) +
                                           (job.out.reuse_fallback ? ",\"fallback\":true" : "") +
                                           ",\"valid\":" + std::to_string(job.out.reuse_valid) +
                                           ",\"conflict\":" + std::to_string(job.out.reuse_conflict) +
                                           ",\"mismatch\":" + std::to_string(job.out.reuse_mismatch) +
                                           ",\"applied\":" + std::to_string(job.out.reuse_applied) +
                                           (job.out.reuse_top_conflicts.empty()
                                                ? std::string{}
                                                : ",\"top\":\"" + job.out.reuse_top_conflicts + "\"") +
                                           (job.out.reuse_first_mismatch.empty()
                                                ? std::string{}
                                                : ",\"first_mismatch\":\"" + job.out.reuse_first_mismatch + "\"") +
                                           "}"
                                     : std::string{}) +
                                (detail
                                     ? ",\"witness_code_fallback\":" + std::to_string(job.out.witness_code_fallbacks) +
                                           ",\"node_cache\":" + std::to_string(job.out.node_cache_size)
                                     : std::string{}) +
                                ",\"cache_hits\":" + std::to_string(job.out.node_cache_hits) +
                                ",\"cache_misses\":" + std::to_string(job.out.node_cache_misses) +
                                ",\"shared_hits\":" + std::to_string(job.out.shared_node_hits) +
                                ",\"shared_misses\":" + std::to_string(job.out.shared_node_misses) +
                                (detail
                                     ? ",\"shared_entries\":" + std::to_string(job.out.shared_node_entries) +
                                           ",\"shared_bytes\":" + std::to_string(job.out.shared_node_bytes) +
                                           ",\"shared_evict\":" + std::to_string(job.out.shared_node_evict) +
                                           ",\"shared_owner_evict\":" + std::to_string(job.out.shared_owner_evict) +
                                           ",\"shared_wt\":" + std::to_string(job.out.shared_wt) +
                                           ",\"shared_targeted\":" + std::to_string(job.out.shared_targeted)
                                     : std::string{}) +
                                (detail && sload.attempted
                                     ? ",\"shared_load\":{\"kept\":" + std::to_string(sload.entries) +
                                           ",\"seen\":" + std::to_string(sload.entries_seen) +
                                           ",\"bytes\":" + std::to_string(sload.bytes) +
                                           ",\"ms\":" + std::to_string(sload.ms) +
                                           ",\"dump_ms\":" + std::to_string(sload.dump_ms) +
                                           (sload.ok ? std::string{} : ",\"discarded\":true") + "}"
                                     : std::string{}) +
                                ",\"txs\":" + std::to_string(tx_count) +
                                (detail
                                     ? ",\"pool_hits\":" + std::to_string(pool_hits) +
                                           ",\"pool_warmed\":" + std::to_string(pool_warmed) +
                                           ",\"db\":{\"accounts\":" + std::to_string(job.out.db_accounts) +
                                           ",\"slots\":" + std::to_string(job.out.db_slots) +
                                           ",\"codes\":" + std::to_string(job.out.db_codes) + "}"
                                     : std::string{}) +
                                // coalesce: the write-coalescing meter's latest reading (glossary: docs/host-exec/valid-line.md).
                                (detail && job.out.coalesce.valid ? ",\"coalesce\":" + job.out.coalesce.json()
                                                              : std::string{}) +
                                // --log-detail's attribution, before "us" so that "us" and "majflt"
                                // stay the line's last two members: "tclass" the thread classes' own
                                // faults and off-CPU time, "race_tx_*" what each awaited capture's
                                // own run cost, "coldmiss" the cold reads that reached mdbx by
                                // table, "flat_miss_absent" the misses that found no row,
                                // "cp_cold_us" the cold-read wall on the engine's critical path
                                // (the engine's db waits in exec + the awaited runs' db share),
                                // "poolsplit" the block's transactions and their runs split
                                // by the pool's pre-execution, "refault" the container's own cgroup
                                // deltas over the block, "mem" its absolute levels, "fa" what the
                                // block's faults held (glossary: docs/host-exec/valid-line.md).
                                (detail ? ",\"cp_cold_us\":" +
                                              std::to_string(static_cast<uint64_t>(job.out.us.db_account) + job.out.us.db_slot +
                                                             job.out.us.db_code + job.out.race_tx.db_us)
                                        : std::string{}) +
                                (detail ? tclass_json(job.out) : std::string{}) +
                                // --log-detail: the engine backend's cache hits (memo hits included) acc,slot,code, then their us
                                (detail ? ",\"flat_main\":[" + std::to_string(job.out.flat_main_acc_hits) + "," +
                                              std::to_string(job.out.flat_main_slot_hits) + "," +
                                              std::to_string(job.out.flat_main_code_hits) + "," +
                                              std::to_string(job.out.flat_main_acc_hit_us) + "," +
                                              std::to_string(job.out.flat_main_slot_hit_us) + "," +
                                              std::to_string(job.out.flat_main_code_hit_us) + "]"
                                        : std::string{}) +
                                (job.out.read_memo_arm ? ",\"read_memo\":" + std::to_string(*job.out.read_memo_arm ? 1 : 0)
                                                       : std::string{}) +
                                (job.out.memo_puts != 0 || job.out.memo_hits != 0
                                     ? ",\"memo_hits\":" + std::to_string(job.out.memo_hits) +
                                           ",\"memo_puts\":" + std::to_string(job.out.memo_puts)
                                     : std::string{}) +
                                (detail ? race_tx_json(job.out) : std::string{}) +
                                (detail ? coldmiss_json(job.out) : std::string{}) +
                                (detail ? coldmiss_static_json(job.out) : std::string{}) +
                                (detail ? flat_miss_absent_json(job.out) : std::string{}) +
                                (detail ? poolsplit_json(job.out) : std::string{}) +
                                (detail ? poolfill_json(job.out) : std::string{}) +
                                (detail && job.out.refault.valid ? refault_json(job.out) : std::string{}) +
                                (detail && job.out.mem.valid ? mem_json(job.out) : std::string{}) +
                                (detail ? fa_json(job.out) : std::string{}) +
                                // the warm record's tally, "" with its flag off; the fill's only under --log-detail
                                pipe_.warmrec_json() +
                                (detail ? pipe_.fill_json() : std::string{}) + pipe_.pressure_json() +
                                // --absent-filter: the block's cumulative probes, "absent" answers,
                                // verify false negatives, state and GiB; "" with the flag off
                                (detail ? pipe_.absent_json() : std::string{}) +
                                // "us" and "majflt" come last, so that nothing before them moves. "us":
                                // the pipeline's stretches in microseconds (pipeline = their sum + untimed);
                                // "parts" splits sync, setup, prewarm, exec, prefetch, witness and tail, and
                                // carries the previous block's commit phases and the serial pass's meter.
                                // The glossary for every member: docs/host-exec/valid-line.md.
                                // The CL-side legs (cl_stamps.hpp): the HTTP read and the
                                // JWT check before the handler, the parse, the pipeline's
                                // entry (inside payload), and the reply leg of the block the
                                // previous request on this worker wrote -- this line prints
                                // before its own reply is written. "total" runs from the
                                // request's first byte to this print; total + reply is the
                                // server-side round trip.
                                ",\"cl_us\":{\"read\":" + std::to_string(job.cl_read_us) +
                                ",\"jwt\":" + std::to_string(job.cl_jwt_us) +
                                ",\"pin\":" + std::to_string(job.cl_pin_us) +
                                ",\"parse\":" + std::to_string(parse_us) +
                                ",\"dispatch\":" + std::to_string(dispatch_us) +
                                ",\"reply\":" + std::to_string(job.cl_reply_us) +
                                ",\"reply_block\":" + std::to_string(job.cl_reply_block) +
                                ",\"total\":" + std::to_string(cl_total_us) + "}" +
                                // --warm-join-meter (detail line, flag on only): the warm items in hand at the pre-root
                                // join, their us past the stop, and the fold/root cache hits on their post-stop fills. Keys
                                // k/g/u/c/s + n = the four longest: kind (1 chain_warm, 2 written drain key, 3 read-only),
                                // gas, us past the stop, hits, used 0/1. "tail_us": the join wall after the last used
                                // item's end, the part a detach would save. Before "us", which ends the line.
                                [&](const BlockPipeline::Outcome::Micros& u) {
                                    if (!detail || !pipe_.config().warm_join_meter || u.pf_join < 300) {
                                        return std::string{};  // the flag off or under the 0.3 ms gate: no member
                                    }
                                    std::string s = ",\"wjm\":{\"n\":" + std::to_string(u.wjm_n) +
                                                    ",\"us\":" + std::to_string(u.wjm_us) +
                                                    ",\"free_us\":" + std::to_string(u.wjm_free_us) +
                                                    ",\"free_n\":" + std::to_string(u.wjm_free_n) +
                                                    ",\"wall_us\":" + std::to_string(u.wjm_wall_us) +
                                                    ",\"wall_free_us\":" + std::to_string(u.wjm_wall_free_us) +
                                                    ",\"tail_us\":" + std::to_string(u.wjm_tail_us);
                                    for (size_t k = 0; k < u.wjm_k.size(); ++k) {
                                        const auto p = std::to_string(k);
                                        s += ",\"k" + p + "\":" + std::to_string(u.wjm_k[k]) +
                                             ",\"g" + p + "\":" + std::to_string(u.wjm_g[k]) +
                                             ",\"u" + p + "\":" + std::to_string(u.wjm_u[k]) +
                                             ",\"c" + p + "\":" + std::to_string(u.wjm_c[k]) +
                                             ",\"s" + p + "\":" + std::to_string(u.wjm_s[k]);
                                    }
                                    return s + "}";
                                }(job.out.us) +
                                ",\"us\":{\"sync\":" + std::to_string(job.out.us.sync) +
                                ",\"setup\":" + std::to_string(job.out.us.setup) +
                                ",\"ancestors\":" + std::to_string(job.out.us.ancestors) +
                                ",\"senders\":" + std::to_string(job.out.us.senders) +
                                // --front-overlap, in no stretch's sum (both parallel to the engine thread):
                                // "front" the pass's own wall, dispatch to its last sender -- the
                                // payload's decode, hash and sender recovery, which used to be "decode"'s
                                // transaction half plus all of "senders"; "senders" above is then the
                                // engine thread's wait for what of it was still running. "hdr" the
                                // speculation's header check, run beside that wait; with the flag off
                                // the check is inline and "front" is 0.
                                ",\"front\":" + std::to_string(job.out.us.front) +
                                ",\"hdr\":" + std::to_string(job.out.us.hdr) +
                                ",\"pool_note\":" + std::to_string(job.out.us.pool_note) +
                                ",\"prewarm\":" + std::to_string(job.out.us.prewarm) +
                                ",\"exec\":" + std::to_string(job.out.us.exec) +
                                ",\"prefetch\":" + std::to_string(job.out.us.prefetch) +
                                ",\"cache_merge\":" + std::to_string(job.out.us.cache_merge) +
                                ",\"root\":" + std::to_string(job.out.us.root) +
                                ",\"writeset\":" + std::to_string(job.out.us.writeset) +
                                ",\"undo_proj\":" + std::to_string(job.out.us.undo) +
                                ",\"bal\":" + std::to_string(job.out.us.bal) +
                                ",\"body_enc\":" + std::to_string(job.out.us.body) +
                                ",\"witness\":" + std::to_string(job.out.us.witness) +
                                ",\"tail\":" + std::to_string(job.out.us.tail) +
                                ",\"teardown\":" + std::to_string(job.out.us.teardown) +
                                ",\"pipeline\":" + std::to_string(job.out.us.pipeline) +
                                ",\"untimed\":" + std::to_string(job.out.us.untimed()) +
                                ",\"payload\":" + std::to_string(payload_us) +
                                ",\"parse\":" + std::to_string(parse_us) +
                                ",\"decode\":" + std::to_string(decode_us) +
                                ",\"note\":" + std::to_string(note_us) +
                                // The post-execute note work's cuts (note_valid_tail / the worker): post the probe
                                // and the notes, pool the pool's marks, line the VALID line's build and print,
                                // reply the reply object's build (before the worker on the --note-after-reply arm).
                                ",\"note_post_us\":" + std::to_string(job.out.us.note_post_us) +
                                ",\"note_pool_us\":" + std::to_string(job.out.us.note_pool_us) +
                                ",\"note_line_us\":" + std::to_string(job.out.us.note_line_us) +
                                ",\"note_reply_us\":" + std::to_string(job.out.us.note_reply_us) +
                                ",\"note_after_us\":" + std::to_string(job.out.us.note_after_us) +
                                ",\"probe\":" + std::to_string(job.out.us.probe) +
                                ",\"reap\":" + std::to_string(job.out.us.reap) +
                                ",\"reap_inline\":" + std::to_string(job.out.us.reap_inline) +
                                (detail
                                     ? ",\"parts\":{\"commit_wait\":" + std::to_string(job.out.us.commit_wait) +
                                ",\"refresh_head\":" + std::to_string(job.out.us.refresh_head) +
                                // commit_*: the previous block's commit thread's own phases.
                                commit_parts_json(job.out) +
                                ",\"begin_read\":" + std::to_string(job.out.us.begin_read) +
                                ",\"reset\":" + std::to_string(job.out.us.reset) +
                                ",\"state\":" + std::to_string(job.out.us.state) +
                                ",\"spec_setup\":" + std::to_string(job.out.us.spec_setup) +
                                ",\"launch\":" + std::to_string(job.out.us.launch) +
                                ",\"spec_wait\":" + std::to_string(job.out.us.spec_wait) +
                                // The speculative pass and how it went (spec_chains.hpp); the only
                                // "parts" figures in milliseconds are the two named so.
                                ",\"spec_chains\":" + std::to_string(job.out.us.spec_chains) +
                                ",\"spec_busy_ms\":" + std::to_string(job.out.us.spec_busy_ms) +
                                ",\"spec_last_ms\":" + std::to_string(job.out.us.spec_last_ms) +
                                ",\"spec_left_out\":" + std::to_string(job.out.us.spec_left_out) +
                                // Plan 6 idea 0: the split -- chains over a worker's cap, and claimable
                                // ones no worker took.
                                ",\"spec_left_out_over_cap\":" + std::to_string(job.out.us.spec_left_out_over_cap) +
                                ",\"spec_left_out_unclaimed\":" + std::to_string(job.out.us.spec_left_out_unclaimed) +
                                // --overcap-chains: the chains admitted clamped to the cap, the txs of them the pass ran.
                                ",\"overcap_chains\":" + std::to_string(job.out.us.overcap_chains) +
                                ",\"overcap_txs_run\":" + std::to_string(job.out.us.overcap_txs_run) +
                                // --chain-warm: warm-only runs started, their mdbx reads, their wall.
                                ",\"chain_warm_txs\":" + std::to_string(job.out.us.chain_warm_txs) +
                                ",\"chain_warm_reads\":" + std::to_string(job.out.us.chain_warm_reads) +
                                ",\"chain_warm_us\":" + std::to_string(job.out.us.chain_warm_us) +
                                // --nocap-ahead on or random only: the flag-off line is unchanged
                                (job.out.nocap_ahead_arm
                                     ? ",\"nocap_ahead_txs\":" + std::to_string(job.out.us.nocap_ahead_txs) +
                                           ",\"nocap_ahead_early\":" + std::to_string(job.out.us.nocap_ahead_early) +
                                           ",\"nocap_ahead_wide\":" + std::to_string(job.out.us.nocap_ahead_wide) +
                                           ",\"nocap_ahead_cut\":" + std::to_string(job.out.us.nocap_ahead_cut) +
                                           ",\"nocap_ahead_skip\":" + std::to_string(job.out.us.nocap_ahead_skip) +
                                           ",\"nocap_ahead_lat_us\":" + std::to_string(job.out.us.nocap_ahead_lat_us) +
                                           ",\"nocap_ahead_jobs\":" + std::to_string(job.out.us.nocap_ahead_jobs) +
                                           ",\"nocap_ahead_drop\":" + std::to_string(job.out.us.nocap_ahead_drop) +
                                           ",\"nocap_ahead_reads\":" + std::to_string(job.out.us.nocap_ahead_reads) +
                                           ",\"nocap_ahead_us\":" + std::to_string(job.out.us.nocap_ahead_us) +
                                           ",\"nocap_ahead_cpu_us\":" + std::to_string(job.out.us.nocap_ahead_cpu_us) +
                                           ",\"nocap_ahead_stop_us\":" + std::to_string(job.out.us.nocap_ahead_stop_us)
                                     : std::string{}) +
                                // --precompile-cache on or random only: calls answered from it, their gas, stores.
                                (job.out.pcache_arm
                                     ? ",\"pcache_hits\":" + std::to_string(job.out.us.pcache_hits) +
                                           ",\"pcache_hit_gas\":" + std::to_string(job.out.us.pcache_hit_gas) +
                                           ",\"pcache_stores\":" + std::to_string(job.out.us.pcache_stores)
                                     : std::string{}) +
                                // --pool-senders: the senders the pool gave the front pass, and the
                                // 1/64 recomputes that disagreed (a wrong sender never stands).
                                ",\"pool_sender_hits\":" + std::to_string(job.out.us.pool_sender_hits) +
                                ",\"pool_sender_bad\":" + std::to_string(job.out.us.pool_sender_bad) +
                                ",\"spec_t50_us\":" + std::to_string(job.out.us.spec_t50_us) +
                                ",\"spec_t90_us\":" + std::to_string(job.out.us.spec_t90_us) +
                                // What the pass had to work through, its tail, and the misses.
                                ",\"spec_max_chain_txs\":" + std::to_string(job.out.us.spec_max_chain_txs) +
                                ",\"spec_max_chain_gas\":" + std::to_string(job.out.us.spec_max_chain_gas) +
                                ",\"spec_max_tx_gas\":" + std::to_string(job.out.us.spec_max_tx_gas) +
                                ",\"spec_straggler_ms\":" + std::to_string(job.out.us.spec_straggler_ms) +
                                ",\"spec_last_index\":" + std::to_string(job.out.us.spec_last_index) +
                                ",\"spec_exec_missing\":" + std::to_string(job.out.us.spec_exec_missing) +
                                ",\"spec_await1_us\":" + std::to_string(job.out.us.spec_await1_us) +
                                // The race's waits beside the budgeted ones (--spec-race-reexec-max-gas).
                                ",\"spec_race_run_n\":" + std::to_string(job.out.us.spec_race_run_n) +
                                ",\"spec_race_run_us\":" + std::to_string(job.out.us.spec_race_run_us) +
                                ",\"spec_race_queued_n\":" + std::to_string(job.out.us.spec_race_queued_n) +
                                ",\"spec_race_fallback_n\":" + std::to_string(job.out.us.spec_race_fallback_n) +
                                ",\"spec_race_run_caps\":" + std::to_string(job.out.us.spec_race_run_caps) +
                                ",\"db_account\":" + std::to_string(job.out.us.db_account) +
                                ",\"db_slot\":" + std::to_string(job.out.us.db_slot) +
                                ",\"db_code\":" + std::to_string(job.out.us.db_code) +
                                ",\"pf_join\":" + std::to_string(job.out.us.pf_join) +
                                ",\"pf_join_warm\":" + std::to_string(job.out.us.pf_join_warm) +
                                ",\"pf_jobs\":" + std::to_string(job.out.us.pf_jobs) +
                                ",\"pf_warm\":" + std::to_string(job.out.us.pf_warm) +
                                ",\"pf_skip\":" + std::to_string(job.out.us.pf_skip) +
                                ",\"wit_encode\":" + std::to_string(job.out.us.wit_encode) +
                                ",\"wit_assemble\":" + std::to_string(job.out.us.wit_assemble) +
                                // The assembler's own phases (bundle_assembler.hpp AssemblyTiming); the
                                // first two run side by side, wit_assemble is the wall time over all of it.
                                ",\"wit_nodes_us\":" + std::to_string(job.out.us.wit_nodes_us) +
                                ",\"wit_chain_us\":" + std::to_string(job.out.us.wit_chain_us) +
                                ",\"wit_wait_us\":" + std::to_string(job.out.us.wit_wait_us) +
                                ",\"wit_tail_us\":" + std::to_string(job.out.us.wit_tail_us) +
                                // The shared node cache's entries evicted for room while the block ran.
                                ",\"cache_evict\":" + std::to_string(job.out.shared_node_evict) +
                                // The account trie's fold on the helper pool (--parallel-account-fold).
                                ",\"acct_fold_mode\":" + std::to_string(job.out.us.acct_fold_mode) +
                                ",\"acct_fold_parts\":" + std::to_string(job.out.us.acct_fold_parts) +
                                ",\"acct_fold_why\":" + std::to_string(job.out.us.acct_fold_why) +
                                ",\"acct_fold_dels\":" + std::to_string(job.out.us.acct_fold_dels) +
                                // Root and note meters (block_outcome.hpp).
                                ",\"root_pre_us\":" + std::to_string(job.out.us.root_us.pre) +
                                ",\"root_check_us\":" + std::to_string(job.out.us.root_us.check) +
                                ",\"root_storage_us\":" + std::to_string(job.out.us.root_us.storage) +
                                ",\"root_fold_run_us\":" + std::to_string(job.out.us.root_us.fold_run) +
                                ",\"root_fold_merge_us\":" + std::to_string(job.out.us.root_us.fold_merge) +
                                ",\"root_fold_claim_us\":" + std::to_string(job.out.us.root_us.fold_claim) +
                                ",\"root_fold_wait_us\":" + std::to_string(job.out.us.root_us.fold_wait) +
                                ",\"root_fold_join_us\":" + std::to_string(job.out.us.root_us.fold_join) +
                                ",\"root_stor_hash_us\":" + std::to_string(job.out.us.root_us.s_hash) +
                                ",\"root_stor_sort_us\":" + std::to_string(job.out.us.root_us.s_sort) +
                                ",\"root_stor_ncreated\":" + std::to_string(job.out.us.root_us.s_ncreated) +
                                ",\"root_stor_prep_us\":" + std::to_string(job.out.us.root_us.s_prep) +
                                ",\"root_stor_walk_us\":" + std::to_string(job.out.us.root_us.s_walk) +
                                ",\"root_stor_fin_us\":" + std::to_string(job.out.us.root_us.s_fin) +
                                ",\"root_stor_post_us\":" + std::to_string(job.out.us.root_us.s_post) +
                                ",\"root_acct_us\":" + std::to_string(job.out.us.root_us.acct) +
                                ",\"root_acct_run_us\":" + std::to_string(job.out.us.root_us.acct_run) +
                                ",\"root_acct_merge_us\":" + std::to_string(job.out.us.root_us.acct_merge) +
                                // The account fold's split (AcctMeter): keccak, node reads, their counts.
                                ",\"root_acct_hash_us\":" + std::to_string(job.out.us.root_us.acct_hash) +
                                ",\"root_acct_walk_us\":" + std::to_string(job.out.us.root_us.acct_walk) +
                                ",\"root_acct_nodes\":" + std::to_string(job.out.us.root_us.acct_nodes) +
                                ",\"root_acct_db_reads\":" + std::to_string(job.out.us.root_us.acct_db_reads) +
                                ",\"root_acct_paths\":" + std::to_string(job.out.us.root_us.acct_paths) +
                                ",\"root_acct_early\":" + std::to_string(job.out.us.root_us.acct_early) +
                                // The storage folds' split (StorMeter): keccak, node reads, their counts, the
                                // storage tries folded after the pass and the ones folded during it.
                                ",\"root_stor_fold_hash_us\":" + std::to_string(job.out.us.root_us.stor_hash) +
                                ",\"root_stor_fold_walk_us\":" + std::to_string(job.out.us.root_us.stor_walk) +
                                ",\"root_stor_fold_nodes\":" + std::to_string(job.out.us.root_us.stor_nodes) +
                                ",\"root_stor_fold_db_reads\":" + std::to_string(job.out.us.root_us.stor_db_reads) +
                                ",\"root_stor_fold_accounts\":" + std::to_string(job.out.us.root_us.stor_accounts) +
                                ",\"root_stor_fold_early\":" + std::to_string(job.out.us.root_us.stor_early) +
                                ",\"root_tail_us\":" + std::to_string(job.out.us.root_us.tail) +
                                ",\"root_tail_pre_us\":" + std::to_string(job.out.us.root_us.tail_pre) +
                                ",\"root_tail_print_us\":" + std::to_string(job.out.us.root_us.tail_print) +
                                ",\"root_tail_absent_us\":" + std::to_string(job.out.us.root_us.tail_absent) +
                                ",\"root_tail_rlp_us\":" + std::to_string(job.out.us.root_us.tail_rlp) +
                                ",\"root_tail_journal_us\":" + std::to_string(job.out.us.root_us.tail_journal) +
                                ",\"root_tail_recovery_us\":" + std::to_string(job.out.us.root_us.tail_recovery) +
                                ",\"root_post_us\":" + std::to_string(job.out.us.root_us.post) +
                                ",\"note_pre_us\":" + std::to_string(job.out.us.note_pre_us) +
                                ",\"note_probe_us\":" + std::to_string(job.out.us.note_probe_us) +
                                // --early-storage-fold (early_fold.hpp): present only on a run that asked for it.
                                (job.out.us.early_fold_mode == 0
                                     ? std::string{}
                                     : ",\"early_fold_mode\":" + std::to_string(job.out.us.early_fold_mode) +
                                           ",\"early_fold_started\":" + std::to_string(job.out.us.early_fold_started) +
                                           ",\"early_fold_used\":" + std::to_string(job.out.us.early_fold_used) +
                                           ",\"early_fold_redone\":" + std::to_string(job.out.us.early_fold_redone) +
                                           ",\"early_fold_late\":" + std::to_string(job.out.us.early_fold_late) +
                                           ",\"early_fold_hook_us\":" + std::to_string(job.out.us.early_fold_hook_us) +
                                           ",\"early_fold_snap_us\":" + std::to_string(job.out.us.early_fold_snap_us) +
                                           ",\"early_fold_work_us\":" + std::to_string(job.out.us.early_fold_work_us) +
                                           ",\"early_fold_wait_us\":" + std::to_string(job.out.us.early_fold_wait_us) +
                                           ",\"early_fold_writers\":" + std::to_string(job.out.us.early_fold_writers) +
                                           ",\"early_fold_unknown\":" + std::to_string(job.out.us.early_fold_unknown) +
                                           ",\"early_fold_unknown_begin\":" + std::to_string(job.out.us.early_fold_unknown_begin) +
                                           ",\"early_fold_pf_skip\":" + std::to_string(job.out.us.early_fold_pf_skip) +
                                           ",\"fold_warm_slots\":" + std::to_string(job.out.us.fold_warm_slots) +
                                           ",\"early_fold_awaited\":" + std::to_string(job.out.us.early_fold_awaited) +
                                           ",\"early_fold_await_slots\":" + std::to_string(job.out.us.early_fold_await_slots) +
                                           ",\"early_fold_await_work_us\":" + std::to_string(job.out.us.early_fold_await_work_us) +
                                           ",\"early_fold_await_busy\":" + std::to_string(job.out.us.early_fold_await_busy) +
                                           // Plan 6 idea 0: the largest awaited fold's slots by their
                                           // writer's kind, and plan 6 §3's folds redone under parts.
                                           ",\"early_fold_await_slots_cap\":" + std::to_string(job.out.us.early_fold_await_slots_cap) +
                                           ",\"early_fold_await_slots_nocap\":" + std::to_string(job.out.us.early_fold_await_slots_nocap) +
                                           ",\"early_fold_parts_unclean\":" + std::to_string(job.out.us.early_fold_parts_unclean)) +
                                // --witness-defer: "wit_defer" 1 when this block's witness is built after the reply; the
                                // previous block's deferred assembly: "wit_defer_mode" (0 none, 1 built, 3 failed), its us and bytes.
                                ",\"wit_defer\":" + std::to_string(job.out.us.wit_defer) +
                                ",\"wit_defer_mode\":" + std::to_string(job.out.us.wit_defer_mode) +
                                ",\"wit_defer_us\":" + std::to_string(job.out.us.wit_defer_us) +
                                ",\"wit_defer_bytes\":" + std::to_string(job.out.us.wit_defer_bytes) +
                                ",\"release\":" + std::to_string(job.out.us.release) +
                                ",\"stage\":" + std::to_string(job.out.us.stage) +
                                // --root-writes-only: this block's pre-reply fold, then the previous
                                // block's after-reply check (once its commit thread was joined).
                                ",\"rwo\":" + std::to_string(job.out.us.rwo) +
                                ",\"rwo_nodes_before\":" + std::to_string(job.out.us.rwo_nodes_before) +
                                ",\"rwo_late_us\":" + std::to_string(job.out.us.rwo_late_us) +
                                ",\"rwo_nodes_after\":" + std::to_string(job.out.us.rwo_nodes_after) +
                                ",\"rwo_wit_nodes\":" + std::to_string(job.out.us.rwo_wit_nodes) +
                                ",\"rwo_root_bad\":" + std::to_string(job.out.us.rwo_root_bad) +
                                ",\"rwo_ws_us\":" + std::to_string(job.out.us.rwo_ws_us) +
                                ",\"rwo_undo_us\":" + std::to_string(job.out.us.rwo_undo_us) +
                                ",\"rwo_body_us\":" + std::to_string(job.out.us.rwo_body_us) +
                                ",\"rwo_ws_put\":" + std::to_string(job.out.us.rwo_ws_put) +
                                ",\"rwo_ws_unlink\":" + std::to_string(job.out.us.rwo_ws_unlink) +
                                // The device inflight meter's samples (--detail).
                                crit_json +
                                // --warm-reads late: the previous block's read-only paths warmed before that check.
                                ",\"warm_late_keys\":" + std::to_string(job.out.us.warm_late_keys) +
                                ",\"warm_late_us\":" + std::to_string(job.out.us.warm_late_us) +
                                // Plan 4 clocks: exec tail, finish_deferred, execute() entry/exit, --p4-double-read.
                                p4_parts_json(job.out) +
                                ",\"commit\":" + std::to_string(job.out.us.commit) +
                                // The speculative workers' trie-path warming (warm_queue.hpp), which ends before
                                // the re-speculation's and the serial pass's figures.
                                ",\"warm_jobs\":" + std::to_string(job.out.us.warm_jobs) +
                                ",\"warm_distinct\":" + std::to_string(job.out.us.warm_distinct) +
                                ",\"warm_done\":" + std::to_string(job.out.us.warm_done) +
                                ",\"warm_threads\":" + std::to_string(job.out.us.warm_threads) +
                                ",\"warm_max\":" + std::to_string(job.out.us.warm_max) +
                                ",\"warm_mean\":" + std::to_string(job.out.us.warm_mean) +
                                ",\"warm_span\":" + std::to_string(job.out.us.warm_span) +
                                ",\"warm_tail\":" + std::to_string(job.out.us.warm_tail) +
                                ",\"warm_width\":" + std::to_string(job.out.us.warm_width) +
                                ",\"warm_peak\":" + std::to_string(job.out.us.warm_peak) +
                                // --warm-yield: the drains' time in the switch's way, the paths it left, the reads in
                                // flight when it went on.
                                ",\"warm_yield_us\":" + std::to_string(job.out.us.warm_yield_us) +
                                ",\"warm_yield_jobs\":" + std::to_string(job.out.us.warm_yield_jobs) +
                                ",\"warm_yield_bypass\":" + std::to_string(job.out.us.warm_yield_bypass) +
                                // --warm-reads: the paths of each class and the warming threads' own faults over each
                                // class's pre-reply drain.
                                ",\"warm_ro_keys\":" + std::to_string(job.out.us.warm_ro_keys) +
                                ",\"warm_wr_keys\":" + std::to_string(job.out.us.warm_wr_keys) +
                                ",\"warm_ro_mf\":" + std::to_string(job.out.us.warm_ro_mf) +
                                ",\"warm_wr_mf\":" + std::to_string(job.out.us.warm_wr_mf) +
                                // The re-speculation (respec.hpp); its r3 members are there only when the
                                // block ran a third round.
                                respec_parts_json(job.out) +
                                // The serial pass's meter, after the last of the parts: ",\"ser_*\":N" members.
                                serial_parts_json(job.out) + "}"
                                     : std::string{}) +
                                "}" +
                                // "majflt": the process's major page faults per stretch (the cold
                                // reads of the mmap'd database).
                                ",\"majflt\":{\"total\":" + std::to_string(job.out.majflt.total) +
                                ",\"spec\":" + std::to_string(job.out.majflt.spec) +
                                ",\"serial\":" + std::to_string(job.out.majflt.serial) +
                                ",\"prefetch\":" + std::to_string(job.out.majflt.prefetch) +
                                ",\"fold\":" + std::to_string(job.out.majflt.fold) +
                                ",\"witness\":" + std::to_string(job.out.majflt.witness) +
                                ",\"rest\":" + std::to_string(job.out.majflt.rest()) +
                                ",\"engine\":" + std::to_string(job.out.majflt.engine) + "}" +
                                // "io": storage bytes read over majflt.total's window; absent without /proc.
                                (job.out.io.ok ? ",\"io\":{\"rbytes\":" + std::to_string(job.out.io.rbytes) + "}"
                                               : std::string{}) +
                                // The steady point that the commit behind this block made
                                // (Options::sync_every), only when it ran one (steady_sync_json);
                                // then the line object's own close.
                                steady_sync_json(job.out) + "}");
}
// The post-execute bookkeeping, engine thread (--note-after-reply off) or note worker (on):
// the cgroup probe and the notes for every status, then a VALID block's pool marks and line.
void EngineApi::note_head(BlockPipeline::Outcome& o, bool detail,
                          std::chrono::steady_clock::time_point from,
                          const std::function<void(const BlockPipeline::Outcome&)>& observer, uint32_t& post_us) {
    if (detail) {
        // --log-detail (§1.7.4): the container's own cgroup counters, read after the
        // block's work (the line prints them): the deltas over this block. Nothing is
        // read with the flag off.
        const auto t_probe = std::chrono::steady_clock::now();
        o.refault = pipe_.take_refault(&o.mem);
        o.us.note_probe_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t_probe).count());
    }
    note_reads(o);
    if (observer) observer(o);
    post_us = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - from).count());
}

void EngineApi::note_valid_tail(NoteJob& job) {
    const auto t1 = std::chrono::steady_clock::now();
    if (pool_ != nullptr) pool_->forget_included(job.pool_included);
    pipe_.note_pool_settled(job.head_number);
    const auto t2 = std::chrono::steady_clock::now();
    job.out.us.note_pool_us = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t2 - t1).count());
    print_valid_line(job);
    job.out.us.note_line_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - t2).count());
    if (!job.posted) {
        // This line is the reply's: the server stamps its write for the next line
        // (posted: the line is the note worker's, and the reply is already out).
        cl_stamps.block = job.head_number;
    }
    if (job.posted)  // the off arm ran this before the reply: its cost is in note_us/payload_us, not after
        job.out.us.note_after_us =
            job.out.us.note_post_us + job.out.us.note_pool_us + job.out.us.note_line_us;
}

void EngineApi::note_work(NoteJob& job) {
    const auto from = job.posted ? std::chrono::steady_clock::now() : job.t_exec_ret;
    note_head(job.out, job.detail, from, job.observer, job.out.us.note_post_us);
    if (job.valid) note_valid_tail(job);
}

BlockPipeline::Outcome EngineApi::execute_locked(Block&& b, bool catchup) {
    const auto hash = b.header.hash();  // before the block is moved from
    std::lock_guard lk{mu_};
    auto out = pipe_.execute(std::move(b), nullptr, catchup);
    note_reads(out);
    // Canonical now: a copy kept for a forkchoiceUpdated is of no use (and would be found before the database's).
    if (out.status == BlockPipeline::Outcome::Status::kValid) side_.settled(hash);
    return out;
}

//! The database must be at the head before anything decides on it: a batched
//! catch-up's blocks are still in the overlay, and a payload that extends the
//! head commits on top of them (mdbx refuses a gap, and the head it checks is
//! the overlay's). mu_ held; the flush runs on the batch's own thread, which
//! waits for nothing here. In no-commit mode: nothing, by design.
Result<void> EngineApi::flush_batch_locked() {
    if (!pipe_.batch_active() || pipe_.batch_never_commit() || pipe_.batch_pending_blocks() == 0) return {};
    return pipe_.flush_batch();
}

Result<void> EngineApi::flush_batch() {
    std::lock_guard lk{mu_};
    return flush_batch_locked();
}

std::optional<Error> EngineApi::arm_batch_landing() {
    std::lock_guard lk{mu_};
    if (!pipe_.batch_active() || pipe_.batch_never_commit()) return std::nullopt;
    // A flush that failed stands with its error set and its thread asleep until
    // someone takes it. The next block's start normally does; a parked loop has
    // no next block, so nothing else would ever surface it -- and a batch that
    // cannot land while nobody takes its error is the same permanent SYNCING this
    // call exists to remove. The take abandons it and puts the head back to the
    // database's, so the catch-up re-executes what it dropped.
    if (auto e = pipe_.reap_batch_error()) return e;
    // Armed under the lock, waited for nowhere: mu_ is released before the first
    // chunk commits, so the requests that a parked catch-up used to lock out for
    // the whole backlog (114-221 s on bench2) are answered while it drains.
    pipe_.arm_flush_batch();
    return std::nullopt;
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

Result<void> EngineApi::unwind_nolock(uint64_t block, std::vector<BlockPtr>* unwound) {
    if (auto s = pipe_.sync(); !s) return s;
    // The database is at the head now. What the unwind takes off the chain is read back first (and its read snapshot
    // closed: the write below needs the thread to hold none).
    keep_canonical_nolock(block, unwound);
    // The head the caches are tagged with, and what the unwind does to them:
    // with --cache-targeted-unwind, only the keys the rolled-back blocks'
    // undo records name are brought back to what the database is restored
    // to, after the unwind has landed; without it, nothing the caches hold
    // may survive either write, whether or not the unwind commits.
    const auto tagged = pipe_.head();
    // The write transaction comes before the caches are dropped: the no-commit
    // mode refuses it (never_commit) and answers the caller without having
    // invalidated anything -- an FCU below the head in that mode is SYNCING
    // and nothing anywhere is written, not even a cache clear.
    auto txn = db_.begin_write();
    if (!txn) return std::unexpected(txn.error());
    if (!pipe_.cache_targeted_unwind()) {
        pipe_.invalidate_shared_nodes();
        pipe_.invalidate_flat_cache();
    }
    std::vector<UndoRecord> undo_records;
    if (pipe_.cache_targeted_unwind()) undo_records.reserve(8);
    // The head the records start at is the database's, not the pipeline's idea
    // of it: what caches_unwound() compares the caches' tags against.
    uint64_t old_head = 0;
    if (auto r = db_.unwind_to(*txn, block, pipe_.cache_targeted_unwind() ? &undo_records : nullptr);
        !r) {
        return std::unexpected(r.error());
    } else {
        old_head = *r;
    }
    if (auto r = txn->commit(); !r) return std::unexpected(r.error());
    // The blocks above `block` are off the canonical chain. Their witnesses
    // describe a branch that is gone, and must not be served for those heights
    // (nor outlive a restart, nor be found first once the new branch's blocks are
    // stored beside them). Every path that rolls the chain back comes through
    // here: a payload on a shallow fork, and the catch-up thread's reconcile.
    WitnessStore::unwound_to(block);
    if (pipe_.cache_targeted_unwind()) pipe_.caches_unwound(undo_records, old_head, tagged.hash);
    pipe_.refresh_head();
    return {};
}

Result<void> EngineApi::unwind_locked(uint64_t block) {
    std::lock_guard lk{mu_};
    return unwind_nolock(block);
}

EngineApi::UnwindIf EngineApi::unwind_if_head_locked(const evmc::bytes32& expected_head, uint64_t target,
                                                     const evmc::bytes32& target_hash) {
    std::lock_guard lk{mu_};
    if (pipe_.head().hash != expected_head) return UnwindIf::kHeadMoved;
    // The database must be at the head before anything is read from it, and a commit that failed puts the head back.
    if (auto s = pipe_.sync(); !s) return UnwindIf::kFailed;
    const auto head = pipe_.head();
    if (head.hash != expected_head) return UnwindIf::kHeadMoved;
    {
        auto rt = db_.begin_read();
        if (!rt) return UnwindIf::kFailed;
        if (!canonical_in_window(*rt, head, target_hash, target)) return UnwindIf::kNotCanonical;
    }  // the snapshot is closed before the unwind opens its write transaction
    if (auto r = unwind_nolock(target); !r) return UnwindIf::kFailed;
    return UnwindIf::kUnwound;
}

//! The number of blocks a forkchoiceUpdated executes, or unwinds, in one call. The call holds the engine's mutex and the
//! consensus client times it out in seconds; a reorg of this depth does not happen on mainnet, and one beyond it is the
//! catch-up thread's to follow.
constexpr size_t kMaxSyncReorgBlocks = 32;

struct EngineApi::Join {
    enum class How {
        kNoEntry,       //!< the tip is not among the kept blocks
        kJoined,        //!< `path` hangs from the canonical block (anchor_number, anchor_hash)
        kBad,           //!< a block of the chain is known to be invalid (bad_hash; bad_lvh is the latest valid hash above it)
        kMissing,       //!< an ancestor is neither kept nor canonical (missing_hash, block number missing_number)
        kInconsistent,  //!< the numbers of the chain do not follow each other
    } how{How::kNoEntry};
    uint64_t anchor_number{0};
    evmc::bytes32 anchor_hash{};
    std::vector<SideChains::Entry> path;  //!< oldest first, the tip last
    evmc::bytes32 bad_hash{}, bad_lvh{};
    evmc::bytes32 missing_hash{};
    uint64_t missing_number{0};
};

bool EngineApi::canonical_in_window(const HostDb::Txn& rt, const BlockPipeline::HeadInfo& head,
                                    const evmc::bytes32& hash, uint64_t number) const {
    if (number >= head.number) return false;
    // The same bound unwind_to enforces: past it the block cannot be reached, whatever the index says.
    if (head.number - number > db_.options().retention) return false;
    const auto c = db_.get_canonical(rt, number);
    return c && *c == hash;
}

EngineApi::Join EngineApi::join_nolock(const HostDb::Txn& rt, const BlockPipeline::HeadInfo& head,
                                       const evmc::bytes32& tip) const {
    Join j;
    auto cur = side_.find(tip);
    if (!cur) return j;
    const size_t limit = side_.max_blocks() + 1;
    for (;;) {
        if (const auto lvh = side_.bad(cur->hash)) {
            j.how = Join::How::kBad;
            j.bad_hash = cur->hash;
            j.bad_lvh = *lvh;
            return j;
        }
        j.path.push_back(*cur);
        if (cur->number == 0 || j.path.size() > limit) {
            j.how = Join::How::kInconsistent;
            return j;
        }
        // An invalid block is not kept (mark_bad drops it), so a block built on one finds its parent here, not above.
        if (const auto lvh = side_.bad(cur->parent)) {
            j.how = Join::How::kBad;
            j.bad_hash = cur->parent;
            j.bad_lvh = *lvh;
            return j;
        }
        const uint64_t parent_number = cur->number - 1;
        if (cur->parent == head.hash) {
            // On our head: a plain extension, nothing to undo.
            if (cur->number != head.number + 1) {
                j.how = Join::How::kInconsistent;
                return j;
            }
            j.anchor_number = head.number;
            j.anchor_hash = head.hash;
            break;
        }
        if (canonical_in_window(rt, head, cur->parent, parent_number)) {
            j.anchor_number = parent_number;
            j.anchor_hash = cur->parent;
            break;
        }
        auto next = side_.find(cur->parent);
        if (!next) {
            j.how = Join::How::kMissing;
            j.missing_hash = cur->parent;
            j.missing_number = parent_number;
            return j;
        }
        if (next->number != parent_number) {
            j.how = Join::How::kInconsistent;
            return j;
        }
        cur = std::move(next);
    }
    j.how = Join::How::kJoined;
    std::reverse(j.path.begin(), j.path.end());
    return j;
}

void EngineApi::keep_canonical_nolock(uint64_t target, std::vector<BlockPtr>* pinned) {
    const auto head = pipe_.head();
    if (target >= head.number) return;  // nothing leaves the chain (and unwind_to refuses a target above the head)
    // More than the cache can hold: a part of the chain connects to nothing, so none of it is worth the reads.
    if (head.number - target > side_.max_blocks()) return;
    auto rt = db_.begin_read();
    if (!rt) return;
    std::vector<std::pair<BlockPtr, evmc::bytes32>> got;
    got.reserve(static_cast<size_t>(head.number - target));
    size_t bytes = 0;
    for (uint64_t n = target + 1; n <= head.number; ++n) {
        const auto hash = db_.get_canonical(*rt, n);
        const auto header_rlp = db_.get_header_rlp(*rt, n);
        if (!hash || !header_rlp) return;
        // The body rides the commit of the block, and a block committed by a range apply, or by a version of the node
        // from before the bodies, has none: it cannot be executed again from here, and a chain that has a hole cannot.
        const auto body_rlp = db_.get_body_rlp(*rt, *hash);
        if (!body_rlp) return;
        auto blk = std::make_shared<Block>();
        ByteView hv{*header_rlp};
        if (!silkworm::rlp::decode(hv, blk->header)) return;
        silkworm::BlockBody body;
        ByteView bv{*body_rlp};
        if (!silkworm::rlp::decode(bv, body)) return;
        static_cast<silkworm::BlockBody&>(*blk) = std::move(body);
        if (blk->header.hash() != *hash) return;
        bytes += SideChains::approx_bytes(*blk);
        if (bytes > side_.max_bytes()) return;
        got.emplace_back(std::move(blk), *hash);
    }
    rt->abort();
    for (auto& [b, hash] : got) {
        side_.put(b, hash);
        if (pinned != nullptr) pinned->push_back(b);
    }
}

BlockPipeline::Outcome EngineApi::execute_side_nolock(Block&& blk) {
    std::vector<evmc::bytes32> included;
    std::vector<uint8_t> stamped;  // --log-detail (§1.7.2): the pool-stamped marks, by transaction
    if (pool_ != nullptr) {
        // The senders it has recovered, and what it holds of the block's transactions. What it pre-executed (`warmed`) was
        // run on another head than this block's parent: not for this block.
        std::vector<evmc::bytes32> warmed;
        pool_->stamp_block(blk, pipe_.head().number, &warmed, &included,
                           pipe_.config().log_detail ? &stamped : nullptr);
    }
    auto out = pipe_.execute(std::move(blk), nullptr, false, pipe_.config().log_detail ? &stamped : nullptr);
    note_reads(out);
    if (out.status == BlockPipeline::Outcome::Status::kValid && pool_ != nullptr) pool_->forget_included(included);
    pipe_.note_pool_settled(pipe_.head().number);
    return out;
}

bool EngineApi::restore_nolock(const BlockPipeline::HeadInfo& original, uint64_t anchor_number,
                               const std::vector<BlockPtr>& originals) {
    if (pipe_.head().hash == original.hash) return true;
    if (pipe_.head().number > anchor_number) {
        // What the new branch got executed before it failed. (They are kept in the side chains on the way: the CL may go
        // on to name one of them.)
        if (auto r = unwind_nolock(anchor_number); !r) return false;
    }
    if (pipe_.head().number != anchor_number) return false;
    for (const auto& b : originals) {
        Block copy = *b;
        if (execute_side_nolock(std::move(copy)).status != BlockPipeline::Outcome::Status::kValid) return false;
    }
    return pipe_.head().hash == original.hash;
}

void EngineApi::log_limited(std::string_view kind, const std::string& members, RateLimiter* limiter) {
    uint64_t dropped = 0;
    if (!(limiter != nullptr ? *limiter : limiter_).allow(kind, &dropped)) return;
    std::string line = "{" + members;
    if (dropped != 0) line += ",\"suppressed\":" + std::to_string(dropped);
    line += "}";
    sys_println(line);
}

json EngineApi::side_payload_nolock(Block&& blk, const evmc::bytes32& claimed, const BlockPipeline::HeadInfo& head) {
    const uint64_t number = blk.header.number;
    const evmc::bytes32 parent = blk.header.parent_hash;
    auto describe = [&](const char* status, const std::string& why) {
        return "\"newPayload\":\"" + std::string{status} + "\",\"block\":" + std::to_string(number) + ",\"hash\":\"" +
               hex_of(claimed) + "\",\"parent\":\"" + hex_of(parent) + "\",\"head\":" + std::to_string(head.number) +
               ",\"side\":" + std::to_string(side_.size()) + (why.empty() ? std::string{} : ",\"why\":\"" + why + "\"");
    };
    auto invalid = [&](const std::optional<evmc::bytes32>& lvh, const std::string& why) {
        ++invalid_;
        log_limited("np_invalid", describe("INVALID", why));
        return payload_status("INVALID", lvh, why);
    };

    // A repeat of our own head: the CL sends again what it has been told is VALID.
    if (claimed == head.hash) {
        log_limited("np_known", "\"newPayload\":\"known\",\"block\":" + std::to_string(number));
        return payload_status("VALID", claimed);
    }
    if (const auto lvh = side_.bad(claimed)) return invalid(*lvh, "block is known to be invalid");
    if (const auto lvh = side_.bad(parent)) {
        // Built on an invalid block: INVALID with the same latest valid hash, and it is remembered as invalid too.
        side_.mark_bad(claimed, *lvh);
        return invalid(*lvh, "ancestor " + hex_of(parent) + " is invalid");
    }

    // What the database says, from one snapshot that is closed before anything else touches it.
    bool known = false;
    bool parent_canonical = false;
    uint64_t parent_number = 0;
    Join join;
    {
        auto rt = db_.begin_read();
        if (!rt) {
            ++syncing_;
            return payload_status("SYNCING", std::nullopt);
        }
        // A payload for a block we already hold as canonical is not a fork, it is a repeat: Lighthouse re-sends old
        // payloads, and on 2026-10-15 one such repeat for a block 32 behind the head was taken for a fork and unwound 32
        // valid blocks. VALID, and nothing is touched. (The rows behind the head are all committed: the commit that may
        // still be running is the head's own.)
        if (number < head.number) {
            const auto c = db_.get_canonical(*rt, number);
            known = c && *c == claimed;
        }
        if (!known) {
            auto pn = db_.block_number_by_hash(*rt, parent);
            // The head's own commit may still be running, and it deletes the index entry at head.number - retention with
            // the undo record it prunes (commit_block). head is read before that commit lands, so an entry at exactly that
            // number is one the snapshot below it still shows: past it the entry is gone and the parent is not held either
            // way. Answer the post-commit one -- SYNCING, with the payload kept, so that the forkchoiceUpdated that names
            // it (which reads the canonical row, not this index) still goes.
            if (pn && *pn + db_.options().retention == head.number) pn.reset();
            if (pn && canonical_in_window(*rt, head, parent, *pn)) {
                parent_canonical = true;
                parent_number = *pn;
            } else {
                join = join_nolock(*rt, head, parent);
            }
        }
    }
    if (known) {
        log_limited("np_known", "\"newPayload\":\"known\",\"block\":" + std::to_string(number));
        return payload_status("VALID", claimed);
    }

    // Does it extend the canonical chain through blocks we hold? Not a block we can execute -- its parent is not our head
    // -- so ACCEPTED, which the spec gives a payload that does not extend the canonical chain and has not been validated.
    bool accepted = false;
    std::string why;
    if (parent_canonical) {
        if (number != parent_number + 1) return invalid(parent, "block number is not its parent's plus one");
        accepted = true;
    } else {
        switch (join.how) {
            case Join::How::kJoined:
                if (number != join.path.back().number + 1) {
                    return invalid(std::nullopt, "block number is not its parent's plus one");
                }
                accepted = true;
                break;
            case Join::How::kBad:
                side_.mark_bad(claimed, join.bad_lvh);
                return invalid(join.bad_lvh, "ancestor " + hex_of(join.bad_hash) + " is invalid");
            case Join::How::kMissing:
                why = "ancestor " + hex_of(join.missing_hash) + " (block " + std::to_string(join.missing_number) +
                      ") is not held";
                break;
            case Join::How::kInconsistent: why = "ancestry does not number consistently"; break;
            case Join::How::kNoEntry: why = "parent unknown"; break;
        }
    }

    // Kept either way: ACCEPTED so that a forkchoiceUpdated can execute it, SYNCING in case its ancestry arrives. One
    // below the undo window can never be reached by an unwind, and is not kept.
    const bool reachable = number + db_.options().retention >= head.number;
    if (reachable) {
        if (side_.put(std::make_shared<const Block>(std::move(blk)), claimed) == SideChains::Put::kTooBig) {
            log_limited("np_big", "\"newPayload\":\"not kept\",\"block\":" + std::to_string(number) +
                                      ",\"why\":\"larger than the side-chain bound\"");
        }
    }
    if (accepted) {
        ++accepted_;
        log_limited("np_accepted", describe("ACCEPTED", ""));
        return payload_status("ACCEPTED", std::nullopt);
    }
    ++syncing_;
    log_limited("np_syncing", describe("SYNCING", why));
    return payload_status("SYNCING", std::nullopt);
}

json EngineApi::forkchoice_to_nolock(const evmc::bytes32& want, const BlockPipeline::HeadInfo& head) {
    auto syncing = [&](const std::string& why) {
        ++syncing_;
        log_limited("fcu_syncing", "\"forkchoiceUpdated\":\"SYNCING\",\"head_hash\":\"" + hex_of(want) + "\",\"head\":" +
                                       std::to_string(head.number) + ",\"why\":\"" + why +
                                       "\",\"side\":" + std::to_string(side_.size()));
        return payload_status("SYNCING", std::nullopt);
    };

    // A head that was found invalid (or is built on a block that was) is INVALID whether or not it is kept.
    if (const auto lvh = side_.bad(want)) {
        ++invalid_;
        log_limited("fcu_invalid", "\"forkchoiceUpdated\":\"INVALID\",\"head_hash\":\"" + hex_of(want) +
                                       "\",\"lvh\":\"" + hex_of(*lvh) + "\"");
        return payload_status("INVALID", *lvh, "block is known to be invalid");
    }

    // What the database and the kept blocks say about `want`, from a snapshot that is closed before anything is changed.
    bool ancestor = false;
    Join join;
    {
        auto rt = db_.begin_read();
        if (!rt) return syncing("database unavailable");
        auto n = db_.block_number_by_hash(*rt, want);
        // The same boundary as side_payload_nolock: the entry at head.number - retention is the one the head's own commit
        // deletes, and this snapshot may still be from before it. An ancestor the CL names there answers SYNCING in both
        // phases (past the commit the entry is gone, and the head is then unknown); the head stays either way.
        if (n && *n + db_.options().retention == head.number) n.reset();
        if (n && canonical_in_window(*rt, head, want, *n)) {
            ancestor = true;
        } else {
            join = join_nolock(*rt, head, want);
        }
    }
    if (ancestor) {
        // The spec lets the EL skip the update when the head the CL names is an ancestor of its own, and answer VALID with
        // that hash: a CL that is behind (it restarted, it re-sends) names exactly such blocks, and unwinding for it would
        // throw away valid blocks. The head stays; the next payload on the CL's branch is ACCEPTED, and the forkchoice
        // update that names it moves us.
        log_limited("fcu_ancestor", "\"forkchoiceUpdated\":\"VALID\",\"head_hash\":\"" + hex_of(want) +
                                        "\",\"head\":" + std::to_string(head.number) +
                                        ",\"note\":\"an ancestor of our head: the head stays\"");
        return payload_status("VALID", want);
    }
    switch (join.how) {
        case Join::How::kNoEntry: return syncing("head unknown");
        case Join::How::kMissing:
            return syncing("ancestor " + hex_of(join.missing_hash) + " (block " + std::to_string(join.missing_number) +
                           ") is not held");
        case Join::How::kInconsistent: return syncing("ancestry does not number consistently");
        case Join::How::kBad:
            ++invalid_;
            log_limited("fcu_invalid", "\"forkchoiceUpdated\":\"INVALID\",\"head_hash\":\"" + hex_of(want) +
                                           "\",\"invalid\":\"" + hex_of(join.bad_hash) + "\",\"lvh\":\"" +
                                           hex_of(join.bad_lvh) + "\"");
            return payload_status("INVALID", join.bad_lvh, "ancestor " + hex_of(join.bad_hash) + " is invalid");
        case Join::How::kJoined: break;
    }
    const uint64_t unwind_depth = head.number - join.anchor_number;
    if (join.path.size() > kMaxSyncReorgBlocks || unwind_depth > kMaxSyncReorgBlocks) {
        return syncing("a reorg of " + std::to_string(join.path.size()) + " blocks from " +
                       std::to_string(unwind_depth) + " back is left to the catch-up");
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<BlockPtr> originals;  // oldest first: what a failed reorg puts back (and what keeps them alive until then)
    if (unwind_depth > 0) {
        if (auto r = unwind_nolock(join.anchor_number, &originals); !r) {
            // A failed unwind is one aborted transaction: the database is as it was.
            sys_println("{\"reorg\":\"failed\",\"stage\":\"unwind\",\"to\":" + std::to_string(join.anchor_number) +
                        ",\"error\":\"" + to_string(r.error()) + "\",\"head\":" + std::to_string(pipe_.head().number) +
                        "}");
            return syncing(std::string{"cannot unwind to "} + std::to_string(join.anchor_number) + ": " +
                           to_string(r.error()));
        }
    }

    struct Failure {
        bool invalid{false};
        evmc::bytes32 lvh{};
        evmc::bytes32 hash{};
        uint64_t number{0};
        std::string error;
    };
    std::optional<Failure> failure;
    for (const auto& e : join.path) {
        Block copy = *e.block;  // a copy: the entry stays, so that a reorg back to this branch can use it
        auto out = execute_side_nolock(std::move(copy));
        if (out.status == BlockPipeline::Outcome::Status::kValid) {
            side_.settled(e.hash);  // canonical now
            continue;
        }
        Failure f;
        f.hash = e.hash;
        f.number = e.number;
        if (out.status == BlockPipeline::Outcome::Status::kInvalid) {
            f.invalid = true;
            f.lvh = out.latest_valid_hash;  // the block's parent: the last valid block on this branch
            f.error = out.validation_error;
            side_.mark_bad(e.hash, f.lvh);
        } else {
            // Our own fault (a missing node, the database), or a parent that is not the head: never INVALID.
            f.error = out.status == BlockPipeline::Outcome::Status::kSyncing
                          ? std::string{"parent is not the head"}
                          : std::string{"internal error: "} + to_string(out.internal);
        }
        failure = std::move(f);
        break;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

    if (!failure && unwind_depth == 0) {
        // The kept blocks sat on the head: the node is on, not on another branch (a CL that sent payloads while we were
        // behind, and names the last). Not a reorg.
        const auto now = pipe_.head();
        log_limited("fcu_extended",
                    "\"forkchoiceUpdated\":\"extended\",\"from\":" + std::to_string(head.number) + ",\"to\":" +
                        std::to_string(now.number) + ",\"to_hash\":\"" + hex_of(now.hash) + "\",\"executed\":" +
                        std::to_string(join.path.size()) + ",\"ms\":" + std::to_string(ms));
        return payload_status("VALID", want);
    }
    if (!failure) {
        ++shallow_reorgs_;
        const auto now = pipe_.head();
        log_limited("reorg",
                    "\"reorg\":\"forkchoice\",\"from\":" + std::to_string(head.number) + ",\"from_hash\":\"" +
                        hex_of(head.hash) + "\",\"to\":" + std::to_string(now.number) + ",\"to_hash\":\"" +
                        hex_of(now.hash) + "\",\"anchor\":" + std::to_string(join.anchor_number) +
                        ",\"unwound\":" + std::to_string(unwind_depth) + ",\"executed\":" +
                        std::to_string(join.path.size()) + ",\"ms\":" + std::to_string(ms),
                    &reorg_limiter_);
        return payload_status("VALID", want);
    }

    // The branch failed. Put the node back where the CL last had it: the head it was told was VALID.
    const bool restored = restore_nolock(head, join.anchor_number, originals);
    const auto now = pipe_.head();
    std::string on = "the anchor";
    if (now.hash == head.hash) {
        on = "the original branch";
    } else if (now.number > join.anchor_number) {
        const bool original = std::any_of(originals.begin(), originals.end(), [&](const BlockPtr& b) {
            return b->header.number == now.number && b->header.hash() == now.hash;
        });
        on = original ? "the original branch, behind its head" : "the new branch, short of the block that failed";
    }
    sys_println("{\"reorg\":\"failed\",\"block\":" + std::to_string(failure->number) + ",\"hash\":\"" +
                hex_of(failure->hash) + "\",\"status\":\"" + (failure->invalid ? "INVALID" : "SYNCING") +
                "\",\"error\":\"" + failure->error + "\",\"lvh\":" +
                (failure->invalid ? "\"" + hex_of(failure->lvh) + "\"" : std::string{"null"}) + ",\"restored\":" +
                (restored ? "true" : "false") + ",\"head\":" + std::to_string(now.number) + ",\"head_hash\":\"" +
                hex_of(now.hash) + "\",\"on\":\"" + on + "\",\"ms\":" + std::to_string(ms) + "}");
    if (failure->invalid) {
        ++invalid_;
        return payload_status("INVALID", failure->lvh, failure->error);
    }
    ++syncing_;
    return payload_status("SYNCING", std::nullopt);
}

std::string EngineApi::handle(std::string_view body) {
    const auto t_recv = std::chrono::steady_clock::now();
    // The CL-side legs the HTTP server stamped for this request (cl_stamps.hpp); zero
    // when the handler runs without the server (a test, a runner).
    const auto& cl = cl_stamps;
    // --prewake: the wake the server gave this request (prewake.hpp), zero without it. Taken
    // once and cleared, so a stamp can never leak into a later request or another test.
    PrewakeStamp pws = prewake_stamp;
    prewake_stamp = {};
    const bool stamped = cl.first_byte != ClStamps::clock::time_point{};
    const auto t_first_byte = stamped ? cl.first_byte : t_recv;
    // The JWT is checked from the headers, so its leg ends where the body's read begins.
    const uint32_t cl_jwt_us = stamped ? cl_us_between(cl.first_byte, cl.jwt_done) : 0;
    const uint32_t cl_read_us = stamped ? cl_us_between(cl.jwt_done, cl.body_done) : 0;
    // --engine-pin-first-byte: the arm the server drew (random) and what the pin cost, inside the read leg.
    const uint8_t pin_fb = cl.pin_draw;
    const uint32_t cl_pin_us = cl.pin_us;
    // --prewake's two legs: first byte -> wake (what the server spent before waking) and
    // wake -> this handler's entry (the lead the wake had before anything of the payload ran).
    const bool woken = pws.mode != 0 && pws.on != 0;
    const uint32_t prewake_wake_us = woken && stamped && pws.at >= cl.first_byte
                                        ? cl_us_between(cl.first_byte, pws.at) : 0;
    const uint32_t prewake_lead_us = woken && stamped && t_recv >= pws.at
                                        ? cl_us_between(pws.at, t_recv) : 0;
    // The fast parse (--payload-sax): one pass over the body, taking only what
    // the newPayload branch reads, so the body is never parsed whole into a DOM
    // (what the branch runs on is rebuilt from the strings the pass took -- a
    // request of a few members, not the payload's every hex field). Anything
    // else -- a batch, another method, no method, a repeated key, a shape this
    // does not expect, a value where a string should be -- gives up (sax_parse
    // answers false), and the body is parsed as it always was: the answers stay
    // the parser's own either way. The sniff is on the raw text, and only ever
    // widens what takes the slow path: a body that hides the method in an
    // escape sequence simply re-parses.
    // --payload-scan: one strict pass (np_scan.hpp) that feeds each transaction's hex to the front
    // pass as the scan reaches it. Anything it does not take goes to the parse below, whole.
    struct Feed final : NpScan::TxSink {
        BlockPipeline* pipe{nullptr};
        const NpScan* scan{nullptr};
        FrontPass pass;
        void begin(size_t n) override {
            // The payload's block number, f[4]: scanned before the transaction list opens. Anything
            // else than "0x" + hex digits leaves 0, and the pass then issues no certain keys.
            uint64_t number = 0;
            if (scan != nullptr && scan->f[4]) {
                std::string_view v = *scan->f[4];
                if (v.starts_with("0x") || v.starts_with("0X")) v.remove_prefix(2);
                if (!v.empty() && v.size() <= 16) {
                    for (const char c : v) {
                        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                        if (d < 0) {
                            number = 0;
                            break;
                        }
                        number = number * 16 + static_cast<uint64_t>(d);
                    }
                }
            }
            pass = pipe->front_stream_begin(n, number);
        }
        void tx(size_t i, std::string_view hex) override { pass.feed(i, hex); }
    };
    NpScan scan;
    Feed feed;
    feed.pipe = &pipe_;
    feed.scan = &scan;
    std::vector<Bytes> scan_raw;  // the transactions, decoded here when there is no streamed pass
    bool scanned = false;
    const bool is_new_payload = payload_scan_ && body.find("engine_newPayloadV") != std::string_view::npos;
    if (is_new_payload &&
        (!payload_scan_random_ || payload_scan_arm(scan_draws_.fetch_add(1, std::memory_order_relaxed)))) {
        scanned = scan.run(body, &feed);
        if (scanned && feed.pass.active()) {
            feed.pass.help();
            feed.pass.wait_hashes();
            scanned = !feed.pass.hex_bad();
        } else if (scanned) {
            scan_raw.resize(scan.txs.size());
            for (size_t i = 0; scanned && i < scan.txs.size(); ++i) scanned = hex_strict(scan.txs[i], scan_raw[i]);
        }
        if (!scanned) {
            feed.pass.abort_feed();
            feed.pass = FrontPass{};  // joined: nothing reads the body after this
        }
    }
    if (scanned) ++scan_fast_;

    NewPayloadSax sax;
    bool fast = false;
    if (!scanned && payload_sax_ && body.find("engine_newPayloadV") != std::string_view::npos) {
        // The method must be present: a body without one answers -32600 from
        // the DOM's own check, and the rebuilt request would say -32601.
        fast = json::sax_parse(body.begin(), body.end(), &sax) && sax.ok && !sax.method.empty();
    }
    if (fast) ++sax_fast_;

    if (scanned) {
        // The rebuild below takes the strings the scan found; the transactions ride feed.pass or scan_raw.
        sax.id = std::move(scan.id);
        sax.method = std::string{scan.method};
        sax.n_params = scan.n_params;
        for (size_t i = 0; i < scan.f.size(); ++i) {
            if (scan.f[i]) sax.f[i] = std::string{*scan.f[i]};
        }
        sax.have_wds = scan.have_wds;
        for (const auto& w : scan.wds) {
            auto& o = sax.wds.emplace_back();
            for (size_t i = 0; i < 4; ++i) {
                if (w[i]) o[i] = std::string{*w[i]};
            }
        }
        sax.have_vhs = scan.have_vhs;
        for (const auto v : scan.vhs) sax.vhs.emplace_back(v);
        if (scan.pbbr) sax.pbbr = std::string{*scan.pbbr};
        sax.have_requests = scan.have_requests;
        for (const auto r : scan.requests) sax.requests.emplace_back(r);
        fast = true;
    }

    json req;
    if (!fast) {
        try {
            req = json::parse(body);
        } catch (...) {
            return rpc_error(nullptr, -32700, "parse error").dump();
        }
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
                                     "engine_newPayloadV5",
                                     "engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4",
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
                silkworm::BlockBody bb;
                if (auto rlp = db_.get_body_rlp(*rt, h)) {
                    silkworm::ByteView v{*rlp};
                    if (!silkworm::rlp::decode(v, bb)) return nullptr;
                } else if (const auto kept = side_.find(h)) {
                    // Not in the database, but kept: a block of a branch we are not on, or one an unwind took off the chain
                    // (which deleted its body). The CL asks for the body of a block it has blinded.
                    bb = static_cast<const silkworm::BlockBody&>(*kept->block);
                } else {
                    return nullptr;
                }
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
        // The stateless input of a block: its witness -- the MFBD the Airbender
        // guest runs its stateless sanitize over, ~8 MB on a mainnet block --
        // out of the same retention window the diff port serves
        // (witness_store.hpp). A peer bridging a checkpoint up to the next
        // boundary asks for the block it holds, so it may name a hash; a
        // number names a height, and after a reorg two witnesses can share
        // one. Read-only: no pipeline lock, and the store copies outside its
        // own, so an executing payload is not delayed by one.
        if (m == "statelessInputBytes") {
            if (!witness_store_) return rpc_error(id, -32601, "no witness source");
            if (!params.is_array() || params.size() != 1 || !params[0].is_string()) {
                return rpc_error(id, -32602, "invalid params");
            }
            // One string carries either id: 32 bytes is a block hash, and no
            // QUANTITY is that wide (hex_u64 reads at most 8), so a number
            // never lands on the hash path by accident.
            const auto id_bytes = hex_data(params[0]);
            std::optional<evmc::bytes32> hash;
            std::optional<uint64_t> number;
            if (id_bytes && id_bytes->size() == 32) {
                hash = hex_hash(params[0]);
            } else {
                number = hex_u64(params[0]);
            }
            if (!hash && !number) return rpc_error(id, -32602, "invalid params");
            if (hash) {
                // The height comes from the database's hash index, which holds
                // the canonical chain over the unwind window and nothing else:
                // a hash it does not answer is a block we cannot serve from.
                auto rt = db_.begin_read();
                if (!rt) return rpc_error(id, -32000, "database unavailable");
                number = db_.block_number_by_hash(*rt, *hash);
                if (!number) return rpc_error(id, -32004, "unknown block");
            }
            const auto w = witness_store_->get(*number);
            if (!w) return rpc_error(id, -32004, "witness not retained");
            if (hash) {
                // The bytes kept at that height must be for the block asked
                // for, not merely at its height (witness_block reads which one
                // they are for out of the MFBD's first header): the loser of a
                // reorg leaves its number occupied until evicted, and handing
                // the caller that witness for the winner's hash would send the
                // guest a stateless input that does not end at the block it
                // must prove. A mismatch is the same miss as a hash the index
                // does not know, and -32004 is the diff API's code for outside
                // retention -- the 416 the GET routes answer.
                const auto wb = witness_block(ByteView{w->data(), w->size()});
                if (!wb || wb->hash != *hash) return rpc_error(id, -32004, "unknown block");
            }
            return rpc_ok(id, "0x" + silkworm::to_hex(ByteView{w->data(), w->size()}));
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

        // V1/V2 are the same handler with fewer parameters: a pre-Cancun
        // payload carries no versioned hashes, no parent beacon root and no
        // requests, and the code below takes each of those from a parameter
        // that is simply absent. They are not advertised (exchangeCapabilities
        // lists V3/V4); the engine EEST fixtures use them for their pre-Cancun
        // forks and a node that cannot answer what it can execute is the less
        // honest answer.
        if (m == "engine_newPayloadV1" || m == "engine_newPayloadV2" ||
            m == "engine_newPayloadV3" || m == "engine_newPayloadV4" ||
            m == "engine_newPayloadV5") {
            if (!params.is_array() || params.empty()) {
                return rpc_error(id, -32602, "invalid params");
            }
            const int version = m.back() - '0';
            // The parameters the version defines: V1/V2 take the payload alone,
            // V3 adds the expected blob versioned hashes and the parent beacon
            // block root, V4 the execution request list, V5 the Amsterdam
            // payload structure (the same four parameters; the new fields ride
            // inside the payload) (execution-apis cancun/prague/amsterdam.md;
            // "any field having null value MUST be considered as not provided").
            // A missing one is invalid params before any fork or payload
            // question is asked.
            const size_t need = version >= 4 ? 4 : version >= 3 ? 3 : 1;
            if (params.size() < need) {
                return rpc_error(id, -32602, "invalid params");
            }
            std::optional<evmc::bytes32> pbbr;
            std::vector<evmc::bytes32> expected_hashes;
            if (version >= 3) {
                // The parent beacon root is a parameter, not a payload field:
                // absent or not a 32-byte hex string is invalid params, not a
                // malformed payload. V1/V2 payloads have no such field, so the
                // versions below never read params[2] (extra params there are
                // not this method's shape and are not read).
                pbbr = params[2].is_string() ? hex_hash(params[2]) : std::nullopt;
                if (!pbbr) return rpc_error(id, -32602, "invalid params");
                // expectedBlobVersionedHashes must be a list of 32-byte values.
                if (!params[1].is_array()) return rpc_error(id, -32602, "invalid params");
                expected_hashes.reserve(params[1].size());
                for (const auto& e : params[1]) {
                    auto b = hex_data(e);
                    if (!b || b->size() != 32) return rpc_error(id, -32602, "invalid params");
                    evmc::bytes32 h{};
                    std::memcpy(h.bytes, b->data(), 32);
                    expected_hashes.push_back(h);
                }
            }

            std::optional<evmc::bytes32> req_hash;
            if (version >= 4) {
                // EIP-7685: the CL sends the flat request list and the header
                // commits to its hash, so it must be recomputed here rather
                // than taken on trust. The CL encodes the requests as one
                // element per non-empty type (consensus-specs electra
                // get_execution_requests_list: the type byte followed by the
                // SSZ-serialised list of that type's requests), so the list is
                // validated first (execution-apis engine/prague.md): -32602 if
                // an element is one byte or shorter, a type byte repeats, or
                // the order descends. The commitment is then the EIP's
                // compute_requests_hash over those elements: sha256 of the
                // concatenated per-element sha256 digests, in list order. An
                // element whose type the fork does not define is still a
                // well-formed parameter and still hashed in; the block it
                // names is then invalid at the requests check -- the executed
                // requests can never produce a commitment over an undefined
                // type -- which is a payloadStatus, not invalid params.
                if (!params[3].is_array()) {
                    return rpc_error(id, -32602, "invalid params");
                }
                Bytes intermediate;
                uint8_t prev_type = 0;
                bool have_prev = false;
                for (const auto& e : params[3]) {
                    auto b = hex_data(e);
                    if (!b || b->size() <= 1) return rpc_error(id, -32602, "invalid params");
                    const uint8_t type_byte = (*b)[0];
                    if (have_prev && type_byte <= prev_type) return rpc_error(id, -32602, "invalid params");
                    prev_type = type_byte;
                    have_prev = true;
                    intermediate.append(silkworm::precompile::sha256_run(*b).value());
                }
                req_hash = std::bit_cast<evmc::bytes32>(
                    silkworm::Hash{silkworm::precompile::sha256_run(intermediate).value()});
            }

            // The version's fork window (execution-apis: -38005 Unsupported
            // fork when the payload's timestamp is outside it). V1 predates the
            // rule -- paris.md binds it by structure alone -- and V2's upper
            // bound is cancun.md's update of the earlier methods; V3 is
            // Cancun-only once prague.md moves it on; V4 is Prague through
            // Osaka (amsterdam.md moves it on again), and V5 is Amsterdam and
            // later. The payload's own fork decides, from its timestamp; a
            // timestamp that does not parse is left to the decode below, which
            // answers the malformed-payload INVALID for it.
            {
                const json& p0 = params[0];
                if (p0.is_object() && p0.contains("timestamp") && p0["timestamp"].is_string()) {
                    if (const auto ts = hex_u64(p0["timestamp"])) {
                        uint64_t number = 0;
                        if (p0.contains("blockNumber") && p0["blockNumber"].is_string()) {
                            if (const auto n = hex_u64(p0["blockNumber"])) number = *n;
                        }
                        const evmc_revision rev = chain_.revision(number, *ts);
                        const bool fork_ok = version == 1
                                                 ? rev < EVMC_SHANGHAI
                                                 : version == 2
                                                       ? rev < EVMC_CANCUN
                                                       : version == 3
                                                             ? rev >= EVMC_CANCUN && rev < EVMC_PRAGUE
                                                             : version == 4
                                                                   ? rev >= EVMC_PRAGUE && rev < EVMC_AMSTERDAM
                                                                   : rev >= EVMC_AMSTERDAM;
                        if (!fork_ok) return rpc_error(id, -38005, "Unsupported fork");
                    }
                }
            }

            // Arrival, against the block's own timestamp: what the CL and the
            // network took to get the payload here. Execution is timed
            // separately below. Together they split the witness latency.
            const auto t_arrive = std::chrono::steady_clock::now();
            const auto arrival_lag_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            // Busy from arrival to this branch's reply: the warmer stops here, not at execute().
            const BlockPipeline::BusyGuard busy_guard{pipe_};

            evmc::bytes32 claimed{};
            FrontPass front;  // --front-overlap: filled by the decode when the pipeline runs it
            if (scanned) front = std::move(feed.pass);  // --payload-scan: streamed, or empty
            bool hash_ok = false;
            bool bal_rlp_ok = true;
            size_t block_rlp_size = 0;
            auto blk = payload_to_block(params[0], pbbr, req_hash, claimed, &pipe_, &front, &hash_ok,
                                        &block_rlp_size, version, &bal_rlp_ok,
                                        scanned && !front.active() ? &scan_raw : nullptr);
            if (!blk) {
                // The payload is answered INVALID without executing it: nothing
                // downstream wants the senders, so the pass stops recovering
                // them (a failed decode has already skipped phase B).
                front.cancel();
                std::lock_guard lk{mu_};
                ++invalid_;
                return rpc_ok(id, payload_status("INVALID", std::nullopt, "malformed payload"));
            }

            // Fork-dependent fields: the payload's structure must match the
            // fork its timestamp puts it in, and the field set the method's
            // payload structure defines. A payload carrying fields its fork's
            // structure does not define, or missing the ones it does, is not a
            // valid instance of any version -- an invalid-params answer, not a
            // payloadStatus (execution-apis engine/shanghai.md: "Client
            // software MUST return -32602: Invalid params error if the wrong
            // version of the structure is used in the method call";
            // cancun/prague append their fields to the structure the same way).
            // This mirrors the field checks of
            // RuleSet::validate_block_header/validate_block_body -- which the
            // blockchain path answers kFieldBeforeFork/kMissingField to. V1's
            // structure (ExecutionPayloadV1) has no withdrawals at all, so
            // there the clause is the field's presence, not the fork's. The
            // check runs before the blockHash verdict below, in the spec's
            // order: the request is judged before the payload is.
            const auto& bh = blk->header;
            const evmc_revision rev = chain_.revision(bh.number, bh.timestamp);
            const bool withdrawals_due = chain_.withdrawals_activated(bh.timestamp);
            const bool withdrawals_bad =
                version == 1
                    ? blk->withdrawals.has_value()  // V1's structure has no withdrawals at all
                    : withdrawals_due != blk->withdrawals.has_value() ||
                          // V2's is the Shanghai one: a payload whose fork has
                          // no withdrawals is not an ExecutionPayloadV2
                          // (shanghai.md's wrong-version rule).
                          (version == 2 && rev < EVMC_SHANGHAI);
            const bool fork_fields_bad =
                withdrawals_bad ||
                (rev < EVMC_CANCUN && (bh.blob_gas_used || bh.excess_blob_gas || pbbr)) ||
                (rev >= EVMC_CANCUN && (!bh.blob_gas_used || !bh.excess_blob_gas || !pbbr)) ||
                (rev < EVMC_PRAGUE && bh.requests_hash) ||
                (rev >= EVMC_PRAGUE && !bh.requests_hash) ||
                // Amsterdam's payload structure adds slotNumber and
                // blockAccessList (engine/amsterdam.md), and it is V5's
                // structure and V5's alone: a V5 payload's missing
                // blockAccessList is the spec's -32602. Earlier versions'
                // structures define neither field, so they are neither demanded
                // nor read: payload_to_block leaves both header fields unset for
                // them, whatever the payload's JSON carries. The fork window
                // above has already bounded V5 to Amsterdam and every earlier
                // version to before it. (A BAL that is present but not RLP is
                // not this clause: its verdict rides bal_rlp_ok out of
                // payload_to_block and is answered just below, where the
                // spec's order puts it -- after the structure, before the
                // hash.)
                (version == 5 && (!bh.slot_number || !bh.block_access_list_hash));
            if (fork_fields_bad) {
                front.cancel();
                return rpc_error(id, -32602, "invalid params");
            }

            // The BAL bytes' RLP shape, judged here: after the request's
            // structure above (the -32602 that outranks it -- the request is
            // judged before the payload, and a decode failed on the BAL would
            // have put the bad BAL ahead of the wrong structure) and before
            // the hash, which is where amsterdam.md puts the
            // not-an-RLP-encoding INVALID. The verdict rode bal_rlp_ok out of
            // payload_to_block for exactly this place.
            if (!bal_rlp_ok) {
                front.cancel();
                std::lock_guard lk{mu_};
                ++invalid_;
                return rpc_ok(id, payload_status("INVALID", std::nullopt, "malformed payload"));
            }

            // EIP-4844: expectedBlobVersionedHashes must be, in order, the
            // versioned hashes the payload's blob transactions carry
            // (execution-apis cancun.md: the actual array concatenates the
            // transactions' lists "respecting the order of inclusion"; an empty
            // payload array must be []). The payload's blob transactions are
            // decoded either here (front pass off) or by the front pass (on,
            // whose decode was joined inside payload_to_block), so both modes
            // answer the same. The mismatch is a payloadStatus INVALID, and it
            // is judged before the blockHash one: the spec runs this validation
            // instantly, in every state.
            if (version >= 3) {
                // With the pass on the block carries no transactions; the pass's
                // decoded ones answer (its decode was joined inside
                // payload_to_block, and phase B touches no field read here).
                const std::vector<silkworm::Transaction>& txs =
                    front.active() ? front.txs() : blk->transactions;
                std::vector<evmc::bytes32> derived;
                for (const auto& tx : txs) {
                    if (tx.type != silkworm::TransactionType::kBlob) continue;
                    // silkworm::Hash is a bytes32 base, but the two convert
                    // ambiguously: the bytes go over explicitly.
                    for (const auto& h : tx.blob_versioned_hashes) {
                        evmc::bytes32 v{};
                        std::memcpy(v.bytes, h.bytes, 32);
                        derived.push_back(v);
                    }
                }
                bool hashes_ok = derived.size() == expected_hashes.size();
                for (size_t i = 0; hashes_ok && i < derived.size(); ++i) {
                    hashes_ok = derived[i] == expected_hashes[i];
                }
                if (!hashes_ok) {
                    front.cancel();
                    std::lock_guard lk{mu_};
                    ++invalid_;
                    return rpc_ok(id, payload_status(
                                          "INVALID", std::nullopt,
                                          "expectedBlobVersionedHashes do not match the payload"));
                }
            }

            // The payload's own hash, judged after the request-level answers
            // above: a payload whose blockHash does not commit to its contents
            // is INVALID, without a latest valid hash (the spec's
            // INVALID_BLOCK_HASH answer, supplanted by INVALID).
            if (!hash_ok) {
                front.cancel();
                std::lock_guard lk{mu_};
                ++invalid_;
                return rpc_ok(id, payload_status("INVALID", std::nullopt,
                                                 "blockHash does not match payload"));
            }

            // EIP-7934 (Osaka): the RLP encoding of the block must not exceed
            // kMaxRlpBlockSize. The payload carries the fields, not the block
            // RLP, and with --front-overlap on the block carries no
            // transactions, so the size comes from payload_to_block's
            // arithmetic over the raw transaction bytes -- the same encoding
            // the blockHash check committed to, in both flag modes. A block at
            // the boundary is valid; one byte over is not.
            {
                if (rev >= EVMC_OSAKA && block_rlp_size > silkworm::protocol::kMaxRlpBlockSize) {
                    front.cancel();
                    // The block is invalid, its parent the last valid block on
                    // this branch: the spec's latestValidHash, and the same
                    // memory every other INVALID keeps, so a child answers
                    // INVALID without being executed.
                    side_.mark_bad(claimed, blk->header.parent_hash);
                    std::lock_guard lk{mu_};
                    ++invalid_;
                    log_limited("np_big", "\"newPayload\":\"INVALID\",\"block\":" +
                                              std::to_string(blk->header.number) + ",\"rlp\":" +
                                              std::to_string(block_rlp_size) + ",\"limit\":" +
                                              std::to_string(silkworm::protocol::kMaxRlpBlockSize));
                    return rpc_ok(id, payload_status("INVALID", blk->header.parent_hash,
                                                     "oversize-block"));
                }
            }

            if (catching_up_.load()) {
                // mu_ is held by the range apply and the payload cannot be executed: keep it, so that a forkchoiceUpdated
                // can use it once the head is near. Not counted (as before); one rate-limited line.
                const uint64_t number = blk->header.number;
                const auto head_number = pipe_.head().number;
                if (front.active()) {
                    front.cancel();  // the senders are nobody's business: execution recovers them when it runs
                    blk->transactions = front.take_txs();
                }
                side_.put(std::make_shared<const Block>(std::move(*blk)), claimed);
                log_limited("np_catching_up", "\"newPayload\":\"SYNCING\",\"block\":" + std::to_string(number) +
                                                  ",\"hash\":\"" + hex_of(claimed) + "\",\"head\":" +
                                                  std::to_string(head_number) +
                                                  ",\"why\":\"a range of blocks is being applied\"");
                return rpc_ok(id, payload_status("SYNCING", std::nullopt));
            }
            std::lock_guard lk{mu_};
            auto head = pipe_.head();
            // A repeat of our own head: the CL sends again what it has been
            // told is VALID, and nothing below it needs landing to say so.
            if (claimed == head.hash) {
                front.cancel();  // the senders are nobody's business: this payload does not execute
                log_limited("np_known", "\"newPayload\":\"known\",\"block\":" + std::to_string(blk->header.number));
                return rpc_ok(id, payload_status("VALID", claimed));
            }
            // A parent that is not our head takes the database-and-kept-chains
            // answer (side_payload_nolock), which reads the database as it is:
            // the batch does NOT land for the asking. Every row the answer
            // reads is a landed one -- a block the batch still holds simply is
            // not found, and that answers SYNCING with the payload kept, which
            // the CL retries once the catch-up's chunks have landed it -- so
            // nothing here answers from state that is not committed. Landing
            // for the request drained the whole pending batch (up to the auto
            // cap, ~4 GB) under this lock at every payload the CL sends while
            // a catch-up runs. The paths that act on the store land it where
            // they always did: a payload that extends the head inside
            // execute()'s sync, a reorg's unwind before it unwinds.
            // Only the block that directly extends our head can be executed, and nothing here moves the head for any
            // other: a newPayload validates, it does not choose the chain (forkchoiceUpdated does). A parent that is not
            // our head is a block of another branch, or a gap where the CL is ahead of us. Claiming VALID for a block we
            // did not execute is the one thing a node must never do, so those are ACCEPTED, SYNCING or -- for a block that
            // is already canonical, a repeat -- VALID, and the payload is kept (side_payload_nolock).
            //
            // This used to unwind to the payload's parent and execute the block: on 2026-10-17 a competing block 26210446
            // moved the head onto a sibling the CL then dropped, with the first block's hash index and body gone, and the
            // node was stranded for fourteen hours.
            if (blk->header.parent_hash != head.hash) {
                if (front.active()) {
                    front.cancel();  // the senders are nobody's business: execution recovers them when it runs
                    blk->transactions = front.take_txs();
                }
                return rpc_ok(id, side_payload_nolock(std::move(*blk), claimed, head));
            }

            const uint64_t block_ts = blk->header.timestamp;
            const uint64_t gas_used = blk->header.gas_used;
            const uint64_t note_block_number = blk->header.number;
            size_t pool_hits = 0, pool_warmed = 0;
            const size_t tx_count = front.active() ? front.n() : blk->transactions.size();
            const auto t_note = std::chrono::steady_clock::now();
            // The pool's senders and pre-execution help this block now, but its
            // transactions leave the pool only once it is VALID: an invalid block
            // must not take valid pending transactions with it. The head is
            // re-read: a shallow reorg above may just have moved it.
            std::vector<evmc::bytes32> pool_included;
            std::vector<uint8_t> pool_stamped;     // --log-detail (§1.7.2): the pool-stamped marks, by transaction
            std::vector<uint8_t> pool_warm_marks;  // --log-detail (§1.7.5): of them, the ones the pool pre-executed
            if (pool_ != nullptr) {
                std::vector<evmc::bytes32> warmed;
                const bool detail = pipe_.config().log_detail;
                if (front.active()) {
                    // The pass hashed every transaction; the stamp is a lookup
                    // by hash. It does not set senders: the pass recovered
                    // them (the pool's value for a hash it holds is the same
                    // recovery), and a transaction has exactly one writer.
                    front.wait_hashes();
                    pool_hits = pool_->stamp_hashes(front.hashes(), pipe_.head().number, &warmed, &pool_included,
                                                    detail ? &pool_stamped : nullptr,
                                                    detail ? &pool_warm_marks : nullptr);
                } else {
                    pool_hits = pool_->stamp_block(*blk, pipe_.head().number, &warmed, &pool_included,
                                                   detail ? &pool_stamped : nullptr,
                                                   detail ? &pool_warm_marks : nullptr);
                }
                pool_warmed = warmed.size();
                pipe_.skip_prewarm(std::move(warmed), blk->header.number);
            }
            const auto t_pipe_in = pipe_.config().log_detail ? std::chrono::steady_clock::now() : t_note;
            const auto t_exec_ret = std::chrono::steady_clock::now();
            auto out = pipe_.execute(std::move(*blk), front.active() ? &front : nullptr, false,
                                     pipe_.config().log_detail ? &pool_stamped : nullptr,
                                     pool_ != nullptr && pipe_.config().log_detail ? &pool_warm_marks : nullptr);
            // --note-after-reply: the post-execute bookkeeping (the probe, the notes, the pool's
            // marks, the VALID line) runs on the note worker once the reply is out; the draw is
            // per block (arm_draw.hpp), the line says which (note_after). Off: here, as always.
            const bool note_arm = pipe_.config().note_after_reply_random
                                      ? note_after_reply_arm(note_block_number)
                                      : pipe_.config().note_after_reply;
            if (pipe_.config().log_detail) {
                if (!note_arm) {
                    const auto t_probe = std::chrono::steady_clock::now();
                    out.refault = pipe_.take_refault(&out.mem);
                    out.us.note_probe_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_probe).count());
                }
                out.us.note_pre_us = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(t_pipe_in - t_note).count());
            }  // without --log-detail the pool thread feeds the pressure detector (pool_loop_)
            if (!note_arm) {
                note_reads(out);
                if (outcome_observer_) outcome_observer_(out);
                out.us.note_post_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - t_exec_ret).count());
            }
            // The note job the arm hands over (the worker's copy of what the line and the
            // probe read); the flag-off path fills it too, and runs note_work on the spot.
            auto make_note_job = [&](BlockPipeline::Outcome&& o, auto t_payload_end) {
                NoteJob job;
                job.out = std::move(o);
                job.t_recv = t_recv;
                job.t_arrive = t_arrive;
                job.t_note = t_note;
                job.t_pipe_in = t_pipe_in;
                job.t_payload_end = t_payload_end;
                job.t_exec_ret = t_exec_ret;
                job.t_first_byte = t_first_byte;
                job.cl_read_us = cl_read_us;
                job.cl_jwt_us = cl_jwt_us;
                job.cl_reply_us = cl_stamps.prev_reply_us;
                job.cl_reply_block = cl_stamps.prev_reply_block;
                job.pin_fb = pin_fb;
                job.cl_pin_us = cl_pin_us;
                job.prewake_mode = pws.mode;
                job.prewake = pws.on;
                job.prewake_woken = pws.woken;
                job.prewake_wake_us = prewake_wake_us;
                job.prewake_lead_us = prewake_lead_us;
                job.head_number = pipe_.head().number;
                job.block_ts = block_ts;
                job.gas_used = gas_used;
                job.arrival_lag_ms = arrival_lag_ms;
                job.pool_hits = pool_hits;
                job.pool_warmed = pool_warmed;
                job.tx_count = tx_count;
                job.pool_included = std::move(pool_included);
                job.sload = pipe_.shared_nodes_load();
                job.detail = pipe_.config().log_detail;
                job.sax = payload_sax_;
                job.scanned = scanned;
                job.fast = fast;
                job.scan_random = payload_scan_random_;
                job.observer = outcome_observer_;
                job.out.us.note_after = note_arm ? 1 : 0;
                return job;
            };
            switch (out.status) {
                case BlockPipeline::Outcome::Status::kValid: {
                    ++valid_;
                    side_.settled(claimed);  // a copy kept earlier (SYNCING, ACCEPTED) is canonical now
                    if (!note_arm) {
                        // The flag-off path, as it always was: the bookkeeping and the line
                        // before the reply. The breakdown members name where it went.
                        const auto t_top = std::chrono::steady_clock::now();
                        auto job = make_note_job(std::move(out), t_top);
                        job.valid = true;
                        note_valid_tail(job);
                        return rpc_ok(id, payload_status("VALID", claimed));
                    }
                    // --note-after-reply: the reply first, its content unchanged; the
                    // bookkeeping and the line are the note worker's, after it.
                    const auto t_reply0 = std::chrono::steady_clock::now();
                    auto reply = rpc_ok(id, payload_status("VALID", claimed));
                    const uint32_t note_reply_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_reply0).count());
                    auto job = make_note_job(std::move(out), t_reply0);
                    job.valid = true;
                    job.out.us.note_reply_us = note_reply_us;
                    const uint64_t line_block = job.head_number;
                    post_note_job(std::move(job));
                    // The line is the note worker's, after this reply: it cannot mark its
                    // own reply. Mark it here, on the thread that is about to write it.
                    cl_stamps.block = line_block;
                    return reply;
                }
                case BlockPipeline::Outcome::Status::kInvalid: {
                    ++invalid_;
                    // A payload built on this block is INVALID as well (the spec's latestValidHash), not SYNCING.
                    side_.mark_bad(claimed, out.latest_valid_hash);
                    const auto latest = out.latest_valid_hash;
                    const auto& why = out.validation_error;
                    if (!note_arm) return rpc_ok(id, payload_status("INVALID", latest, why));
                    const auto t_reply0 = std::chrono::steady_clock::now();
                    auto reply = rpc_ok(id, payload_status("INVALID", latest, why));
                    const uint32_t note_reply_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_reply0).count());
                    auto job = make_note_job(std::move(out), t_reply0);
                    job.out.us.note_reply_us = note_reply_us;
                    post_note_job(std::move(job));
                    return reply;
                }
                case BlockPipeline::Outcome::Status::kSyncing: {
                    ++syncing_;
                    log_limited("np_internal", "\"newPayload\":\"SYNCING\",\"block\":" + std::to_string(head.number + 1) +
                                                   ",\"hash\":\"" + hex_of(claimed) +
                                                   "\",\"why\":\"the pipeline found the parent is not the head\"");
                    if (!note_arm) return rpc_ok(id, payload_status("SYNCING", std::nullopt));
                    const auto t_reply0 = std::chrono::steady_clock::now();
                    auto reply = rpc_ok(id, payload_status("SYNCING", std::nullopt));
                    const uint32_t note_reply_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_reply0).count());
                    auto job = make_note_job(std::move(out), t_reply0);
                    job.out.us.note_reply_us = note_reply_us;
                    post_note_job(std::move(job));
                    return reply;
                }
                case BlockPipeline::Outcome::Status::kInternalError:
                default: {
                    // Our data is incomplete, which is not the block's fault.
                    // Reporting INVALID here would have the CL discard a block
                    // that may well be canonical.
                    ++syncing_;
                    // And a node that answers this for every block is stuck: it says so.
                    log_limited("np_internal", "\"newPayload\":\"SYNCING\",\"block\":" + std::to_string(head.number + 1) +
                                                   ",\"hash\":\"" + hex_of(claimed) + "\",\"why\":\"internal error: " +
                                                   to_string(out.internal) + " (our data, not the block)\"");
                    if (!note_arm) return rpc_ok(id, payload_status("SYNCING", std::nullopt));
                    const auto t_reply0 = std::chrono::steady_clock::now();
                    auto reply = rpc_ok(id, payload_status("SYNCING", std::nullopt));
                    const uint32_t note_reply_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t_reply0).count());
                    auto job = make_note_job(std::move(out), t_reply0);
                    job.out.us.note_reply_us = note_reply_us;
                    post_note_job(std::move(job));
                    return reply;
                }
            }
        }

        if (m == "engine_forkchoiceUpdatedV1" || m == "engine_forkchoiceUpdatedV2" ||
            m == "engine_forkchoiceUpdatedV3" || m == "engine_forkchoiceUpdatedV4") {
            if (!params.is_array() || params.empty() || !params[0].is_object()) {
                return rpc_error(id, -32602, "invalid params");
            }
            // Amsterdam's third parameter (engine/amsterdam.md): custodyColumns,
            // null when the CL does not provide custody services, else a 16-byte
            // bitarray over the blob cell indices. A validating node adopts no
            // custody set (it samples nothing), but a malformed one is a bad
            // request before any fork-choice question is asked. The parameter is
            // V4's shape and V4's alone: an earlier forkchoiceUpdated takes only
            // the two parameters its own structure defines, and a third element
            // of its array is not this method's business -- the versions before
            // it have always ignored what they do not read.
            if (m == "engine_forkchoiceUpdatedV4" && params.size() >= 3 && !params[2].is_null()) {
                auto c = params[2].is_string() ? hex_data(params[2]) : std::nullopt;
                if (!c || c->size() != 16) return rpc_error(id, -32602, "invalid params");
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
                log_limited("fcu_catching_up", "\"forkchoiceUpdated\":\"SYNCING\",\"head_hash\":\"" + hex_of(*head_hash) +
                                                   "\",\"head\":" + std::to_string(pipe_.head().number) +
                                                   ",\"why\":\"a range of blocks is being applied\"");
                return rpc_ok(id, json{{"payloadStatus", payload_status("SYNCING", std::nullopt)},
                                       {"payloadId", nullptr}});
            }
            std::lock_guard lk{mu_};
            // A payloadAttributes means "start building". We do not build,
            // and the spec's way to say that is an error, not a null id
            // that the CL would wait on forever.
            if (params.size() >= 2 && params[1].is_object()) {
                return rpc_error(id, -38004, "payload building not supported");
            }
            const auto head = pipe_.head();
            // Naming our head: VALID, and nothing below it needs landing to
            // say so -- the common forkchoiceUpdated of a catch-up in flight.
            if (*head_hash == head.hash) {
                return rpc_ok(id, json{{"payloadStatus", payload_status("VALID", head.hash)},
                                       {"payloadId", nullptr}});
            }
            // Any other head is decided on the database's state and the kept chains
            // (forkchoice_to_nolock), and the batch does NOT land for the
            // deciding: every row the decision reads is a landed one, and a
            // head the batch still holds is "head unknown" -- SYNCING, which
            // the CL retries once the catch-up's chunks have landed it. Nothing
            // here can answer VALID, ACCEPTED or INVALID from state that is not
            // committed. Landing for the request drained the whole pending
            // batch (up to the auto cap, ~4 GB) under this lock at every slot's
            // forkchoiceUpdated while a catch-up ran. The one branch that
            // moves the chain lands it where it always did: the unwind syncs
            // before it unwinds, and the kept blocks it executes land what is
            // left inside execute()'s sync.
            json res{{"payloadStatus", *head_hash == pipe_.head().hash
                                           ? payload_status("VALID", *head_hash)
                                           : forkchoice_to_nolock(*head_hash, pipe_.head())},
                     {"payloadId", nullptr}};
            return rpc_ok(id, res);
        }

        return rpc_error(id, -32601, "method not found: " + m);
    };

    // The branch runs on a request rebuilt from exactly the strings the pass
    // took: absent fields stay absent, and the branch's own checks do the rest.
    // The params array keeps the original's arity: an element the branch never
    // reads (the versioned hashes, anything beyond requests) comes back as
    // null, which every check it gets behaves the same for.
    if (fast) {
        json payload = json::object();
        auto put = [&payload](const char* k, std::optional<std::string>& v) {
            if (v.has_value()) payload[k] = std::move(*v);
        };
        put("parentHash", sax.f[0]);
        put("stateRoot", sax.f[1]);
        put("receiptsRoot", sax.f[2]);
        put("prevRandao", sax.f[3]);
        put("blockNumber", sax.f[4]);
        put("gasLimit", sax.f[5]);
        put("gasUsed", sax.f[6]);
        put("timestamp", sax.f[7]);
        put("feeRecipient", sax.f[8]);
        put("logsBloom", sax.f[9]);
        put("extraData", sax.f[10]);
        put("baseFeePerGas", sax.f[11]);
        put("blobGasUsed", sax.f[12]);
        put("excessBlobGas", sax.f[13]);
        put("blockHash", sax.f[14]);
        put("slotNumber", sax.f[15]);
        put("blockAccessList", sax.f[16]);
        if (sax.have_txs) {
            json arr = json::array();
            for (auto& t : sax.txs) arr.push_back(std::move(t));
            payload["transactions"] = std::move(arr);
        }
        if (sax.have_wds) {
            json arr = json::array();
            for (auto& w : sax.wds) {
                json o = json::object();
                auto wput = [&o](const char* k, std::optional<std::string>& v) {
                    if (v.has_value()) o[k] = std::move(*v);
                };
                wput("index", w[0]);
                wput("validatorIndex", w[1]);
                wput("address", w[2]);
                wput("amount", w[3]);
                arr.push_back(std::move(o));
            }
            payload["withdrawals"] = std::move(arr);
        }
        json params = json::array();
        for (size_t i = 0; i < sax.n_params; ++i) {
            if (i == 0) {
                params.push_back(std::move(payload));
            } else if (i == 1 && sax.have_vhs) {
                // params[1] rides too: the branch compares it with the versioned
                // hashes the payload's blob transactions carry, so the rebuilt
                // list must be the one the body sent.
                json arr = json::array();
                for (auto& v : sax.vhs) arr.push_back(std::move(v));
                params.push_back(std::move(arr));
            } else if (i == 2 && sax.pbbr.has_value()) {
                params.push_back(std::move(*sax.pbbr));
            } else if (i == 3 && sax.have_requests) {
                json arr = json::array();
                for (auto& r : sax.requests) arr.push_back(std::move(r));
                params.push_back(std::move(arr));
            } else {
                params.push_back(nullptr);  // a scalar the branch answers -32602 for, or one it never reads
            }
        }
        json fastreq{{"jsonrpc", "2.0"},
                     {"id", std::move(sax.id)},
                     {"method", std::move(sax.method)},
                     {"params", std::move(params)}};
        std::string out = one(fastreq).dump();
        feed.pass.cancel();  // still here: answered before the decode took it, so no senders are wanted
        return out;
    }

    if (req.is_array()) {
        json out = json::array();
        for (const auto& r : req) out.push_back(one(r));
        return out.dump();
    }
    return one(req).dump();
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
