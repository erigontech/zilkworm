// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_effects.hpp"

#ifdef Z6M_EEZ

#include <cstring>
#include <string_view>

#include <zilk_core/core/eez/abi.hpp>
#include <zilk_core/core/eez/hashes.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>

namespace zilkworm::eez {

namespace {

    using silkworm::protocol::eez::kL2Address;
    using silkworm::protocol::eez::kSystemAddress;

    constexpr uint8_t kMsgInitiate = 3;
    constexpr uint8_t kMsgCall = 4;
    constexpr uint8_t kMsgReturnSuccess = 6;
    constexpr uint8_t kMsgReturnFail = 7;
    constexpr uint8_t kMsgFinish = 10;

    void put_le64(Buf& o, uint64_t v) {
        for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }

    void put_varbytes(Buf& o, std::span<const uint8_t> d) {
        put_uvarint(o, static_cast<uint32_t>(d.size()));
        o.insert(o.end(), d.begin(), d.end());
    }

    bool has_selector(silkworm::ByteView data, const uint8_t (&sel)[4]) {
        return data.size() >= 4 && std::memcmp(data.data(), sel, 4) == 0;
    }

    // Bounds-checked ABI words; offsets and lengths must fit the buffer.
    std::optional<uint64_t> word_u64(std::span<const uint8_t> d, uint64_t off) {
        if (off > d.size() || d.size() - off < 32) [[unlikely]] return std::nullopt;
        for (size_t i = 0; i < 24; ++i) {
            if (d[off + i] != 0) [[unlikely]] return std::nullopt;
        }
        uint64_t v = 0;
        for (size_t i = 24; i < 32; ++i) v = v << 8 | d[off + i];
        return v;
    }

    std::optional<evmc::address> word_address(std::span<const uint8_t> d, uint64_t off) {
        if (off > d.size() || d.size() - off < 32) [[unlikely]] return std::nullopt;
        for (size_t i = 0; i < 12; ++i) {
            if (d[off + i] != 0) [[unlikely]] return std::nullopt;
        }
        evmc::address a;
        std::memcpy(a.bytes, d.data() + off + 12, 20);
        return a;
    }

    std::optional<intx::uint256> word_u256(std::span<const uint8_t> d, uint64_t off) {
        if (off > d.size() || d.size() - off < 32) [[unlikely]] return std::nullopt;
        return intx::be::unsafe::load<intx::uint256>(d.data() + off);
    }

    std::optional<std::span<const uint8_t>> word_bytes(std::span<const uint8_t> d, uint64_t off) {
        const auto len = word_u64(d, off);
        if (!len || d.size() - off - 32 < *len) [[unlikely]] return std::nullopt;
        return d.subspan(off + 32, *len);
    }

    // Offset of the tuple the head word at `slot` points to, relative to `base`.
    std::optional<uint64_t> follow(std::span<const uint8_t> d, uint64_t base, uint64_t slot) {
        const auto rel = word_u64(d, slot);
        if (!rel || *rel > d.size() - base) [[unlikely]] return std::nullopt;
        return base + *rel;
    }

    // The sole L2 entry of a table call: offset of its tuple in the arguments.
    std::optional<uint64_t> sole_l2_entry(std::span<const uint8_t> args) {
        const auto arr = follow(args, 0, 0);
        if (!arr) [[unlikely]] return std::nullopt;
        const auto n = word_u64(args, *arr);
        if (!n || *n != 1) [[unlikely]] return std::nullopt;
        return follow(args, *arr + 32, *arr + 32);
    }

    struct Incoming {
        evmc::address source;
        evmc::address target;
        intx::uint256 value;
        std::span<const uint8_t> data;
        std::span<const uint8_t> return_data;
    };

    std::optional<std::span<const uint8_t>> l2_entry_return_data(std::span<const uint8_t> args, uint64_t entry) {
        const auto ret = follow(args, entry, entry + 5 * 32);
        if (!ret) [[unlikely]] return std::nullopt;
        return word_bytes(args, *ret);
    }

    std::optional<Incoming> incoming_call(std::span<const uint8_t> args) {
        const auto entry = sole_l2_entry(args);
        if (!entry) [[unlikely]] return std::nullopt;
        const auto calls = follow(args, *entry, *entry + 32);
        if (!calls) [[unlikely]] return std::nullopt;
        const auto n = word_u64(args, *calls);
        if (!n || *n != 1) [[unlikely]] return std::nullopt;
        const auto call = follow(args, *calls + 32, *calls + 32);
        if (!call) [[unlikely]] return std::nullopt;
        const auto source = word_address(args, *call + 3 * 32);
        const auto target = word_address(args, *call + 5 * 32);
        const auto value = word_u256(args, *call + 6 * 32);
        const auto data_at = follow(args, *call, *call + 7 * 32);
        if (!source || !target || !value || !data_at) [[unlikely]] return std::nullopt;
        const auto data = word_bytes(args, *data_at);
        const auto ret = l2_entry_return_data(args, *entry);
        if (!data || !ret) [[unlikely]] return std::nullopt;
        return Incoming{*source, *target, *value, *data, *ret};
    }

    struct OutboundEvent {
        Hash call_hash;
        evmc::address proxy;
        evmc::address source;
        std::span<const uint8_t> data;
        intx::uint256 value;
    };

    // The six-field event, canonical, with callGas 0.
    std::optional<OutboundEvent> decode_outbound_event(const silkworm::Log& log) {
        if (log.topics.size() != 3) [[unlikely]] return std::nullopt;
        const std::span<const uint8_t> t2{log.topics[2].bytes, 32};
        const auto proxy = word_address(t2, 0);
        const std::span<const uint8_t> d{log.data.data(), log.data.size()};
        const auto source = word_address(d, 0);
        const auto value = word_u256(d, 64);
        const auto call_gas = word_u64(d, 96);
        const auto data_at = word_u64(d, 32);
        if (!proxy || !source || !value || !call_gas || !data_at || *call_gas != 0) [[unlikely]] return std::nullopt;
        const auto data = word_bytes(d, *data_at);
        if (!data) [[unlikely]] return std::nullopt;
        const Buf canonical = abi::encode_outbound_event_data(*source, *data, *value, 0);
        if (canonical.size() != d.size() || std::memcmp(canonical.data(), d.data(), d.size()) != 0) [[unlikely]]
            return std::nullopt;
        return OutboundEvent{log.topics[1], *proxy, *source, *data, *value};
    }

    bool is_outbound_log(const silkworm::Log& log, const Hash& topic) {
        return log.address == kL2Address && !log.topics.empty() && log.topics[0] == topic;
    }

    // value as a nonnegative int192
    bool fits_int192(const intx::uint256& v) { return v < (intx::uint256{1} << 191); }

    bool same_bytes(silkworm::ByteView a, std::span<const uint8_t> b) {
        return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
    }

    silkworm::Bytes system_tx(uint64_t chain_id, const Hash& source, uint64_t gas, const intx::uint256& value,
                              std::span<const uint8_t> input) {
        silkworm::Transaction t;
        t.type = silkworm::TransactionType::kEezSystem;
        t.chain_id = intx::uint256{chain_id};
        t.source_hash = source;
        t.gas_limit = gas;
        t.to = kL2Address;
        t.value = value;
        t.data = silkworm::ByteView{input.data(), input.size()};
        silkworm::Bytes out;
        silkworm::rlp::encode(out, t, /*wrap_eip2718_into_string=*/false);
        return out;
    }

}  // namespace

void append_actions(Buf& o, std::span<const Action> actions) {
    for (const Action& a : actions) {
        o.push_back(kMsgInitiate);
        put_le64(o, a.source_rollup_id);
        put_uvarint(o, 0);
        o.push_back(kMsgCall);
        put_le64(o, a.target_rollup_id);
        o.insert(o.end(), a.source.bytes, a.source.bytes + 20);
        o.insert(o.end(), a.target.bytes, a.target.bytes + 20);
        uint8_t be[32];
        intx::be::unsafe::store(be, a.value);
        for (int i = 31; i >= 0; --i) o.push_back(be[i]);
        put_le64(o, a.gas);
        put_varbytes(o, a.data);
        o.push_back(a.success ? kMsgReturnSuccess : kMsgReturnFail);
        put_varbytes(o, a.return_data);
        o.push_back(kMsgFinish);
    }
}

std::optional<std::vector<Group>> terminal_groups(const silkworm::Block& terminal) {
    const auto& txs = terminal.transactions;
    std::vector<Group> groups;
    for (size_t j = 0; j < txs.size(); ++j) {
        const silkworm::Transaction& t = txs[j];
        if (t.type != silkworm::TransactionType::kEezSystem) [[likely]] {
            const auto sender = t.sender();
            if (!sender || *sender == kSystemAddress) [[unlikely]] return std::nullopt;
            continue;
        }
        if (!t.to || *t.to != kL2Address) [[unlikely]] return std::nullopt;
        if (has_selector(t.data, kLoadSelector)) {
            if (j + 1 == txs.size() || txs[j + 1].type == silkworm::TransactionType::kEezSystem) [[unlikely]]
                return std::nullopt;
            groups.push_back(Group{true, static_cast<uint32_t>(j), static_cast<uint32_t>(j + 1)});
            ++j;
            const auto user = txs[j].sender();
            if (!user || *user == kSystemAddress) [[unlikely]] return std::nullopt;
        } else if (has_selector(t.data, kIncomingSelector)) {
            groups.push_back(Group{false, static_cast<uint32_t>(j), static_cast<uint32_t>(j)});
        } else [[unlikely]] {
            return std::nullopt;
        }
    }
    return groups;
}

Hash outbound_event_topic() {
    constexpr std::string_view sig = "CrossChainCallExecuted(bytes32,address,address,bytes,uint256,uint64)";
    return keccak(std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(sig.data()), sig.size()});
}

std::vector<evmc::address> outbound_event_proxies(std::span<const silkworm::Receipt> receipts) {
    const Hash topic = outbound_event_topic();
    std::vector<evmc::address> out;
    for (const silkworm::Receipt& r : receipts) {
        for (const silkworm::Log& log : r.logs) {
            if (!is_outbound_log(log, topic) || log.topics.size() != 3) continue;
            if (const auto p = word_address(std::span<const uint8_t>{log.topics[2].bytes, 32}, 0)) out.push_back(*p);
        }
    }
    return out;
}

Hash proxy_slot(const evmc::address& proxy) {
    uint8_t buf[64]{};
    std::memcpy(buf + 12, proxy.bytes, 20);
    return keccak(buf);
}

Buf live_custom_data(uint64_t timestamp, const Hash& l1_parent) {
    Buf o;
    abi::put_u64(o, timestamp);
    abi::put_hash(o, l1_parent);
    return o;
}

const char* check_framing(const silkworm::Block& terminal, std::span<const Group> groups, bool live) {
    if (!groups.empty() && !live) [[unlikely]] return "execution groups require the live profile";
    // Every transaction belongs to a group, outbound groups first.
    size_t next = 0;
    bool seen_inbound = false;
    for (const Group& g : groups) {
        if (g.first != next) [[unlikely]] return "transaction outside an execution group";
        if (g.outbound && seen_inbound) [[unlikely]] return "outbound group after an inbound group";
        seen_inbound = seen_inbound || !g.outbound;
        next = g.end + 1;
    }
    if (next != terminal.transactions.size()) [[unlikely]] return "transaction outside an execution group";
    return nullptr;
}

const char* derive_effects(const silkworm::Block& terminal, std::span<const silkworm::Receipt> receipts,
                           std::span<const Group> groups, std::span<const Hash> candidates, const Hash& anchor_parent,
                           std::span<const ProxyRecord> proxies, const LiveContext& ctx, Effects& out) {
    const auto& txs = terminal.transactions;
    const uint64_t rid = ctx.rollup_id;
    if (receipts.size() != txs.size() || candidates.size() != groups.size() + 1) [[unlikely]]
        return "checkpoint or receipt count";
    if (const char* why = check_framing(terminal, groups, ctx.live)) [[unlikely]] return why;
    for (const Group& g : groups) {
        if (!receipts[g.first].success) [[unlikely]] return "system transaction failed";
    }

    // Outbound events: exactly one, in each outbound user transaction.
    const Hash topic = outbound_event_topic();
    std::vector<const silkworm::Log*> events(txs.size(), nullptr);
    for (size_t j = 0; j < receipts.size(); ++j) {
        for (const silkworm::Log& log : receipts[j].logs) {
            if (!is_outbound_log(log, topic)) [[likely]] continue;
            if (events[j] != nullptr) [[unlikely]] return "second outbound event in a transaction";
            events[j] = &log;
        }
    }
    for (const Group& g : groups) {
        if (!g.outbound && events[g.first] != nullptr) [[unlikely]] return "outbound event outside an outbound user";
        if (g.outbound && (events[g.first] != nullptr || events[g.end] == nullptr)) [[unlikely]]
            return "outbound user without its event";
    }

    out.entries.clear();
    out.actions.clear();
    out.retained.clear();
    out.entries.push_back(anchor_entry(rid, anchor_parent, candidates[0]));

    for (size_t k = 0; k < groups.size(); ++k) {
        const Group& g = groups[k];
        const silkworm::Transaction& sys = txs[g.first];
        const std::span<const uint8_t> args{sys.data.data() + 4, sys.data.size() - 4};
        const Hash& current = candidates[k];
        const Hash& next_root = candidates[k + 1];
        Buf input;
        intx::uint256 sys_value{0};
        ExecutionEntry e{};
        e.destination_rollup_id = rid;
        e.success = true;
        Action a{};
        if (g.outbound) {
            const auto ev = decode_outbound_event(*events[g.end]);
            if (!ev) [[unlikely]] return "outbound event malformed or callGas nonzero";
            const ProxyRecord* rec = nullptr;
            for (const ProxyRecord& p : proxies) {
                if (p.proxy == ev->proxy) rec = &p;
            }
            if (rec == nullptr || rec->word.bytes[31] != 1) [[unlikely]] return "event proxy is not an authorized proxy";
            for (size_t i = 0; i < 11; ++i) {
                if (rec->word.bytes[i] != 0) [[unlikely]] return "proxy destination is not L1";
            }
            evmc::address target;
            std::memcpy(target.bytes, rec->word.bytes + 11, 20);
            const Hash h = call_hash(false, ev->source, rid, target, 0, ev->value, 0, ev->data);
            if (h != ev->call_hash) [[unlikely]] return "outbound call hash differs from the event";
            if (ev->source == kSystemAddress) [[unlikely]] return "outbound source is the system address";
            if (!fits_int192(ev->value)) [[unlikely]] return "outbound value exceeds int192";
            const auto entry_at = sole_l2_entry(args);
            const auto ret = entry_at ? l2_entry_return_data(args, *entry_at) : std::nullopt;
            if (!ret || !has_selector(sys.data, kLoadSelector)) [[unlikely]] return "load calldata malformed";
            const L2ExecutionEntry l2{h, {}, l2_seed(h), true, Buf(ret->begin(), ret->end())};
            input = abi::encode_l2_table_call(kLoadSelector, l2);

            const RootUpdate u{rid, current};
            e.rollup_updates.push_back(RollupUpdate{rid, intx::uint256{0} - ev->value, current, next_root});
            e.l2_to_l1_calls.push_back(
                L2ToL1Call{0, false, 0, ev->source, rid, target, ev->value, Buf(ev->data.begin(), ev->data.end())});
            e.rolling_hash = call_end(call_begin(l1_seed(std::span<const RootUpdate>{&u, 1}, Hash{}), h), true, *ret);
            a = Action{rid, 0, ev->source, target, ev->value, 0, Buf(ev->data.begin(), ev->data.end()), true,
                       Buf(ret->begin(), ret->end())};
            out.retained.push_back(txs[g.end].rlp_encoded());
        } else {
            const auto in = incoming_call(args);
            if (!in || !has_selector(sys.data, kIncomingSelector)) [[unlikely]] return "delivery calldata malformed";
            const Hash h = call_hash(false, in->source, 0, in->target, rid, in->value, 0, in->data);
            if (evmc::is_zero(h)) [[unlikely]] return "zero inbound call hash";
            if (!fits_int192(in->value)) [[unlikely]] return "inbound value exceeds int192";
            const Buf data(in->data.begin(), in->data.end());
            const Buf ret(in->return_data.begin(), in->return_data.end());
            const L2ExecutionEntry l2{h, {L2ToL1Call{0, false, 0, in->source, 0, in->target, in->value, data}},
                                      call_end(call_begin(l2_seed(h), h), true, ret), true, ret};
            input = abi::encode_l2_table_call(kIncomingSelector, l2);
            sys_value = in->value;

            const RootUpdate u{rid, current};
            e.rollup_updates.push_back(RollupUpdate{rid, in->value, current, next_root});
            e.proxy_entry_hash = h;
            e.rolling_hash = l1_seed(std::span<const RootUpdate>{&u, 1}, h);
            e.return_data = ret;
            a = Action{0, rid, in->source, in->target, in->value, 0, data, true, ret};
        }
        if (!same_bytes(sys.data, input)) [[unlikely]] return "system transaction input is not canonical";
        const uint64_t cum_before = g.first == 0 ? 0 : receipts[g.first - 1].cumulative_gas_used;
        const uint64_t gas = silkworm::protocol::eez::system_tx_gas_limit(terminal.header.gas_limit, cum_before);
        const silkworm::Bytes rebuilt = system_tx(ctx.l2_chain_id, source_hash(ctx.l2_chain_id, ctx.l1_parent, k),
                                                  gas, sys_value, input);
        if (!same_bytes(sys.rlp_encoded(), rebuilt)) [[unlikely]] return "system transaction differs from its rebuild";
        out.entries.push_back(std::move(e));
        out.actions.push_back(std::move(a));
    }
    return nullptr;
}

}  // namespace zilkworm::eez

#endif
