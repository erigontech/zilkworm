// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "bal_recorder.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstring>
#include <map>

#include <evmone/test/state/state_diff.hpp>

namespace zilkworm::host::bal {

void BlockRecorder::begin(const ::zilkworm::DirectState& state, const ::silkworm::Block& block) noexcept {
    reset();
    state_ = &state;
    block_ = &block;
}

void BlockRecorder::reset() noexcept {
    state_ = nullptr;
    block_ = nullptr;
    touched_.clear();
    slots_.clear();
    balances_.clear();
    nonces_.clear();
    codes_.clear();
    failed_ = false;
}

void BlockRecorder::on_state_diff(uint32_t index, const evmone::state::StateDiff& diff) noexcept {
    if (state_ == nullptr || failed_) return;
    try {
        for (const auto& m : diff.modified_accounts) {
            touched_.push_back(m.addr);
            // Compared with the state as of just before this index: evmone's
            // diff carries every account the transaction loaded, with its
            // post-values, changed or not (state_diff.hpp says so). The reads
            // below do not reach the database: a key a diff names was loaded
            // by the execution that produced the diff (an SSTORE loads the
            // slot first; a capture's reads are re-asked before it is applied).
            if (state_->get_balance(m.addr) != m.balance) balances_.push_back({m.addr, m.balance, index});
            if (state_->get_nonce(m.addr) != m.nonce) nonces_.push_back({m.addr, m.nonce, index});
            if (m.code) {
                const ByteView cur = state_->read_code(m.addr);
                if (cur.size() != m.code->size() ||
                    (!cur.empty() && std::memcmp(cur.data(), m.code->data(), cur.size()) != 0)) {
                    codes_.push_back({m.addr, Bytes{m.code->data(), m.code->size()}, index});
                }
            }
            for (const auto& [key, value] : m.modified_storage) {
                const evmc::bytes32 cur = state_->read_storage(m.addr, key);
                slots_.push_back({m.addr, key, value, index, cur != value});
            }
        }
        for (const auto& a : diff.deleted_accounts) {
            // Pre-Cancun SELFDESTRUCT, or an empty account touched (EIP-158):
            // the address is accessed; a balance it had goes to zero. Its
            // slots are not enumerable from the diff (stated in §19.3).
            touched_.push_back(a);
            if (state_->get_balance(a) != 0) balances_.push_back({a, intx::uint256{0}, index});
        }
    } catch (...) {
        failed_ = true;
    }
}

void BlockRecorder::on_finalized(uint32_t index) noexcept {
    if (state_ == nullptr || block_ == nullptr || failed_ || !block_->withdrawals) return;
    try {
        for (const auto& w : *block_->withdrawals) {
            // Every recipient is accessed, a zero amount included; only an
            // amount moves the balance, and what the state holds now is what
            // the block left (several withdrawals to one address: the last
            // event wins in build()).
            touched_.push_back(w.address);
            if (w.amount != 0) balances_.push_back({w.address, state_->get_balance(w.address), index});
        }
    } catch (...) {
        failed_ = true;
    }
}

namespace {

    Result<uint16_t> narrow_index(uint32_t i) {
        if (i > 0xFFFF) return std::unexpected(Error::kBadPayload);
        return static_cast<uint16_t>(i);
    }

    //! Sort events by (address, key, index) keeping arrival order among
    //! equals, then hand each run of one (address, key) to `emit` with the
    //! LAST event of every index: the later event of two at one index is the
    //! one that landed last.
    template <typename Ev, typename Key, typename Emit>
    void by_key_last(std::vector<Ev> events, Key key, Emit emit) {
        std::stable_sort(events.begin(), events.end(), [&](const Ev& a, const Ev& b) {
            if (a.addr != b.addr) return a.addr < b.addr;
            if (key(a) != key(b)) return key(a) < key(b);
            return a.index < b.index;
        });
        for (size_t i = 0; i < events.size();) {
            size_t j = i;
            while (j < events.size() && events[j].addr == events[i].addr && key(events[j]) == key(events[i])) ++j;
            std::vector<const Ev*> last;
            for (size_t k = i; k < j; ++k) {
                if (!last.empty() && last.back()->index == events[k].index) {
                    last.back() = &events[k];
                } else {
                    last.push_back(&events[k]);
                }
            }
            emit(events[i], last);
            i = j;
        }
    }

}  // namespace

Result<BlockAccessList> BlockRecorder::build(const WitnessRecorder& witness) const {
    if (failed_) return std::unexpected(Error::kBadPayload);
    std::map<evmc::address, AccountChanges> acc;
    for (const auto& [addr, rec] : witness.accounts()) acc.try_emplace(addr);  // loaded, present or absent
    for (const auto& a : touched_) acc.try_emplace(a);

    Result<void> status{};
    const auto no_key = [](const auto&) { return 0; };

    by_key_last(balances_, no_key, [&](const BalanceEvent& first, const std::vector<const BalanceEvent*>& last) {
        auto& a = acc[first.addr];
        for (const BalanceEvent* e : last) {
            const auto idx = narrow_index(e->index);
            if (!idx) { status = std::unexpected(idx.error()); return; }
            if (static_cast<bool>(e->post >> 128)) { status = std::unexpected(Error::kBadPayload); return; }
            a.balance_changes.push_back(BalanceChange{*idx, static_cast<intx::uint128>(e->post)});
        }
    });
    if (!status) return std::unexpected(status.error());
    by_key_last(nonces_, no_key, [&](const NonceEvent& first, const std::vector<const NonceEvent*>& last) {
        auto& a = acc[first.addr];
        for (const NonceEvent* e : last) {
            const auto idx = narrow_index(e->index);
            if (!idx) { status = std::unexpected(idx.error()); return; }
            a.nonce_changes.push_back(NonceChange{*idx, e->nonce});
        }
    });
    if (!status) return std::unexpected(status.error());
    by_key_last(codes_, no_key, [&](const CodeEvent& first, const std::vector<const CodeEvent*>& last) {
        auto& a = acc[first.addr];
        for (const CodeEvent* e : last) {
            const auto idx = narrow_index(e->index);
            if (!idx) { status = std::unexpected(idx.error()); return; }
            a.code_changes.push_back(CodeChange{*idx, e->code});
        }
    });
    if (!status) return std::unexpected(status.error());

    // Slots: a slot with a change at any index is in storage_changes (its
    // no-op writes are not listed: the EIP keeps a slot in one list only);
    // one written only with the value it held is a read.
    std::map<evmc::address, std::vector<evmc::bytes32>> reads;
    by_key_last(slots_, [](const SlotEvent& e) { return e.slot; },
                [&](const SlotEvent& first, const std::vector<const SlotEvent*>& last) {
                    SlotChanges sc{first.slot, {}};
                    for (const SlotEvent* e : last) {
                        if (!e->changed) continue;
                        const auto idx = narrow_index(e->index);
                        if (!idx) { status = std::unexpected(idx.error()); return; }
                        sc.changes.push_back(StorageChange{*idx, e->value});
                    }
                    if (sc.changes.empty()) {
                        reads[first.addr].push_back(first.slot);
                    } else {
                        acc[first.addr].storage_changes.push_back(std::move(sc));
                    }
                });
    if (!status) return std::unexpected(status.error());
    // The slots execution loaded: read, unless the block changed them.
    for (const auto& [addr, rec] : witness.accounts()) {
        if (rec.slots.empty()) continue;
        auto& r = reads[addr];
        for (const auto& [slot, pre] : rec.slots) r.push_back(slot);
    }
    for (auto& [addr, slots] : reads) {
        auto& a = acc[addr];
        std::sort(slots.begin(), slots.end());
        slots.erase(std::unique(slots.begin(), slots.end()), slots.end());
        for (const auto& s : slots) {
            const bool changed = std::any_of(a.storage_changes.begin(), a.storage_changes.end(),
                                             [&](const SlotChanges& c) { return c.slot == s; });
            if (!changed) a.storage_reads.push_back(s);
        }
    }

    BlockAccessList out;
    out.reserve(acc.size());
    for (auto& [addr, a] : acc) {
        a.address = addr;
        out.push_back(std::move(a));  // storage_changes arrived by slot; the change lists by index
    }
    return out;
}

}  // namespace zilkworm::host::bal

#endif  // HOST_EXEC
