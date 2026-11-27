// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// What a capture's observation of one account tolerates (the account half of
// ExecutionProcessor::capture_holds), apart from the state it is asked of. The serial pass asks it of the
// account the real state holds; the prediction of respec.hpp asks it of the account the version map says the real
// state will hold. One definition, so that the two make the same comparisons.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/account.hpp>
#include <evmone/test/state/state_view.hpp>
#include <intx/intx.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace silkworm {

inline bool addr_less(const evmc::address& a, const evmc::address& b) noexcept {
    return std::memcmp(a.bytes, b.bytes, 20) < 0;
}

//! Orders thresholds by address, and compares one with an address, so that the
//! ones of one account are a range of a sorted list.
struct ThresholdLess {
    using Threshold = evmone::state::BalanceThreshold;
    bool operator()(const Threshold* x, const Threshold* y) const noexcept { return addr_less(x->addr, y->addr); }
    bool operator()(const Threshold* x, const evmc::address& a) const noexcept { return addr_less(x->addr, a); }
    bool operator()(const evmc::address& a, const Threshold* y) const noexcept { return addr_less(a, y->addr); }
};

//! The entries of a diff by address: sorted, and a binary search, so that a
//! lookup costs O(log n) however the addresses were chosen (a hash table
//! would not hold that for addresses made to collide). The order is by the
//! first 8 bytes, which tell nearly every pair apart, then by the whole
//! address, then by position, so that the first of a repeated address wins
//! as it does in a scan from the front.
class DiffIndex {
  public:
    using Entry = evmone::state::StateDiff::Entry;
    explicit DiffIndex(const std::vector<Entry>& entries) : first_{entries.data()} {
        slots_.reserve(entries.size());
        for (const auto& e : entries) slots_.push_back({key(e.addr), &e});
        std::sort(slots_.begin(), slots_.end(), [](const Slot& x, const Slot& y) {
            if (x.key != y.key) return x.key < y.key;
            if (x.entry->addr != y.entry->addr) return addr_less(x.entry->addr, y.entry->addr);
            return x.entry < y.entry;
        });
    }
    //! The entry for `a`, or nullptr.
    const Entry* find(const evmc::address& a) const noexcept {
        const uint64_t k = key(a);
        const auto it = std::lower_bound(slots_.begin(), slots_.end(), a, [k](const Slot& s, const evmc::address& v) {
            return s.key != k ? s.key < k : addr_less(s.entry->addr, v);
        });
        return it != slots_.end() && it->entry->addr == a ? it->entry : nullptr;
    }
    //! Its position in the vector the index was made from.
    size_t position(const Entry* e) const noexcept { return static_cast<size_t>(e - first_); }

  private:
    struct Slot {
        uint64_t key;
        const Entry* entry;
    };
    static uint64_t key(const evmc::address& a) noexcept {
        uint64_t k;
        std::memcpy(&k, a.bytes, sizeof k);
        return k;
    }
    const Entry* first_;
    std::vector<Slot> slots_;
};

//! The account observations of one transaction's capture, ready to be compared with an account.
//!
//! Which fields a transaction observed, per account (evmone, Host and
//! transition; the catalogue is in docs/host-exec/speed-loop.md):
//!  - a balance is observed exactly by BALANCE/SELFBALANCE and SELFDESTRUCT,
//!    and as a threshold by the sufficiency checks of a value-carrying call or
//!    a CREATE endowment; all of these are in balance_reads, and the sender's
//!    is checked by the transaction itself. Anything else only adds to or
//!    takes from a balance it never looked at: a delta.
//!  - a nonce is observed by the sender's own transaction, by an EIP-7702
//!    authorization, and by CREATE and CREATE2 (Host::get_nonce, in
//!    nonce_reads): the new address, and the EIP-2681 limit, depend on it.
//!    The bump that follows is undone with its frame if that reverts, so the
//!    diff may not show it, and only the recorded read does. Elsewhere only
//!    "is it zero" matters (collision and emptiness checks).
//!  - emptiness (nonce 0, balance 0, no code) is observed by the new-account
//!    gas of a value transfer, EXTCODEHASH, and the EIP-161 deletion of a
//!    touched account: compared whenever a field is a delta.
//! Exact means compared for equality; a delta is rebased by rebased_diff.
//!
//! The capture's lists are as long as the transaction's gas lets them be, and
//! each account is asked about them: index them once (sorted, binary search),
//! so that the work stays O(n log n) in their sizes and not O(n * m).
class AccountCheck {
  public:
    //! `per_field`: compare a field only where the transaction observed it (the node's
    //! --reuse-per-field). Without it a transaction with EIP-7702 authorizations compares every
    //! field of every account exactly (the authorities are not known here -- they are recovered
    //! inside the execution -- so it goes strict for all of them), and the sender's balance is
    //! always compared exactly. With it:
    //!  - a balance is compared exactly only where the code observed it (balance_reads: BALANCE,
    //!    SELFBALANCE, a SELFDESTRUCT's recipient); every other balance is a delta,
    //!  - the sender's balance carries the one precondition the execution cannot do without and
    //!    does not observe: its own validation. The transaction ran because its balance covered
    //!    gas_limit * max_fee_per_gas + value (+ the blob fees) -- the very maximum
    //!    protocol::validate_transaction refuses a block on (validation.cpp) and evmone's
    //!    INSUFFICIENT_ACCOUNT_FUNDS checks. That is a sufficiency question, so it is added as a
    //!    BalanceThreshold with `seen` the balance the validation saw -- the sender's first
    //!    recorded read, which is the pre-deduction one -- and the threshold re-check below asks
    //!    today's balance the same question. A cost of 2^256 or more never validates
    //!    (pre_validate_transaction refuses it, and no balance covers it): such a capture is not
    //!    one of a validated transaction, and the exact comparison is kept for it.
    //!  - the EIP-7702 authorities' nonces stay exact (strict_all_): whether an authorization
    //!    applies turns on the authority's nonce, and only the execution knows which addresses
    //!    were recovered. Their balances matter only through the refund's emptiness check
    //!    (EXISTING_AUTHORITY_REFUND iff the authority is not empty), and the delta path below
    //!    answers emptiness and nonce0 wherever a field is a delta.
    AccountCheck(const TxCapture& cap, const Transaction& txn, bool per_field = false)
        : cap_{cap}, per_field_{per_field},
          strict_all_{!txn.authorizations.empty()}, sender_{txn.sender().value_or(evmc::address{})} {
        thresholds_.reserve(cap.balance_thresholds.size() + 1);
        for (const auto& t : cap.balance_thresholds) thresholds_.push_back(&t);
        if (per_field_) {
            const intx::uint512 need = intx::uint512{txn.maximum_gas_cost()} + intx::uint512{txn.value};
            if (intx::count_significant_bytes(need) <= 32) {  // it validates against a uint256 balance
                const intx::uint256 at_least{need};
                for (const auto& r : cap_.accounts) {
                    if (r.addr != sender_ || !r.value.has_value()) continue;
                    sender_threshold_.emplace(evmone::state::BalanceThreshold{sender_, r.value->balance, at_least});
                    thresholds_.push_back(&*sender_threshold_);
                    break;
                }
            }
        }
        std::sort(thresholds_.begin(), thresholds_.end(), ThresholdLess{});
    }

    //! Whether the transaction compared the account's balance, and its nonce, exactly (or, for the balance, by a
    //! threshold, which is re-checked on today's balance).
    bool balance_exact(const evmc::address& a) const noexcept {
        if (per_field_) {
            // The sender without its threshold (no recorded validation read, or a cost no
            // uint256 balance covers) keeps the exact comparison, as do the exact reads.
            return (a == sender_ && !sender_threshold_.has_value()) || cap_.balance_reads.contains(a);
        }
        return strict_all_ || a == sender_ || cap_.balance_reads.contains(a);
    }
    bool nonce_exact(const evmc::address& a) const noexcept {
        return strict_all_ || a == sender_ || cap_.nonce_reads.contains(a);
    }
    bool has_threshold(const evmc::address& a) const noexcept {
        const auto [first, last] = std::equal_range(thresholds_.begin(), thresholds_.end(), a, ThresholdLess{});
        return first != last;
    }

    //! nullptr if `now`, the account as it is now (nullopt: it does not exist), is one that the capture's observation
    //! `was` of it tolerates; else the field that the capture compared and that differs: "exists", "code",
    //! "has_storage", "balance", "threshold", "nonce", "nonce0" or "empty".
    const char* mismatch(const TxCapture::AccountRead& read,
                         const std::optional<evmone::state::StateView::Account>& now) const {
        if (now.has_value() != read.value.has_value()) return "exists";
        if (!now) return nullptr;
        const auto& was = *read.value;
        if (now->code_hash != was.code_hash) return "code";
        const bool codeless = was.code_hash == evmone::state::Account::EMPTY_CODE_HASH;
        if (codeless && now->nonce == 0 && now->has_storage != was.has_storage) return "has_storage";
        const bool balance_exact_ = balance_exact(read.addr);
        // Whether the nonce was changed matters only if today's differs from the
        // one seen: with equal nonces neither the comparison nor the zero and
        // emptiness checks below depend on it.
        const bool nonce_exact_ = nonce_exact(read.addr) || (now->nonce != was.nonce && nonce_changed(read.addr, was.nonce));
        if (balance_exact_ && now->balance != was.balance) return "balance";
        if (!balance_exact_) {
            // Sufficiency checks: the balance the check saw was the pre-tx
            // balance plus the transaction's own changes so far; the same
            // changes on today's balance must give the same answer.
            const auto [first, last] = std::equal_range(thresholds_.begin(), thresholds_.end(), read.addr, ThresholdLess{});
            for (auto it = first; it != last; ++it) {
                const auto& t = **it;
                intx::uint256 at_check_now;
                if (t.seen >= was.balance) {
                    at_check_now = now->balance + (t.seen - was.balance);
                } else {
                    const intx::uint256 spent = was.balance - t.seen;
                    if (now->balance < spent) return "threshold";
                    at_check_now = now->balance - spent;
                }
                if ((at_check_now >= t.at_least) != (t.seen >= t.at_least)) return "threshold";
            }
        }
        if (nonce_exact_ && now->nonce != was.nonce) return "nonce";
        if (!balance_exact_ || !nonce_exact_) {
            if ((now->nonce == 0) != (was.nonce == 0)) return "nonce0";
            if (codeless) {
                const bool empty_now = now->nonce == 0 && now->balance == 0;
                const bool empty_was = was.nonce == 0 && was.balance == 0;
                if (empty_now != empty_was) return "empty";
            }
        }
        return nullptr;
    }

  private:
    bool nonce_changed(const evmc::address& a, uint64_t seen) const {
        if (!modified_) modified_.emplace(cap_.diff.modified_accounts);
        const auto* m = modified_->find(a);
        return m != nullptr && m->nonce != seen;
    }

    const TxCapture& cap_;
    const bool per_field_;
    const bool strict_all_;
    const evmc::address sender_;
    std::vector<const evmone::state::BalanceThreshold*> thresholds_;  // sorted by address
    std::optional<evmone::state::BalanceThreshold> sender_threshold_;  //!< per_field: the validation's own
    mutable std::optional<DiffIndex> modified_;                       // made when first needed: most captures never need it
};

}  // namespace silkworm

#endif  // HOST_EXEC
