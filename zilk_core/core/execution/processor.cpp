// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "processor.hpp"

#include <algorithm>
#include <variant>
#include <chrono>

#include <evmone/abort_watch.hpp>
#include <evmone/evmone.h>
#include <evmone/vm.hpp>
#include <evmone/test/state/state.hpp>
#include <evmone/test/state/system_contracts.hpp>
#include <algorithm>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#ifdef HOST_EXEC
#include <atomic>
#include <cassert>
#include <set>
#endif

#ifdef HOST_EXEC
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/capture_check.hpp>
#endif
#include <zilk_core/core/protocol/intrinsic_gas.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/eip_7685_requests.hpp>

namespace silkworm {

#ifdef HOST_EXEC  // node-only machinery; the guest build is unchanged
namespace {
    // Analysis depends only on code bytes, so it is valid across blocks and
    // threads; ~1.1 us per KiB of code saved per hit. 256 MiB, least recently
    // used evicted; only code that hashes to its code hash is stored.
    evmone::SharedCodeCache g_code_cache{size_t{256} << 20};
    std::atomic<bool> g_code_cache_on{false};

    using WsClock = std::chrono::steady_clock;
    uint64_t ns_since(WsClock::time_point t0) noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(WsClock::now() - t0).count());
    }
    //! One steady_clock read, ns (measured once).
    uint64_t clock_read_ns() noexcept {
        static const uint64_t ns = [] {
            const auto t0 = WsClock::now();
            for (int i = 0; i < 256; ++i) (void)WsClock::now();
            return ns_since(t0) / 256;
        }();
        return ns;
    }
    template <class F>
    struct AtExit {
        F f;
        ~AtExit() { f(); }
    };
    template <class F>
    AtExit(F) -> AtExit<F>;

    //! ns since t0 less the one clock read the interval holds
    uint64_t net_ns(WsClock::time_point t0) noexcept {
        const uint64_t ns = ns_since(t0);
        return ns > clock_read_ns() ? ns - clock_read_ns() : 0;
    }
    //! The written-set shadow over one check: counts every key; on a sampled check (`timed`) also the eligible ones and
    //! their stretches' time, one clock read per eligibility edge (SerialStats::Wset).
    class WsetClock {
      public:
        WsetClock(SerialStats::Wset* w, bool round, bool timed) noexcept : w_{w}, round_{round}, timed_{timed} {}
        ~WsetClock() {
            if (w_ == nullptr || !timed_) return;
            stop();
            w_->clk_ns += edges_ * clock_read_ns();
            w_->edges += edges_;
        }
        WsetClock(const WsetClock&) = delete;
        WsetClock& operator=(const WsetClock&) = delete;
        void loop(bool code) noexcept {
            stop();
            code_ = code;
        }
        //! The next key is asked; `e`: the rule would skip it.
        void at(bool e) noexcept {
            if (w_ == nullptr) return;
            ++w_->keys;
            if (!timed_) return;
            ++w_->s_keys;
            if (e) ++w_->s_elig;
            if (e == in_) return;
            const auto now = WsClock::now();
            ++edges_;
            if (in_) charge(now);
            in_ = e;
            t_ = now;
        }
        void held(bool e) noexcept {
            if (w_ != nullptr && e) ++w_->skip_ok;
        }
        void failed(bool e) noexcept {
            if (w_ == nullptr || !e) return;
            if (timed_) ++w_->s_disagree;
            ++w_->disagree;
            if (round_) ++w_->disagree_r;
        }

      private:
        void stop() noexcept {
            if (w_ == nullptr || !timed_ || !in_) return;
            ++edges_;
            charge(WsClock::now());
            in_ = false;
        }
        void charge(WsClock::time_point now) noexcept {
            const auto raw = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now - t_).count());
            const uint64_t ns = raw > clock_read_ns() ? raw - clock_read_ns() : 0;  // the stretch holds one clock read
            w_->elig_ns += ns;
            if (round_) w_->r_ns += ns;
            if (code_) w_->code_ns += ns;
        }
        SerialStats::Wset* w_;
        bool round_;
        bool timed_;
        bool code_{false};
        bool in_{false};
        uint64_t edges_{0};
        WsClock::time_point t_{};
    };
}  // namespace

void set_shared_code_cache(bool on) noexcept { g_code_cache_on.store(on); }
std::pair<uint64_t, uint64_t> shared_code_cache_stats() noexcept {
    return {g_code_cache.hits(), g_code_cache.misses()};
}

#endif  // HOST_EXEC

namespace {
    class BlockHashes final : public evmone::state::BlockHashes {
        ExecutionProcessor& execution_processor_;

      public:
        explicit BlockHashes(ExecutionProcessor& ep) noexcept : execution_processor_{ep} {}
        evmc::bytes32 get_block_hash(int64_t block_number) const noexcept override {
            return execution_processor_.get_block_hash_for_evm(block_number);
        }
    };
}  // namespace

ExecutionProcessor::ExecutionProcessor(const Block& block, protocol::RuleSet& rule_set,
                                       ActiveState& direct, const ChainConfig& config)
    : direct_{direct},
      rule_set_{rule_set},
      block_{block},
      config_{config},
      beneficiary_{rule_set.get_beneficiary(block.header)},
      vm_{new evmone::VM{}} {
#ifdef HOST_EXEC
    if (g_code_cache_on.load(std::memory_order_relaxed)) {
        static_cast<evmone::VM*>(vm_.get_raw_pointer())->set_shared_code_cache(&g_code_cache);
    }
#endif
    evm1_block_ = {
        .number = static_cast<int64_t>(block.header.number),
        .timestamp = static_cast<int64_t>(block.header.timestamp),
        .gas_limit = static_cast<int64_t>(block.header.gas_limit),
        .coinbase = block.header.beneficiary,
        .difficulty = static_cast<int64_t>(block.header.difficulty),
        .prev_randao = block.header.difficulty == 0 ? block.header.prev_randao : intx::be::store<evmone::state::bytes32>(intx::uint256{block.header.difficulty}),
        .parent_beacon_block_root = block.header.parent_beacon_block_root.value_or(evmc::bytes32{}),
        .base_fee = static_cast<uint64_t>(block.header.base_fee_per_gas.value_or(0)),
        .chain_id = config.chain_id,
        .excess_blob_gas = block.header.excess_blob_gas.value_or(0),
        .blob_base_fee = block.header.blob_gas_price(config).value_or(0),
        .slot_number = block.header.slot_number.value_or(0),  // EIP-7843
    };
    for (const auto& o : block.ommers)
        evm1_block_.ommers.emplace_back(evmone::state::Ommer{o.beneficiary, static_cast<uint32_t>(block.header.number - o.number)});
    if (block.withdrawals) {
        evm1_block_.withdrawals.reserve(block.withdrawals->size());
        for (const auto& w : *block.withdrawals)
            evm1_block_.withdrawals.emplace_back(
                evmone::state::Withdrawal{w.index, w.validator_index, w.address, w.amount});
    }
}

ExecutionProcessor::~ExecutionProcessor() = default;

evmc_revision ExecutionProcessor::revision() const noexcept {
    return config_.revision(block_.header.number, block_.header.timestamp);
}

evmc::bytes32 ExecutionProcessor::get_block_hash_for_evm(int64_t block_num) const noexcept {
    return direct_.get_block_hash(block_.header, static_cast<uint64_t>(block_num));
}

void ExecutionProcessor::execute_transaction(const Transaction& txn, Receipt& receipt) noexcept {
#ifdef HOST_EXEC
    (void)execute_transaction_watched(txn, receipt, nullptr, 0);
}

bool ExecutionProcessor::execute_transaction_watched(const Transaction& txn, Receipt& receipt,
                                                     const std::atomic<uint8_t>* mark, uint8_t on) noexcept {
#endif
    ActiveStateView direct_view{direct_};
#ifdef HOST_EXEC
    std::optional<CapturingStateView> capturing;
    TxCapture* const cap = std::exchange(capture_, nullptr);
    if (cap != nullptr) {
        cap->clear();
        if (cap->reads_ptr != nullptr) cap->reads_ptr->store(0, std::memory_order_relaxed);  // per run
        capturing.emplace(direct_view, *cap);
    }
    const evmone::state::StateView& evm1_state_view =
        capturing ? static_cast<const evmone::state::StateView&>(*capturing)
                  : static_cast<const evmone::state::StateView&>(direct_view);
#else
    const evmone::state::StateView& evm1_state_view = direct_view;
#endif
    BlockHashes evm1_block_hashes{*this};

    evmone::state::Transaction evm1_txn{
        .type = static_cast<evmone::state::Transaction::Type>(txn.type),
        // Non-owning view; source outlives execute_transaction
        .data = txn.data,
        .gas_limit = static_cast<int64_t>(txn.gas_limit),
        .max_gas_price = txn.max_fee_per_gas,
        .max_priority_gas_price = txn.max_priority_fee_per_gas,
        .max_blob_gas_price = txn.max_fee_per_blob_gas,
        .sender = *txn.sender(),
        .to = txn.to,
        .value = txn.value,
        // The chain's id: evmone validates the EIP-7702 authorizations' chain id against it.
        .chain_id = config_.chain_id,
        .nonce = txn.nonce};
    for (const auto& [account, storage_keys] : txn.access_list)
        evm1_txn.access_list.emplace_back(account, storage_keys);
    for (const evmc::bytes32& h : txn.blob_versioned_hashes)
        evm1_txn.blob_hashes.emplace_back(h);
    // evmone recovers the authority from the signature itself (EIP-7702).
    for (const auto& authorization : txn.authorizations) {
        evm1_txn.authorization_list.push_back({.chain_id = authorization.chain_id,
                                               .addr = authorization.address,
                                               .nonce = authorization.nonce,
                                               .y_parity = authorization.y_parity,
                                               .r = authorization.r,
                                               .s = authorization.s});
        // The authorization's delegation marker, kept by its hash before the transaction runs:
        // evmone sets it on the authority inside the transaction, and a same-marker read there may
        // find the bytes omitted from the witness (EIP-8025 optional proofs). Address zero clears
        // and writes no marker.
        if (!evmc::is_zero(authorization.address)) {
            uint8_t marker[23];
            std::memcpy(marker, eip7702::kDelegationBytes, 3);
            std::memcpy(marker + 3, authorization.address.bytes, 20);
            direct_.note_created_code(ByteView{marker, sizeof(marker)});
        }
    }

    const auto rev = revision();
    const auto non_zero_bytes = txn.data_non_zero_bytes();

    // Amsterdam (EIP-2780/8037): g0 is regular gas only. The EIP-7623 floor follows the
    // EIP-7976/7981 token rules. The transaction state-gas limit is all above the cap constant
    // (EIP-8037), as in evmone's validate_transaction().
    evmone::state::TransactionProperties tx_props;
    if (rev >= EVMC_AMSTERDAM) {
        const auto cost = protocol::amsterdam_tx_gas_cost(txn, non_zero_bytes);
        const auto gas_limit = static_cast<int64_t>(txn.gas_limit);
        const auto state_gas_limit =
            std::max(gas_limit - int64_t{evmone::state::MAX_TX_GAS_LIMIT}, int64_t{0});
        tx_props = {.execution_gas_limit = gas_limit - cost.regular - state_gas_limit,
                    .state_gas_limit = state_gas_limit,
                    .min_gas_cost = cost.floor};
    } else {
        const auto g0 = protocol::intrinsic_gas(txn, rev, non_zero_bytes);
        // EIP-7623: Increase calldata cost
        const int64_t floor_cost =
            rev >= EVMC_PRAGUE ? static_cast<int64_t>(protocol::floor_cost(txn, non_zero_bytes)) : 0;
        tx_props = {.execution_gas_limit =
                        static_cast<int64_t>(txn.gas_limit - static_cast<uint64_t>(g0)),
                    .min_gas_cost = floor_cost};
    }

#ifdef HOST_EXEC
    std::optional<evmone::AbortWatchScope> watch;
    if (mark != nullptr) {
        assert(txn.authorizations.empty());
        watch.emplace(mark, on);
    }
    const bool time_evm = std::exchange(time_evm_, false);
    const auto evm_t0 = time_evm ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
#endif
    auto evm1_receipt = evmone::state::transition(
        evm1_state_view, evm1_block_, evm1_block_hashes, evm1_txn, rev, vm_, tx_props);
#ifdef HOST_EXEC
    if (time_evm) {
        evm_ns_ = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            std::chrono::steady_clock::now() - evm_t0).count());
    }
    if (watch && watch->fired()) return false;
    watch.reset();
#endif

    const auto gas_used = static_cast<uint64_t>(evm1_receipt.gas_used);
    cumulative_gas_used_ += gas_used;
    if (rev >= EVMC_AMSTERDAM) {
        // The execution dimension is the block gas less the state one (EIP-8037).
        sum_regular_block_gas_ += evm1_receipt.block_gas_used - evm1_receipt.state_gas_used;
        sum_state_block_gas_ += evm1_receipt.state_gas_used;
        // EIP-7928: the diff lists the reads; recorded against the state before it is applied.
        bal_builder_.record_diff(static_cast<uint32_t>(tx_index_ + 1), evm1_receipt.state_diff,
                                 evm1_state_view);
    }
    ++tx_index_;

    // Prepare the receipt using the result from evmone.
    receipt.type = txn.type;
    receipt.success = evm1_receipt.status == EVMC_SUCCESS;
    receipt.cumulative_gas_used = cumulative_gas_used_;
    receipt.logs.clear();  // can be dirty
    receipt.logs.reserve(evm1_receipt.logs.size());
    for (auto& [addr, data, topics] : evm1_receipt.logs)
        receipt.logs.emplace_back(Log{addr, std::move(topics), std::move(data)});
    logs_bloom(receipt.bloom, receipt.logs);

#ifdef HOST_EXEC
    if (cap != nullptr) {
        wset_mark_dirty(*cap);  // before this tx's diff joins written_
        cap->diff = evm1_receipt.state_diff;
        cap->receipt = receipt;
        cap->gas_used = gas_used;
        cap->balance_reads = AddressSet{std::move(evm1_receipt.balance_reads)};
        cap->nonce_reads = AddressSet{std::move(evm1_receipt.nonce_reads)};
        cap->balance_thresholds = std::move(evm1_receipt.balance_thresholds);
    }
#endif
    apply_state_diff(evm1_receipt.state_diff);
#ifdef HOST_EXEC
    return true;
#endif
}

#ifdef HOST_EXEC
void ExecutionProcessor::run_message_ahead(const Transaction& txn, const evmc_message& msg, evmone::CallAhead& hook,
                                           const std::atomic<uint8_t>* stop) noexcept {
    const ActiveStateView view{direct_};
    const BlockHashes hashes{*this};
    // The context the opcodes read (origin, gas price); no access list, blob hash or authorization.
    const evmone::state::Transaction tx{
        .type = static_cast<evmone::state::Transaction::Type>(txn.type),
        .data = txn.data,
        .gas_limit = static_cast<int64_t>(txn.gas_limit),
        .max_gas_price = txn.max_fee_per_gas,
        .max_priority_gas_price = txn.max_priority_fee_per_gas,
        .max_blob_gas_price = txn.max_fee_per_blob_gas,
        .sender = *txn.sender(),
        .to = txn.to,
        .value = txn.value,
        .chain_id = config_.chain_id,
        .nonce = txn.nonce};
    const evmone::AbortWatchScope watch{stop, 1};
    evmone::state::run_message_ahead(view, evm1_block_, hashes, tx, revision(), vm_, msg, hook);
}

void ExecutionProcessor::wset_mark_dirty(TxCapture& cap) const noexcept {
    if (!wset_track_) return;
    if (!wset_ok_) {
        cap.wset_unknown = true;
        return;
    }
    if (written_.empty()) return;
    try {
        uint32_t i = 0;
        for (const auto& r : cap.accounts) {
            if (written_.account(r.addr)) cap.wset_dirty.push_back(i);
            ++i;
        }
        for (const auto& s : cap.slots) {
            if (written_.slot(s.addr, s.key)) cap.wset_dirty.push_back(i);
            ++i;
        }
        for (const auto& a : cap.codes) {
            if (written_.account(a)) cap.wset_dirty.push_back(i);
            ++i;
        }
    } catch (...) {
        cap.wset_unknown = true;
    }
}

void ExecutionProcessor::wset_first(SerialStats::Wset& w, char kind, const evmc::address& a,
                                    const evmc::bytes32& k) const noexcept {
    if (w.first_tx != UINT32_MAX) return;
    w.first_tx = access_index_ - 1;
    w.first_kind = kind;
    w.first_addr = a;
    w.first_key = k;
}

bool ExecutionProcessor::capture_holds(const TxCapture& cap, const Transaction& txn, std::string* why,
                                       SerialLap* lap, SerialStats::Id charge_as) noexcept {
    auto fail = [&](char kind, const evmc::address& a, const char* field) noexcept {
        if (why != nullptr) {
            try {
                *why = std::string(1, kind) + ":" + silkworm::to_hex(ByteView{a.bytes, 20}) + ":" + field;
            } catch (...) {
            }
        }
        return false;
    };
    // Which fields a transaction observed, per account, and so which are compared exactly and which are
    // deltas that rebased_diff moves, is AccountCheck's (capture_check.hpp): the prediction of respec.hpp asks the
    // same question of the account it expects.
    // The probes go through the state's peek, not the recording paths: a
    // check that fails is followed by a real execution that asks only its own
    // questions, and a probe that noted what it loaded would leave those
    // accounts in the witness and the BAL (see ProbeJournal).
    direct_.clear_probe_journal();
    // reuse_ may be null (the check is public, and the guest-side callers of old ran it without one):
    // no table, no per-field reads to gate the comparison on.
    const AccountCheck check{cap, txn, reuse_ != nullptr && reuse_->per_field};
    SerialLoops loops{lap, charge_as};  // charges the loop a return leaves, too
    // Written-set shadow (serial pass only): a key is eligible iff its capture read the parent's value (not in
    // wset_dirty) and no applied tx < i wrote it. Sampled checks (1 in Wset::sample) look up every key and time the
    // eligible stretches; every check looks up the key whose compare fails, so `disagree` is exact.
    SerialStats::Wset* const ws = reuse_ != nullptr && lap != nullptr && wset_track_ && wset_ok_ ? &reuse_->ser.wset : nullptr;
    const bool timed = ws != nullptr && ws->checks++ % ws->sample == 0;
    uint32_t wk = 0;  // the key's index into accounts | slots | codes
    auto clean = [&](uint32_t i) noexcept {
        return !cap.wset_unknown && !std::binary_search(cap.wset_dirty.begin(), cap.wset_dirty.end(), i);
    };
    auto acc_elig = [&](uint32_t i, const evmc::address& a) noexcept { return clean(i) && !written_.account(a); };
    auto slot_elig = [&](uint32_t i, const evmc::address& a, const evmc::bytes32& k) noexcept {
        return clean(i) && !written_.slot(a, k);
    };
    // A sampled check redoes its lookups after the loops, on warm data, to price them (pre_ns).
    const AtExit post{[&]() noexcept {
        if (!timed) return;
        const auto t0 = WsClock::now();
        uint32_t i = 0, hits = 0;
        for (size_t x = 0; x < cap.accounts.size() && i < wk; ++x, ++i) hits += acc_elig(i, cap.accounts[x].addr);
        for (size_t x = 0; x < cap.slots.size() && i < wk; ++x, ++i) hits += slot_elig(i, cap.slots[x].addr, cap.slots[x].key);
        for (size_t x = 0; x < cap.codes.size() && i < wk; ++x, ++i) hits += acc_elig(i, cap.codes[x]);
        ws->pre_ns += net_ns(t0);
        ws->clk_ns += 2 * clock_read_ns();
        ws->s_post += hits;
    }};
    WsetClock wclock{ws, wset_round_, timed};  // after `loops`: closes before the lap's mark
    loops.enter(SerialStats::kAcc, BackendReads::kAccount);
    for (const auto& r : cap.accounts) {
        loops.key();
        const bool e = timed && acc_elig(wk, r.addr);
        wclock.at(e);
        const auto& probe = direct_.peek_account(r.addr);
        const std::optional<evmone::state::StateView::Account> now =
            probe.exists ? std::optional{probe.view} : std::nullopt;
        if (const char* field = check.mismatch(r, now)) {
            const bool fe = ws != nullptr && (timed ? e : acc_elig(wk, r.addr));
            wclock.failed(fe);
            if (fe) wset_first(*ws, 'A', r.addr);
            ++wk;
            return fail('A', r.addr, field);
        }
        wclock.held(e);
        ++wk;
    }
    wclock.loop(false);
    loops.enter(SerialStats::kSlot, BackendReads::kSlot);
    for (const auto& s : cap.slots) {
        loops.key();
        const bool e = timed && slot_elig(wk, s.addr, s.key);
        wclock.at(e);
        if (direct_.peek_storage(s.addr, s.key) != s.value) {
            const bool fe = ws != nullptr && (timed ? e : slot_elig(wk, s.addr, s.key));
            wclock.failed(fe);
            if (fe) wset_first(*ws, 'S', s.addr, s.key);
            ++wk;
            return fail('S', s.addr, "slot");
        }
        wclock.held(e);
        ++wk;
    }
    wclock.loop(true);
    loops.enter(SerialStats::kCode, BackendReads::kCode);
    for (const auto& a : cap.codes) {
        loops.key();
        const bool e = timed && acc_elig(wk, a);
        wclock.at(e);
        (void)direct_.peek_code(a);
        wclock.held(e);  // no compare: a code read cannot disagree
        ++wk;
    }
    return true;
}

evmone::state::StateDiff ExecutionProcessor::rebased_diff(const TxCapture& cap) const noexcept {
    evmone::state::StateDiff d = cap.diff;
    // The capture ran on a speculative worker's state, and its account handles (zilkworm's StateView::Account::handle)
    // are that state's records: the state the rebased diff is applied to looks up its own (DirectState::apply_state_diff).
    for (auto& m : d.modified_accounts) m.view_handle = nullptr;
    // What the speculative execution saw first for each modified account, found
    // in one pass over its reads instead of one pass per account.
    const DiffIndex modified{d.modified_accounts};
    std::vector<const TxCapture::AccountRead*> first(d.modified_accounts.size(), nullptr);
    for (const auto& r : cap.accounts) {
        const auto* m = modified.find(r.addr);
        if (m == nullptr) continue;
        const TxCapture::AccountRead*& seen_first = first[modified.position(m)];
        if (seen_first == nullptr) seen_first = &r;
    }
    for (size_t i = 0; i < d.modified_accounts.size(); ++i) {
        auto& m = d.modified_accounts[i];
        const TxCapture::AccountRead* const seen = first[i];
        if (seen == nullptr || !seen->value) continue;  // created here: absolute
        const auto* pa = direct_.read_account(m.addr);
        if (pa == nullptr) continue;
        intx::uint256 now_balance;
        std::memcpy(&now_balance, pa->balance, 32);
        if (now_balance == seen->value->balance && pa->nonce == seen->value->nonce) continue;
        // current + (what the transaction left - what it saw): modular, and
        // exact where the field was compared (current == seen).
        m.balance = now_balance + (m.balance - seen->value->balance);
        m.nonce = pa->nonce + (m.nonce - seen->value->nonce);
    }
    return d;
}

namespace {
    bool key_less(const std::pair<evmc::bytes32, evmc::bytes32>& a,
                  const std::pair<evmc::bytes32, evmc::bytes32>& b) noexcept {
        return std::memcmp(a.first.bytes, b.first.bytes, 32) < 0;
    }
    std::string same_entry(const evmone::state::StateDiff::Entry& a, const evmone::state::StateDiff::Entry& b) {
        if (a.addr != b.addr) return "addr";
        if (a.nonce != b.nonce) return "nonce";
        if (a.balance != b.balance) return "balance";
        if (a.code != b.code) return "code";
        auto sa = a.modified_storage;
        auto sb = b.modified_storage;
        std::sort(sa.begin(), sa.end(), key_less);
        std::sort(sb.begin(), sb.end(), key_less);
        if (sa != sb) return "storage";
        return {};
    }
}  // namespace

std::string ExecutionProcessor::compare_results(const TxCapture& real, const TxCapture& spec,
                                                const evmone::state::StateDiff& spec_diff) {
    if (real.gas_used != spec.gas_used) return "gas";
    if (real.receipt.success != spec.receipt.success) return "status";
    if (real.receipt.logs.size() != spec.receipt.logs.size()) return "log count";
    for (size_t i = 0; i < real.receipt.logs.size(); ++i) {
        const auto& x = real.receipt.logs[i];
        const auto& y = spec.receipt.logs[i];
        if (x.address != y.address || x.topics != y.topics || x.data != y.data) return "log " + std::to_string(i);
    }
    auto a = real.diff.modified_accounts;
    auto b = spec_diff.modified_accounts;
    if (a.size() != b.size()) return "accounts " + std::to_string(a.size()) + "/" + std::to_string(b.size());
    auto by_addr = [](const auto& x, const auto& y) { return addr_less(x.addr, y.addr); };
    std::sort(a.begin(), a.end(), by_addr);
    std::sort(b.begin(), b.end(), by_addr);
    for (size_t i = 0; i < a.size(); ++i) {
        if (auto why = same_entry(a[i], b[i]); !why.empty()) {
            return why + " of " + silkworm::to_hex(ByteView{a[i].addr.bytes, 20});
        }
    }
    auto da = real.diff.deleted_accounts;
    auto db = spec_diff.deleted_accounts;
    std::sort(da.begin(), da.end(), addr_less);
    std::sort(db.begin(), db.end(), addr_less);
    if (da != db) return "deleted";
    return {};
}

std::string ExecutionProcessor::compare_reads(const TxCapture& real, const TxCapture& spec) {
    // What each run asked of the state, as sets: the witness holds what was read,
    // not how often or in what order. Every answer a held capture recorded still
    // holds, so the same program asks the same questions; a difference here is
    // an observation the capture did not record (the root check cannot see it:
    // nothing in the result depends on a key that was read but not witnessed).
    auto hex = [](const evmc::address& a) { return silkworm::to_hex(ByteView{a.bytes, 20}); };
    auto keys = [&](const TxCapture& c) {
        std::set<std::string> out;
        for (const auto& r : c.accounts) out.insert("account " + hex(r.addr) + (r.value ? "" : " (absent)"));
        for (const auto& sl : c.slots) out.insert("slot " + hex(sl.addr) + ":" + silkworm::to_hex(ByteView{sl.key.bytes, 32}));
        for (const auto& a : c.codes) out.insert("code " + hex(a));
        for (const auto& a : c.balance_reads) out.insert("balance read " + hex(a));
        for (const auto& a : c.nonce_reads) out.insert("nonce read " + hex(a));
        for (const auto& t : c.balance_thresholds) out.insert("balance check " + hex(t.addr));
        return out;
    };
    const auto of_real = keys(real);
    const auto of_spec = keys(spec);
    for (const auto& k : of_real) {
        if (!of_spec.contains(k)) return "reads: " + k + " only in the real run";
    }
    for (const auto& k : of_spec) {
        if (!of_real.contains(k)) return "reads: " + k + " only in the capture";
    }
    return {};
}

#endif  // HOST_EXEC

uint64_t ExecutionProcessor::available_gas() const noexcept {
    // EIP-7778/8037 (Amsterdam): the block gas consumed so far is the maximum
    // of the two accounting dimensions.
    if (sum_regular_block_gas_ != 0 || sum_state_block_gas_ != 0) {
        const auto used = std::max(sum_regular_block_gas_, sum_state_block_gas_);
        return block_.header.gas_limit - static_cast<uint64_t>(used);
    }
    return block_.header.gas_limit - cumulative_gas_used_;
}

void ExecutionProcessor::apply_state_diff(const evmone::state::StateDiff& diff) {
#ifdef HOST_EXEC
    if (observer_ != nullptr) observer_->on_state_diff(access_index_, diff);  // before: the state is as of just before
#endif
    direct_.apply_state_diff(diff);
#ifdef HOST_EXEC
    if (applied_ != nullptr) applied_->on_applied(access_index_, diff, applied_from_capture_);
    if (wset_track_ && wset_ok_) {
        SerialStats::Wset* const w = reuse_ != nullptr ? &reuse_->ser.wset : nullptr;
        const bool timed = w != nullptr && w->applies++ % w->sample == 0;
        const auto t0 = timed ? WsClock::now() : WsClock::time_point{};
        try {
            written_.note(diff);
        } catch (...) {
            wset_ok_ = false;
        }
        if (timed) {
            ++w->s_applies;
            w->note_ns += net_ns(t0);
            w->clk_ns += 2 * clock_read_ns();
        }
    }
#endif
}

#ifdef HOST_EXEC
bool ExecutionProcessor::use_capture(TxCapture& cap, const Transaction& txn, Receipt& receipt, size_t tx_index,
                                     SerialLap& lap, std::string* why, SerialStats::Id charge_as, const char* what) {
    wset_round_ = what != nullptr;
    if (!capture_holds(cap, txn, why, &lap, charge_as)) {
        // The check's probes are dropped: nothing they loaded was materialized
        // or recorded, and the real execution that follows records its own.
        direct_.clear_probe_journal();
        return false;
    }
    ++reuse_->stats.valid;
    if (reuse_->mode() == ReuseTable::Mode::kApply) {
        // The capture is applied in place of the execution: what its check
        // probed is what the execution would have asked for first, so the
        // probes are materialized and recorded before the rebase reads the
        // balances and nonces they moved (ProbeJournal).
        direct_.commit_probe_journal();
    }
    {
        auto diff = rebased_diff(cap);
        lap.mark(SerialStats::kRebase);
        if (reuse_->mode() == ReuseTable::Mode::kApply) {
            cumulative_gas_used_ += cap.gas_used;
            receipt = std::move(cap.receipt);
            receipt.cumulative_gas_used = cumulative_gas_used_;
            lap.mark(SerialStats::kReceipt);
            applied_from_capture_ = true;  // the AppliedObserver's kind (plan 6 idea 0's fold slots)
            apply_state_diff(diff);
            applied_from_capture_ = false;
            lap.mark(SerialStats::kApply);
            ++reuse_->stats.applied;
        } else {
            // Shadow: execute for real and check the capture would
            // have produced exactly the same, and would have read
            // the same keys (what the witness holds). The probes are
            // dropped: the execution records its own reads.
            direct_.clear_probe_journal();
            TxCapture real;
            capture_ = &real;
            execute_transaction(txn, receipt);
            const auto differs = compare_results(real, cap, diff);
            const auto reads = compare_reads(real, cap);
            if (!reads.empty()) ++reuse_->stats.read_mismatch;
            if (!differs.empty() || !reads.empty()) {
                ++reuse_->stats.mismatch;
                if (reuse_->stats.first_mismatch.empty()) {
                    reuse_->stats.first_mismatch = "tx " + std::to_string(tx_index) +
                                                   (what != nullptr ? std::string{" ("} + what + ")" : std::string{}) + ": " +
                                                   (differs.empty() ? reads : differs);
                }
            }
            lap.mark(SerialStats::kShadow);
        }
    }
    lap.mark(SerialStats::kDrop);  // the rebased diff is gone
    return true;
}
#endif  // HOST_EXEC

#ifdef HOST_EXEC
bool ExecutionProcessor::race_serial(const Transaction& txn, Receipt& receipt, size_t tx_index,
                                     std::optional<TxCapture>& real, TxCapture*& spec) noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    auto us = [&] {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
    };
    const uint64_t gas0 = cumulative_gas_used_;
    if (reuse_->round_three()) capture_ = &real.emplace();
    const bool won = execute_transaction_watched(txn, receipt, reuse_->mark(tx_index), ReuseTable::kMarkPublished);
    if (won) {
        const uint64_t spent = us();
        const bool cancelled = reuse_->serial_won(tx_index, spent);
        reuse_->note_raced(tx_index, 0, cancelled ? 0 : 1, cumulative_gas_used_ - gas0, spent);
        return true;
    }
    capture_ = nullptr;
    real.reset();
    spec = reuse_->worker_won(tx_index, us(), txn.gas_limit);
    reuse_->note_raced(tx_index, 1, 2, spec != nullptr ? spec->gas_used : 0, us());
    return false;
}

#endif  // HOST_EXEC

ValidationResult ExecutionProcessor::execute_block(std::vector<Receipt>& receipts) noexcept {
    const evmc_revision rev{revision()};
#ifdef HOST_EXEC
    // An applied capture skips what Amsterdam adds per transaction (the regular and state gas sums, the block
    // access list's record, the access index): no capture is used on an Amsterdam block, whoever installed the
    // table (block_pipeline.cpp does not install one there either).
    if (rev >= EVMC_AMSTERDAM) reuse_ = nullptr;
    // The serial pass's meter (SerialStats): clock reads and counters, nothing the pass decides on. Without a table, or
    // with the meter off, `ser` is null and every call below is a test of it.
    SerialStats* const ser = reuse_ != nullptr ? &reuse_->ser : nullptr;
    const SerialFrame block_frame{ser, SerialStats::kBlock};
    {
        const auto t0 = ser != nullptr ? WsClock::now() : WsClock::time_point{};
        written_.clear();
        if (ser != nullptr) ser->wset.clear_ns += ns_since(t0) + 2 * clock_read_ns();
    }
    wset_track_ = ser != nullptr;
    wset_ok_ = true;
#endif
    rule_set_.initialize(block_, direct_);

    // Block-start system calls (EIP-4788 beacon roots, EIP-2935 history storage)
    {
#ifdef HOST_EXEC
        access_index_ = 0;
#endif
        ActiveStateView state_view{direct_};
        BlockHashes block_hashes{*this};
        auto diff = evmone::state::system_call_block_start(
            state_view, evm1_block_, block_hashes, rev, vm_);
        if (rev >= EVMC_AMSTERDAM)
            bal_builder_.record_diff(0, diff, state_view);
        apply_state_diff(diff);
    }

#ifdef HOST_EXEC
    if (wset_track_ && wset_ok_) {
        try {
            for (const auto& a : direct_.touched()) written_.note_account(a);  // what the clean-up below may delete
        } catch (...) {
            wset_ok_ = false;
        }
    }
#endif
    if (rev >= EVMC_SPURIOUS_DRAGON) {
        direct_.destruct_dead_among(direct_.touched());
    }

    cumulative_gas_used_ = 0;

#if defined(AIRBENDER) || defined(SP1)
    // Recover all senders up front so that their signatures share inversions; validation and
    // execution then read the cached results (identical to recovering each one lazily).
    Transaction::recover_senders(block_.transactions);
#endif

    receipts.resize(block_.transactions.size());
    auto receipt_it{receipts.begin()};

#ifdef HOST_EXEC
    size_t tx_index = 0;
    SerialLap lap{ser};  // the laps of the loop, each closed by a mark
    // the re-exec rows never allocate mid-loop (one row per tx at most).
    if (reuse_ != nullptr && reuse_->stats.rx_tx.capacity() < block_.transactions.size()) {
        try {
            reuse_->stats.rx_tx.reserve(block_.transactions.size());
        } catch (...) {
        }
    }
    // the serial race's meter: each lap's start, for the raced rows' after-lap (one per tx at most).
    const bool raced_rows_on = reuse_ != nullptr && reuse_->serial_race;
    if (raced_rows_on && reuse_->stats.lap_start_ns.capacity() < block_.transactions.size()) {
        try {
            reuse_->stats.lap_start_ns.reserve(block_.transactions.size());
        } catch (...) {
        }
    }
    auto steady_now_ns = []() noexcept {
        return std::chrono::steady_clock::now().time_since_epoch().count();
    };
#endif
    for (const auto& txn : block_.transactions) {
#ifdef HOST_EXEC
        if (reuse_ != nullptr && reuse_->cover.on()) reuse_->cover.cur = static_cast<uint32_t>(tx_index) + 1;  // Z6M_RACE_COVER
        if (reuse_ != nullptr && reuse_->on_nocap) reuse_->pass_at(tx_index);
        if (raced_rows_on) reuse_->stats.lap_start_ns.push_back(steady_now_ns());
#endif
        if (rev >= EVMC_AMSTERDAM) {
            // EIP-8037 "Transaction validation" rule 2: per-dimension worst-case
            // inclusion check with bare tx.gas_limit (execution-specs#2892).
            constexpr int64_t kTxMaxGasLimit = 0x1000000;  // 2**24, EIP-7825
            const auto block_gas_limit = static_cast<int64_t>(block_.header.gas_limit);
            const auto gas_limit = static_cast<int64_t>(txn.gas_limit);
            if (std::min(kTxMaxGasLimit, gas_limit) > block_gas_limit - sum_regular_block_gas_ ||
                gas_limit > block_gas_limit - sum_state_block_gas_) {
                return ValidationResult::kBlockGasLimitExceeded;
            }
        }
        // Amsterdam replaces the cumulative available-gas inclusion rule with the
        // per-dimension check above, so the per-tx budget is the whole block.
        const uint64_t gas_available =
            rev >= EVMC_AMSTERDAM ? block_.header.gas_limit : available_gas();
        const ValidationResult err{protocol::validate_transaction(txn, direct_, gas_available)};
        if (err != ValidationResult::kOk) {
            return err;
        }
#ifdef HOST_EXEC
        lap.mark(SerialStats::kValidate);
        // the loop's arrival at the tx, origin of the re-exec rows' arr_us.
        const int64_t turn_ns = reuse_ != nullptr ? steady_now_ns() : 0;
        access_index_ = static_cast<uint32_t>(tx_index) + 1;
        // --spec-race: a capture a worker is still making is waited for (within bounds), one nobody has
        // begun is taken as absent: the pass executes the transaction itself. With
        // Above the reexec gas limit the wait for one being made has no limit of its own (the table's
        // safety cap is all that bounds it), and one queued above the gas limit is waited for too: the
        // pass's own execution of either would redo what the worker is about to do.
        // The serial race: a capture being made is raced instead (race_serial).
        // --pass-ahead: a capture the walker made during a race goes first; it holds or the usual path follows.
        bool pa_done = false, pa_failed = false;
        if (TxCapture* ahead = reuse_ != nullptr && reuse_->ahead_on() ? reuse_->take_ahead(tx_index) : nullptr) {
            pa_done = use_capture(*ahead, txn, *receipt_it, tx_index, lap, nullptr, SerialStats::kIds, "pass-ahead");
            pa_failed = !pa_done;
            ++(pa_done ? reuse_->ahead.held : reuse_->ahead.failed);
            if (pa_failed) reuse_->note_ahead(tx_index, ReuseTable::kPaFailed);
        }
        bool race_it = false;
        const bool may_race = reuse_ != nullptr && reuse_->serial_race && txn.authorizations.empty();
        // a failed ahead capture: the pass executes the tx itself and feeds the map what it did (below)
        TxCapture* spec = reuse_ == nullptr || pa_done || pa_failed ? nullptr
                          : reuse_->race
                              ? reuse_->capture_for_serial(tx_index, std::chrono::microseconds(reuse_->race_limit_us),
                                                           txn.gas_limit, may_race ? &race_it : nullptr)
                              : reuse_->ready(tx_index);
        lap.mark(SerialStats::kWait);
        std::optional<TxCapture> raced_real;  // the pass's run won: what it did, for round three's map
        bool raced = false;
        if (race_it) {
            if (reuse_->on_race) reuse_->on_race(tx_index);
            {
                const ReuseTable::NocapScope nocap_scope{reuse_, tx_index};
                raced = race_serial(txn, *receipt_it, tx_index, raced_real, spec);
            }
            lap.mark(raced ? SerialStats::kNocap : SerialStats::kWait);
        }
        // Round two: the transaction's second capture, which the prediction made against the state its predecessors were
        // expected to leave (ReuseTable::enable_round_two). It is looked for when the transaction has a first one; a
        // transaction that was predicted to fail and has a second one waits for it, within bounds that never stall the block.
        TxCapture* spec2 = nullptr;
        const uint32_t stolen0 = reuse_ != nullptr ? reuse_->stats.r2_stolen + reuse_->stats.r3_stolen : 0;
        if (reuse_ != nullptr && reuse_->round_two()) {
            reuse_->serial_reached(tx_index);
            if (spec != nullptr) {
                spec2 = reuse_->await2(tx_index, std::chrono::microseconds(reuse_->round_two_limit));
                lap.mark(SerialStats::kRespecWait);
            }
        }
        bool done = raced || pa_done;
        if (spec != nullptr) {
            ++reuse_->stats.ready;
            if (spec2 != nullptr) {
                // The second capture goes first: if it holds it is the one applied, and the first capture is never asked.
                ++reuse_->stats.r2_tried;
                std::string why2;
                if (use_capture(*spec2, txn, *receipt_it, tx_index, lap, &why2, SerialStats::kRespec, "round two")) {
                    ++reuse_->stats.r2_held;
                    done = true;
                } else {
                    ++reuse_->stats.r2_failed;
                    if (!why2.empty()) ++reuse_->stats.conflict_keys["2:" + why2];
                    // Round three (--respec-rounds 3): the transaction's third capture, which the twice-updated map
                    // predicted would be needed because its second one reads what the pass has since learned to be
                    // otherwise (respec.hpp). It is looked for exactly where the second one failed: a candidate nobody
                    // has begun is not waited for (the pass takes it off the queue and executes the transaction, as it
                    // would have without the third round), and one a thread is making is waited for at most
                    // `round_two_limit`, within the block's budget, which the second captures' waits share. A third
                    // capture is checked like any other: if it fails, the first capture goes through the check as it
                    // always did, and then the transaction is executed, counted as it always was (kReexec, conflict).
                    TxCapture* spec3 = nullptr;
                    if (reuse_->round_three()) {
                        spec3 = reuse_->await3(tx_index, std::chrono::microseconds(reuse_->round_two_limit));
                        lap.mark(SerialStats::kRespec3Wait);
                        if (spec3 == nullptr && reuse_->state3(tx_index) == ReuseTable::kR3Clean) {
                            ++reuse_->stats.r3_missed;  // the map said the second capture would hold, and it did not
                        }
                    }
                    if (spec3 != nullptr) {
                        ++reuse_->stats.r3_tried;
                        std::string why3;
                        if (use_capture(*spec3, txn, *receipt_it, tx_index, lap, &why3, SerialStats::kRespec3, "round three")) {
                            ++reuse_->stats.r3_held;
                            if (reuse_->mode() == ReuseTable::Mode::kApply) {
                                ++reuse_->stats.r3_applied;
                                // The map of the third round takes what was applied for what the transaction leaves: its
                                // second capture's versions, which the map held, say what a run that failed would have.
                                if (reuse_->on_applied3) {
                                    try {
                                        reuse_->on_applied3(tx_index, *spec3);
                                    } catch (...) {
                                    }
                                }
                            }
                            done = true;
                        } else {
                            ++reuse_->stats.r3_failed;
                            if (!why3.empty()) ++reuse_->stats.conflict_keys["3:" + why3];
                        }
                    }
                }
            }
            if (!done) {
                std::string why;
                if (use_capture(*spec, txn, *receipt_it, tx_index, lap, &why, SerialStats::kIds, nullptr)) {
                    done = true;
                    if (reuse_->predicted(tx_index)) ++reuse_->stats.r2_false;
                } else {
                    if (reuse_->stats.conflict++ == 0) reuse_->stats.first_conflict = static_cast<uint32_t>(tx_index);
                    if (!why.empty()) ++reuse_->stats.conflict_keys[why];
                    if (reuse_->round_two() && !reuse_->predicted(tx_index)) ++reuse_->stats.r2_missed;
                    // Why the re-execution happened (meter figures): a capture
                    // the pass had waited for that published late (L), a failed check whose
                    // observation is the sender's nonce (gap1, the chain gap), any other
                    // failed check (R).
                    {
                        if (reuse_->awaited(tx_index)) ++reuse_->stats.reexec_l;
                        else if (capture_nonce_gap(why, txn)) ++reuse_->stats.reexec_gap1;
                        else ++reuse_->stats.reexec_r;
                    }
                }
            }
        }
        if (!done) {
            if (reuse_ != nullptr && spec == nullptr) ++reuse_->stats.missing;  // no capture to try: the pass runs the transaction itself
            const bool rx = spec != nullptr;
            const auto rx_t0 = rx ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
            const uint64_t rx_gas0 = cumulative_gas_used_;
            // Plan 6 idea 0: a transaction with no capture -- its own reads, its place in the sender chain, and how
            // far a worker was on it when the pass arrived. SerialStats keeps the block's three costliest. Not
            // ranked by the serial meter's figures alone; `evm` needs the run's clock.
            const bool nc_meter = ser != nullptr && reuse_ != nullptr && !rx;
            const bool nc_evm = nc_meter;
            std::optional<SerialStats::Phase> nc0;
            std::optional<silkworm::NocapTx> nc;
            if (nc_meter) {
                nc0 = ser->phase[SerialStats::kNocap];
                nc.emplace();
                nc->index = static_cast<uint32_t>(tx_index);
                const auto place = reuse_->chain_place(tx_index);
                nc->chain_n = place.n;
                nc->chain_pos = place.pos;
                nc->over_cap = place.over_cap;
                nc->gas_limit = static_cast<uint64_t>(txn.gas_limit);
                nc->pending = reuse_->capture_running(tx_index) ? 2
                                                             : reuse_->capture_state(tx_index) == ReuseTable::CaptureState::kPending ? 1 : 0;
                nc->worker_reads = nc->pending == 2 ? reuse_->reads_done(tx_index) : 0;
                nc->scout_keys = reuse_->scout_keys(tx_index);
            }
            time_evm_ = rx || nc_evm;
            evm_ns_ = 0;
            const ReuseTable::NocapScope nocap_scope{rx ? nullptr : reuse_, tx_index};
            // --pass-ahead: the walker may have put a capture of this tx in the map that the pass did not hold to
            if (reuse_ != nullptr && (reuse_->round_three() || reuse_->ahead_on() ||
                                      (spec != nullptr && reuse_->wants_fed(tx_index)))) {
                // The transactions that read from this one are waiting for what it does (they run on its result, not on what its
                // first capture said it would do): record it, and tell the version map. With the third round on, every
                // transaction the pass executes itself is told to the twice-updated map as well -- the third captures are
                // made against what the pass has learned, and what a transaction did when its capture failed, or when it
                // had none, is the first thing they have to be right about.
                TxCapture real;
                capture_ = &real;
                execute_transaction(txn, *receipt_it);
                reuse_->fed(tx_index, &real);
            } else {
                execute_transaction(txn, *receipt_it);
            }
            time_evm_ = false;
            if (nc_meter) {
                auto& r = *nc;
                r.gas_used = cumulative_gas_used_ - rx_gas0;
                r.evm_us = static_cast<uint32_t>(std::min<uint64_t>(evm_ns_ / 1000, UINT32_MAX));
            }
            if (rx) {
                using S = ReuseTable::Stats;
                // stolen > failed2 > missed (not predicted) > notqueued (predicted, nothing to check: never queued, skipped, late)
                const unsigned c = reuse_->stats.r2_stolen + reuse_->stats.r3_stolen != stolen0 ? S::kRxStolen
                                   : spec2 != nullptr                                    ? S::kRxFailed2
                                   : !reuse_->predicted(tx_index)                        ? S::kRxMissed
                                                                                         : S::kRxNotQueued;
                auto& f = reuse_->stats.rx[c];
                ++f.n;
                const auto run_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                         std::chrono::steady_clock::now() - rx_t0).count());
                f.ns += run_ns;
                f.gas += cumulative_gas_used_ - rx_gas0;
                f.evm_ns += evm_ns_;
                {
                    // The notqueued class's three answers: a job was never queued, was skipped, or was still
                    // running when the loop reached the tx.
                    uint32_t nq = 0;
                    if (c == S::kRxNotQueued) {
                        switch (reuse_->state2(tx_index)) {
                            case ReuseTable::kR2None: ++reuse_->stats.rx_nq_never; nq = 1; break;
                            case ReuseTable::kR2Skipped: ++reuse_->stats.rx_nq_skipped; nq = 2; break;
                            default: ++reuse_->stats.rx_nq_late; nq = 3; break;
                        }
                    }
                    const uint64_t arr_us = reuse_->arr_t0_ns != 0 && turn_ns > reuse_->arr_t0_ns
                                                ? static_cast<uint64_t>(turn_ns - reuse_->arr_t0_ns) / 1000
                                                : 0;
                    reuse_->stats.rx_tx.push_back({static_cast<uint32_t>(tx_index), c,
                                                     cumulative_gas_used_ - rx_gas0,
                                                     static_cast<uint32_t>(std::min<uint64_t>(arr_us, UINT32_MAX)), nq,
                                                     reuse_->ahead_verdict(tx_index)});
                }
            }
            lap.mark(spec != nullptr ? SerialStats::kReexec : SerialStats::kNocap);
            if (nc_meter) {
                // The mark above charged the execution's reads to the nocap lap: the difference is this one's.
                auto& r = *nc;
                const auto& p = ser->phase[SerialStats::kNocap];
                r.first = p.first_total() - nc0->first_total();
                r.mdbx = p.db_total() - nc0->db_total();
                r.db_us = static_cast<uint32_t>(std::min<uint64_t>((p.wait_ns - nc0->wait_ns) / 1000, UINT32_MAX));
                ser->note_nocap(r);
                {
                    // race meter: the transaction's own row: its run's reads and time,
                    // the worker's start and what it had read when the pass arrived, and the pool's stamp.
                    const bool pool = reuse_->pool_stamped != nullptr && tx_index < reuse_->pool_stamped->size() &&
                                      (*reuse_->pool_stamped)[tx_index] != 0;
                    try {
                        reuse_->stats.race_rows.push_back(
                            {static_cast<uint32_t>(tx_index), 0, r.gas_used, r.mdbx, r.db_us,
                             reuse_->run_start_us(tx_index), r.worker_reads, static_cast<uint8_t>(pool ? 1 : 0),
                             static_cast<uint8_t>(reuse_->waited(tx_index) ? 1 : 0),
                             static_cast<uint32_t>(std::min<uint64_t>((p.ns - nc0->ns) / 1000, UINT32_MAX))});
                    } catch (...) {
                    }
                }
            }
        } else if (raced) {
            ++reuse_->stats.missing;
            if (raced_real) reuse_->fed(tx_index, &*raced_real);
        } else if (reuse_ != nullptr && reuse_->round_two()) {
            reuse_->fed(tx_index, nullptr);  // a capture did it: if the second one was taken from the queue, say it is done
        }
        ++tx_index;
#else
        execute_transaction(txn, *receipt_it);
#endif
        ++receipt_it;
    }
#ifdef HOST_EXEC
    lap.finish(SerialStats::kLoop);
    // the serial race's meter: each raced row's after-lap, the loop's time after its lap: from the next lap's
    // start (the row's own lap is not after it) to the loop's end.
    if (raced_rows_on) {
        const int64_t end_ns = steady_now_ns();
        auto& lap_starts = reuse_->stats.lap_start_ns;
        for (auto& r : reuse_->stats.raced_rows) {
            const int64_t t = r.i + 1 < lap_starts.size() ? lap_starts[r.i + 1] : end_ns;
            r.after = static_cast<uint32_t>(std::min<int64_t>((end_ns - t) / 1000, UINT32_MAX));
        }
        lap_starts.clear();
    }
#endif

    direct_.clear_touched();
#ifdef HOST_EXEC
    access_index_ = static_cast<uint32_t>(block_.transactions.size()) + 1;  // the post-execution work
#endif

    // EIP-7928: the withdrawals and the block-end system calls share the last index.
    const auto post_block_index = static_cast<uint32_t>(block_.transactions.size() + 1);
    if (rev >= EVMC_AMSTERDAM) {
        // Finalize via evmone so withdrawals and the EIP-161 sweep produce a
        // StateDiff the BAL can record; rule_set_.finalize mutates DirectState
        // in place and leaves nothing to record. Amsterdam is always
        // post-merge, so the block reward is absent. The withdrawals are applied
        // before the block-end system calls.
        ActiveStateView state_view{direct_};
        const auto fin_diff =
            evmone::state::finalize(state_view, rev, block_.header.beneficiary,
                                    /*block_reward=*/std::nullopt, evm1_block_.ommers,
                                    evm1_block_.withdrawals);
        bal_builder_.record_diff(post_block_index, fin_diff, state_view);
        apply_state_diff(fin_diff);
    }

    // Block-end system calls (EIP-7002 withdrawals, EIP-7251 consolidations) + requests hash validation
    if (rev >= EVMC_PRAGUE && block_.header.requests_hash) {
        // Collect deposit requests from logs (EIP-6110), in block order: receipt by receipt, each
        // receipt's logs in order (the receipts own the logs; no block-wide copy of them is made).
        FlatRequests flat_requests;
        for (const Receipt& receipt : receipts) {
            if (!flat_requests.extract_deposits_from_logs(receipt.logs))
                return ValidationResult::kRequestsProcessingFailure;
        }

        ActiveStateView state_view{direct_};
        BlockHashes block_hashes{*this};
        auto block_end_result = evmone::state::system_call_block_end(
            state_view, evm1_block_, block_hashes, rev, vm_);
        const auto* requests_result = std::get_if<evmone::state::RequestsResult>(&block_end_result);
        if (requests_result == nullptr)
            return ValidationResult::kRequestsProcessingFailure;
        if (rev >= EVMC_AMSTERDAM)
            bal_builder_.record_diff(post_block_index, requests_result->state_diff, state_view);
        apply_state_diff(requests_result->state_diff);

        using evmone::state::Requests;
        static_assert(static_cast<uint8_t>(Requests::Type::deposit) == static_cast<uint8_t>(FlatRequestType::kDepositRequest));
        static_assert(static_cast<uint8_t>(Requests::Type::withdrawal) == static_cast<uint8_t>(FlatRequestType::kWithdrawalRequest));
        static_assert(static_cast<uint8_t>(Requests::Type::consolidation) == static_cast<uint8_t>(FlatRequestType::kConsolidationRequest));
        static_assert(static_cast<uint8_t>(Requests::Type::builder_deposit) == static_cast<uint8_t>(FlatRequestType::kBuilderDepositRequest));
        static_assert(static_cast<uint8_t>(Requests::Type::builder_exit) == static_cast<uint8_t>(FlatRequestType::kBuilderExitRequest));
        for (const auto& req : requests_result->requests) {
            const auto type = static_cast<FlatRequestType>(static_cast<uint8_t>(req.type()));
            flat_requests.add_request(type, Bytes{req.data()});
        }
        // Validate requests hash
        if (flat_requests.calculate_sha256() != block_.header.requests_hash)
            return ValidationResult::kRequestsRootMismatch;
    }

    if (rev < EVMC_AMSTERDAM) {
        const auto finalization_result = rule_set_.finalize(direct_, block_);
        if (finalization_result != ValidationResult::kOk) {
            if (rev >= EVMC_SPURIOUS_DRAGON) {
                direct_.destruct_dead_among(direct_.touched());
            }
            return finalization_result;
        }
    }
    if (rev >= EVMC_SPURIOUS_DRAGON) {
        direct_.destruct_dead_among(direct_.touched());
    }
#ifdef HOST_EXEC
    if (observer_ != nullptr) observer_->on_finalized(access_index_);  // the withdrawals are in the state now
#endif

    const auto& header{block_.header};

    // EIP-7778 (Amsterdam): header.gas_used commits to max(regular, state).
    const uint64_t expected_gas_used =
        rev >= EVMC_AMSTERDAM
            ? static_cast<uint64_t>(std::max(sum_regular_block_gas_, sum_state_block_gas_))
            : cumulative_gas_used_;
    if (expected_gas_used != header.gas_used) {
        return ValidationResult::kWrongBlockGas;
    }

#ifdef HOST_EXEC
    // Not on Amsterdam: the block-level access list check (EIP-7928) follows the bloom, and the deferred
    // jobs would answer kOk before it ran.
    if (deferred_ != nullptr && rev >= EVMC_BYZANTIUM && rev < EVMC_AMSTERDAM) {
        // The check's last two -- the receipts root, then the logs bloom --
        // computed off this thread, beside the caller's prefetch and fold,
        // and joined before the block's answer
        // (Blockchain::finish_deferred_checks). Posted after the gas check:
        // every failure before this still comes back from execute_block as
        // it did. The receipts are complete and only read from here on. The
        // root is checked before the bloom, as the checks are ordered here,
        // and a mismatch is answered by the caller exactly as this
        // function's own return would have been.
        const auto& receipts_view{receipts};
        const evmc::bytes32 expected_root{header.receipts_root};
        const Bloom expected_bloom{header.logs_bloom};
        deferred_receipts_->store(ValidationResult::kOk, std::memory_order_relaxed);
        deferred_->post([&receipts_view, expected_root, expected_bloom, out = deferred_receipts_] {
            static constexpr auto kEncoder = [](Bytes& to, const Receipt& r) { rlp::encode(to, r); };
            if (trie::root_hash(receipts_view, kEncoder) != expected_root) {
                out->store(ValidationResult::kWrongReceiptsRoot, std::memory_order_relaxed);
                return;
            }
            Bloom bloom{};  // zero initialization
            for (const Receipt& receipt : receipts_view) {
                join(bloom, receipt.bloom);
            }
            if (bloom != expected_bloom) out->store(ValidationResult::kWrongLogsBloom, std::memory_order_relaxed);
        });
        deferred_pending_ = true;
        return ValidationResult::kOk;
    }
#endif
    if (rev >= EVMC_BYZANTIUM) {
        // Prior to Byzantium (EIP-658), receipts contained the root of the state after each individual transaction.
        // We don't calculate such intermediate state roots and thus can't verify the receipt root before Byzantium.
        static constexpr auto kEncoder = [](Bytes& to, const Receipt& r) { rlp::encode(to, r); };
        evmc::bytes32 receipt_root{trie::root_hash(receipts, kEncoder)};
        if (receipt_root != header.receipts_root) {
            return ValidationResult::kWrongReceiptsRoot;
        }
    }

    Bloom bloom{};  // zero initialization
    for (const Receipt& receipt : receipts) {
        // execute_transaction sets the bloom of a receipt without logs to all zeros.
        if (!receipt.logs.empty()) {
            join(bloom, receipt.bloom);
        }
    }
    if (bloom != header.logs_bloom) {
        return ValidationResult::kWrongLogsBloom;
    }

    // EIP-7928: validate the block-level access list commitment.
    if (rev >= EVMC_AMSTERDAM) {
        const auto bal = bal_builder_.build();
        if (bal.exceeds_gas_limit(header.gas_limit)) {
            return ValidationResult::kBlockAccessListGasExceeded;
        }
        if (bal.hash() != header.block_access_list_hash.value_or(evmc::bytes32{})) {
            return ValidationResult::kBlockAccessListHashMismatch;
        }
    }

    return ValidationResult::kOk;
}

}  // namespace silkworm
