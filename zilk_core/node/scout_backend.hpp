// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --spec-scout's backend (spec_pass.cpp's workers): a scout run never blocks on a read.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <unordered_set>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/certain_prefetch.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/slot_track.hpp>
#include <zilk_core/node/warm_recorder.hpp>

namespace zilkworm::host {

//! --spec-scout: a scout block's worker backend. kScout: the flat cache, the batch overlay and the absence filter
//! answer as the database would; anything else is a placeholder (absent, zero, no code), its key queued to the
//! readers, and the run is dirty (misses() grew). Nothing reaches `inner`: no fill, no warm note, no read meter;
//! a clean run's notes are replayed by commit(). kReal: every read goes to `inner`; one of the keys this chain's
//! scout queued counts a hit. --scout-miss-budget: a chain's first `miss_budget` flat misses are read through `inner`
//! for real instead (budget_reads()); only from miss N+1 is there a placeholder, so a chain with <= N misses never
//! discards.
class ScoutBackend final : public ::zilkworm::HostBackend {
  public:
    enum class Mode : uint8_t { kScout, kReal };
    ScoutBackend(const ::zilkworm::HostBackend& inner, const HostDb& db, const HostDb::Txn& txn,
                 FlatCache::Reader flat, CertainPrefetch* pool, uint64_t block_number,
                 const std::function<void()>* on_placeholder, bool code_miss_for_test = false,
                 uint32_t miss_budget = 0) noexcept
        : inner_{inner}, db_{db}, txn_{txn}, flat_{flat}, pool_{pool}, block_{block_number},
          on_placeholder_{on_placeholder}, code_miss_for_test_{code_miss_for_test}, miss_budget_{miss_budget} {}

    void set_mode(Mode m) noexcept { mode_ = m; }
    Mode mode() const noexcept { return mode_; }
    uint64_t misses() const noexcept { return misses_; }
    uint64_t take_hits() noexcept { return std::exchange(hits_, 0); }
    //! Flat misses of this chain read for real under --scout-miss-budget.
    uint64_t take_budget_reads() noexcept { return std::exchange(budget_reads_, 0); }
    //! Placeholder keys this chain has queued (monotone; hits do not take them back): --log-detail's per-run scout keys.
    uint64_t queued_total() const noexcept { return queued_total_; }
    //! A new chain: forget its keys and notes, and give it the whole budget.
    void begin_chain() noexcept {
        queued_.clear();
        notes_.clear();
        queued_total_ = 0;
        budget_left_ = miss_budget_;
    }
    //! Before each scout run: the notes are that run's.
    void begin_run() noexcept { notes_.clear(); }
    //! A clean scout run is the capture: its reads are noted as a real run's would be.
    void commit() noexcept {
        for (const auto& [k, size] : notes_) {
            switch (k.kind) {
                case WarmKey::kAccount: warm_note_account(k.addr()); break;
                case WarmKey::kSlot:
                    warm_note_slot(k.addr(), k.word());
                    slot_touch(k.addr(), k.word());
                    break;
                case WarmKey::kCode: warm_note_code(k.word(), size); break;
                default: break;
            }
        }
        notes_.clear();
    }

    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        if (mode_ == Mode::kReal) {
            hit_(WarmKey::account(a));
            return inner_.get_account(a, out);
        }
        AccountRow row;
        bool present = false;
        switch (flat_.account(a, row)) {
            case FlatCache::Hit::kPresent: present = true; break;
            case FlatCache::Hit::kAbsent: break;
            case FlatCache::Hit::kMiss: {
                const auto* o = txn_.overlay();
                const auto oh = o != nullptr ? o->account(a, row) : HostDb::Overlay::Hit::kNone;
                if (oh == HostDb::Overlay::Hit::kPresent) {
                    present = true;
                } else if (oh == HostDb::Overlay::Hit::kNone && !filter_absent_([&](const AbsenceFilter& f) {
                               return f.probe_account(a);
                           })) {
                    if (budget_read_()) return inner_.get_account(a, out);
                    miss_(WarmKey::account(a), true);
                    return false;
                }
            }
        }
        note_(WarmKey::account(a), 0);
        if (!present) return false;
        out = row.to_pod(a);
        return true;
    }

    bool get_storage(const evmc::address& a, const evmc::bytes32& key, evmc::bytes32& out) const noexcept override {
        if (mode_ == Mode::kReal) {
            hit_(WarmKey::slot(a, key));
            return inner_.get_storage(a, key, out);
        }
        evmc::bytes32 v{};
        bool present = false;
        switch (flat_.storage(a, key, v)) {
            case FlatCache::Hit::kPresent: present = true; break;
            case FlatCache::Hit::kAbsent: break;
            case FlatCache::Hit::kMiss: {
                const auto* o = txn_.overlay();
                const auto oh = o != nullptr ? o->storage(a, key, v) : HostDb::Overlay::Hit::kNone;
                if (oh == HostDb::Overlay::Hit::kPresent) {
                    present = true;
                } else if (oh == HostDb::Overlay::Hit::kNone && !filter_absent_([&](const AbsenceFilter& f) {
                               return f.probe_slot(a, key);
                           })) {
                    if (budget_read_()) return inner_.get_storage(a, key, out);
                    miss_(WarmKey::slot(a, key), false);
                    out = evmc::bytes32{};
                    return false;
                }
            }
        }
        note_(WarmKey::slot(a, key), 0);
        out = present ? v : evmc::bytes32{};
        return present;
    }

    ByteView get_code(const evmc::bytes32& h,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override {
        if (mode_ == Mode::kReal) {
            hit_(WarmKey::code(h));
            return inner_.get_code(h, held);
        }
        if (code_miss_for_test_) {
            miss_(WarmKey::code(h), false);
            return {};
        }
        std::shared_ptr<const Bytes> body = flat_.code(h);
        if (body == nullptr) {
            if (const auto* o = txn_.overlay(); o != nullptr) body = o->code(h);
        }
        if (body == nullptr) {
            if (filter_absent_([&](const AbsenceFilter& f) { return f.probe_code(h); })) return {};
            if (budget_read_()) return inner_.get_code(h, held);
            miss_(WarmKey::code(h), false);
            return {};
        }
        try {
            held_.push_back(body);  // the view outlives the call (the port's promise)
        } catch (...) {
            miss_(WarmKey::code(h), false);
            return {};
        }
        if (held != nullptr) *held = body;
        note_(WarmKey::code(h), static_cast<uint32_t>(body->size()));
        return ByteView{body->data(), body->size()};
    }

    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return inner_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        return inner_.get_node_at(owner, path);
    }

  private:
    //! A flat miss the chain's budget covers: read it for real through `inner` instead of a placeholder.
    bool budget_read_() const noexcept {
        if (budget_left_ == 0) return false;
        --budget_left_;
        ++budget_reads_;
        return true;
    }
    //! The absence filter says absent (and is trusted: mode on); true is the database's own answer.
    template <class Probe>
    bool filter_absent_(Probe&& maybe_present) const noexcept {
        const AbsenceFilter* f = db_.absent_filter().get();
        return f != nullptr && f->mode() == AbsenceFilter::Mode::kOn && !maybe_present(*f);
    }
    void note_(const WarmKey& k, uint32_t size) const noexcept {
        if (!warm_on() && g_slot_track.load(std::memory_order_relaxed) == nullptr) return;
        try {
            notes_.emplace_back(k, size);
        } catch (...) {
        }
    }
    void miss_(const WarmKey& k, bool then_code) const noexcept {
        ++misses_;
        if (on_placeholder_ != nullptr && *on_placeholder_) (*on_placeholder_)();
        try {
            if (!queued_.insert(k).second) return;
            ++queued_total_;
            const CertainJob j{k, then_code};
            if (pool_ != nullptr) pool_->scout_add(block_, std::span<const CertainJob>{&j, 1});
        } catch (...) {
        }
    }
    void hit_(const WarmKey& k) const noexcept {
        if (!queued_.empty() && queued_.erase(k) != 0) ++hits_;
    }

    const ::zilkworm::HostBackend& inner_;
    const HostDb& db_;
    const HostDb::Txn& txn_;
    FlatCache::Reader flat_;
    CertainPrefetch* const pool_;
    const uint64_t block_;
    const std::function<void()>* const on_placeholder_;
    const bool code_miss_for_test_;  //!< TestHooks::scout_code_miss_for_test
    const uint32_t miss_budget_;     //!< --scout-miss-budget: a chain's real reads before the first placeholder
    Mode mode_{Mode::kReal};
    mutable uint64_t misses_{0}, hits_{0}, queued_total_{0};
    mutable uint32_t budget_left_{miss_budget_}, budget_reads_{0};
    mutable std::unordered_set<WarmKey, WarmKeyHash> queued_;  //!< this chain's placeholder keys
    mutable std::vector<std::pair<WarmKey, uint32_t>> notes_;   //!< this run's reads, for commit()
    mutable std::vector<std::shared_ptr<const Bytes>> held_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
