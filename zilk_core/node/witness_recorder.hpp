// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Capture of the block's read set. See docs/host-exec/impl/06-witness-recorder.md.

#pragma once

#include <cassert>
#include <cstring>
#include <vector>

#include <zilk_core/core/common/hash_maps.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

using ::silkworm::FlatHashMap;

class WitnessRecorder final : public ::zilkworm::WitnessSink {
  public:
    struct AccRec {
        ::zilkworm::Account pre{};                             // as loaded, acc_rlp stamped
        std::vector<std::pair<evmc::bytes32, evmc::bytes32>> slots;  // key -> PRE value
        FlatHashSet<evmc::bytes32> slot_keys;                  // slots' keys: O(1) first-write-wins dedup
        bool present{false};                                   // false => omit from the bundle
    };

    // ---- WitnessSink ------------------------------------------------------
    // First-write-wins throughout. That is guaranteed structurally rather than
    // by discipline: DirectState calls these only from inside the DB-miss path,
    // behind a probe set, so a second observation never arrives. The emplace-only
    // form is the belt to that braces (unit 06 §6.2).

    void note_account(const evmc::address& a, const ::zilkworm::Account& pre) noexcept override {
        auto [it, inserted] = accounts_.try_emplace(a);
        if (!inserted) return;
        ++read_set_generation_;
        it->second.pre = pre;
        it->second.present = true;
    }

    void note_absent_account(const evmc::address& a) noexcept override {
        auto [it, inserted] = accounts_.try_emplace(a);
        if (!inserted) return;
        ++read_set_generation_;
        it->second.present = false;  // recorded for the undo journal, omitted from the bundle
    }

    void note_storage(const evmc::address& a, const evmc::bytes32& key,
                      const evmc::bytes32& pre_value) noexcept override {
        auto& rec = accounts_[a];
        if (!rec.slot_keys.insert(key).second) return;
        ++read_set_generation_;
        rec.slots.emplace_back(key, pre_value);
    }

    void note_code(const evmc::bytes32& code_hash, ByteView code) noexcept override {
        auto [it, inserted] = codes_.try_emplace(code_hash);
        if (!inserted) return;
        ++read_set_generation_;
        it->second = std::make_shared<const Bytes>(code.data(), code.size());
        code_bytes_ += code.size();
    }

    //! note_code for a body the caller holds shared (--loop-code-ref): kept as it is, no copy.
    void note_code_owned(const evmc::bytes32& code_hash, const std::shared_ptr<const Bytes>& code) noexcept override {
        auto [it, inserted] = codes_.try_emplace(code_hash);
        if (!inserted) return;
        ++read_set_generation_;
        it->second = code;
        code_bytes_ += code->size();
    }

    //! The run's record, resolved once: the caller's probed mark already deduplicated the run's keys, so no set is
    //! consulted. `run_rec_` is used only between a begin and its run's calls (an insert rehashes accounts_).
    void note_storage_run_begin(const evmc::address& a) noexcept override {
        run_rec_ = &accounts_.try_emplace(a).first->second;
    }

    void note_storage_run(const evmc::address&, const evmc::bytes32& key,
                           const evmc::bytes32& pre_value) noexcept override {
        assert(run_rec_ != nullptr);  // note_storage_run_begin precedes every run's calls
        ++read_set_generation_;
        run_rec_->slots.emplace_back(key, pre_value);
    }

    void note_node(const evmc::bytes32& hash, ByteView rlp) noexcept override {
        if (const auto it = nodes_.find(hash); it != nodes_.end()) {
            note_copy_(it->second, rlp);
            return;
        }
        // Copies: the argument is a view into the mdbx map, valid only for the
        // transaction (seam C).
        nodes_.emplace(hash, Bytes{rlp.data(), rlp.size()});
        node_bytes_ += rlp.size();
    }

    //! The same node, from a copy that is already the recorder's to keep (the parallel folds' workers made it).
    void adopt_node(const evmc::bytes32& hash, Bytes&& rlp) noexcept override {
        const size_t n = rlp.size();
        const auto [it, inserted] = nodes_.try_emplace(hash);
        if (!inserted) {
            note_copy_(it->second, ByteView{rlp.data(), rlp.size()});
            return;
        }
        it->second = std::move(rlp);
        node_bytes_ += n;
    }

    //! How many times an account, a slot or a code has been added to what the witness's first half is built from (everything
    //! but the nodes), since the recorder was made or last reset. Read by the tests only: PendingWitness, which compared
    //! it across its build, is gone.
    uint64_t read_set_generation() const noexcept { return read_set_generation_; }

    // ---- consumption ------------------------------------------------------
    const FlatHashMap<evmc::address, AccRec>& accounts() const noexcept { return accounts_; }
    const FlatHashMap<evmc::bytes32, std::shared_ptr<const Bytes>>& codes() const noexcept { return codes_; }
    const FlatHashMap<evmc::bytes32, Bytes>& nodes() const noexcept { return nodes_; }
    //! Two different payloads were served under one hash: at least one is not the node, whatever the first one hashes to.
    bool node_conflict() const noexcept { return node_conflict_; }
    //! Move the recorded bytes out (the recorder is reset before the next
    //! block anyway); saves copying ~8 MB per mainnet block into the witness.
    FlatHashMap<evmc::bytes32, std::shared_ptr<const Bytes>> take_codes() noexcept { return std::move(codes_); }
    FlatHashMap<evmc::bytes32, Bytes> take_nodes() noexcept { return std::move(nodes_); }

    //! Pre-block account, for the undo journal. nullopt when it did not exist.
    std::optional<AccountRow> pre_account(const evmc::address& a) const {
        const auto it = accounts_.find(a);
        if (it == accounts_.end() || !it->second.present) return std::nullopt;
        return AccountRow::from_pod(it->second.pre);
    }

    //! Pre-block slot value, zero when it was absent.
    evmc::bytes32 pre_storage(const evmc::address& a, const evmc::bytes32& key) const {
        const auto it = accounts_.find(a);
        if (it == accounts_.end()) return {};
        for (const auto& [k, v] : it->second.slots) {
            if (k == key) return v;
        }
        return {};
    }

    bool has(const evmc::address& a) const noexcept { return accounts_.contains(a); }

    //! A pathological block (a contract that SLOADs a million slots) must not
    //! grow this without bound. Over budget the block still commits -- this is
    //! a witness-emission limit, not a consensus one -- but no witness is stored.
    static constexpr size_t kMaxWitnessBytes = 512u << 20;
    bool over_budget() const noexcept { return node_bytes_ + code_bytes_ > kMaxWitnessBytes; }

    size_t node_count() const noexcept { return nodes_.size(); }
    size_t account_count() const noexcept { return accounts_.size(); }

    void reset() noexcept {
        accounts_.clear();
        codes_.clear();
        run_rec_ = nullptr;
        nodes_.clear();
        node_bytes_ = 0;
        code_bytes_ = 0;
        node_conflict_ = false;
        read_set_generation_ = 0;
    }

  private:
    void note_copy_(const Bytes& kept, ByteView again) noexcept {
        if (kept.size() != again.size() || std::memcmp(kept.data(), again.data(), again.size()) != 0) node_conflict_ = true;
    }

    FlatHashMap<evmc::address, AccRec> accounts_;
    FlatHashMap<evmc::bytes32, std::shared_ptr<const Bytes>> codes_;  // the backend's shared bodies (or note_code's copies)
    AccRec* run_rec_{nullptr};  //!< note_storage_run's record, valid between its begin and the run's last call
    FlatHashMap<evmc::bytes32, Bytes> nodes_;
    size_t node_bytes_{0};
    size_t code_bytes_{0};
    bool node_conflict_{false};
    uint64_t read_set_generation_{0};
};

}  // namespace zilkworm::host
