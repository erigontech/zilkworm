// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accumulates a block's trie node writes into a BlockWriteSet.
// See docs/host-exec/impl/04-trie-node-sink.md §4.3.

#pragma once

#include <cstring>
#include <iterator>
#include <memory>
#include <utility>
#include <span>
#include <string>
#include <vector>

#include <zilk_core/core/common/hash_maps.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host {

class CollectingNodeSink final : public ::zilkworm::NodeSink {
  public:
    void put(const evmc::bytes32& owner, std::span<const uint8_t> path,
             const evmc::bytes32& hash, ByteView rlp) override {
        // Dedup by POSITION, not by hash.
        //
        // Hash dedup is right for a hash-keyed store, where one row serves every
        // position that references it. It is wrong for a path-keyed one, where a
        // position IS the key: two contracts with the same storage layout -- the
        // same token, the same proxy, anything deployed twice -- emit the same
        // node under two owners, and dropping the second leaves that position
        // with no row at all. On hoodi that showed up as 271 wrong positions in
        // one storage trie against none in 61.7M account-trie positions, every
        // missing node still present in the hash-keyed table. Nothing was lost;
        // position was. See impl unit 17 §17.9.
        //
        // This is the cost the old comment here predicted: the cross-account
        // subtree sharing hash-keying gets for free, path-keying has to pay for
        // in rows.
        uint8_t kbuf[kNodeKeyMax];
        const size_t klen = encode_node_key(owner, path, kbuf);
        std::string key{reinterpret_cast<const char*>(kbuf), klen};
        ++put_calls_;

        // A block CAN write the same position more than once -- a restructure can
        // land a different node where one already went -- and the last emission
        // is the final value. So a repeat overwrites in place rather than being
        // dropped or appended.
        const auto [it, fresh] = pos_index_.try_emplace(std::move(key), puts_.size());
        if (fresh) puts_.emplace_back();
        // MUST copy. encode_line returns a reference to a shared static buffer
        // that the next fold overwrites (trie_zz/rlp_sw.hpp:87,166); holding the
        // view would be a use-after-free that looks like trie corruption.
        auto& put = puts_[it->second];
        put.owner = owner;
        put.hash = hash;
        put.rlp.assign(rlp.begin(), rlp.end());
        put.path_len = static_cast<uint8_t>(path.size());
        if (!path.empty()) std::memcpy(put.path.data(), path.data(), path.size());
    }

    void unlink(const evmc::bytes32& old_hash) override { unlinks_.push_back(old_hash); }

    // ---- forks, for folds on other threads -----------------------------------
    std::unique_ptr<::zilkworm::NodeSink> fork() override { return std::make_unique<CollectingNodeSink>(); }

    //! A sealed fork takes no more puts, and the index only serves put(): freeing it
    //! here, on the thread that filled it, keeps a string and a map node per position
    //! off the thread that joins.
    void seal() override { FlatHashMap<std::string, size_t>{}.swap(pos_index_); }

    //! Appends what the fork collected, in its order. The fork's positions are NOT
    //! entered in this sink's index: a position is (owner, path), and the folds that
    //! fork are the storage tries of distinct accounts -- distinct owners, none of them
    //! the account trie's zero owner -- so nothing put to this sink before or after
    //! (until reset()) can name the same position, and indexing them here would cost
    //! one string and one map node each on the one thread that has to wait for it.
    //! Were a position ever to repeat, the two rows would both reach the write set
    //! (and distinct_positions() would count both), and the later one would win when
    //! commit_block's stable sort writes them -- the outcome put()'s overwrite gives.
    void join(::zilkworm::NodeSink& part) override {
        auto& p = static_cast<CollectingNodeSink&>(part);  // fork() made it
        puts_.insert(puts_.end(), std::make_move_iterator(p.puts_.begin()), std::make_move_iterator(p.puts_.end()));
        unlinks_.insert(unlinks_.end(), p.unlinks_.begin(), p.unlinks_.end());
        put_calls_ += p.put_calls_;
        p.puts_.clear();
        p.unlinks_.clear();
        p.put_calls_ = 0;
    }

    std::vector<BlockWriteSet::NodePut> take_puts() { return std::move(puts_); }
    std::vector<evmc::bytes32> take_unlinks() { return std::move(unlinks_); }

    const std::vector<BlockWriteSet::NodePut>& puts() const noexcept { return puts_; }
    const std::vector<evmc::bytes32>& unlinks() const noexcept { return unlinks_; }

    void reset() noexcept {
        puts_.clear();
        unlinks_.clear();
        pos_index_.clear();
        put_calls_ = 0;
    }

    //! Distinct positions this block writes: one row each, by construction.
    size_t distinct_positions() const noexcept { return puts_.size(); }
    //! Total emissions, before either dedup.
    size_t put_calls() const noexcept { return put_calls_; }

  private:
    std::vector<BlockWriteSet::NodePut> puts_;
    std::vector<evmc::bytes32> unlinks_;
    //! Position key -> index into puts_, so a repeat overwrites its own row.
    silkworm::FlatHashMap<std::string, size_t> pos_index_;
    size_t put_calls_{0};
};

}  // namespace zilkworm::host
