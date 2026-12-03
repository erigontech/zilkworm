// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accumulates a block's trie node writes into a BlockWriteSet.
// See docs/host-exec/impl/04-trie-node-sink.md §4.3.

#pragma once

#include <cassert>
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
        // Dedup by POSITION, not by hash: hash dedup suits a hash-keyed store, but in a path-keyed one a position IS the key, and two contracts
        // with the same storage layout (the same token or proxy) emit the same node under two owners; dropping the second leaves that position with no
        // row (271 wrong positions in one hoodi storage trie, every node still in the hash-keyed table). This is the cross-account subtree sharing
        // that hash-keying gets free and path-keying pays for in rows. See impl unit 17 §17.9.
        uint8_t kbuf[kMemKeyMax];
        const size_t klen = encode_mem_key(owner, path, kbuf);
        std::string key{reinterpret_cast<const char*>(kbuf), klen};
        ++put_calls_;
        if (flat_) unflat();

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

    //! Appends what the fork collected, in its order. The fork's positions are NOT entered in this sink's index: the folds that fork are storage
    //! tries of distinct accounts (distinct, non-zero owners), so no other put to this sink can name the same position, and indexing them would
    //! cost a string and a map node each on the thread that waits. Were a position to repeat, both rows would reach the write set and the later
    //! would win in commit_block's stable sort, as put()'s overwrite gives.
    //! The rows are not moved here: the part's vector is kept whole with its place in puts_ and spliced in by flatten(), when the rows are read
    //! (the write set's take, after the reply): the join is on the root's path, the splice is not.
    void join(::zilkworm::NodeSink& part) override {
        auto& p = static_cast<CollectingNodeSink&>(part);  // fork() made it
        p.flatten();  // a part that was itself joined into
        if (!p.puts_.empty()) {
            segs_.push_back({puts_.size(), std::move(p.puts_)});
            seg_rows_ += segs_.back().rows.size();
        }
        unlinks_.insert(unlinks_.end(), p.unlinks_.begin(), p.unlinks_.end());
        put_calls_ += p.put_calls_;
        p.puts_.clear();
        p.unlinks_.clear();
        p.put_calls_ = 0;
    }

    std::vector<BlockWriteSet::NodePut> take_puts() {
        flatten();
        pos_index_.clear();  // puts_ moves out: the index would name rows that are gone
        return std::move(puts_);
    }
    std::vector<evmc::bytes32> take_unlinks() { return std::move(unlinks_); }

    // Not const: flatten() has to run first.
    const std::vector<BlockWriteSet::NodePut>& puts() {
        flatten();
        return puts_;
    }
    const std::vector<evmc::bytes32>& unlinks() const noexcept { return unlinks_; }

    void reset() noexcept {
        puts_.clear();
        segs_.clear();
        seg_rows_ = 0;
        flat_ = false;
        unlinks_.clear();
        pos_index_.clear();
        put_calls_ = 0;
    }

    //! Distinct positions this block writes: one row each, by construction.
    size_t distinct_positions() const noexcept { return puts_.size() + seg_rows_; }
    //! Total emissions, before either dedup.
    size_t put_calls() const noexcept { return put_calls_; }

  private:
    struct Seg {
        size_t at;  //!< puts_.size() when the part was joined: its rows go before puts_[at]
        std::vector<BlockWriteSet::NodePut> rows;
    };

    //! One pass: puts_ and the joined parts in the order the joins and puts came, as one vector.
    void flatten() {
        if (segs_.empty()) return;
        std::vector<BlockWriteSet::NodePut> all;
        all.reserve(puts_.size() + seg_rows_);
        size_t i = 0;
        for (auto& sg : segs_) {
            assert(sg.at <= puts_.size());
            for (; i < sg.at; ++i) all.push_back(std::move(puts_[i]));
            all.insert(all.end(), std::make_move_iterator(sg.rows.begin()), std::make_move_iterator(sg.rows.end()));
        }
        for (; i < puts_.size(); ++i) all.push_back(std::move(puts_[i]));
        puts_ = std::move(all);
        segs_.clear();
        seg_rows_ = 0;
        flat_ = true;
    }
    //! A put after a flatten: the position index names rows by their old places, so it is dropped (a repeat then appends, and the later wins).
    void unflat() {
        pos_index_.clear();
        flat_ = false;
    }

    std::vector<BlockWriteSet::NodePut> puts_;
    std::vector<Seg> segs_;
    size_t seg_rows_{0};
    bool flat_{false};
    std::vector<evmc::bytes32> unlinks_;
    //! Position key -> index into puts_, so a repeat overwrites its own row.
    silkworm::FlatHashMap<std::string, size_t> pos_index_;
    size_t put_calls_{0};
};

}  // namespace zilkworm::host
