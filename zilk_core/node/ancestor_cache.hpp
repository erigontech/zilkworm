// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The ancestors of the block being executed, kept from one block to the next.
//
// A block needs its predecessors for two things: BLOCKHASH (a number and a hash for each of the
// 256 before it) and the parent's header, for the header check and for the root check's pre-state
// root. BlockPipeline used to read the 256 headers from mdbx, decode them and hash each one twice
// on every block, and every speculative worker (64 a block) then hashed each of them twice more
// to fill its own DirectState: ~2.8 us per header, ~0.75 ms per worker at idle, more on a busy
// machine. What a block's window holds is what the previous block's held, less its oldest header
// and plus the previous block's own, so each header is decoded and hashed once, when it first
// enters the window.
//
// What keeps a cached window correct, since nothing else enforces it:
//   - a set is for one head (number and hash) and is used only for a block whose parent is exactly
//     that head, as the database's meta named it when the block started. An unwind, a reorg, a
//     catch-up or a restart leaves the database at a head the set is not for, so it does not match
//     and the window is read again from mdbx, as it always was. (A commit that failed never called
//     advance(), and the database is still at the head the set is for.);
//   - a set is kept only if it is a chain: each header is the child of the one before it and the
//     last one hashes to the head's hash. The head's hash then commits to every header below it, so
//     "same head" means "same 256 ancestors" without looking at the other 255;
//   - advance() carries a set forward only with the header of a block that has landed (the commit
//     calls it), only if that header is the child of the set's head, and only if it is the header
//     the database now holds (it comes back equal from its own RLP).

#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/pre_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! The (number, hash) entry DirectState::insert_block_hashes takes.
inline ::zilkworm::BlockHashEntry block_hash_entry(uint64_t number, const evmc::bytes32& hash) noexcept {
    ::zilkworm::BlockHashEntry e{};
    e.block_number = number;
    std::memcpy(e.block_hash, hash.bytes, 32);
    return e;
}
inline evmc::bytes32 entry_hash(const ::zilkworm::BlockHashEntry& e) noexcept {
    return std::bit_cast<evmc::bytes32>(e.block_hash);
}

//! The window of one head. Immutable once it is shared: the engine thread, the speculative
//! workers and the pool's pre-warm read the same object, and a new head gets a new one.
struct AncestorSet {
    uint64_t head_number{0};
    evmc::bytes32 head_hash{};  //!< what the database's meta named as the head
    //! The headers found, ascending; back() is the head. A row that is missing (a database that
    //! starts above the window's first block -- a snapshot's imported height) or does not decode is
    //! skipped, as it always was.
    std::vector<BlockHeader> headers;
    //! (number, header.hash()) of each header, in the same order.
    std::vector<::zilkworm::BlockHashEntry> hashes;
    //! One chain ending at head_hash (see the header comment). Only such a set is kept.
    bool chained{false};
};

class AncestorCache {
  public:
    enum class How : uint8_t { kHit, kRebuilt };

    //! `count` headers back from a block (BlockPipeline::Config::ancestors); `enabled` false
    //! reads them from mdbx for every block and keeps nothing.
    AncestorCache(uint32_t count, bool enabled) noexcept : count_{count}, enabled_{enabled} {}

    //! The first block of the window of a block at `number`: the `count` before it, block 0 included
    //! when the window reaches it. BLOCKHASH(n) is legal for every n below the block, 0 included,
    //! and the root check of a chain that starts at genesis needs the genesis header's state root
    //! (block_pipeline.cpp inserts every window header into the state). Mainnet never runs a block
    //! this young -- the old floor of 1 cost nothing there.
    uint64_t first_for(uint64_t number) const noexcept {
        return number > count_ ? number - count_ : 0;
    }

    //! The set last kept, or null. Any thread.
    std::shared_ptr<const AncestorSet> get() const {
        std::lock_guard lk{mu_};
        return cur_;
    }

    //! The set for a block whose parent is the head (`head_number`, `head_hash`): the kept one if it
    //! is that head's, else read from `txn` -- every header of the window, decoded and hashed once --
    //! and kept if it is a chain. Never null; empty if the database holds no header of the window.
    //! `txn` is the block's own snapshot, and the caller's thread's.
    std::shared_ptr<const AncestorSet> for_head(const HostDb& db, const HostDb::Txn& txn, uint64_t head_number,
                                                const evmc::bytes32& head_hash, How& how) {
        if (enabled_) {
            if (auto cur = get(); cur && cur->chained && cur->head_number == head_number && cur->head_hash == head_hash) {
                how = How::kHit;
                return cur;
            }
        }
        how = How::kRebuilt;
        std::shared_ptr<const AncestorSet> s = read(db, txn, first_for(head_number + 1), head_number, head_hash);
        if (enabled_) {
            std::lock_guard lk{mu_};
            if (s->chained) {
                cur_ = s;
            } else {
                cur_.reset();
            }
        }
        return s;
    }

    //! A block has landed in the database: carry the kept set forward to it. Does nothing unless
    //! `header` is the child of the kept set's head (the next block then reads the window again).
    //! The set takes the header as the database now holds it, not as the caller has it: if the
    //! header does not come back equal from its own RLP, that is not what the next block would have
    //! read, and the set is dropped. Called from the commit, so neither the block's latency nor
    //! the next payload pays for the hash it takes; any thread, never throws.
    void advance(const BlockHeader& header) noexcept {
        if (!enabled_) return;
        try {
            const auto cur = get();
            if (!cur || !cur->chained || header.number != cur->head_number + 1 || header.parent_hash != cur->head_hash) {
                return;
            }
            Bytes rlp;
            silkworm::rlp::encode(rlp, header);
            BlockHeader stored;
            ByteView v{rlp};
            if (!silkworm::rlp::decode(v, stored) || !(stored == header)) {
                clear();
                return;
            }
            const evmc::bytes32 hash = header.hash();
            const uint64_t first = first_for(header.number + 1);
            size_t skip = 0;
            while (skip < cur->headers.size() && cur->headers[skip].number < first) ++skip;
            auto next = std::make_shared<AncestorSet>();
            next->head_number = header.number;
            next->head_hash = hash;
            next->chained = true;
            next->headers.reserve(cur->headers.size() - skip + 1);
            next->headers.insert(next->headers.end(), cur->headers.begin() + static_cast<std::ptrdiff_t>(skip),
                                 cur->headers.end());
            next->headers.push_back(std::move(stored));
            next->hashes.reserve(cur->hashes.size() - skip + 1);
            next->hashes.insert(next->hashes.end(), cur->hashes.begin() + static_cast<std::ptrdiff_t>(skip),
                                cur->hashes.end());
            next->hashes.push_back(block_hash_entry(header.number, hash));
            std::lock_guard lk{mu_};
            if (cur_ == cur) cur_ = std::move(next);  // else something newer was kept meanwhile: leave it
        } catch (...) {
            clear();  // no memory to build the next set: the next block reads it again
        }
    }

    //! Forget the kept set. The next block reads its window from mdbx, so a re-run "from scratch"
    //! does not stand on it.
    void clear() noexcept {
        std::lock_guard lk{mu_};
        cur_.reset();
    }

    //! Test only: keep `s` as it is, to see what a block does with a set that is wrong.
    void set_for_test(std::shared_ptr<const AncestorSet> s) {
        std::lock_guard lk{mu_};
        cur_ = std::move(s);
    }

  private:
    //! The headers of [first, last] in `txn`, as BlockPipeline always read them: by row, skipping
    //! what is missing or does not decode. `chained` says whether the result may be kept.
    static std::shared_ptr<AncestorSet> read(const HostDb& db, const HostDb::Txn& txn, uint64_t first, uint64_t last,
                                             const evmc::bytes32& head_hash) {
        auto s = std::make_shared<AncestorSet>();
        s->head_number = last;
        s->head_hash = head_hash;
        if (first > last) return s;
        s->headers.reserve(static_cast<size_t>(last - first + 1));
        s->hashes.reserve(static_cast<size_t>(last - first + 1));
        bool chained = true;
        for (uint64_t n = first; n <= last; ++n) {
            const auto rlp = db.get_header_rlp(txn, n);
            BlockHeader h;
            bool ok = false;
            if (rlp) {
                ByteView v{*rlp};
                ok = static_cast<bool>(silkworm::rlp::decode(v, h));
            }
            // Missing or undecodable: skipped, as it always was. A short start (the database begins above
            // the window's first block) is fine; a gap further on shows below, as a number that does not follow.
            if (!ok) continue;
            const evmc::bytes32 hash = h.hash();
            if (s->headers.empty()) {
                if (h.number != n) chained = false;  // a row under another number's key
            } else if (h.number != s->headers.back().number + 1 || h.parent_hash != entry_hash(s->hashes.back())) {
                chained = false;
            }
            s->hashes.push_back(block_hash_entry(h.number, hash));
            s->headers.push_back(std::move(h));
        }
        s->chained = chained && !s->headers.empty() && s->headers.back().number == last &&
                     entry_hash(s->hashes.back()) == head_hash;
        return s;
    }

    const uint32_t count_;
    const bool enabled_;
    mutable std::mutex mu_;
    std::shared_ptr<const AncestorSet> cur_;  //!< guarded by mu_
};

}  // namespace zilkworm::host
