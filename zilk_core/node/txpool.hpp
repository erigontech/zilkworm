// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// A pending-transaction pool kept consistent with the node's own state.
//
// z6m has no p2p stack; transactions arrive from a feeder (see
// docs/host-exec/txpool.md) that listens on an Erigon sentry and pushes raw
// transactions here. The pool validates each one against the node's state
// (chain id, signature, nonce not below the account's, balance covering the
// worst-case cost), keeps blob sidecars so engine_getBlobs can be answered
// locally, and hands the pipeline batches of pending transactions to
// pre-execute between blocks -- so a block's state is already in memory when
// its payload arrives. Consistency is by construction: every check reads the
// same database the pipeline executes against, and every block removes what
// it included and what it made stale.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct Bytes32Hash {
    size_t operator()(const evmc::bytes32& h) const noexcept {
        size_t v;
        std::memcpy(&v, h.bytes, sizeof v);
        return v;
    }
};

class TxPool {
  public:
    struct Config {
        uint64_t chain_id{1};
        size_t max_txs{50000};        //!< evict the cheapest beyond this
        size_t max_per_sender{64};    //!< nonce gaps beyond this are dropped
        uint64_t max_age_blocks{300}; //!< entries older than this (since accepted) are dropped
        uint64_t revalidate_every{64};//!< blocks between full nonce re-checks
    };

    struct Sidecar {
        std::vector<Bytes> blobs, commitments, proofs;
    };

    struct Entry {
        evmc::bytes32 hash{};
        evmc::address sender{};
        uint64_t nonce{0};
        intx::uint256 max_fee{0};
        silkworm::Transaction tx;     //!< decoded, sender cached
        Bytes rlp;                    //!< typed envelope, as in a payload
        std::shared_ptr<const Sidecar> sidecar;  //!< blob transactions only
        uint64_t warmed_at{0};        //!< head number it was last pre-executed on
        uint64_t added_at{0};         //!< head number when accepted
    };

    struct Submission {
        Bytes rlp;
        std::optional<Sidecar> sidecar;
        uint64_t added_at{0};  //!< 0 = now; set when reloading from disk
    };

    struct Stats {
        size_t pending{0};
        size_t blobs{0};
        uint64_t accepted{0}, rejected{0}, replaced{0}, included{0}, stale{0}, evicted{0}, expired{0};
        //! Rejections by reason.
        uint64_t r_decode{0}, r_chain{0}, r_sig{0}, r_nonce_low{0}, r_nonce_gap{0}, r_balance{0}, r_fee{0}, r_dup{0};
    };

    TxPool(const HostDb& db, Config cfg);

    //! Validate and add. Returns how many were accepted. A transaction already
    //! present is ignored; a higher-fee one for the same sender and nonce
    //! replaces the old one.
    size_t add(const std::vector<Submission>& items);

    //! A block was committed: drop what it included and what it made stale
    //! (any pool transaction whose nonce is now below its sender's).
    void on_block(const silkworm::Block& block);

    //! Split form for the node, whose commit is asynchronous: note_block drops
    //! the included transactions right away and remembers the senders;
    //! sweep(), called once the block's commit has landed, drops what the new
    //! nonces make stale.
    //! Returns how many of the block's transactions the pool held. For each
    //! of them the pool's recovered sender is stamped on the block's
    //! transaction (saving the ECDSA recovery), and the hashes of those the
    //! pool had already pre-executed on `head` are appended to `warmed`, so
    //! the pipeline can skip speculating on them.
    size_t note_block(silkworm::Block& block, uint64_t head, std::vector<evmc::bytes32>* warmed);
    //! Senders of a block's transactions (already recovered by the caller,
    //! in parallel) to sweep after the commit. note_block only reads the
    //! senders it has cached; recovering the rest there cost ~18 ms serially.
    void note_senders(const silkworm::Block& block);
    void sweep();

    //! Up to `max` pending transactions not yet pre-executed on `head`,
    //! highest fee first, grouped by sender in nonce order.
    //! `base_fee`: the head's, as an estimate of the next block's. Senders whose
    //! first transaction cannot pay it are skipped; the rest go by effective
    //! tip (what a builder orders by), fresh ones (accepted within the last
    //! kFreshBlocks) first.
    std::vector<std::shared_ptr<const Entry>> to_warm(uint64_t head, size_t max,
                                                       const intx::uint256& base_fee = 0) const;
    static constexpr uint64_t kFreshBlocks = 25;
    void mark_warmed(const std::vector<std::shared_ptr<const Entry>>& entries, uint64_t head);

    //! Blob (with its commitment and proof) for a versioned hash, if the pool
    //! holds the transaction that carries it.
    struct BlobRef {
        Bytes blob, commitment, proof;
    };
    std::optional<BlobRef> blob(const evmc::bytes32& versioned_hash) const;

    Stats stats() const;

    //! Persist the pool's raw transactions (and sidecars) so a restart does
    //! not start cold; load() re-validates everything against the state.
    //! Format: records of [added_at8 LE][len4 LE][rlp][nblobs4 LE]{[len4][blob][len4][commitment][len4][proof]}*
    bool save(const std::filesystem::path& file) const;
    size_t load(const std::filesystem::path& file);

  private:
    bool validate_(Entry& e, const HostDb::Txn& txn, std::string& why) const;
    void insert_locked_(std::shared_ptr<Entry> e);
    void erase_locked_(const evmc::bytes32& hash);
    void evict_locked_();

    const HostDb& db_;
    Config cfg_;
    mutable std::mutex mu_;
    std::unordered_map<evmc::bytes32, std::shared_ptr<Entry>, Bytes32Hash> by_hash_;
    //! sender -> nonce -> hash, for replacement and stale sweeps.
    std::map<evmc::address, std::map<uint64_t, evmc::bytes32>> by_sender_;
    //! versioned blob hash -> (tx hash, index into the sidecar).
    std::unordered_map<evmc::bytes32, std::pair<evmc::bytes32, size_t>, Bytes32Hash> blobs_;
    std::vector<evmc::address> sweep_senders_;
    uint64_t last_full_sweep_{0};
    Stats stats_{};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
