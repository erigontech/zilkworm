// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// A pending-transaction pool kept consistent with the node's own state. Transactions arrive from a feeder on an Erigon sentry
// (docs/host-exec/txpool.md; z6m has no p2p stack). Each is validated against the node's state (chain id, signature, fork rules and block
// gas limit, nonce, worst-case balance), blob sidecars are kept for engine_getBlobs, and batches of pending transactions are pre-executed
// between blocks. Every check reads the database the pipeline executes against; every block removes what it included or made stale.
// Locking: the engine thread takes the pool's lock for every block (note_block), so under it the pool only updates its maps; decoding,
// signature recovery and database reads happen before it is taken.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/chain/config.hpp>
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
        //! Bytes of blob sidecars (blobs, commitments, proofs) held across all
        //! transactions. One blob transaction is ~0.8 MB, so the entry count
        //! bounds nothing; beyond this the oldest blob transactions go first.
        size_t max_sidecar_bytes{512ull << 20};
        size_t max_blob_txs_per_sender{16};  //!< 0 = no limit
        //! Blobs one transaction may carry: above any limit a chain z6m follows
        //! has had (9 before Osaka, 6 per transaction since).
        size_t max_blobs_per_tx{9};
        //! Largest transaction accepted, as Geth's pool does (128 KiB).
        size_t max_tx_bytes{128 * 1024};
        //! The chain's rules, for the head's fork. Null: looked up by chain_id
        //! among the known chains; for any other chain only the checks that do
        //! not depend on the fork run.
        const silkworm::ChainConfig* chain{nullptr};
    };

    //! One blob is 4096 field elements of 32 bytes; a KZG commitment or proof
    //! is a compressed G1 point; since Osaka (EIP-7594) a blob carries 128 cell
    //! proofs instead of one blob proof (devp2p network wrapper version 1).
    static constexpr size_t kBlobBytes = 131072;
    static constexpr size_t kKzgBytes = 48;
    static constexpr uint32_t kCellsPerBlob = 128;

    //! As the feeder delivers it: one list per kind, flat. `proofs` holds one
    //! proof per blob, or kCellsPerBlob per blob in blob order.
    struct Sidecar {
        std::vector<Bytes> blobs, commitments, proofs;
        //! Set by the pool when it accepts the sidecar (1 or kCellsPerBlob);
        //! whatever a submission says is ignored.
        uint32_t proofs_per_blob{0};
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
        size_t sidecar_bytes{0};      //!< what the sidecar costs against the budget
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
        //! A transaction the head's rules or the pool's size limits refuse (gas
        //! limit, intrinsic gas, blob count, size); a sidecar that does not
        //! match its transaction; a blob transaction past its sender's limit.
        uint64_t r_invalid{0}, r_sidecar{0}, r_limit{0};
        size_t sidecar_bytes{0};  //!< held now
        //! Pre-execution (to_warm) skips since the start, by reason, over all
        //! rounds. warm_skip_fit: sender chains a round left out for room -- both
        //! a chain longer than the round ("would never fit in a round this size")
        //! and one the round reached full on ("fits in the next round").
        //! warm_skip_fee: what could not pay the head's base fee -- a sender whose
        //! first pending transaction cannot (the whole chain waits; one per
        //! sender) and the cold transactions of ranked senders that cannot either
        //! (one per transaction; they ride the chain warmed all the same, they
        //! only do not rank it).
        //! warm_skip_age: cold transactions the cap leaves out (one per transaction).
        uint64_t warm_skip_fit{0}, warm_skip_fee{0}, warm_skip_age{0};
    };

    TxPool(const HostDb& db, Config cfg);

    //! The pipeline's head, when the database does not hold it yet: a batched
    //! catch-up's overlay head, whose header admission wants (the head's gas
    //! limit and the fork its next block lands in). Written by the engine
    //! thread as each block joins the batch's overlay (never-commit included),
    //! read by add() beside it; atomics, no lock.
    void note_head(uint64_t number, uint64_t gas_limit, uint64_t timestamp) noexcept {
        head_hint_.number.store(number, std::memory_order_relaxed);
        head_hint_.gas_limit.store(gas_limit, std::memory_order_relaxed);
        head_hint_.timestamp.store(timestamp, std::memory_order_relaxed);
        head_hint_.have.store(true, std::memory_order_release);
    }

    //! Validate and add. Returns how many were accepted. A transaction already
    //! present is ignored; a higher-fee one for the same sender and nonce
    //! replaces the old one. A blob transaction whose sidecar does not match
    //! it is refused whole, so a bad copy cannot shadow the honest one.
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

    //! note_block in two halves, for a block that may still turn out invalid.
    //! Before executing it: stamp the pool's recovered senders on the block's
    //! transactions the pool holds (so the pipeline recovers only the others),
    //! collect into `warmed` those pre-executed on `head`, and into `hits` every
    //! one the pool holds. Nothing leaves the pool.
    //! `stamped` / `warmed_marks` (optional, by transaction, --log-detail §1.7.2/§1.7.5):
    //! 1 when the pool holds the transaction / 1 when it pre-executed it on `head`.
    size_t stamp_block(silkworm::Block& block, uint64_t head, std::vector<evmc::bytes32>* warmed,
                       std::vector<evmc::bytes32>* hits,
                       std::vector<uint8_t>* stamped = nullptr,
                       std::vector<uint8_t>* warmed_marks = nullptr);
    //! stamp_block for --front-overlap: the pass has already hashed every
    //! transaction (keccak of its own bytes) and recovered every sender, so
    //! the stamp is a lookup by hash. It does not set senders: the one writer
    //! each transaction has is the pass, and the pool's sender for a hash it
    //! holds is the value that recovery produced anyway (same bytes).
    //! `stamped` (optional, --log-detail §1.7.2): `stamped->at(i)` = 1 when the pool
    //! holds hash i (the hashes are in transaction order), so the awaited-capture
    //! figures can say whether the pool had stamped the transaction the pass waited for.
    //! `warmed_marks` (optional, §1.7.5): `warmed_marks->at(i)` = 1 when hash i was
    //! pre-executed on `head` -- the split the VALID line's poolsplit reports.
    size_t stamp_hashes(const std::vector<evmc::bytes32>& hashes, uint64_t head,
                        std::vector<evmc::bytes32>* warmed, std::vector<evmc::bytes32>* hits,
                        std::vector<uint8_t>* stamped = nullptr,
                        std::vector<uint8_t>* warmed_marks = nullptr);
    //! --pool-senders (front pass): the sender the pool recovered when it
    //! admitted each hash it holds. The hash is keccak of the transaction's
    //! own bytes, so a held hash is the same signed bytes and the same sender;
    //! the caller sets it and recovers only the rest. `held->at(i)` = 1 where
    //! a sender was given, `senders->at(i)` = it.
    size_t senders_for(const std::vector<evmc::bytes32>& hashes, std::vector<evmc::address>& senders,
                     std::vector<uint8_t>& held) const;

    //! Once the block is VALID: drop its transactions (stamp_block's `hits`).
    //! A hash replaced or evicted in between is simply not found.
    void forget_included(const std::vector<evmc::bytes32>& hits);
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
    //! The default policy is the behaviour above, with a sender ranked by the best tip in its cold chain.
    struct WarmPolicy {
        bool rank_first_tip{false};  //!< rank a sender by its first cold transaction's tip instead
        size_t sender_cap{0};        //!< warm at most this many of a sender's transactions (from its first pending nonce); 0 = all
        uint64_t gas_cap{0};         //!< leave out a chain once the result's declared gas (cold transactions only) would pass this; 0 = no cap
        bool* gas_skipped{nullptr};  //!< set when a chain was left out for gas
        uint64_t max_age{0};         //!< leave out a cold transaction older than this many heads since it was added (head - added_at); 0 = no cap
    };
    std::vector<std::shared_ptr<const Entry>> to_warm(uint64_t head, size_t max, const intx::uint256& base_fee,
                                                       const WarmPolicy& pol) const;
    std::vector<std::shared_ptr<const Entry>> to_warm(uint64_t head, size_t max, const intx::uint256& base_fee = 0) const {
        return to_warm(head, max, base_fee, WarmPolicy{});
    }
    static constexpr uint64_t kFreshBlocks = 25;
    void mark_warmed(const std::vector<std::shared_ptr<const Entry>>& entries, uint64_t head);
    //! Whether the pool still holds `hash` (--pool-warm-dump: a dumped entry that is gone was taken or expired).
    bool has(const evmc::bytes32& hash) const;

    //! A blob for a versioned hash, if the pool holds the transaction that
    //! carries it, with its commitment and proofs. It shares the sidecar, which
    //! never changes once accepted: nothing is copied under the pool's lock and
    //! the answer outlives the entry.
    struct BlobRef {
        std::shared_ptr<const Sidecar> sidecar;
        size_t index{0};
        const Bytes& blob() const { return sidecar->blobs[index]; }
        const Bytes& commitment() const { return sidecar->commitments[index]; }
        //! kCellsPerBlob cell proofs (Osaka), or the single blob proof of a
        //! sidecar from before it. engine_getBlobsV2 answers only the first,
        //! V1 only the second.
        bool cell_proofs() const noexcept { return sidecar->proofs_per_blob == kCellsPerBlob; }
        //! This blob's proofs, in cell order.
        std::span<const Bytes> proofs() const {
            const size_t n = sidecar->proofs_per_blob;
            return {sidecar->proofs.data() + index * n, n};
        }
    };
    std::optional<BlobRef> blob(const evmc::bytes32& versioned_hash) const;

    Stats stats() const;

    //! Persist the pool's raw transactions (and sidecars) so a restart does
    //! not start cold; load() re-validates everything against the state.
    //! Format: "Z6MPOOL2", then records of
    //! [added_at8 LE][len4 LE][rlp][nblobs4 LE]
    //!   and, when nblobs > 0, {[len4][blob][len4][commitment]}*nblobs [nproofs4]{[len4][proof]}*nproofs.
    //! The proofs are kept as they came (1 or 128 per blob); the first layout,
    //! with no magic, wrote one proof per blob, which for cell proofs was the
    //! first of the first blob and nothing a CL could use: load() takes the
    //! transactions of such a file and drops its sidecars.
    bool save(const std::filesystem::path& file) const;
    size_t load(const std::filesystem::path& file);

  private:
    struct Head;
    Head read_head_(const HostDb::Txn& txn, uint64_t number) const;
    bool admissible_(const silkworm::Transaction& tx, const Head& head, std::string& why) const;
    bool validate_(Entry& e, const HostDb::Txn& txn, const Head& head, std::string& why) const;
    uint32_t sidecar_proofs_(const silkworm::Transaction& tx, const Sidecar& sc) const;
    void insert_locked_(std::shared_ptr<Entry> e);
    //! By value: callers pass hashes that live in the very maps this erases from.
    void erase_locked_(evmc::bytes32 hash);
    void evict_locked_();

    //! The order entries leave in: oldest first, then cheapest; a sender's
    //! higher nonces before its lower ones, so no gap is opened. Kept as an
    //! index so that eviction and expiry cost what they remove rather than a
    //! sort of the whole pool under the lock.
    struct AgeKey {
        uint64_t added_at;
        intx::uint256 max_fee;
        evmc::address sender;
        uint64_t nonce;
        evmc::bytes32 hash;
        friend bool operator<(const AgeKey& a, const AgeKey& b) {
            if (a.added_at != b.added_at) return a.added_at < b.added_at;
            if (a.max_fee != b.max_fee) return a.max_fee < b.max_fee;
            if (a.sender != b.sender) return a.sender < b.sender;
            return a.nonce > b.nonce;
        }
    };

    const HostDb& db_;
    Config cfg_;
    //! The head hint (note_head). A number of 0 with have false is the
    //! never-set state; number only ever moves up.
    struct {
        std::atomic<uint64_t> number{0};
        std::atomic<uint64_t> gas_limit{0};
        std::atomic<uint64_t> timestamp{0};
        std::atomic<bool> have{false};
    } head_hint_;
    mutable std::mutex mu_;
    std::unordered_map<evmc::bytes32, std::shared_ptr<Entry>, Bytes32Hash> by_hash_;
    //! sender -> nonce -> hash, for replacement and stale sweeps.
    std::map<evmc::address, std::map<uint64_t, evmc::bytes32>> by_sender_;
    //! versioned blob hash -> (tx hash, index into the sidecar).
    std::unordered_map<evmc::bytes32, std::pair<evmc::bytes32, size_t>, Bytes32Hash> blobs_;
    std::set<AgeKey> by_age_;       //!< every entry
    std::set<AgeKey> blob_by_age_;  //!< those carrying a sidecar
    size_t sidecar_bytes_{0};
    std::vector<evmc::address> sweep_senders_;
    uint64_t last_full_sweep_{0};
    uint64_t swept_head_{0};  //!< the newest head a sweep has read
    Stats stats_{};
    //! to_warm's skip counters (Stats::warm_skip_*), kept beside stats_ so the
    //! const to_warm can count them. Every write is under mu_ (to_warm holds it
    //! at both of its counting loops), as stats(), which publishes them, does.
    mutable uint64_t warm_skip_fit_{0}, warm_skip_fee_{0}, warm_skip_age_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
