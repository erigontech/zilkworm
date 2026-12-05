// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "txpool.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstdio>
#include <cstring>

#include <evmone_precompiles/sha256.hpp>

#include <zilk_core/node/db_trace.hpp>  // --db-trace role 13
#include <zilk_core/node/hot_contracts.hpp>  // set_hot's scorer
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace zilkworm::host {

namespace {
//! EIP-7825: the most gas one transaction may carry since Osaka. Also the bound
//! used while the head's block gas limit cannot be read.
constexpr uint64_t kTxGasCap = 1ull << 24;
}  // namespace

//! The head block as far as admission needs it.
struct TxPool::Head {
    bool have{false};       //!< its header was readable
    uint64_t gas_limit{0};  //!< the block gas limit, if it was
    //! The fork the next block runs under, when the chain's rules are known.
    std::optional<evmc_revision> rev;
};

TxPool::TxPool(const HostDb& db, Config cfg) : db_{db}, cfg_{cfg} {
    if (cfg_.chain == nullptr) {
        if (const auto* known = silkworm::kKnownChainConfigs.find(cfg_.chain_id)) cfg_.chain = *known;
    }
    if (cfg_.chain != nullptr) {
        // BPO forks keep Osaka's per-tx limit.
        const auto& s = cfg_.chain->blob_schedule;
        cfg_.max_blobs_per_tx = std::min<size_t>(cfg_.max_blobs_per_tx, std::max({s.cancun.max, s.prague.max, s.osaka.max}));
    }
}

TxPool::Head TxPool::read_head_(const HostDb::Txn& txn, uint64_t number) const {
    Head h;
    const auto raw = db_.get_header_rlp(txn, number);
    if (!raw) return h;
    silkworm::BlockHeader hdr;
    ByteView v{*raw};
    if (!silkworm::rlp::decode(v, hdr)) return h;
    h.have = true;
    h.gas_limit = hdr.gas_limit;
    // The pre-execution template is this header carried forward one slot.
    if (cfg_.chain != nullptr) h.rev = cfg_.chain->revision(number + 1, hdr.timestamp + 12);
    return h;
}

bool TxPool::admissible_(const silkworm::Transaction& tx, const Head& head, std::string& why) const {
#ifdef Z6M_EEZ
    if (tx.type == silkworm::TransactionType::kEezSystem) {
        why = "invalid";
        return false;
    }
#endif
    // The block gas limit bounds what a block can hold, and the pool runs a
    // transaction for as much gas as it declares: execution takes gas_limit as
    // the limit and nothing else stops it, so a transaction that declares more
    // than any block holds is one the pool must never keep. Without the head's
    // header (a database that has not executed a block yet) the Osaka
    // per-transaction cap is the bound.
    if (tx.gas_limit > (head.have ? head.gas_limit : kTxGasCap) ||
        tx.blob_versioned_hashes.size() > cfg_.max_blobs_per_tx) {
        why = "invalid";
        return false;
    }
    if (head.rev) {
        // The consensus rules that need neither the sender nor the state:
        // intrinsic gas, fee sanity, init-code and blob limits, the Osaka cap.
        // The head's base fee and blob price are left out on purpose: prices
        // move, and what cannot pay them yet stays (to_warm skips it).
        const auto rc = silkworm::protocol::pre_validate_transaction(tx, *head.rev, cfg_.chain_id,
                                                                     std::nullopt, std::nullopt);
        if (rc == silkworm::ValidationResult::kInsufficientFunds) {  // a cost beyond 256 bits
            why = "balance";
            return false;
        }
        if (rc != silkworm::ValidationResult::kOk) {
            why = "invalid";
            return false;
        }
    }
    return true;
}

bool TxPool::validate_(Entry& e, const HostDb::Txn& txn, const Head& head, std::string& why) const {
    const auto& tx = e.tx;
    if (tx.chain_id && *tx.chain_id != cfg_.chain_id) {
        why = "chain";
        return false;
    }
    // Before the signature: these cost nothing next to an ECDSA recovery.
    if (!admissible_(tx, head, why)) return false;
    const auto sender = tx.sender();
    if (!sender) {
        why = "sig";
        return false;
    }
    e.sender = *sender;
    e.nonce = tx.nonce;
    e.max_fee = tx.max_fee_per_gas;
    e.hash = tx.hash();

    const auto acct = db_.get_account(txn, e.sender);
    const uint64_t state_nonce = acct ? acct->nonce : 0;
    const intx::uint256 balance = acct ? acct->balance : intx::uint256{0};
    if (tx.nonce < state_nonce) {
        why = "nonce_low";
        return false;
    }
    if (tx.nonce > state_nonce + cfg_.max_per_sender) {
        why = "nonce_gap";
        return false;
    }
    // What the sender must be able to pay in the worst case: gas and blob gas
    // at their fee caps, plus the value. Wider than the fields it is made of:
    // in 256 bits the product of a fee cap and a gas limit wraps (2^232 * 2^24
    // is 0), and a wrapped cost "affords" anything.
    const intx::uint512 cost{tx.maximum_gas_cost() + tx.value};
    if (balance < cost) {
        why = "balance";
        return false;
    }
    return true;
}

uint32_t TxPool::sidecar_proofs_(const silkworm::Transaction& tx, const Sidecar& sc) const {
    const size_t n = tx.blob_versioned_hashes.size();
    if (tx.type != silkworm::TransactionType::kBlob || n == 0 || n > cfg_.max_blobs_per_tx) return 0;
    if (sc.blobs.size() != n || sc.commitments.size() != n) return 0;
    // The feeder flattens the proofs of all blobs into one list: one per blob
    // (the wrapper before Osaka) or kCellsPerBlob per blob (version 1).
    uint32_t per_blob = 0;
    if (sc.proofs.size() == n) per_blob = 1;
    else if (sc.proofs.size() == n * kCellsPerBlob) per_blob = kCellsPerBlob;
    else return 0;
    for (const auto& b : sc.blobs) if (b.size() != kBlobBytes) return 0;
    for (const auto& c : sc.commitments) if (c.size() != kKzgBytes) return 0;
    for (const auto& p : sc.proofs) if (p.size() != kKzgBytes) return 0;
    // The commitment is what the transaction (which the signature covers) names:
    // its versioned hash is the commitment's SHA-256 with the version byte
    // first. Blob and proofs are not bound to it by anything cheap -- that is a
    // KZG check the CL repeats on whatever it is handed.
    for (size_t i = 0; i < n; ++i) {
        uint8_t digest[evmone::crypto::SHA256_HASH_SIZE];
        evmone::crypto::sha256(reinterpret_cast<std::byte*>(digest),
                               reinterpret_cast<const std::byte*>(sc.commitments[i].data()), kKzgBytes);
        digest[0] = silkworm::protocol::kBlobCommitmentVersionKzg;
        if (std::memcmp(digest, tx.blob_versioned_hashes[i].bytes, sizeof digest) != 0) return 0;
    }
    return per_blob;
}

namespace {
void count_reason(TxPool::Stats& st, const std::string& why) {
    if (why == "decode") ++st.r_decode;
    else if (why == "chain") ++st.r_chain;
    else if (why == "sig") ++st.r_sig;
    else if (why == "nonce_low") ++st.r_nonce_low;
    else if (why == "nonce_gap") ++st.r_nonce_gap;
    else if (why == "balance") ++st.r_balance;
    else if (why == "fee") ++st.r_fee;
    else if (why == "dup") ++st.r_dup;
    else if (why == "invalid") ++st.r_invalid;
    else if (why == "sidecar") ++st.r_sidecar;
    else if (why == "limit") ++st.r_limit;
}

void merge_rejections(TxPool::Stats& into, const TxPool::Stats& from) {
    into.rejected += from.rejected;
    into.r_decode += from.r_decode;
    into.r_chain += from.r_chain;
    into.r_sig += from.r_sig;
    into.r_nonce_low += from.r_nonce_low;
    into.r_nonce_gap += from.r_nonce_gap;
    into.r_balance += from.r_balance;
    into.r_fee += from.r_fee;
    into.r_dup += from.r_dup;
    into.r_invalid += from.r_invalid;
    into.r_sidecar += from.r_sidecar;
    into.r_limit += from.r_limit;
}
}  // namespace

size_t TxPool::add(const std::vector<Submission>& items) {
    const dbtrace::RoleScope role{dbtrace::kRoleTxPool};
    auto txn = db_.begin_read();
    if (!txn) return 0;
    const uint64_t head_number = db_.get_meta(*txn).head;
    Head head = read_head_(*txn, head_number);
    // A head the database does not hold (a batched catch-up's overlay head,
    // whose blocks never land in no-commit mode): the pipeline hands its
    // header over, so admission judges the head the pool actually warms on
    // instead of the database's frozen one. The gas limit and the fork move
    // with it; the prices stay out, as read_head_'s comment says.
    if (head_hint_.have.load(std::memory_order_acquire)) {
        const uint64_t hn = head_hint_.number.load(std::memory_order_relaxed);
        if (hn > head_number) {
            head.have = true;
            head.gas_limit = head_hint_.gas_limit.load(std::memory_order_relaxed);
            if (cfg_.chain != nullptr) {
                head.rev = cfg_.chain->revision(hn + 1,
                                                head_hint_.timestamp.load(std::memory_order_relaxed) + 12);
            }
        }
    }

    // Everything slow happens here, before the lock: decoding, signature
    // recovery, the database. The engine thread takes the same lock for every
    // block, and a read that misses the page cache costs milliseconds.
    Stats refused{};
    auto refuse = [&](const std::string& why) {
        ++refused.rejected;
        count_reason(refused, why);
    };
    std::vector<std::shared_ptr<Entry>> ready;
    ready.reserve(items.size());
    for (const auto& item : items) {
        if (item.rlp.size() > cfg_.max_tx_bytes) {
            refuse("invalid");
            continue;
        }
        auto e = std::make_shared<Entry>();
        ByteView v{item.rlp};
        const auto rc = silkworm::rlp::decode_transaction(
            v, e->tx, silkworm::rlp::Eip2718Wrapping::kBoth, silkworm::rlp::Leftover::kProhibit);
        if (!rc) {
            refuse("decode");
            continue;
        }
        std::string why;
        if (!validate_(*e, *txn, head, why)) {
            refuse(why);
            continue;
        }
        if (item.sidecar && !item.sidecar->blobs.empty()) {
            // A bad sidecar refuses the whole submission: keeping the
            // transaction would make the pool drop the honest copy as a
            // duplicate when it arrives.
            const uint32_t per_blob = sidecar_proofs_(e->tx, *item.sidecar);
            if (per_blob == 0) {
                refuse("sidecar");
                continue;
            }
            auto sc = std::make_shared<Sidecar>(*item.sidecar);
            sc->proofs_per_blob = per_blob;
            for (const auto& b : sc->blobs) e->sidecar_bytes += b.size();
            for (const auto& c : sc->commitments) e->sidecar_bytes += c.size();
            for (const auto& p : sc->proofs) e->sidecar_bytes += p.size();
            e->sidecar = std::move(sc);
        }
        e->rlp = item.rlp;
        e->added_at = item.added_at != 0 ? item.added_at : head_number;
        ready.push_back(std::move(e));
    }
    // Not held across the lock: it pins the database's snapshot.
    txn->abort();

    size_t accepted = 0;
    std::vector<evmc::address> hot_to;  // accepted transactions' to: the scorer's feed
    std::shared_ptr<HotContracts> hot;  // the scorer, copied under mu_ (set_hot replaces it)
    {
        std::unique_lock lk{mu_};
        merge_rejections(stats_, refused);
        for (auto& e : ready) {
            if (by_hash_.count(e->hash)) {  // already here
                count_reason(stats_, "dup");
                continue;
            }
            std::optional<evmc::bytes32> replaces;
            const auto sit = by_sender_.find(e->sender);
            if (sit != by_sender_.end()) {
                if (auto nit = sit->second.find(e->nonce); nit != sit->second.end()) {
                    // Same sender and nonce: a replacement must pay at least 10 % more.
                    const auto& old = by_hash_.at(nit->second);
                    if (e->max_fee < old->max_fee + old->max_fee / 10) {
                        ++stats_.rejected;
                        count_reason(stats_, "fee");
                        continue;
                    }
                    replaces = nit->second;
                }
                // Blob transactions are the pool's bulk: a sender holds only so many
                // (the one a replacement removes does not count).
                if (e->sidecar && cfg_.max_blob_txs_per_sender != 0) {
                    size_t held = 0;
                    for (const auto& [nonce, hash] : sit->second) {
                        if (nonce != e->nonce && by_hash_.at(hash)->sidecar) ++held;
                    }
                    if (held >= cfg_.max_blob_txs_per_sender) {
                        ++stats_.rejected;
                        count_reason(stats_, "limit");
                        continue;
                    }
                }
            }
            if (replaces) {
                erase_locked_(*replaces);
                ++stats_.replaced;
            }
            // A commit that landed while this batch was being validated may have
            // swept before this entry existed; the next sweep reads its sender.
            if (swept_head_ > head_number) sweep_senders_.push_back(e->sender);
            if (hot_ != nullptr && e->tx.to.has_value()) hot_to.push_back(*e->tx.to);
            insert_locked_(std::move(e));
            ++accepted;
            ++stats_.accepted;
        }
        evict_locked_();
        hot = hot_;
    }
    // The scorer's feed, outside mu_: its lock is never nested inside the pool's.
    if (hot != nullptr) {
        for (const auto& a : hot_to) hot->note_tx(a);
    }
    return accepted;
}

void TxPool::set_hot(std::shared_ptr<HotContracts> hot) {
    std::lock_guard lk{mu_};
    hot_ = std::move(hot);
}

void TxPool::insert_locked_(std::shared_ptr<Entry> e) {
    const auto hash = e->hash;
    const AgeKey key{e->added_at, e->max_fee, e->sender, e->nonce, hash};
    by_sender_[e->sender][e->nonce] = hash;
    by_age_.insert(key);
    if (e->sidecar) {
        for (size_t i = 0; i < e->tx.blob_versioned_hashes.size() && i < e->sidecar->blobs.size(); ++i) {
            blobs_[e->tx.blob_versioned_hashes[i]] = {hash, i};
        }
        blob_by_age_.insert(key);
        sidecar_bytes_ += e->sidecar_bytes;
    }
    by_hash_[hash] = std::move(e);
}

void TxPool::erase_locked_(evmc::bytes32 hash) {
    auto it = by_hash_.find(hash);
    if (it == by_hash_.end()) return;
    const auto& e = *it->second;
    if (auto sit = by_sender_.find(e.sender); sit != by_sender_.end()) {
        sit->second.erase(e.nonce);
        if (sit->second.empty()) by_sender_.erase(sit);
    }
    const AgeKey key{e.added_at, e.max_fee, e.sender, e.nonce, hash};
    by_age_.erase(key);
    if (e.sidecar) {
        blob_by_age_.erase(key);
        sidecar_bytes_ -= e.sidecar_bytes;
    }
    for (const auto& vh : e.tx.blob_versioned_hashes) {
        auto bit = blobs_.find(vh);
        if (bit != blobs_.end() && bit->second.first == hash) blobs_.erase(bit);
    }
    by_hash_.erase(it);
}

void TxPool::evict_locked_() {
    // Oldest first, then cheapest (by_age_ is in that order).
    while (by_hash_.size() > cfg_.max_txs && !by_age_.empty()) {
        erase_locked_(by_age_.begin()->hash);
        ++stats_.evicted;
    }
    // Sidecars are the bytes: the oldest blob transactions go until they fit.
    while (sidecar_bytes_ > cfg_.max_sidecar_bytes && !blob_by_age_.empty()) {
        erase_locked_(blob_by_age_.begin()->hash);
        ++stats_.evicted;
    }
}

size_t TxPool::note_block(silkworm::Block& block, uint64_t head, std::vector<evmc::bytes32>* warmed) {
    std::vector<evmc::bytes32> hits;
    const size_t n = stamp_block(block, head, warmed, &hits);
    forget_included(hits);
    return n;
}

size_t TxPool::stamp_block(silkworm::Block& block, uint64_t head, std::vector<evmc::bytes32>* warmed,
                           std::vector<evmc::bytes32>* hits, std::vector<uint8_t>* stamped,
                           std::vector<uint8_t>* warmed_marks) {
    std::lock_guard lk{mu_};
    size_t n = 0;
    if (stamped != nullptr) stamped->assign(block.transactions.size(), 0);
    if (warmed_marks != nullptr) warmed_marks->assign(block.transactions.size(), 0);
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        auto& tx = block.transactions[i];
        const auto h = tx.hash();
        if (auto it = by_hash_.find(h); it != by_hash_.end()) {
            tx.set_sender(it->second->sender);
            const bool warm = it->second->warmed_at == head;
            if (warmed != nullptr && warm) warmed->push_back(h);
            if (hits != nullptr) hits->push_back(h);
            if (stamped != nullptr) (*stamped)[i] = 1;
            if (warmed_marks != nullptr && warm) (*warmed_marks)[i] = 1;
            ++n;
        }
    }
    return n;
}

size_t TxPool::stamp_hashes(const std::vector<evmc::bytes32>& hashes, uint64_t head,
                            std::vector<evmc::bytes32>* warmed, std::vector<evmc::bytes32>* hits,
                            std::vector<uint8_t>* stamped, std::vector<uint8_t>* warmed_marks) {
    const dbtrace::RoleScope role{dbtrace::kRoleTxPool};
    std::lock_guard lk{mu_};
    size_t n = 0;
    if (stamped != nullptr) stamped->assign(hashes.size(), 0);
    if (warmed_marks != nullptr) warmed_marks->assign(hashes.size(), 0);
    for (size_t i = 0; i < hashes.size(); ++i) {
        if (auto it = by_hash_.find(hashes[i]); it != by_hash_.end()) {
            const bool warm = it->second->warmed_at == head;
            if (warmed != nullptr && warm) warmed->push_back(hashes[i]);
            if (hits != nullptr) hits->push_back(hashes[i]);
            if (stamped != nullptr) (*stamped)[i] = 1;
            if (warmed_marks != nullptr && warm) (*warmed_marks)[i] = 1;
            ++n;
        }
    }
    return n;
}

void TxPool::forget_included(const std::vector<evmc::bytes32>& hits) {
    std::lock_guard lk{mu_};
    for (const auto& h : hits) {
        if (by_hash_.contains(h)) {
            erase_locked_(h);
            ++stats_.included;
        }
    }
}

void TxPool::note_senders(const silkworm::Block& block) {
    std::lock_guard lk{mu_};
    for (const auto& tx : block.transactions) {
        if (auto s = tx.sender()) sweep_senders_.push_back(*s);  // cached by now
    }
}

void TxPool::on_block(const silkworm::Block& block) {
    silkworm::Block copy = block;
    note_block(copy, 0, nullptr);
    note_senders(copy);
    sweep();
}

void TxPool::sweep() {
    const dbtrace::RoleScope role{dbtrace::kRoleTxPool};
    // The reads come first and take no lock: a nonce that is not in the page
    // cache costs milliseconds, and the engine thread needs the lock for every
    // block. Under it only the maps are walked and updated.
    auto txn = db_.begin_read();
    if (!txn) return;
    const uint64_t head = db_.get_meta(*txn).head;
    // Each sender with the lowest nonce it has pending: a sender whose account
    // nonce has not passed that has nothing stale, and is not looked at again.
    std::vector<std::pair<evmc::address, uint64_t>> senders;
    {
        std::lock_guard lk{mu_};
        std::vector<evmc::address> touched;
        touched.swap(sweep_senders_);
        // Every revalidate_every blocks, re-check every sender's nonce, not only
        // those a block touched: nonces also advance through transactions this
        // pool never saw.
        if (cfg_.revalidate_every != 0 && head >= last_full_sweep_ + cfg_.revalidate_every) {
            last_full_sweep_ = head;
            senders.reserve(by_sender_.size());
            for (const auto& [addr, nonces] : by_sender_) senders.emplace_back(addr, nonces.begin()->first);
        } else {
            std::sort(touched.begin(), touched.end());
            touched.erase(std::unique(touched.begin(), touched.end()), touched.end());
            for (const auto& addr : touched) {
                if (const auto sit = by_sender_.find(addr); sit != by_sender_.end()) {
                    senders.emplace_back(addr, sit->second.begin()->first);
                }
            }
        }
    }
    std::vector<std::pair<evmc::address, uint64_t>> stale;  // sender, its account nonce
    for (const auto& [addr, lowest] : senders) {
        const auto acct = db_.get_account(*txn, addr);
        const uint64_t state_nonce = acct ? acct->nonce : 0;
        if (state_nonce > lowest) stale.emplace_back(addr, state_nonce);
    }
    txn->abort();

    std::lock_guard lk{mu_};
    swept_head_ = std::max(swept_head_, head);
    // Age: a transaction that has waited max_age_blocks without being included
    // is either priced out or private-pool noise; its slot is better spent.
    if (cfg_.max_age_blocks != 0 && head > cfg_.max_age_blocks) {
        const uint64_t floor_block = head - cfg_.max_age_blocks;
        while (!by_age_.empty() && by_age_.begin()->added_at < floor_block) {
            erase_locked_(by_age_.begin()->hash);
            ++stats_.expired;
        }
    }
    for (const auto& [addr, state_nonce] : stale) {
        auto sit = by_sender_.find(addr);
        if (sit == by_sender_.end()) continue;
        std::vector<evmc::bytes32> gone;
        for (const auto& [nonce, hash] : sit->second) {
            if (nonce >= state_nonce) break;  // by nonce: the rest are not stale
            gone.push_back(hash);
        }
        for (const auto& h : gone) {
            erase_locked_(h);
            ++stats_.stale;
        }
    }
}

std::vector<std::shared_ptr<const TxPool::Entry>> TxPool::to_warm(uint64_t head, size_t max,
                                                                   const intx::uint256& base_fee,
                                                                   const WarmPolicy& pol) const {
    const dbtrace::RoleScope role{dbtrace::kRoleTxPool};
    // Senders in the order a builder would take them: by the effective tip of
    // their first pending transaction, the fresh ones (accepted within the
    // last kFreshBlocks) before the rest. A pool at its cap is mostly an old,
    // low-tip backlog that peers re-announce on every new connection; ordered
    // by acceptance, a burst of those re-announcements took the pre-execution
    // rounds away from the transactions blocks actually include. Within a
    // sender, nonce order, so speculation does not trip on a gap.
    struct Key {
        bool fresh;
        intx::uint256 tip;
        uint64_t added;
        evmc::address sender;
    };
    std::vector<Key> order;
    {
        std::lock_guard lk{mu_};
        order.reserve(by_sender_.size());
        for (const auto& [sender, nonces] : by_sender_) {
            if (nonces.empty()) continue;
            const auto& first = by_hash_.at(nonces.begin()->second);
            if (first->tx.max_fee_per_gas < base_fee) {  // cannot be in the next block
                ++warm_skip_fee_;  // the whole chain waits (Stats::warm_skip_fee)
                continue;
            }
            // Due while any of its transactions is not yet pre-executed on this
            // head. A warmed first nonce does not make the rest done: the chain is
            // warmed as a whole (below). Freshness and tip are those of the cold
            // transactions, so a new transaction from a long-lived sender is not
            // ranked by that sender's oldest one.
            bool cold = false, fresh = false, tip_set = false;
            intx::uint256 tip{0};
            size_t seen = 0;
            for (const auto& [nonce, hash] : nonces) {
                if (pol.sender_cap != 0 && seen++ >= pol.sender_cap) break;
                const auto& e = by_hash_.at(hash);
                if (e->warmed_at == head) continue;
                cold = true;
                if (e->added_at + kFreshBlocks >= head) fresh = true;
                if (e->tx.max_fee_per_gas < base_fee) {
                    ++warm_skip_fee_;  // cannot pay: not ranked (warmed with its chain all the same)
                    tip_set = true;    // rank_first_tip: the first cold one cannot pay, so the sender ranks at 0
                    continue;
                }
                const intx::uint256 t = std::min(e->tx.max_priority_fee_per_gas, e->tx.max_fee_per_gas - base_fee);
                if (pol.rank_first_tip) {
                    if (!tip_set) tip = t;
                    tip_set = true;
                } else if (t > tip) {
                    tip = t;
                }
            }
            if (!cold) continue;
            order.push_back({fresh, tip, first->added_at, sender});
        }
    }
    // The sort is the part that grows faster than the pool; it needs no lock.
    std::sort(order.begin(), order.end(), [](const Key& a, const Key& b) {
        if (a.fresh != b.fresh) return a.fresh;
        if (a.tip != b.tip) return a.tip > b.tip;
        return a.added > b.added;
    });
    std::vector<std::shared_ptr<const Entry>> out;
    uint64_t gas = 0;  // declared gas of the result so far (pol.gas_cap)
    std::lock_guard lk{mu_};
    for (const auto& k : order) {
        // Read as they are now: a sender a block has emptied since is gone.
        const auto sit = by_sender_.find(k.sender);
        if (sit == by_sender_.end()) continue;
        // The chain from its first pending nonce up to its last cold one, in
        // nonce order: a later nonce does not execute without the earlier ones.
        std::vector<std::shared_ptr<const Entry>> chain;
        chain.reserve(sit->second.size());
        for (const auto& [nonce, hash] : sit->second) {
            if (pol.sender_cap != 0 && chain.size() >= pol.sender_cap) break;
            chain.push_back(by_hash_.at(hash));
        }
        size_t last = 0;
        for (size_t i = 0; i < chain.size(); ++i) {
            if (chain[i]->warmed_at != head) last = i;
        }
        // --pool-warm-max-age: a cold transaction past it is left out (the pool keeps it), and with
        // it the rest of the chain's cold ones (a later nonce cannot run without the earlier ones);
        // warmed entries stay. Age as the dump's: head - added_at, 0 when added ahead of the head.
        const bool age_cap = pol.max_age != 0;
        const auto too_old = [head, &pol](const Entry& e) { return e.added_at + pol.max_age < head; };
        size_t gap = chain.size();  // first cold transaction past the cap; none with the cap off
        for (size_t i = 0; i <= last; ++i) {
            if (age_cap && chain[i]->warmed_at != head && too_old(*chain[i])) { gap = i; break; }
        }
        size_t take = 0;  // what this chain adds to the result (last + 1 with the cap off)
        uint64_t chain_gas = 0;
        for (size_t i = 0; i <= last; ++i) {
            if (chain[i]->warmed_at == head) { ++take; continue; }  // warmed ones are not run again
            if (i >= gap) {
                ++warm_skip_age_;  // (Stats::warm_skip_age; the cap is on, so this counts)
                continue;
            }
            ++take;
            chain_gas += chain[i]->tx.gas_limit;
        }
        if (pol.gas_cap != 0) {
            if (gas + chain_gas > pol.gas_cap) {  // the head's gas allowance: a smaller chain may still fit
                ++warm_skip_fit_;
                if (pol.gas_skipped != nullptr) *pol.gas_skipped = true;
                continue;
            }
        }
        if (take > max) {                             // would never fit in a round this size
            ++warm_skip_fit_;                         // (Stats::warm_skip_fit)
            continue;
        }
        if (out.size() + take > max) {                // fits in the next round
            ++warm_skip_fit_;
            return out;
        }
        for (size_t i = 0; i <= last; ++i) {
            if (chain[i]->warmed_at != head && i >= gap) continue;
            out.push_back(chain[i]);
        }
        gas += chain_gas;
        if (out.size() >= max) return out;
    }
    return out;
}

void TxPool::mark_warmed(const std::vector<std::shared_ptr<const Entry>>& entries, uint64_t head) {
    std::lock_guard lk{mu_};
    for (const auto& e : entries) {
        auto it = by_hash_.find(e->hash);
        if (it != by_hash_.end()) it->second->warmed_at = head;
    }
}

bool TxPool::has(const evmc::bytes32& hash) const {
    std::lock_guard lk{mu_};
    return by_hash_.find(hash) != by_hash_.end();
}

std::optional<TxPool::BlobRef> TxPool::blob(const evmc::bytes32& versioned_hash) const {
    std::lock_guard lk{mu_};
    auto it = blobs_.find(versioned_hash);
    if (it == blobs_.end()) return std::nullopt;
    auto eit = by_hash_.find(it->second.first);
    if (eit == by_hash_.end() || !eit->second->sidecar) return std::nullopt;
    const size_t i = it->second.second;
    if (i >= eit->second->sidecar->blobs.size()) return std::nullopt;
    return BlobRef{eit->second->sidecar, i};
}

TxPool::Stats TxPool::stats() const {
    std::lock_guard lk{mu_};
    Stats s = stats_;
    s.pending = by_hash_.size();
    s.blobs = blobs_.size();
    s.sidecar_bytes = sidecar_bytes_;
    s.warm_skip_fit = warm_skip_fit_;
    s.warm_skip_fee = warm_skip_fee_;
    s.warm_skip_age = warm_skip_age_;
    return s;
}

}  // namespace zilkworm::host


namespace zilkworm::host {

namespace {
constexpr char kPoolMagic[8] = {'Z', '6', 'M', 'P', 'O', 'O', 'L', '2'};

void put_u32(std::FILE* f, uint32_t v) { std::fwrite(&v, 4, 1, f); }
void put_bytes(std::FILE* f, const Bytes& b) {
    put_u32(f, static_cast<uint32_t>(b.size()));
    if (!b.empty()) std::fwrite(b.data(), 1, b.size(), f);
}
bool get_u32(std::FILE* f, uint32_t& v) { return std::fread(&v, 4, 1, f) == 1; }
bool get_bytes(std::FILE* f, Bytes& b, uint32_t max) {
    uint32_t n = 0;
    if (!get_u32(f, n) || n > max) return false;
    b.resize(n);
    return n == 0 || std::fread(b.data(), 1, n, f) == n;
}
constexpr uint32_t kMaxRlp = 64u << 20;
}  // namespace

bool TxPool::save(const std::filesystem::path& file) const {
    // The entries (their rlp and sidecar never change) are copied out under the
    // lock and written after it: the sidecars can be hundreds of MB.
    std::vector<std::shared_ptr<Entry>> all;
    {
        std::lock_guard lk{mu_};
        all.reserve(by_hash_.size());
        for (const auto& [h, e] : by_hash_) all.push_back(e);
    }
    const auto tmp = file.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) return false;
    std::fwrite(kPoolMagic, 1, sizeof kPoolMagic, f);
    for (const auto& e : all) {
        const uint64_t added = e->added_at;
        std::fwrite(&added, 8, 1, f);
        put_bytes(f, e->rlp);
        const uint32_t nb = e->sidecar ? static_cast<uint32_t>(e->sidecar->blobs.size()) : 0;
        put_u32(f, nb);
        if (nb == 0) continue;
        for (uint32_t i = 0; i < nb; ++i) {
            put_bytes(f, e->sidecar->blobs[i]);
            put_bytes(f, e->sidecar->commitments[i]);
        }
        put_u32(f, static_cast<uint32_t>(e->sidecar->proofs.size()));
        for (const auto& p : e->sidecar->proofs) put_bytes(f, p);
    }
    const bool wrote = std::ferror(f) == 0;
    const bool closed = std::fclose(f) == 0;
    std::error_code ec;
    if (!wrote || !closed) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    std::filesystem::rename(tmp, file, ec);
    return !ec;
}

size_t TxPool::load(const std::filesystem::path& file) {
    std::FILE* f = std::fopen(file.string().c_str(), "rb");
    if (!f) return 0;
    char magic[sizeof kPoolMagic];
    const bool current = std::fread(magic, 1, sizeof magic, f) == sizeof magic &&
                         std::memcmp(magic, kPoolMagic, sizeof magic) == 0;
    if (!current) std::rewind(f);
    // The first layout accepted fields of any size and has no record length to
    // find the next record by: its sidecars are dropped anyway, so they are read
    // as loosely as they were written, to stay in step with what follows.
    const uint32_t blob_max = current ? static_cast<uint32_t>(kBlobBytes) : kMaxRlp;
    const uint32_t kzg_max = current ? static_cast<uint32_t>(kKzgBytes) : kMaxRlp;
    std::vector<Submission> items;
    size_t batch_bytes = 0;
    for (;;) {
        Submission sub;
        uint64_t added = 0;
        if (std::fread(&added, 8, 1, f) != 1) break;
        sub.added_at = added;
        if (!get_bytes(f, sub.rlp, kMaxRlp)) break;
        uint32_t nb = 0;
        if (!get_u32(f, nb)) break;
        if (nb > 0) {
            if (nb > cfg_.max_blobs_per_tx) break;  // not a record: the file is damaged
            Sidecar sc;
            bool ok = true;
            for (uint32_t i = 0; i < nb && ok; ++i) {
                Bytes b, c;
                ok = get_bytes(f, b, blob_max) && get_bytes(f, c, kzg_max);
                if (ok && !current) {  // the first layout: one proof per blob
                    Bytes p;
                    ok = get_bytes(f, p, kzg_max);
                }
                if (ok) {
                    sc.blobs.push_back(std::move(b));
                    sc.commitments.push_back(std::move(c));
                }
            }
            if (ok && current) {
                uint32_t np = 0;
                ok = get_u32(f, np) && np <= nb * kCellsPerBlob;
                for (uint32_t i = 0; i < np && ok; ++i) {
                    Bytes p;
                    ok = get_bytes(f, p, kzg_max);
                    if (ok) sc.proofs.push_back(std::move(p));
                }
            }
            if (!ok) break;
            // Sidecars of the first layout are dropped: their proofs are not the blob's.
            if (current) sub.sidecar = std::move(sc);
        }
        if (sub.sidecar) {
            for (const auto& b : sub.sidecar->blobs) batch_bytes += b.size();
        }
        items.push_back(std::move(sub));
        // Bounded in bytes as well as entries: add() copies the sidecars.
        if (items.size() >= 1000 || batch_bytes >= (64u << 20)) {
            add(items);
            items.clear();
            batch_bytes = 0;
        }
    }
    std::fclose(f);
    if (!items.empty()) add(items);
    return stats().pending;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
