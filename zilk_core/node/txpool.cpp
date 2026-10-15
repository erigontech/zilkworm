// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "txpool.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstdio>
#include <cstring>

#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace zilkworm::host {

TxPool::TxPool(const HostDb& db, Config cfg) : db_{db}, cfg_{cfg} {}

bool TxPool::validate_(Entry& e, const HostDb::Txn& txn, std::string& why) const {
    const auto& tx = e.tx;
    if (tx.chain_id && *tx.chain_id != cfg_.chain_id) {
        why = "chain";
        return false;
    }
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
    intx::uint256 cost = tx.max_fee_per_gas * intx::uint256{tx.gas_limit} + tx.value;
    if (!tx.blob_versioned_hashes.empty()) {
        cost += tx.max_fee_per_blob_gas * intx::uint256{tx.total_blob_gas()};
    }
    if (balance < cost) {
        why = "balance";
        return false;
    }
    return true;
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
}
}  // namespace

size_t TxPool::add(const std::vector<Submission>& items) {
    auto txn = db_.begin_read();
    if (!txn) return 0;
    const uint64_t head = db_.get_meta(*txn).head;

    size_t accepted = 0;
    std::lock_guard lk{mu_};
    for (const auto& item : items) {
        auto e = std::make_shared<Entry>();
        ByteView v{item.rlp};
        const auto rc = silkworm::rlp::decode_transaction(
            v, e->tx, silkworm::rlp::Eip2718Wrapping::kBoth, silkworm::rlp::Leftover::kProhibit);
        if (!rc) {
            ++stats_.rejected;
            count_reason(stats_, "decode");
            continue;
        }
        std::string why;
        if (!validate_(*e, *txn, why)) {
            ++stats_.rejected;
            count_reason(stats_, why);
            continue;
        }
        if (by_hash_.count(e->hash)) {  // already here
            count_reason(stats_, "dup");
            continue;
        }
        if (auto sit = by_sender_.find(e->sender); sit != by_sender_.end()) {
            if (auto nit = sit->second.find(e->nonce); nit != sit->second.end()) {
                // Same sender and nonce: a replacement must pay at least 10 % more.
                const auto& old = by_hash_.at(nit->second);
                if (e->max_fee < old->max_fee + old->max_fee / 10) {
                    ++stats_.rejected;
                    count_reason(stats_, "fee");
                    continue;
                }
                erase_locked_(nit->second);
                ++stats_.replaced;
            }
        }
        e->rlp = item.rlp;
        if (item.sidecar && !item.sidecar->blobs.empty()) {
            e->sidecar = std::make_shared<const Sidecar>(*item.sidecar);
        }
        e->added_at = item.added_at != 0 ? item.added_at : head;
        insert_locked_(std::move(e));
        ++accepted;
        ++stats_.accepted;
    }
    evict_locked_();
    return accepted;
}

void TxPool::insert_locked_(std::shared_ptr<Entry> e) {
    const auto hash = e->hash;
    by_sender_[e->sender][e->nonce] = hash;
    if (e->sidecar) {
        for (size_t i = 0; i < e->tx.blob_versioned_hashes.size() && i < e->sidecar->blobs.size(); ++i) {
            blobs_[e->tx.blob_versioned_hashes[i]] = {hash, i};
        }
    }
    by_hash_[hash] = std::move(e);
}

void TxPool::erase_locked_(const evmc::bytes32& hash) {
    auto it = by_hash_.find(hash);
    if (it == by_hash_.end()) return;
    const auto& e = *it->second;
    if (auto sit = by_sender_.find(e.sender); sit != by_sender_.end()) {
        sit->second.erase(e.nonce);
        if (sit->second.empty()) by_sender_.erase(sit);
    }
    for (const auto& vh : e.tx.blob_versioned_hashes) {
        auto bit = blobs_.find(vh);
        if (bit != blobs_.end() && bit->second.first == hash) blobs_.erase(bit);
    }
    by_hash_.erase(it);
}

void TxPool::evict_locked_() {
    if (by_hash_.size() <= cfg_.max_txs) return;
    // Oldest first, then cheapest; a sender's higher nonces go before its
    // lower ones so no gap is opened.
    std::vector<std::shared_ptr<Entry>> all;
    all.reserve(by_hash_.size());
    for (const auto& [h, e] : by_hash_) all.push_back(e);
    std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) {
        if (a->added_at != b->added_at) return a->added_at < b->added_at;
        if (a->max_fee != b->max_fee) return a->max_fee < b->max_fee;
        if (a->sender != b->sender) return a->sender < b->sender;
        return a->nonce > b->nonce;
    });
    size_t drop = by_hash_.size() - cfg_.max_txs;
    for (size_t i = 0; i < all.size() && drop > 0; ++i, --drop) {
        erase_locked_(all[i]->hash);
        ++stats_.evicted;
    }
}

size_t TxPool::note_block(silkworm::Block& block, uint64_t head, std::vector<evmc::bytes32>* warmed) {
    std::lock_guard lk{mu_};
    size_t hits = 0;
    for (auto& tx : block.transactions) {
        const auto h = tx.hash();
        if (auto it = by_hash_.find(h); it != by_hash_.end()) {
            tx.set_sender(it->second->sender);
            if (warmed != nullptr && it->second->warmed_at == head) warmed->push_back(h);
            erase_locked_(h);
            ++stats_.included;
            ++hits;
        }
    }
    return hits;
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
    std::vector<evmc::address> senders;
    {
        std::lock_guard lk{mu_};
        senders.swap(sweep_senders_);
    }
    auto txn = db_.begin_read();
    if (!txn) return;
    const uint64_t head = db_.get_meta(*txn).head;
    std::lock_guard lk{mu_};
    // Age: a transaction that has waited max_age_blocks without being included
    // is either priced out or private-pool noise; its slot is better spent.
    if (cfg_.max_age_blocks != 0 && head > cfg_.max_age_blocks) {
        const uint64_t floor_block = head - cfg_.max_age_blocks;
        std::vector<evmc::bytes32> old;
        for (const auto& [h, e] : by_hash_) if (e->added_at < floor_block) old.push_back(h);
        for (const auto& h : old) {
            erase_locked_(h);
            ++stats_.expired;
        }
    }
    // Every revalidate_every blocks, re-check every sender's nonce, not only
    // those a block touched: nonces also advance through transactions this
    // pool never saw.
    if (cfg_.revalidate_every != 0 && head >= last_full_sweep_ + cfg_.revalidate_every) {
        last_full_sweep_ = head;
        senders.clear();
        senders.reserve(by_sender_.size());
        for (const auto& [addr, nonces] : by_sender_) senders.push_back(addr);
    }
    for (const auto& s : senders) {
        auto sit = by_sender_.find(s);
        if (sit == by_sender_.end()) continue;
        const auto acct = db_.get_account(*txn, s);
        const uint64_t state_nonce = acct ? acct->nonce : 0;
        std::vector<evmc::bytes32> gone;
        for (const auto& [nonce, hash] : sit->second) {
            if (nonce < state_nonce) gone.push_back(hash);
        }
        for (const auto& h : gone) {
            erase_locked_(h);
            ++stats_.stale;
        }
    }
}

std::vector<std::shared_ptr<const TxPool::Entry>> TxPool::to_warm(uint64_t head, size_t max,
                                                                   const intx::uint256& base_fee) const {
    std::lock_guard lk{mu_};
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
        const std::map<uint64_t, evmc::bytes32>* nonces;
    };
    std::vector<Key> order;
    order.reserve(by_sender_.size());
    for (const auto& [sender, nonces] : by_sender_) {
        if (nonces.empty()) continue;
        const auto& first = by_hash_.at(nonces.begin()->second);
        if (first->tx.max_fee_per_gas < base_fee) continue;  // cannot be in the next block
        // Due while any of its transactions is not yet pre-executed on this
        // head. A warmed first nonce does not make the rest done: the chain is
        // warmed as a whole (below). Freshness and tip are those of the cold
        // transactions, so a new transaction from a long-lived sender is not
        // ranked by that sender's oldest one.
        bool cold = false, fresh = false;
        intx::uint256 tip{0};
        for (const auto& [nonce, hash] : nonces) {
            const auto& e = by_hash_.at(hash);
            if (e->warmed_at == head) continue;
            cold = true;
            if (e->added_at + kFreshBlocks >= head) fresh = true;
            if (e->tx.max_fee_per_gas < base_fee) continue;
            const intx::uint256 t = std::min(e->tx.max_priority_fee_per_gas, e->tx.max_fee_per_gas - base_fee);
            if (t > tip) tip = t;
        }
        if (!cold) continue;
        order.push_back({fresh, tip, first->added_at, &nonces});
    }
    std::sort(order.begin(), order.end(), [](const Key& a, const Key& b) {
        if (a.fresh != b.fresh) return a.fresh;
        if (a.tip != b.tip) return a.tip > b.tip;
        return a.added > b.added;
    });
    std::vector<std::shared_ptr<const Entry>> out;
    for (const auto& k : order) {
        // The chain from its first pending nonce up to its last cold one, in
        // nonce order: a later nonce does not execute without the earlier ones.
        std::vector<std::shared_ptr<const Entry>> chain;
        chain.reserve(k.nonces->size());
        for (const auto& [nonce, hash] : *k.nonces) chain.push_back(by_hash_.at(hash));
        size_t last = 0;
        for (size_t i = 0; i < chain.size(); ++i) {
            if (chain[i]->warmed_at != head) last = i;
        }
        if (last + 1 > max) continue;                // would never fit in a round this size
        if (out.size() + last + 1 > max) return out;  // fits in the next round
        for (size_t i = 0; i <= last; ++i) out.push_back(chain[i]);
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

std::optional<TxPool::BlobRef> TxPool::blob(const evmc::bytes32& versioned_hash) const {
    std::lock_guard lk{mu_};
    auto it = blobs_.find(versioned_hash);
    if (it == blobs_.end()) return std::nullopt;
    auto eit = by_hash_.find(it->second.first);
    if (eit == by_hash_.end() || !eit->second->sidecar) return std::nullopt;
    const auto& sc = *eit->second->sidecar;
    const size_t i = it->second.second;
    if (i >= sc.blobs.size()) return std::nullopt;
    BlobRef r;
    r.blob = sc.blobs[i];
    if (i < sc.commitments.size()) r.commitment = sc.commitments[i];
    if (i < sc.proofs.size()) r.proof = sc.proofs[i];
    return r;
}

TxPool::Stats TxPool::stats() const {
    std::lock_guard lk{mu_};
    Stats s = stats_;
    s.pending = by_hash_.size();
    s.blobs = blobs_.size();
    return s;
}

}  // namespace zilkworm::host


namespace zilkworm::host {

namespace {
void put_u32(std::FILE* f, uint32_t v) { std::fwrite(&v, 4, 1, f); }
void put_bytes(std::FILE* f, const Bytes& b) {
    put_u32(f, static_cast<uint32_t>(b.size()));
    if (!b.empty()) std::fwrite(b.data(), 1, b.size(), f);
}
bool get_u32(std::FILE* f, uint32_t& v) { return std::fread(&v, 4, 1, f) == 1; }
bool get_bytes(std::FILE* f, Bytes& b) {
    uint32_t n = 0;
    if (!get_u32(f, n) || n > (64u << 20)) return false;
    b.resize(n);
    return n == 0 || std::fread(b.data(), 1, n, f) == n;
}
}  // namespace

bool TxPool::save(const std::filesystem::path& file) const {
    const auto tmp = file.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) return false;
    {
        std::lock_guard lk{mu_};
        for (const auto& [h, e] : by_hash_) {
            const uint64_t added = e->added_at;
            std::fwrite(&added, 8, 1, f);
            put_bytes(f, e->rlp);
            const uint32_t nb = e->sidecar ? static_cast<uint32_t>(e->sidecar->blobs.size()) : 0;
            put_u32(f, nb);
            for (uint32_t i = 0; i < nb; ++i) {
                put_bytes(f, e->sidecar->blobs[i]);
                put_bytes(f, i < e->sidecar->commitments.size() ? e->sidecar->commitments[i] : Bytes{});
                put_bytes(f, i < e->sidecar->proofs.size() ? e->sidecar->proofs[i] : Bytes{});
            }
        }
    }
    std::fclose(f);
    std::error_code ec;
    std::filesystem::rename(tmp, file, ec);
    return !ec;
}

size_t TxPool::load(const std::filesystem::path& file) {
    std::FILE* f = std::fopen(file.string().c_str(), "rb");
    if (!f) return 0;
    std::vector<Submission> items;
    for (;;) {
        Submission sub;
        uint64_t added = 0;
        if (std::fread(&added, 8, 1, f) != 1) break;
        sub.added_at = added;
        if (!get_bytes(f, sub.rlp)) break;
        uint32_t nb = 0;
        if (!get_u32(f, nb)) break;
        if (nb > 0) {
            Sidecar sc;
            bool ok = true;
            for (uint32_t i = 0; i < nb && ok; ++i) {
                Bytes b, c, p;
                ok = get_bytes(f, b) && get_bytes(f, c) && get_bytes(f, p);
                if (ok) {
                    sc.blobs.push_back(std::move(b));
                    sc.commitments.push_back(std::move(c));
                    sc.proofs.push_back(std::move(p));
                }
            }
            if (!ok) break;
            sub.sidecar = std::move(sc);
        }
        items.push_back(std::move(sub));
        if (items.size() >= 1000) {
            add(items);
            items.clear();
        }
    }
    std::fclose(f);
    if (!items.empty()) add(items);
    return stats().pending;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
