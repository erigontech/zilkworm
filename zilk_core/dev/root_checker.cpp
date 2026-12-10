// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bodies moved verbatim from StateTransition::check_root /
// ::check_root_new_block. The only edits are the signature, the
// RootCheckResult plumbing that replaces the bool return and the
// pre_root_set_ bookkeeping the caller now owns, and the additive
// missing_count() accounting. The trie logic itself is untouched, on purpose:
// see root_checker.hpp.

#include "root_checker.hpp"

#include <chrono>

#include <algorithm>
#include <bit>
#include <cstring>
#include <format>
#include <utility>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/inline_vec.hpp>
#include <zilk_core/core/common_zz/keccak_memo.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/print.hpp>

namespace silkworm::cmd::state_transition {

using ::zilkworm::Account;

namespace {
    // The distinct keys of a record's reads of slots the witness does not carry (the list from `head`, see
    // AbsentRead), less those `written` holds: a slot the block wrote goes into the walk as a write, whose
    // missing pre-value claims the key absent already. Distinct before they are hashed, as each transaction
    // that reads a slot reads it from the witness again (a third of the reads). The reads are sorted by a
    // fold of their key's words, which is cheaper than sorting the keys, and keys are compared only where
    // the folds are equal.
    [[gnu::noinline]] void absent_read_keys(std::span<const zilkworm::AbsentRead> reads, uint32_t head,
                                            const zilkworm::SlotPairs written,
                                            std::vector<uint64_t>& order, std::vector<bytes32>& keys) {
        typedef uint32_t __attribute__((may_alias)) w32;
        order.clear();
        for (uint32_t i = head; i != 0; i = reads[i - 1].prev) {
            const w32* const w = reinterpret_cast<const w32*>(reads[i - 1].key.bytes);
            const uint32_t fold = w[0] ^ w[1] ^ w[2] ^ w[3] ^ w[4] ^ w[5] ^ w[6] ^ w[7];
            order.push_back(uint64_t{fold} << 32 | (i - 1));
        }
        std::sort(order.begin(), order.end());
        keys.clear();
        for (std::size_t j = 0; j < order.size(); ++j) {
            const bytes32& key = reads[static_cast<uint32_t>(order[j])].key;
            bool repeat = false;
            for (std::size_t k = j; k > 0 && (order[k - 1] >> 32) == (order[j] >> 32) && !repeat; --k) {
                repeat = reads[static_cast<uint32_t>(order[k - 1])].key == key;
            }
            if (repeat || (written && written.contains(key))) continue;
            keys.push_back(key);
        }
    }

    // A read-only update of a slot read as zero: the claim that its key is absent, which the walk checks
    // where the key leaves the trie (and fails at the key's leaf if the witness left the slot out).
    template <class Updates>
    void emplace_absent_read(Updates& storage_updates, const bytes32& key) {
        auto& node = storage_updates.emplace_back(keccak_bytes32(key));
        node.buf[0] = 0x80;
        node.self_initial_len = 1;
    }

    // The witness slots of an account whose storage the block wiped are in no post-state, but the block can
    // have read them first: walks them read-only against the root the account's pre-state leaf binds, with
    // the reads of slots the witness does not carry made under that root.
    // Out of line: since Cancun no account a block wipes carries witness slots, and inlined into check_root
    // the walk cost its merge loop 2.1M cycles over the 200-block corpus.
    [[gnu::noinline]] bool wiped_storage_bound(const zilkworm::WipedStorage& wiped,
                                               std::span<const zilkworm::AbsentRead> absent_reads,
                                               zilkworm::GridMPT<true, DirectState>& storage_trie,
                                               std::vector<mpt::TrieNodeFlat>& storage_spill,
                                               std::vector<uint64_t>& order, std::vector<bytes32>& absent_keys) {
        absent_read_keys(absent_reads, wiped.absent_reads, zilkworm::SlotPairs{}, order, absent_keys);
        zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(wiped.slots.size() + absent_keys.size(),
                                                                   storage_spill);
        for (const auto& slot : wiped.slots) {
            const auto& key = *reinterpret_cast<const bytes32*>(slot.key);
            auto& node = storage_updates.emplace_back(keccak_bytes32(key));
            node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                node.buf + 0, zeroless_view(ByteView{slot.initial, 32})));
        }
        for (const auto& key : absent_keys) {
            emplace_absent_read(storage_updates, key);
        }
        zilkworm::sort_trie_nodes(storage_updates.data(), storage_updates.size());
        storage_trie.reset(wiped.storage_root);
        const bytes32 walked = storage_trie.calc_root_from_updates(
            {storage_updates.data(), storage_updates.size()});
        return !storage_trie.failed() && walked == wiped.storage_root;
    }

#ifdef HOST_EXEC
    // Whether the host's storage fold of `pa` makes claims of absence (check()): a slot the block read as zero,
    // which the store does not hold, and left so, under a non-empty storage root -- filtered as the fold filters
    // the reads (--root-writes-only: the journaled slots alone).
    bool host_absence_claims(const DirectState& state, const evmc::address& addr, const Account& pa,
                             const zilkworm::SlotPairs created_slots,
                             const silkworm::FlatHashSet<evmc::bytes32>* journaled, bool writes_only) {
        // --root-writes-only, an account that wrote no slot: every read of it is the second check's.
        if (writes_only && journaled == nullptr) return false;
        const auto reads = state.db_initial_slots_for(addr);
        if (!reads || reads.empty()) return false;
        const auto root = std::bit_cast<bytes32>(pa.storage_root);
        if (mpt::is_zero_quick(root) || root == kEmptyRoot) return false;
        for (const auto& [k, init] : reads) {
            if (journaled != nullptr && !journaled->contains(k)) continue;
            if (!evmc::is_zero(init)) continue;
            if (const bytes32* cur = created_slots.get(k); cur != nullptr && !evmc::is_zero(*cur)) continue;
            return true;
        }
        return false;
    }
#endif
}  // namespace
// check_root encodes account leaves (at most kAccRlpBufSize bytes) into TrieNodeFlat::buf.
static_assert(sizeof(mpt::TrieNodeFlat::buf) >= zilkworm::kAccRlpBufSize);

RootCheckResult RootChecker::check(BlockHeader& header, evmc_revision rev) {
    // Bind the member to the original parameter name so the body below is a
    // verbatim move of StateTransition::check_root.
    DirectState& direct_state = direct_state_;
    RootCheckResult out{};
#ifdef HOST_EXEC
    const auto t_check0 = std::chrono::steady_clock::now();
#endif
    const bool clear_empty = rev >= EVMC_SPURIOUS_DRAGON;
    std::vector<zilkworm::AddrHashEntry> created_acc_hashes_spill;  // to be used with InlineVec additional cache area
    zilkworm::InlineVec<zilkworm::AddrHashEntry, 32> created_acc_hashes(
        direct_state.created_accounts().size(), created_acc_hashes_spill);
#ifdef HOST_EXEC
    // The addresses first, no hashing: one keccak per created account follows,
    // and a mainnet block creates or touches ~650 of them (~0.2 ms serially,
    // beside the fold's own hashing). With the fold workers up
    // (--parallel-folds), the slices are hashed on them; either way the
    // entries are the same, in the map's order, and sorted below as always.
    for (auto& [addr, acct] : direct_state.created_accounts()) {
        // writes_only: an untouched DB-resident account is left to the walk's skip below.
        if (writes_only() && !acct.deleted && !acct.modified && direct_state.is_db_resident(addr)) continue;
        auto& e = created_acc_hashes.emplace_back();
        std::memcpy(e.addr, addr.bytes, 20);
    }
    {
        const std::size_t n_created = created_acc_hashes.size();
        // The memo's 4-way AVX2 batch, in chunks: the same hashes as keccak_bytes, one lane per address.
        auto hash_slice = [&](std::size_t b, std::size_t e) {
            constexpr std::size_t kChunk = 64;
            const uint8_t* ptr[kChunk];
            std::size_t sz[kChunk];
            ethash::hash256 h[kChunk];
            for (std::size_t i = b; i < e; i += kChunk) {
                const std::size_t m = std::min(kChunk, e - i);
                for (std::size_t k = 0; k < m; ++k) {
                    ptr[k] = created_acc_hashes[i + k].addr;
                    sz[k] = 20;
                }
                zilkworm::keccak256_memo_batch(ptr, sz, h, m);
                for (std::size_t k = 0; k < m; ++k) std::memcpy(created_acc_hashes[i + k].addr_hash, h[k].bytes, 32);
            }
        };
        // With the fold workers up (--parallel-folds), the slices are hashed
        // on them; the result is the same entries in the same order.
        const unsigned tw = std::min<unsigned>(parallel_ != nullptr ? parallel_->threads : 1u,
                                               static_cast<unsigned>(n_created));
        if (tw > 1 && n_created >= 64) [[likely]] {
            const std::size_t slice = (n_created + tw - 1) / tw;
            parallel_->run(tw, [&, slice, n_created](unsigned w) {
                const std::size_t b = std::min<std::size_t>(static_cast<std::size_t>(w) * slice, n_created);
                hash_slice(b, std::min<std::size_t>(b + slice, n_created));
            });
        } else {
            hash_slice(0, n_created);
        }
    }
#else
    for (auto& [addr, _] : direct_state.created_accounts()) {
        auto& e = created_acc_hashes.emplace_back();
        std::memcpy(e.addr_hash, keccak_bytes(addr.bytes).bytes, 32);
        std::memcpy(e.addr, addr.bytes, 20);
    }
#endif
#ifdef HOST_EXEC
    const auto t_kecc1 = std::chrono::steady_clock::now();
#endif
    if (created_acc_hashes.size() > 1) [[likely]] {
        auto* const data = created_acc_hashes.data();
        const std::size_t n = created_acc_hashes.size();
        if (n <= 16) [[likely]] {
            for (std::size_t i = 1; i < n; ++i) {
                zilkworm::AddrHashEntry key = std::move(data[i]);
                std::size_t j = i;
                while (j > 0 && key < data[j - 1]) {
                    data[j] = std::move(data[j - 1]);
                    --j;
                }
                data[j] = std::move(key);
            }
        } else {
            std::sort(data, data + n);
        }
    }

#ifdef HOST_EXEC
    const auto t_hash1 = std::chrono::steady_clock::now();
#endif
    std::vector<mpt::TrieNodeFlat> acc_updates;
    acc_updates.reserve(direct_state.addr_hashes().size() + created_acc_hashes.size());
#ifdef HOST_EXEC
    storage_roots_.reserve(acc_updates.capacity());  // one row per observed account: no rehash in the merge
#endif

    auto it_existing_hashes = direct_state.addr_hashes().begin();
    auto end_it_existing = direct_state.addr_hashes().end();
    auto it_created_hashes = created_acc_hashes.begin();
    auto end_created_hashes = created_acc_hashes.end();

    std::vector<mpt::TrieNodeFlat> storage_spill;
    std::vector<const mpt::TrieNodeFlat*> storage_order_spill;
    const auto absent_reads = direct_state.absent_reads();
    std::vector<uint64_t> absent_order;
    std::vector<bytes32> absent_keys;

#ifdef HOST_EXEC
    // --parallel-folds: the storage folds below are collected as the walk meets the
    // accounts and run together after it, on other threads (parallel_folds.hpp). Null:
    // they run here, one after another, exactly as written below.
    const auto deferred = DeferredFolds::make(direct_state, node_sink_, parallel_, writes_only());
    bool folds_failed = false;
    const auto finish_folds = [&] {
        if (!deferred) return;
        const auto t = deferred->finish(acc_updates, storage_roots_);
        folds_failed = t.failed;
        out.missing_nodes += t.missing_nodes;
        merge_fault(out.fault, t.fault);
        out.path_checks += t.path_checks;
        out.path_walk_bad += t.path_walk_bad;
        out.path_consumed_drift += t.path_consumed_drift;
        out.folds = t.stats;
    };
#endif

    zilkworm::GridMPT<true, DirectState> storage_trie{direct_state, kEmptyRoot};

    // A deleted or recreated account leaves none of its witness slots in the post-state.
    // The host fills wiped_storage_ only when a record carries witness slots or absent reads (DirectState::
    // note_wiped_storage_), and a DB-resident record carries neither (AccountRow::to_pod's slot_count 0, the
    // host's no-AbsentRead reads) -- so the host runs this walk for nothing a block wiped out of the store
    // (the port review's follow-up). That cannot reach a block the node executes: post-Cancun (EIP-6780)
    // selfdestruct deletes only an account the transaction created, whose pre-storage is empty and whose
    // absence P5 claims as the guest does (the deleted branch below), and a creation wiping storage needs a
    // pre-existing account with a non-empty root, which EIP-684 and EIP-7610 turn into collisions -- EIP-684
    // (Final, 2023, retroactive) for code or a nonce left, EIP-7610 (Last Call as of 2026-11, retroactive;
    // no fork has included it) for storage left -- pre-Cancun blocks alone, which a node whose store starts
    // at a snapshot import height never runs.
    for (const auto& wiped : direct_state.wiped_storage()) {
        if (!wiped_storage_bound(wiped, absent_reads, storage_trie, storage_spill, absent_order, absent_keys))
            [[unlikely]] {
            sys_println("ERROR: storage walk of a wiped account failed");
#ifdef HOST_EXEC
            merge_fault(out.fault, storage_trie.fault());
            merge_fault(out.fault, ::zilkworm::TrieFault::walk);
#endif
            return out;  // ok=false, prev_root_valid=false: nothing to anchor on
        }
    }
#ifdef HOST_EXEC
    // Attached only after the wiped-storage walks: those are read-only checks of old tries, and with no
    // owner set the sink would file their roots under the account trie's positions.
    storage_trie.set_node_sink(node_sink_);
    storage_trie.set_trie_label("storage");
#endif

#ifdef HOST_EXEC
    const auto t_walk0 = std::chrono::steady_clock::now();
    // --log-detail: the storage folds' split over s_walk + s_fin (StorMeter), the deferred workers' summed in finish_folds.
    ::zilkworm::StorMeter::Scope stor_meter_scope{stor_meter_};
    uint32_t stor_inline{0};  //!< storage tries folded here in the walk (not deferred)
#endif
    while (it_existing_hashes != end_it_existing || it_created_hashes != end_created_hashes) {
        // Blob and created addr sets should be disjoint.
        int cur_cmp = 0;
        if (it_existing_hashes != end_it_existing && it_created_hashes != end_created_hashes) {
            cur_cmp = std::memcmp(it_existing_hashes->addr_hash, it_created_hashes->addr_hash, 32);
            if (cur_cmp == 0) [[unlikely]] {
                sys_println("Created and existing hashes clash");
#ifdef HOST_EXEC
                finish_folds();  // the accounts walked so far are folded all the same, as the serial walk had
#endif
                return out;  // ok=false, prev_root_valid=false: nothing to anchor on
            }
        }
        const bool has_existing =
            it_created_hashes == end_created_hashes ? true
            : it_existing_hashes == end_it_existing ? false
                                                    : cur_cmp < 0;
        const auto& addr = *reinterpret_cast<const evmc::address*>(
            has_existing ? it_existing_hashes->addr : it_created_hashes->addr);

        {
            const Account* rec = has_existing
                                     ? direct_state.account_at_offset(it_existing_hashes->entry_offset)
                                     : direct_state.find_created_account(addr);
            if (rec->deleted) [[unlikely]] {
                bool has_pre_leaf = has_existing;
#ifdef HOST_EXEC
                // A destructed account that came from the DB *does* have a
                // pre-trie leaf, unlike one created and destructed in-block.
                has_pre_leaf = has_pre_leaf || direct_state.is_db_resident(addr);
#endif
                if (has_pre_leaf) {
                    // 0x80 current value signals leaf deletion.
                    auto& node = acc_updates.emplace_back(std::bit_cast<bytes32>(
                        has_existing ? it_existing_hashes->addr_hash
                                     : it_created_hashes->addr_hash));
                    node.ext_initial = ByteView{rec->acc_rlp_buf, rec->acc_rlp_len};
                    node.buf[0] = 0x80;
                    node.current_off = 0;
                    node.current_len = 1;
                    if (has_existing) ++it_existing_hashes; else ++it_created_hashes;
                } else {
#ifdef HOST_EXEC
                    // The host makes the claim the guest makes (zilkworm #69, below) for an address the store
                    // does not hold, or one created and destructed again: its walk notes the nodes that show
                    // the key absent into the witness. --root-writes-only leaves the walk to the second check,
                    // as it leaves every read.
                    if (writes_only()) {
                        ++it_created_hashes;
                        continue;
                    }
#endif
                    // An address the witness does not carry, read as absent (or created and destructed
                    // again): read-only, with no pre-value. The walk checks the claim that the key is
                    // absent where it leaves the trie, and fails at its leaf if the witness left out an
                    // account the trie has.
                    acc_updates.emplace_back(std::bit_cast<bytes32>(it_created_hashes->addr_hash));
                    ++it_created_hashes;
                }
                continue;
            }
        }

        Account* pa = has_existing
                          ? direct_state.account_at_offset(it_existing_hashes->entry_offset)
                          : direct_state.find_created_account(addr);

        // Readonly accounts: pa.modified=false guarantees initial==current.
        const bool acc_modified = has_existing ? pa->modified : true;

        // --root-writes-only: an account the block only read is a proof walk (its leaf
        // update carries no current value, so it replaces nothing and the root is the
        // same without it). Its reads and its pre-value check are the second check's,
        // after the reply; here it takes no update and no fold. Deleted accounts and
        // absent ones are dealt with above; created-and-destructed ones below.
#ifdef HOST_EXEC
        if (writes_only() && !pa->modified && !has_existing && direct_state.is_db_resident(addr)) {
            ++it_created_hashes;
            continue;
        }
        if (writes_only() && has_existing && !pa->modified) {
            ++it_existing_hashes;
            continue;
        }
#endif
        // The block's written slots of this account, if it wrote any (writes-only):
        // what keeps read-only slot proofs out of the storage fold below.
        const silkworm::FlatHashSet<evmc::bytes32>* journaled = nullptr;
#ifdef HOST_EXEC
        if (writes_only()) {
            const auto& js = direct_state.changed_storage_journal();
            if (const auto jit = js.find(addr); jit != js.end()) journaled = &jit->second;
        }
#endif

        std::span<const zilkworm::Slot> existing_slots;
        if (has_existing && pa->slot_count > 0) {
            existing_slots = direct_state.slots_for(*pa).first(pa->slot_count);
        }
        const auto created_slots = direct_state.overflow_slots_for(addr);
#if USE_HASH_KEY
        const auto* rec_slots = direct_state.recovered_slots_for(addr);
        std::size_t rec_count = 0;  // found entries only; negatives are skipped
        if (rec_slots != nullptr) {
            for (const auto& kv : *rec_slots) rec_count += kv.second.found ? 1u : 0u;
        }
#endif

        // Walk pre-state slots even with no SSTORE: binds slot.initial to keccak(key) under pa->storage_root.
        // So do the reads of slots the witness does not carry, all made under that root: one that came
        // before a wipe is in the wiped storage walked above.
        const bool has_pre_slots = !existing_slots.empty();
        const bool has_created = created_slots && !created_slots.empty();
        const bool has_absent_reads = pa->absent_reads != 0;
#ifdef HOST_EXEC
        // The host's reads of slots the store does not hold (read as zero and left so) under a non-empty root:
        // its claims that the keys are absent, which the guest makes for them as well (a witness slot of value
        // zero, or a read the witness does not carry) and walks, so the walk below notes the nodes that show it.
        const bool host_claims = host_absence_claims(direct_state, addr, *pa, created_slots, journaled, writes_only());
#else
        constexpr bool host_claims = false;
#endif
        bytes32 storage_root;
#ifdef HOST_EXEC
        // Deferred: the fold runs after the walk, with the others, and the root and the
        // leaf that carries it are filled in then. What follows sees a placeholder.
        // The block below has a copy in parallel_folds.cpp (fold_account), which is what
        // runs a deferred fold: an edit to one is an edit to the other, and
        // chain_replay_test.cpp's parallel-folds tests fold random blocks both ways.
        // An account with reads of slots the witness does not carry (the guest's absence claims,
        // AbsentRead, which the copy does not make) folds here; the host's (host_claims) the copy
        // makes too.
        const bool fold_deferred = deferred && (has_pre_slots || has_created || host_claims) && !has_absent_reads &&
                                   (!writes_only() || journaled != nullptr);
        if (fold_deferred) {
            deferred->add(addr, pa, has_existing, acc_modified, acc_updates.size());
            storage_root = bytes32{};
        } else
#endif
#if USE_HASH_KEY
        if (has_pre_slots || has_created || has_absent_reads || rec_count > 0 || host_claims) {
#else
        if (has_pre_slots || has_created || has_absent_reads || host_claims) {
#endif
            storage_root = std::bit_cast<bytes32>(pa->storage_root);
            absent_keys.clear();
            if (has_absent_reads) [[unlikely]] {
                absent_read_keys(absent_reads, pa->absent_reads, created_slots, absent_order, absent_keys);
                pa->absent_reads = 0;
            }
#if USE_HASH_KEY
            std::size_t need = existing_slots.size() + rec_count + absent_keys.size() +
                               (created_slots ? created_slots.size() : 0);
#else
            std::size_t need = existing_slots.size() + absent_keys.size() +
                               (created_slots ? created_slots.size() : 0);
#endif
#ifdef HOST_EXEC
            // The slots the block read (below): a destructed or recreated account's reads are no longer in
            // overflow_slots_, and InlineVec writes past `need` unchecked.
            const auto reads = direct_state.db_initial_slots_for(addr);
            need += reads.size();
#endif
            zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(need, storage_spill);
            for (const auto& slot : existing_slots) {
                // --root-writes-only: an unchanged slot (the fold proves its pre-value
                // and replaces nothing) is the second check's work, like a slot the
                // block never wrote.
                if (journaled != nullptr &&
                    (journaled->find(*reinterpret_cast<const evmc::bytes32*>(slot.key)) ==
                         journaled->end() ||
                     zilkworm::eq_hash32(slot.initial, slot.current)))
                    continue;
                const auto& key = *reinterpret_cast<const bytes32*>(slot.key);
                auto& node = storage_updates.emplace_back(keccak_bytes32(key));
                node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                    node.buf + 0, zeroless_view(ByteView{slot.initial, 32})));
                if (acc_modified && !zilkworm::eq_hash32(slot.initial, slot.current)) [[unlikely]] {
                    node.current_off = 40;
                    node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 40, zeroless_view(ByteView{slot.current, 32})));
                }
            }
#ifdef HOST_EXEC
            const auto db_init = direct_state.db_initial_slots_for(addr);
            if (db_init) {
                // Every slot the block READ, carrying its pre-block value. The
                // five cases (read-only / changed / zeroed / never-read-written
                // / read-absent-then-written) are unit 05 §5.3b.
                for (const auto& [k, init] : db_init) {
                    // --root-writes-only: a slot that is not in the journal was only
                    // read; its current value is its initial one (nothing wrote it),
                    // so its update is a proof walk, and the check that keeps it runs
                    // after the reply. A slot in the journal stays however little its
                    // value moved: it is one of the keys this fold walks.
                    if (journaled != nullptr && journaled->find(k) == journaled->end()) continue;
                    evmc::bytes32 cur0{};
                    if (const bytes32* cur = created_slots.get(k); cur != nullptr) cur0 = *cur;
                    // A slot that was absent before the block and is still absent after it: the claim that
                    // its key is absent (zilkworm #69), a read-only update that GridMPT walks to where the key
                    // leaves the trie and that inserts nothing there (claims_absent). The guest makes it for
                    // the slot -- a witness slot of value zero, or a read the witness does not carry -- so the
                    // walk here notes into the witness the nodes that show it. Under an empty root every key is
                    // absent: nothing to walk (DirectState::note_absent_read_ makes no claim there either).
                    if (evmc::is_zero(init) && evmc::is_zero(cur0)) {
                        if (host_claims) emplace_absent_read(storage_updates, k);
                        continue;
                    }
                    auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                    if (!evmc::is_zero(init)) {
                        node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                            node.buf + 0, zeroless_view(ByteView{init.bytes, 32})));
                    }
                    const evmc::bytes32 cur = cur0;
                    if (cur != init) {
                        if (evmc::is_zero(cur)) {
                            node.buf[40] = 0x80;  // leaf deletion
                            node.current_off = 40;
                            node.current_len = 1;
                        } else {
                            node.current_off = 40;
                            node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                                node.buf + 40, zeroless_view(ByteView{cur.bytes, 32})));
                        }
                    }
                }
            }
            if (created_slots) {
                for (const auto& [k, v] : created_slots) {
                    // Slots written without ever being read: pure insertions.
                    if (db_init && db_init.contains(k)) continue;
                    if (evmc::is_zero(v)) continue;
                    auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                    node.current_off = 40;
                    node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 40, zeroless_view(ByteView{v.bytes, 32})));
                }
            }
#else
            if (created_slots) {
                for (const auto& [k, v] : created_slots) {
                    auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                    node.current_off = 40;
                    node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 40, zeroless_view(ByteView{v.bytes, 32})));
                }
            }
#endif
            for (const auto& key : absent_keys) {
                emplace_absent_read(storage_updates, key);
            }
#if USE_HASH_KEY
            if (rec_slots != nullptr) {
                for (const auto& [k, rs] : *rec_slots) {
                    if (!rs.found) continue;
                    auto& node = storage_updates.emplace_back(keccak_bytes32(k));
                    node.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                        node.buf + 0, zeroless_view(ByteView{rs.initial.bytes, 32})));
                    if (acc_modified && !::zilkworm::eq_hash32(rs.initial.bytes, rs.current.bytes)) [[unlikely]] {
                        node.current_off = 40;
                        node.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                            node.buf + 40, zeroless_view(ByteView{rs.current.bytes, 32})));
                    }
                }
            }
#endif
            // Raw-key order != keccak(key) order; sort required. Pointers are sorted: the walk only
            // reads the nodes, which are 155 bytes each.
            const std::size_t n_updates = storage_updates.size();
            zilkworm::InlineVec<const mpt::TrieNodeFlat*, 32> order(n_updates, storage_order_spill);
            for (std::size_t i = 0; i < n_updates; ++i) order.emplace_back(&storage_updates[i]);
            zilkworm::sort_trie_node_ptrs(order.data(), n_updates);
            if (mpt::is_zero_quick(storage_root)) {  // new account
                storage_root = kEmptyRoot;
            }
#ifdef HOST_EXEC
            // MUST precede the root read: init_from_root (run by the first walk
            // after reset()) reads the trie's root node -- so an owner set
            // afterwards leaves that one read pointing at the *previous*
            // account's namespace. It resolved via the hash-keyed fallback, so
            // roots stayed correct and only the path_hash_bad counter showed it.
            storage_trie.set_owner(std::bit_cast<bytes32>(keccak_bytes(addr.bytes)));
            ++stor_inline;  // the storage fold runs here, in the walk
#endif
            storage_trie.reset(storage_root);
            const bytes32 walked = storage_trie.calc_root_from_updates(
                std::span<const mpt::TrieNodeFlat* const>{order.data(), order.size()});
            out.missing_nodes += storage_trie.missing_count();
            merge_fault(out.fault, storage_trie.fault());
#ifdef HOST_EXEC
            {
                const auto& ps = storage_trie.path_stats();
                out.path_checks += ps.checks;
                out.path_walk_bad += ps.walk_bad + ps.bad_walk + ps.key_len_bad;
                out.path_consumed_drift += ps.consumed_drift;
            }
#endif
            // A failed walk binds none of the slots.
            if (storage_trie.failed()) [[unlikely]] {
                sys_println("ERROR: storage trie walk failed");
#ifdef HOST_EXEC
                finish_folds();  // the deferred folds' missing nodes still count (a store fault, not INVALID)
                merge_fault(out.fault, storage_trie.fault());
#endif
                return out;
            }
            if (acc_modified) {
                storage_root = walked;
            } else if (walked != storage_root) [[unlikely]] {
                // Nothing writes an unmodified account's storage, so its walk has to come back to the root
                // its account leaf binds: that leaf goes into the account trie as it was, with no other root.
                sys_println("ERROR: storage walk of an unmodified account left its root");
#ifdef HOST_EXEC
                finish_folds();
                merge_fault(out.fault, ::zilkworm::TrieFault::walk);
#endif
                return out;
            }
        }

        bool readonly = false;
        if (has_existing) {
            auto& node = acc_updates.emplace_back(
                std::bit_cast<bytes32>(it_existing_hashes->addr_hash));
            node.ext_initial = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
            readonly = !acc_modified;
            ++it_existing_hashes;
        } else {
            auto& node = acc_updates.emplace_back(
                std::bit_cast<bytes32>(it_created_hashes->addr_hash));
#ifdef HOST_EXEC
            // On the host path the blob is empty, so accounts that already
            // exist in the trie arrive through the created set. They still need
            // their pre-block leaf as the update's initial value, or GridMPT
            // rejects the update ("Pre value mismatch in existing leaf").
            // pa->acc_rlp_buf holds it: AccountRow::to_pod stamped it at load
            // and set_account_from_diff only clears the validity flag.
            if (direct_state.is_db_resident(addr)) {
                node.ext_initial = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
                // An untouched DB-resident account becomes a read-only proof:
                // it forces the unfold that produces the witness node reads
                // without changing anything.
                readonly = !pa->modified;
            }
#else
            (void)node;
#endif
            ++it_created_hashes;
        }

        if (!readonly) {
#if USE_HASH_KEY
            if (!has_pre_slots && !has_created && !has_absent_reads && rec_count == 0 && !host_claims) {
#else
            if (!has_pre_slots && !has_created && !has_absent_reads && !host_claims) {
#endif
                storage_root = std::bit_cast<bytes32>(pa->storage_root);
            }
            auto& inserted = acc_updates.back();
            inserted.current_off = 0;
            inserted.current_len = pa->rlp_into(inserted.buf + 0, storage_root);
        }
#ifdef HOST_EXEC
        // Publish the root that actually went into this account's leaf.
        storage_roots_[addr] = (has_pre_slots || has_created || has_absent_reads || host_claims)
                                   ? storage_root
                                   : std::bit_cast<bytes32>(pa->storage_root);
        if (fold_deferred) deferred->leaf_done(readonly);
#endif
    }

#ifdef HOST_EXEC
    const auto t_fin0 = std::chrono::steady_clock::now();
    finish_folds();
    const auto t_fin1 = std::chrono::steady_clock::now();
    {
        // The storage folds' split: this thread's, then the deferred workers'.
        const auto m = stor_meter_scope.stop();
        auto us = [](uint64_t ns) { return static_cast<uint32_t>(ns / 1000); };
        out.us.stor_hash = us(m.hash_ns);
        out.us.stor_walk = us(m.walk_ns);
        out.us.stor_nodes = static_cast<uint32_t>(m.nodes);
        out.us.stor_db_reads = static_cast<uint32_t>(m.db_reads);
        const auto& wm = out.folds.stor_meter;
        out.us.stor_hash += us(wm.hash_ns);
        out.us.stor_walk += us(wm.walk_ns);
        out.us.stor_nodes += static_cast<uint32_t>(wm.nodes);
        out.us.stor_db_reads += static_cast<uint32_t>(wm.db_reads);
        out.us.stor_accounts = stor_inline + (out.folds.tasks - out.folds.early);
        out.us.stor_early = out.folds.early;
    }
    if (folds_failed) [[unlikely]] {
        // A deferred fold's walk failed, as the serial walk above rejects at once.
        sys_println("ERROR: storage trie walk failed");
        merge_fault(out.fault, ::zilkworm::TrieFault::walk);
        return out;
    }
#endif
#if USE_HASH_KEY
    // Witness-bug fallback: emit recovered accounts (absent from addr_hashes) as updates — pre-state snapshot as initial, post-state as current when modified.
    if (!direct_state.recovered_accounts().empty()) {
        for (const auto& up : direct_state.recovered_accounts()) {
            const Account* pa = up.get();
            const evmc::address addr = *reinterpret_cast<const evmc::address*>(pa->addr);
            auto& node = acc_updates.emplace_back(keccak_bytes(addr.bytes));
            node.ext_initial = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
            // Emptiness from the copy: is_empty_account(addr) could recover more accounts while we iterate.
            uint8_t bal_or = 0;
            for (size_t bi = 0; bi < sizeof(pa->balance); ++bi) bal_or |= pa->balance[bi];
            const bool is_empty = pa->nonce == 0 && bal_or == 0 &&
                                  ::zilkworm::eq_hash32(pa->code_hash, silkworm::kEmptyHash.bytes);
            if (pa->deleted || (clear_empty && pa->modified && is_empty)) {
                // 0x80 current value signals leaf deletion.
                node.buf[0] = 0x80;
                node.current_off = 0;
                node.current_len = 1;
            } else if (pa->modified) {
                bytes32 storage_root = std::bit_cast<bytes32>(pa->storage_root);
                if (mpt::is_zero_quick(storage_root)) {
                    storage_root = kEmptyRoot;
                }
                const auto created_slots = direct_state.overflow_slots_for(addr);
                const auto* rec_slots = direct_state.recovered_slots_for(addr);
                const std::size_t created_count = created_slots ? created_slots.size() : 0;
                std::size_t rec_count = 0;
                if (rec_slots != nullptr) {
                    for (const auto& kv : *rec_slots) rec_count += kv.second.found ? 1u : 0u;
                }
                if (created_count + rec_count > 0) {
                    zilkworm::InlineVec<mpt::TrieNodeFlat, 32> storage_updates(
                        created_count + rec_count, storage_spill);
                    if (created_slots) {
                        for (const auto& [k, v] : created_slots) {
                            auto& sn = storage_updates.emplace_back(keccak_bytes32(k));
                            sn.current_off = 40;
                            sn.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                                sn.buf + 40, zeroless_view(ByteView{v.bytes, 32})));
                        }
                    }
                    if (rec_slots != nullptr) {
                        for (const auto& [k, rs] : *rec_slots) {
                            if (!rs.found) continue;
                            auto& sn = storage_updates.emplace_back(keccak_bytes32(k));
                            sn.self_initial_len = static_cast<uint8_t>(rlp::encode_into_small(
                                sn.buf + 0, zeroless_view(ByteView{rs.initial.bytes, 32})));
                            if (!::zilkworm::eq_hash32(rs.initial.bytes, rs.current.bytes)) {
                                sn.current_off = 40;
                                sn.current_len = static_cast<uint8_t>(rlp::encode_into_small(
                                    sn.buf + 40, zeroless_view(ByteView{rs.current.bytes, 32})));
                            }
                        }
                    }
                    zilkworm::sort_trie_nodes(storage_updates.data(), storage_updates.size());
                    storage_trie.reset(storage_root);
                    storage_root = storage_trie.calc_root_from_updates(
                        {storage_updates.data(), storage_updates.size()});
                    if (storage_trie.failed()) [[unlikely]] {
                        sys_println("ERROR: storage trie walk failed");
                        return out;
                    }
                }
                node.current_off = 0;
                node.current_len = pa->rlp_into(node.buf + 0, storage_root);
            }
            // else: unmodified — read-only anchor (initial only).
        }
        zilkworm::sort_trie_nodes(acc_updates.data(), acc_updates.size());
    }
#endif

#ifdef HOST_EXEC  // the node's per-phase timings; the guest has neither the fields nor a clock to spare
    const auto t_acc0 = std::chrono::steady_clock::now();
    out.us.storage = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(t_acc0 - t_check0).count());
    {
        auto d = [](auto a, auto b) {
            return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
        };
        out.us.s_hash = d(t_check0, t_hash1);
        out.us.s_sort = d(t_kecc1, t_hash1);
        out.us.s_ncreated = static_cast<uint32_t>(created_acc_hashes.size());
        out.us.s_prep = d(t_hash1, t_walk0);
        out.us.s_walk = d(t_walk0, t_fin0);
        out.us.s_fin = d(t_fin0, t_fin1);
        out.us.s_post = d(t_fin1, t_acc0);
    }
    // --log-detail: the account fold's split, this thread and (in the parts) the workers'.
    ::zilkworm::AcctMeter::Scope acct_meter_scope{acct_meter_};
#endif
    // acc_updates already sorted: merge of two sorted hash sequences.
    auto prev_root = direct_state.read_header(header.number - 1, header.parent_hash)->state_root;
    // The first check in a run anchors the whole transition. Which check that is
    // is the caller's business, so report the root and let it decide.
    out.prev_root = prev_root;
    out.prev_root_valid = true;
    zilkworm::GridMPT<true, DirectState> acc_trie(direct_state, prev_root);
#ifdef HOST_EXEC
    acc_trie.set_node_sink(node_sink_);
    acc_trie.set_trie_label("account");
#endif
#ifdef HOST_EXEC
    // --parallel-account-fold: the fold split over the root's children, on the workers of --parallel-folds, when
    // run_account_fold can (a branch root, no deleted account, enough updates) and the root it gives is the one the
    // header names; the serial fold otherwise, as ever, so that a block whose root is not its own is decided by it.
    // `acc_trie` has read the root either way, and the parts' own counters are added below beside its.
    AccountFoldOut on_workers;
    const bool split = parallel_ != nullptr && parallel_->account_fold &&
                       run_account_fold(direct_state, node_sink_, *parallel_, acc_trie, prev_root, &header.state_root,
                                        {acc_updates.data(), acc_updates.size()}, out.folds, on_workers);
    const auto new_root = split ? on_workers.root
                                : acc_trie.calc_root_from_updates({acc_updates.data(), acc_updates.size()});
    if (split) {
        out.missing_nodes += on_workers.missing_nodes;
        out.path_checks += on_workers.path_checks;
        out.path_walk_bad += on_workers.path_walk_bad;
        out.path_consumed_drift += on_workers.path_consumed_drift;
    }
    const auto t_acc1 = std::chrono::steady_clock::now();
    out.us.acct = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(t_acc1 - t_acc0).count());
    {
        const auto m = acct_meter_scope.stop();
        auto us = [](uint64_t ns) { return static_cast<uint32_t>(ns / 1000); };
        out.us.acct_hash = us(m.hash_ns);
        out.us.acct_walk = us(m.walk_ns);
        out.us.acct_nodes = static_cast<uint32_t>(m.nodes);
        out.us.acct_db_reads = static_cast<uint32_t>(m.db_reads);
        if (split) {  // the used parts' work, summed over the workers
            out.us.acct_hash += us(on_workers.meter.hash_ns);
            out.us.acct_walk += us(on_workers.meter.walk_ns);
            out.us.acct_nodes += static_cast<uint32_t>(on_workers.meter.nodes);
            out.us.acct_db_reads += static_cast<uint32_t>(on_workers.meter.db_reads);
        }
        out.us.acct_paths = static_cast<uint32_t>(acc_updates.size());  // the account trie's leaves folded after the pass
        out.us.acct_early = 0;  // no early account fold: the early folds are storage-only
    }
#else
    auto new_root = acc_trie.calc_root_from_updates({acc_updates.data(), acc_updates.size()});
#endif
    out.missing_nodes += acc_trie.missing_count();
    merge_fault(out.fault, acc_trie.fault());
#ifdef HOST_EXEC
    {
        const auto& ps = acc_trie.path_stats();
        out.path_checks += ps.checks;
        out.path_walk_bad += ps.walk_bad + ps.bad_walk + ps.key_len_bad;
        out.path_consumed_drift += ps.consumed_drift;
    }
#endif

    out.computed_root = new_root;
#ifdef HOST_EXEC
    const auto t_print0 = std::chrono::steady_clock::now();
#endif
    sys_println(("New Root: " + to_hex(new_root)).c_str());
#ifdef HOST_EXEC
    const auto t_print1 = std::chrono::steady_clock::now();
#endif
    // A failed walk returns a zero root, which would match a header committing to one.
    const bool ok = !acc_trie.failed() && new_root == header.state_root;
#ifdef HOST_EXEC
    merge_fault(out.fault, acc_trie.fault());  // a failed walk that named no fault lands as walk
#endif
    // Walked: every record's list was taken in the walks above (a deleted record's with its wiped storage).
    direct_state.clear_absent_reads();
#ifdef HOST_EXEC
    const auto t_absent1 = std::chrono::steady_clock::now();
#endif
    if (stamp_ == Stamp::stamp)
    for (const auto& addr : direct_state.changed_addresses_journal()) {
        if (direct_state.is_deleted(addr) || (clear_empty && direct_state.is_empty_account(addr))) continue;
        Account* pa = direct_state.read_account(addr);
        if (pa == nullptr) continue;
        const auto storage_root = direct_state.account_storage_root(addr);
        pa->rlp_into_cache(storage_root);
    }
#if defined(HOST_EXEC) && !defined(NDEBUG)
    // Nothing reads the leaf RLP after the last check: a reader that does finds it empty.
    if (stamp_ == Stamp::none_last)
        for (const auto& addr : direct_state.changed_addresses_journal())
            if (Account* pa = direct_state.read_account(addr)) pa->acc_rlp_len = 0;
#endif
#ifdef HOST_EXEC
    const auto t_rlp1 = std::chrono::steady_clock::now();
    if (!retain_journal_)
#endif
        direct_state.clear_change_journal();
#ifdef HOST_EXEC
    const auto t_journal1 = std::chrono::steady_clock::now();
#endif
#if USE_HASH_KEY
    // The node store holds the tries of the state before this block, not of the one it leaves.
    direct_state.end_recovery();
#endif
    out.ok = ok;
#ifdef HOST_EXEC
    {
        // Cumulative microseconds from t_acc1, so the six spans add up to us.tail exactly.
        const auto t_end = std::chrono::steady_clock::now();
        auto at = [&](std::chrono::steady_clock::time_point t) {
            return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(t - t_acc1).count());
        };
        const uint32_t c[6] = {at(t_print0), at(t_print1), at(t_absent1), at(t_rlp1), at(t_journal1), at(t_end)};
        auto& u = out.us;
        u.tail_pre = c[0];
        u.tail_print = c[1] - c[0];
        u.tail_absent = c[2] - c[1];
        u.tail_rlp = c[3] - c[2];
        u.tail_journal = c[4] - c[3];
        u.tail_recovery = c[5] - c[4];
        u.tail = c[5];
        u.fold_run = out.folds.run_us;
        u.fold_merge = out.folds.merge_us;
        u.fold_claim = out.folds.claim_us;
        u.fold_wait = out.folds.early_wait_us;
        u.fold_join = out.folds.join_us;
        u.acct_run = out.folds.acct_run_us;
        u.acct_merge = out.folds.acct_merge_us;
    }
#endif
    return out;
}


RootCheckResult RootChecker::check_incremental(BlockHeader& header) {
    DirectState& direct_state = direct_state_;
    RootCheckResult out{};
    const auto& changed = direct_state.changed_addresses_journal();
    for (const auto& addr : changed) {
        if (direct_state.is_deleted(addr)) continue;
        Account* pa = direct_state.read_account(addr);
        if (pa == nullptr) [[unlikely]] {
            sys_println("ERROR: check_root_new_block journaled addr resolves to nullptr");
            direct_state.clear_change_journal();
            return out;
        }
        const auto storage_root = direct_state.account_storage_root(addr);
        pa->rlp_into_cache(storage_root);
    }

    struct LeafRef {
        bytes32 addr_hash;
        ByteView rlp;
    };
    std::vector<LeafRef> leaves;
    leaves.reserve(direct_state.addr_hashes().size() + direct_state.created_accounts().size());

    // Every account the state holds is a leaf, an empty one too: only a transaction touching it deletes it
    // (EIP-161), and that leaves its record deleted. Each record says so itself; a lookup by address would
    // miss a record the witness's address map does not lead to, and drop its leaf.
    const auto existing = direct_state.addr_hashes();
    for (const auto& e : existing) {
        const Account* pa = direct_state.account_at_offset(e.entry_offset);
        if (pa->deleted) continue;
        LeafRef r;
        std::memcpy(r.addr_hash.bytes, e.addr_hash, 32);
        r.rlp = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
        leaves.push_back(r);
    }
    for (const auto& [addr, pa] : direct_state.created_accounts()) {
        const auto h = silkworm::keccak256(ByteView{addr.bytes, 20});
        // As in check_root: a lookup created this record because it missed the witness's record of the
        // address, and the block ran as if the account were absent.
        const auto twin = std::lower_bound(existing.begin(), existing.end(), h,
                                           [](const zilkworm::AddrHashEntry& e, const ethash::hash256& k) {
                                               return std::memcmp(e.addr_hash, k.bytes, 32) < 0;
                                           });
        if (twin != existing.end() && std::memcmp(twin->addr_hash, h.bytes, 32) == 0) [[unlikely]] {
            sys_println("Created and existing hashes clash");
            direct_state.clear_change_journal();
            return out;
        }
        if (pa.deleted) continue;
        LeafRef r;
        std::memcpy(r.addr_hash.bytes, h.bytes, 32);
        r.rlp = ByteView{pa.acc_rlp_buf, pa.acc_rlp_len};
        leaves.push_back(r);
    }
#if USE_HASH_KEY
    // And the accounts the first block recovered from the node store, which the witness carries no record of:
    // a later block that finds one deleted and pays it revives it there. None has the hash of a record above:
    // recovery takes no address the witness carries a record of, and a lookup reaches a recovered record only
    // where it found no created one, and creates none where it reached one. The journal loop above has encoded
    // the leaf of each this block changed.
    for (const auto& up : direct_state.recovered_accounts()) {
        if (up->deleted) continue;
        LeafRef r;
        r.addr_hash = keccak_bytes(up->addr);
        r.rlp = ByteView{up->acc_rlp_buf, up->acc_rlp_len};
        leaves.push_back(r);
    }
#endif
    std::sort(leaves.begin(), leaves.end(),
              [](const LeafRef& a, const LeafRef& b) {
                  return std::memcmp(a.addr_hash.bytes, b.addr_hash.bytes, 32) < 0;
              });

    silkworm::trie::HashBuilder hb;
    for (const auto& r : leaves) {
        hb.add_leaf(silkworm::trie::unpack_nibbles(ByteView{r.addr_hash.bytes, 32}),
                    r.rlp);
    }
    const auto new_root = leaves.empty() ? kEmptyRoot : hb.root_hash();
    sys_println(("New Root (incremental): " + to_hex(new_root)).c_str());
    const bool ok = (new_root == header.state_root);
#ifdef HOST_EXEC
    if (!retain_journal_)
#endif
        direct_state.clear_change_journal();
    out.ok = ok;
    out.computed_root = new_root;
    return out;
}


}  // namespace silkworm::cmd::state_transition
