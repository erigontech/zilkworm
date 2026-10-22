// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EIP-7928 block access lists from the undo journal, and the Z6SD file that
// carries them. The interface is bal.hpp; this file holds the conventions.
//
// SSZ, as implemented (every integer little-endian, every offset 4 bytes and
// relative to the start of the container or list it belongs to):
//
//   StorageChange   block_access_index:u16 ‖ new_value[32]              34 B, fixed
//   SlotChanges     slot[32] ‖ off:u32 (= 36) ‖ changes: StorageChange*   variable
//   BalanceChange   block_access_index:u16 ‖ post_balance:u128           18 B, fixed
//   NonceChange     block_access_index:u16 ‖ new_nonce:u64               10 B, fixed
//   CodeChange      block_access_index:u16 ‖ off:u32 (= 6) ‖ new_code    variable
//   AccountChanges  address[20] ‖ off_storage_changes ‖ off_storage_reads ‖
//                   off_balance_changes ‖ off_nonce_changes ‖ off_code_changes
//                   (fixed part 40 B) ‖ the five parts in that order
//   List[variable]  off:u32 × n (the first is 4n) ‖ the items
//   List[fixed]     the items, packed
//   BlockAccessList List[AccountChanges]
//
// The decoder is strict: the first offset of a list is 4n and a multiple of
// 4, the first offset of a container is its fixed size, offsets never go
// backwards or past the end, fixed-item lists are whole multiples, addresses
// and slots strictly ascend, block_access_index strictly ascends within a
// change list, and every list is within its bound. Anything else is nullopt.
// hash_tree_root merkleizes the same containers per the SSZ spec (below);
// rlp_hash is the keccak of the RLP form the EIP carries today.
//
// The collapsed form (BALX) is one BlockAccessList for the range, index 0
// everywhere, with these conventions (from_collapsed enforces them):
//   - a live row carries exactly one BalanceChange and one NonceChange, so a
//     decoder without a database can rebuild the row;
//   - code_changes is present only when the code changed over the range: the
//     new bytecode, or empty when the account ended without code. Absent,
//     the row keeps the receiver's code (DiffSet code_hash = zero sentinel);
//   - an AccountChanges with no changes at all is a deletion (DiffSet row =
//     nullopt). Its slots are not listed: the deletion implies them. This
//     reading holds ONLY for the collapsed form; a per-block list renders a
//     deletion as balance 0 / nonce 0 / empty code / cleared slots instead;
//   - a cleared slot is a StorageChange whose new_value is zero;
//   - storage_reads is always empty (the journal records writes only).
//
// Post-values. The journal holds pre-values. One pass walks the journal from
// the head down to from+1 keeping, per key, the pre-value of the most recent
// entry seen; at block n the post-value of a key is that (the next entry
// after n) or, when nothing later touched it, the current database value.
// That yields every per-block list and, at the last block of the range that
// touches a key, its value at `to`. Keys the range touched but left as it
// found them (created and destroyed, set and cleared) are dropped: the net
// change is empty and feeding them to the fold is wrong (state_diff.cpp).
//
// Bounds. A per-block list is decoded with the EIP's bounds (kMax*). A
// collapsed list over a range outgrows MAX_ACCOUNTS and MAX_SLOTS by design
// (a 2048-block mainnet range touches millions of keys), so read_diff decodes
// BALX with those two bounds lifted (decode_ssz_collapsed); the per-key
// bounds stay. A balance that
// does not fit uint128 cannot be carried (EIP-7928's post_balance) and fails
// the export with kBadPayload. Offsets are 32-bit, so a single list is under
// 4 GiB; a range that would exceed it needs splitting.

#include "bal.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <bit>
#include <chrono>
#include <array>
#include <cstring>
#include <ctime>
#include <functional>
#include <limits>
#include <string>

#include <nlohmann/json.hpp>

#include <evmone_precompiles/sha256.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/node/z6s.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host::bal {

namespace {

    // ---- SSZ sizes ------------------------------------------------------------

    constexpr size_t kStorageChangeBytes = 2 + 32;
    constexpr size_t kSlotChangesFixed = 32 + 4;
    constexpr size_t kBalanceChangeBytes = 2 + 16;
    constexpr size_t kNonceChangeBytes = 2 + 8;
    constexpr size_t kCodeChangeFixed = 2 + 4;
    constexpr size_t kAccountFixed = 20 + 5 * 4;

    //! The list bounds the decoder enforces.
    struct Limits {
        uint64_t accounts;
        uint64_t slots;
        uint64_t txs;
        uint64_t code_size;
        uint64_t code_changes;
    };
    constexpr Limits kEipLimits{kMaxAccounts, kMaxSlots, kMaxTxs, kMaxCodeSize, kMaxCodeChanges};
    //! A collapsed list names every key a range touched; only the per-key
    //! bounds (one change each) are meaningful for it.
    constexpr Limits kCollapsedLimits{std::numeric_limits<uint32_t>::max(),
                                      std::numeric_limits<uint32_t>::max(), kMaxTxs, kMaxCodeSize,
                                      kMaxCodeChanges};

    // ---- encoding -------------------------------------------------------------

    void append_u16(Bytes& o, uint16_t v) {
        o.push_back(static_cast<uint8_t>(v));
        o.push_back(static_cast<uint8_t>(v >> 8));
    }
    void append_u32(Bytes& o, uint32_t v) {
        uint8_t b[4];
        z6s::put_u32_le(v, b);
        o.append(b, 4);
    }
    void append_u64(Bytes& o, uint64_t v) {
        uint8_t b[8];
        z6s::put_u64_le(v, b);
        o.append(b, 8);
    }
    void append_u128(Bytes& o, const intx::uint128& v) {
        uint8_t b[16];
        intx::le::store(b, v);
        o.append(b, 16);
    }

    //! A List of variable-size items: the offset table, then the items.
    Bytes encode_variable_list(const std::vector<Bytes>& items) {
        Bytes o;
        size_t total = 4 * items.size();
        for (const auto& it : items) total += it.size();
        o.reserve(total);
        uint64_t off = 4 * items.size();
        for (const auto& it : items) {
            append_u32(o, static_cast<uint32_t>(off));
            off += it.size();
        }
        for (const auto& it : items) o.append(it);
        return o;
    }

    Bytes encode_slot_changes(const SlotChanges& s) {
        Bytes o;
        o.reserve(kSlotChangesFixed + s.changes.size() * kStorageChangeBytes);
        o.append(s.slot.bytes, 32);
        append_u32(o, static_cast<uint32_t>(kSlotChangesFixed));
        for (const auto& c : s.changes) {
            append_u16(o, c.block_access_index);
            o.append(c.new_value.bytes, 32);
        }
        return o;
    }

    Bytes encode_account(const AccountChanges& a) {
        std::vector<Bytes> slots;
        slots.reserve(a.storage_changes.size());
        for (const auto& s : a.storage_changes) slots.push_back(encode_slot_changes(s));
        const Bytes storage_changes = encode_variable_list(slots);

        Bytes storage_reads;
        storage_reads.reserve(a.storage_reads.size() * 32);
        for (const auto& r : a.storage_reads) storage_reads.append(r.bytes, 32);

        Bytes balance_changes;
        balance_changes.reserve(a.balance_changes.size() * kBalanceChangeBytes);
        for (const auto& b : a.balance_changes) {
            append_u16(balance_changes, b.block_access_index);
            append_u128(balance_changes, b.post_balance);
        }

        Bytes nonce_changes;
        nonce_changes.reserve(a.nonce_changes.size() * kNonceChangeBytes);
        for (const auto& n : a.nonce_changes) {
            append_u16(nonce_changes, n.block_access_index);
            append_u64(nonce_changes, n.new_nonce);
        }

        std::vector<Bytes> codes;
        codes.reserve(a.code_changes.size());
        for (const auto& c : a.code_changes) {
            Bytes x;
            x.reserve(kCodeChangeFixed + c.new_code.size());
            append_u16(x, c.block_access_index);
            append_u32(x, static_cast<uint32_t>(kCodeChangeFixed));
            x.append(c.new_code);
            codes.push_back(std::move(x));
        }
        const Bytes code_changes = encode_variable_list(codes);

        Bytes o;
        o.reserve(kAccountFixed + storage_changes.size() + storage_reads.size() +
                  balance_changes.size() + nonce_changes.size() + code_changes.size());
        o.append(a.address.bytes, 20);
        uint64_t off = kAccountFixed;
        const std::array<const Bytes*, 5> parts{&storage_changes, &storage_reads, &balance_changes,
                                                &nonce_changes, &code_changes};
        for (const Bytes* part : parts) {
            append_u32(o, static_cast<uint32_t>(off));
            off += part->size();
        }
        o.append(storage_changes);
        o.append(storage_reads);
        o.append(balance_changes);
        o.append(nonce_changes);
        o.append(code_changes);
        return o;
    }

    // ---- decoding -------------------------------------------------------------

    using View = std::span<const uint8_t>;

    //! Split a List[variable] body into its items. Strict about the table.
    bool split_variable_list(View b, uint64_t limit, std::vector<View>& out) {
        out.clear();
        if (b.empty()) return true;
        if (b.size() < 4) return false;
        const uint32_t first = z6s::get_u32_le(b.data());
        if (first == 0 || first % 4 != 0 || first > b.size()) return false;
        const size_t n = first / 4;
        if (n > limit) return false;
        out.reserve(n);
        uint32_t prev = first;
        for (size_t i = 0; i < n; ++i) {
            const uint32_t off = z6s::get_u32_le(b.data() + 4 * i);
            if (off < prev) return false;
            const uint32_t next =
                (i + 1 < n) ? z6s::get_u32_le(b.data() + 4 * (i + 1)) : static_cast<uint32_t>(b.size());
            if (next < off || next > b.size()) return false;
            out.push_back(b.subspan(off, next - off));
            prev = off;
        }
        return true;
    }

    //! Split a container with `fixed` bytes of fixed part followed by `n`
    //! offsets (at fixed - 4n .. fixed) into its variable parts.
    bool split_container(View b, size_t fixed, size_t n, std::vector<View>& out) {
        out.clear();
        if (b.size() < fixed) return false;
        const uint8_t* tab = b.data() + fixed - 4 * n;
        uint32_t prev = static_cast<uint32_t>(fixed);
        for (size_t i = 0; i < n; ++i) {
            const uint32_t off = z6s::get_u32_le(tab + 4 * i);
            if (i == 0 && off != fixed) return false;
            if (off < prev) return false;
            const uint32_t next =
                (i + 1 < n) ? z6s::get_u32_le(tab + 4 * (i + 1)) : static_cast<uint32_t>(b.size());
            if (next < off || next > b.size()) return false;
            out.push_back(b.subspan(off, next - off));
            prev = off;
        }
        return true;
    }

    //! Strictly ascending block_access_index, as the EIP orders a change list.
    bool index_ascends(uint16_t idx, bool& have_prev, uint16_t& prev) {
        if (have_prev && idx <= prev) return false;
        have_prev = true;
        prev = idx;
        return true;
    }

    std::optional<SlotChanges> decode_slot_changes(View b, const Limits& lim) {
        std::vector<View> parts;
        if (!split_container(b, kSlotChangesFixed, 1, parts)) return std::nullopt;
        SlotChanges s;
        std::memcpy(s.slot.bytes, b.data(), 32);
        const View changes = parts[0];
        if (changes.size() % kStorageChangeBytes != 0) return std::nullopt;
        const size_t n = changes.size() / kStorageChangeBytes;
        if (n > lim.txs) return std::nullopt;
        s.changes.reserve(n);
        bool have_prev = false;
        uint16_t prev = 0;
        for (size_t i = 0; i < n; ++i) {
            const uint8_t* p = changes.data() + i * kStorageChangeBytes;
            StorageChange c;
            c.block_access_index = static_cast<uint16_t>(p[0] | (uint16_t{p[1]} << 8));
            if (!index_ascends(c.block_access_index, have_prev, prev)) return std::nullopt;
            std::memcpy(c.new_value.bytes, p + 2, 32);
            s.changes.push_back(c);
        }
        return s;
    }

    std::optional<AccountChanges> decode_account(View b, const Limits& lim) {
        std::vector<View> parts;
        if (!split_container(b, kAccountFixed, 5, parts)) return std::nullopt;
        AccountChanges a;
        std::memcpy(a.address.bytes, b.data(), 20);

        {
            std::vector<View> items;
            if (!split_variable_list(parts[0], lim.slots, items)) return std::nullopt;
            a.storage_changes.reserve(items.size());
            for (const View it : items) {
                auto s = decode_slot_changes(it, lim);
                if (!s) return std::nullopt;
                if (!a.storage_changes.empty() && !(a.storage_changes.back().slot < s->slot)) {
                    return std::nullopt;
                }
                a.storage_changes.push_back(std::move(*s));
            }
        }
        {
            const View reads = parts[1];
            if (reads.size() % 32 != 0) return std::nullopt;
            const size_t n = reads.size() / 32;
            if (n > lim.slots) return std::nullopt;
            a.storage_reads.reserve(n);
            for (size_t i = 0; i < n; ++i) {
                evmc::bytes32 k;
                std::memcpy(k.bytes, reads.data() + i * 32, 32);
                if (!a.storage_reads.empty() && !(a.storage_reads.back() < k)) return std::nullopt;
                a.storage_reads.push_back(k);
            }
        }
        {
            const View bal = parts[2];
            if (bal.size() % kBalanceChangeBytes != 0) return std::nullopt;
            const size_t n = bal.size() / kBalanceChangeBytes;
            if (n > lim.txs) return std::nullopt;
            a.balance_changes.reserve(n);
            bool have_prev = false;
            uint16_t prev = 0;
            for (size_t i = 0; i < n; ++i) {
                const uint8_t* p = bal.data() + i * kBalanceChangeBytes;
                BalanceChange c;
                c.block_access_index = static_cast<uint16_t>(p[0] | (uint16_t{p[1]} << 8));
                if (!index_ascends(c.block_access_index, have_prev, prev)) return std::nullopt;
                c.post_balance = intx::le::unsafe::load<intx::uint128>(p + 2);
                a.balance_changes.push_back(c);
            }
        }
        {
            const View non = parts[3];
            if (non.size() % kNonceChangeBytes != 0) return std::nullopt;
            const size_t n = non.size() / kNonceChangeBytes;
            if (n > lim.txs) return std::nullopt;
            a.nonce_changes.reserve(n);
            bool have_prev = false;
            uint16_t prev = 0;
            for (size_t i = 0; i < n; ++i) {
                const uint8_t* p = non.data() + i * kNonceChangeBytes;
                NonceChange c;
                c.block_access_index = static_cast<uint16_t>(p[0] | (uint16_t{p[1]} << 8));
                if (!index_ascends(c.block_access_index, have_prev, prev)) return std::nullopt;
                c.new_nonce = z6s::get_u64_le(p + 2);
                a.nonce_changes.push_back(c);
            }
        }
        {
            std::vector<View> items;
            if (!split_variable_list(parts[4], lim.code_changes, items)) return std::nullopt;
            a.code_changes.reserve(items.size());
            bool have_prev = false;
            uint16_t prev = 0;
            for (const View it : items) {
                std::vector<View> cparts;
                if (!split_container(it, kCodeChangeFixed, 1, cparts)) return std::nullopt;
                CodeChange c;
                c.block_access_index = static_cast<uint16_t>(it[0] | (uint16_t{it[1]} << 8));
                if (!index_ascends(c.block_access_index, have_prev, prev)) return std::nullopt;
                if (cparts[0].size() > lim.code_size) return std::nullopt;
                c.new_code.assign(cparts[0].data(), cparts[0].size());
                a.code_changes.push_back(std::move(c));
            }
        }
        return a;
    }

    std::optional<BlockAccessList> decode_impl(View b, const Limits& lim) {
        std::vector<View> items;
        if (!split_variable_list(b, lim.accounts, items)) return std::nullopt;
        BlockAccessList out;
        out.reserve(items.size());
        for (const View it : items) {
            auto a = decode_account(it, lim);
            if (!a) return std::nullopt;
            if (!out.empty() && !(out.back().address < a->address)) return std::nullopt;
            out.push_back(std::move(*a));
        }
        return out;
    }

    // ---- the journal walk -----------------------------------------------------

    using SlotKey = std::pair<evmc::address, evmc::bytes32>;

    struct AcctEnds {
        std::optional<AccountRow> pre;   //!< at `from`
        std::optional<AccountRow> post;  //!< at `to`
    };
    struct SlotEnds {
        evmc::bytes32 pre{};
        evmc::bytes32 post{};
    };
    struct Collected {
        Meta meta{};
        std::map<evmc::address, AcctEnds> accounts;
        std::map<SlotKey, SlotEnds> slots;
    };

    //! Called with each block's list, in DESCENDING block order (the walk's).
    using PerBlockFn = std::function<Result<void>(uint64_t, const BlockAccessList&)>;

    evmc::bytes32 code_hash_of(const std::optional<AccountRow>& r) {
        return r ? r->code_hash : silkworm::kEmptyHash;
    }
    intx::uint256 balance_of(const std::optional<AccountRow>& r) { return r ? r->balance : intx::uint256{0}; }
    uint64_t nonce_of(const std::optional<AccountRow>& r) { return r ? r->nonce : 0; }

    //! nonce, balance and code: what the trie leaf commits to besides the
    //! storage root, which the fold recomputes.
    bool same_row(const AccountRow& a, const AccountRow& b) {
        return a.nonce == b.nonce && a.balance == b.balance && a.code_hash == b.code_hash;
    }

    Result<intx::uint128> narrow_balance(const intx::uint256& b) {
        if (static_cast<bool>(b >> 128)) return std::unexpected(Error::kBadPayload);
        return static_cast<intx::uint128>(b);
    }

    //! The bytecode behind a hash. Codes are immutable and never swept, so a
    //! hash a row named at any block inside retention is still there.
    Result<Bytes> code_bytes(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& h) {
        const auto v = db.get_code(txn, h);
        if (!v) return std::unexpected(Error::kDbCorrupt);
        return Bytes{*v};
    }

    //! The row part of a per-block AccountChanges: what moved between pre and post.
    Result<void> add_row_changes(AccountChanges& a, const std::optional<AccountRow>& pre,
                                 const std::optional<AccountRow>& post, const HostDb& db,
                                 const HostDb::Txn& txn) {
        if (balance_of(pre) != balance_of(post)) {
            auto nb = narrow_balance(balance_of(post));
            if (!nb) return std::unexpected(nb.error());
            a.balance_changes.push_back(BalanceChange{kIndexCollapsed, *nb});
        }
        if (nonce_of(pre) != nonce_of(post)) {
            a.nonce_changes.push_back(NonceChange{kIndexCollapsed, nonce_of(post)});
        }
        const auto ph = code_hash_of(post);
        if (code_hash_of(pre) != ph) {
            CodeChange c{kIndexCollapsed, {}};
            if (ph != silkworm::kEmptyHash) {
                auto code = code_bytes(db, txn, ph);
                if (!code) return std::unexpected(code.error());
                c.new_code = std::move(*code);
            }
            a.code_changes.push_back(std::move(c));
        }
        return {};
    }

    Result<Collected> collect(const HostDb& db, const HostDb::Txn& txn, uint64_t from, uint64_t to,
                              const PerBlockFn& per_block) {
        Collected out;
        out.meta = db.get_meta(txn);
        if (to <= from) return std::unexpected(Error::kBadPayload);
        if (to > out.meta.head) return std::unexpected(Error::kNotFound);

        // The pre-value of the most recent entry seen so far, per key: walking
        // downwards, that is the next entry after the block in hand.
        std::map<evmc::address, std::optional<AccountRow>> latest_acct;
        std::map<SlotKey, evmc::bytes32> latest_slot;

        for (uint64_t n = out.meta.head; n > from; --n) {
            auto u = db.get_undo(txn, n);
            if (!u) return std::unexpected(Error::kNotFound);  // outside retention
            const bool in_range = n <= to;
            std::map<evmc::address, AccountChanges> changes;

            for (const auto& [addr, pre] : u->accounts) {
                if (in_range) {
                    std::optional<AccountRow> post;
                    if (auto it = latest_acct.find(addr); it != latest_acct.end()) {
                        post = it->second;
                    } else {
                        post = db.get_account(txn, addr);
                    }
                    auto [it, fresh] = out.accounts.try_emplace(addr);
                    if (fresh) it->second.post = post;
                    it->second.pre = pre;  // the last assignment is the earliest block: the value at `from`
                    if (per_block) {
                        if (auto r = add_row_changes(changes[addr], pre, post, db, txn); !r) {
                            return std::unexpected(r.error());
                        }
                    }
                }
                latest_acct.insert_or_assign(addr, pre);
            }
            for (const auto& [addr, slot, pre] : u->storage) {
                const SlotKey key{addr, slot};
                if (in_range) {
                    evmc::bytes32 post{};
                    if (auto it = latest_slot.find(key); it != latest_slot.end()) {
                        post = it->second;
                    } else if (auto v = db.get_storage(txn, addr, slot)) {
                        post = *v;
                    }
                    auto [it, fresh] = out.slots.try_emplace(key);
                    if (fresh) it->second.post = post;
                    it->second.pre = pre;
                    if (per_block && pre != post) {
                        changes[addr].storage_changes.push_back(
                            SlotChanges{slot, {StorageChange{kIndexCollapsed, post}}});
                    }
                }
                latest_slot.insert_or_assign(key, pre);
            }

            if (per_block && in_range) {
                BlockAccessList list;
                for (auto& [addr, a] : changes) {
                    if (a.storage_changes.empty() && a.balance_changes.empty() &&
                        a.nonce_changes.empty() && a.code_changes.empty()) {
                        continue;  // written back as it was: no change to list
                    }
                    a.address = addr;
                    std::sort(a.storage_changes.begin(), a.storage_changes.end(),
                              [](const SlotChanges& x, const SlotChanges& y) { return x.slot < y.slot; });
                    list.push_back(std::move(a));
                }
                if (auto r = per_block(n, list); !r) return std::unexpected(r.error());
            }
        }
        return out;
    }


    // ---- SSZ merkleization ----------------------------------------------------
    //
    // Per the SSZ spec: a basic value is one chunk (little-endian, zero-padded);
    // a Container merkleizes its field roots to the next power of two; a
    // List[C, N] merkleizes its item roots (ByteList: its packed chunks) padded
    // with zero subtrees to the depth of N (of N's chunk count for bytes) and
    // mixes its length in. The padding is virtual: the zero subtree of each
    // level stands in for the missing right sibling.

    using Chunk = std::array<uint8_t, 32>;

    Chunk sha256_pair(const Chunk& a, const Chunk& b) {
        std::byte buf[64];
        std::memcpy(buf, a.data(), 32);
        std::memcpy(buf + 32, b.data(), 32);
        Chunk out;
        evmone::crypto::sha256(reinterpret_cast<std::byte*>(out.data()), buf, sizeof buf);
        return out;
    }

    //! zero_hash[0] is the zero chunk, zero_hash[d] the root of 2^d of them.
    const Chunk& zero_hash(unsigned depth) {
        static const std::array<Chunk, 40> table = [] {
            std::array<Chunk, 40> t{};
            t[0].fill(0);
            for (size_t i = 1; i < t.size(); ++i) t[i] = sha256_pair(t[i - 1], t[i - 1]);
            return t;
        }();
        return table[depth];
    }

    //! The depth of a list bound: the smallest d with 2^d >= limit.
    constexpr unsigned depth_of(uint64_t limit) {
        unsigned d = 0;
        while ((uint64_t{1} << d) < limit) ++d;
        return d;
    }
    constexpr unsigned kDepthAccounts = depth_of(kMaxAccounts);                 // 19
    constexpr unsigned kDepthSlots = depth_of(kMaxSlots);                       // 19
    constexpr unsigned kDepthTxs = depth_of(kMaxTxs);                           // 15
    constexpr unsigned kDepthCode = depth_of((kMaxCodeSize + 31) / 32);         // 10
    constexpr unsigned kDepthCodeChanges = depth_of(kMaxCodeChanges);           // 0
    static_assert(kDepthAccounts == 19 && kDepthTxs == 15 && kDepthCode == 10 && kDepthCodeChanges == 0);

    //! merkleize(chunks, limit = 2^depth). More chunks than the limit allows
    //! is not a spec value (the tree is just hashed on up); the encoder's
    //! bounds keep a per-block list under every limit.
    Chunk merkleize(std::vector<Chunk> level, unsigned depth) {
        if (level.empty()) return zero_hash(depth);
        for (unsigned d = 0; d < depth || level.size() > 1; ++d) {
            const size_t n = level.size();
            std::vector<Chunk> next((n + 1) / 2);
            for (size_t i = 0; i + 1 < n; i += 2) next[i / 2] = sha256_pair(level[i], level[i + 1]);
            if (n % 2 == 1) next[n / 2] = sha256_pair(level[n - 1], zero_hash(d));
            level = std::move(next);
        }
        return level[0];
    }

    Chunk mix_in_length(const Chunk& root, uint64_t len) {
        Chunk l{};
        for (size_t i = 0; i < 8; ++i) l[i] = static_cast<uint8_t>(len >> (8 * i));
        return sha256_pair(root, l);
    }

    Chunk chunk_u16(uint16_t v) {
        Chunk c{};
        c[0] = static_cast<uint8_t>(v);
        c[1] = static_cast<uint8_t>(v >> 8);
        return c;
    }
    Chunk chunk_u64(uint64_t v) {
        Chunk c{};
        for (size_t i = 0; i < 8; ++i) c[i] = static_cast<uint8_t>(v >> (8 * i));
        return c;
    }
    Chunk chunk_u128(const intx::uint128& v) {
        Chunk c{};
        uint8_t b[16];
        intx::le::store(b, v);
        std::memcpy(c.data(), b, 16);
        return c;
    }
    Chunk chunk_bytes32(const evmc::bytes32& v) {
        Chunk c;
        std::memcpy(c.data(), v.bytes, 32);
        return c;
    }
    Chunk chunk_address(const evmc::address& a) {
        Chunk c{};
        std::memcpy(c.data(), a.bytes, 20);
        return c;
    }

    Chunk htr_storage_change(const StorageChange& c) {
        return merkleize({chunk_u16(c.block_access_index), chunk_bytes32(c.new_value)}, 1);
    }
    Chunk htr_slot_changes(const SlotChanges& s) {
        std::vector<Chunk> items;
        items.reserve(s.changes.size());
        for (const auto& c : s.changes) items.push_back(htr_storage_change(c));
        const Chunk list = mix_in_length(merkleize(std::move(items), kDepthTxs), s.changes.size());
        return merkleize({chunk_bytes32(s.slot), list}, 1);
    }
    Chunk htr_balance_change(const BalanceChange& b) {
        return merkleize({chunk_u16(b.block_access_index), chunk_u128(b.post_balance)}, 1);
    }
    Chunk htr_nonce_change(const NonceChange& n) {
        return merkleize({chunk_u16(n.block_access_index), chunk_u64(n.new_nonce)}, 1);
    }
    Chunk htr_code_change(const CodeChange& c) {
        std::vector<Chunk> chunks((c.new_code.size() + 31) / 32);
        for (size_t i = 0; i < chunks.size(); ++i) {
            chunks[i].fill(0);
            const size_t n = std::min<size_t>(32, c.new_code.size() - 32 * i);
            std::memcpy(chunks[i].data(), c.new_code.data() + 32 * i, n);
        }
        const Chunk code = mix_in_length(merkleize(std::move(chunks), kDepthCode), c.new_code.size());
        return merkleize({chunk_u16(c.block_access_index), code}, 1);
    }
    Chunk htr_account(const AccountChanges& a) {
        std::vector<Chunk> fields;
        fields.reserve(6);
        fields.push_back(chunk_address(a.address));
        {
            std::vector<Chunk> items;
            items.reserve(a.storage_changes.size());
            for (const auto& s : a.storage_changes) items.push_back(htr_slot_changes(s));
            fields.push_back(mix_in_length(merkleize(std::move(items), kDepthSlots), a.storage_changes.size()));
        }
        {
            std::vector<Chunk> items;
            items.reserve(a.storage_reads.size());
            for (const auto& r : a.storage_reads) items.push_back(chunk_bytes32(r));
            fields.push_back(mix_in_length(merkleize(std::move(items), kDepthSlots), a.storage_reads.size()));
        }
        {
            std::vector<Chunk> items;
            items.reserve(a.balance_changes.size());
            for (const auto& b : a.balance_changes) items.push_back(htr_balance_change(b));
            fields.push_back(mix_in_length(merkleize(std::move(items), kDepthTxs), a.balance_changes.size()));
        }
        {
            std::vector<Chunk> items;
            items.reserve(a.nonce_changes.size());
            for (const auto& n : a.nonce_changes) items.push_back(htr_nonce_change(n));
            fields.push_back(mix_in_length(merkleize(std::move(items), kDepthTxs), a.nonce_changes.size()));
        }
        {
            std::vector<Chunk> items;
            items.reserve(a.code_changes.size());
            for (const auto& c : a.code_changes) items.push_back(htr_code_change(c));
            fields.push_back(mix_in_length(merkleize(std::move(items), kDepthCodeChanges), a.code_changes.size()));
        }
        return merkleize(std::move(fields), 3);
    }

    // ---- RLP, the EIP's current form ------------------------------------------

    void rlp_list(Bytes& to, const Bytes& payload) {
        silkworm::rlp::encode_header(to, {.list = true, .payload_length = payload.size()});
        to.append(payload);
    }
    //! A list of [index, value] pairs, `value` appended by `put`.
    template <typename T, typename Put>
    Bytes rlp_changes(const std::vector<T>& items, Put put) {
        Bytes payload;
        for (const auto& it : items) {
            Bytes pair;
            silkworm::rlp::encode(pair, uint64_t{it.block_access_index});
            put(pair, it);
            rlp_list(payload, pair);
        }
        Bytes o;
        rlp_list(o, payload);
        return o;
    }
    void rlp_account(Bytes& to, const AccountChanges& a) {
        Bytes payload;
        silkworm::rlp::encode(payload, ByteView{a.address.bytes, 20});
        {
            Bytes slots;
            for (const auto& s : a.storage_changes) {
                Bytes one;
                silkworm::rlp::encode(one, intx::be::load<intx::uint256>(s.slot.bytes));
                one.append(rlp_changes(s.changes, [](Bytes& o, const StorageChange& c) {
                    silkworm::rlp::encode(o, intx::be::load<intx::uint256>(c.new_value.bytes));
                }));
                rlp_list(slots, one);
            }
            rlp_list(payload, slots);
        }
        {
            Bytes reads;
            for (const auto& r : a.storage_reads) silkworm::rlp::encode(reads, intx::be::load<intx::uint256>(r.bytes));
            rlp_list(payload, reads);
        }
        payload.append(rlp_changes(a.balance_changes, [](Bytes& o, const BalanceChange& b) {
            silkworm::rlp::encode(o, intx::uint256{b.post_balance});
        }));
        payload.append(rlp_changes(a.nonce_changes, [](Bytes& o, const NonceChange& n) {
            silkworm::rlp::encode(o, n.new_nonce);
        }));
        payload.append(rlp_changes(a.code_changes, [](Bytes& o, const CodeChange& c) {
            silkworm::rlp::encode(o, ByteView{c.new_code});
        }));
        rlp_list(to, payload);
    }

    std::optional<BlockHeader> decode_header(const Bytes& rlp) {
        BlockHeader h;
        ByteView v{rlp.data(), rlp.size()};
        if (!silkworm::rlp::decode(v, h, silkworm::rlp::Leftover::kProhibit)) return std::nullopt;
        return h;
    }

    //! The net change of a walk, as apply wants it.
    Result<DiffSet> to_diff_set(const HostDb& db, const HostDb::Txn& txn, const Collected& c,
                                uint64_t from, uint64_t to) {
        DiffSet ds;
        ds.chain_id = c.meta.chain_id;
        ds.from_block = from;
        ds.to_block = to;

        for (const auto& [addr, e] : c.accounts) {
            if (!e.post) {
                if (e.pre) ds.accounts.emplace(addr, std::nullopt);
                continue;  // absent at both ends: no leaf to delete
            }
            if (e.pre && same_row(*e.pre, *e.post)) continue;
            if (auto nb = narrow_balance(e.post->balance); !nb) return std::unexpected(nb.error());
            AccountRow row = *e.post;
            row.storage_root = silkworm::kEmptyRoot;
            if (row.code_hash == code_hash_of(e.pre)) {
                row.code_hash = evmc::bytes32{};  // kept: the list will not carry it
            } else if (row.code_hash != silkworm::kEmptyHash) {
                auto code = code_bytes(db, txn, row.code_hash);
                if (!code) return std::unexpected(code.error());
                ds.codes.emplace(row.code_hash, std::move(*code));
            }
            ds.accounts.emplace(addr, row);
        }
        for (const auto& [key, e] : c.slots) {
            if (auto it = c.accounts.find(key.first); it != c.accounts.end() && !it->second.post) {
                continue;  // the account is gone at `to`: the deletion implies its slots
            }
            if (e.pre == e.post) continue;
            ds.slots.emplace(key, e.post);
        }

        // Anchors: the base root the receiver must be at, and the one it must reach.
        {
            const auto rlp = db.get_header_rlp(txn, from);
            if (!rlp || rlp->empty()) return std::unexpected(Error::kNotFound);
            const auto h = decode_header(*rlp);
            if (!h) return std::unexpected(Error::kBadRlp);
            ds.from_state_root = h->state_root;
            ds.from_block_hash = h->hash();
        }
        for (uint64_t n = from + 1; n <= to; ++n) {
            auto rlp = db.get_header_rlp(txn, n);
            if (!rlp || rlp->empty()) return std::unexpected(Error::kNotFound);
            if (n == to) {
                const auto h = decode_header(*rlp);
                if (!h) return std::unexpected(Error::kBadRlp);
                ds.to_state_root = h->state_root;
            }
            ds.headers.emplace_back(n, std::move(*rlp));
        }
        return ds;
    }

    std::string hex32(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); }

    std::optional<evmc::bytes32> parse_hex32(const std::string& s) {
        const auto b = silkworm::from_hex(s);
        if (!b || b->size() != 32) return std::nullopt;
        evmc::bytes32 h;
        std::memcpy(h.bytes, b->data(), 32);
        return h;
    }

    std::string utc_now() {
        const std::time_t t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::tm tm{};
        ::gmtime_r(&t, &tm);
        char buf[32];
        std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
        return buf;
    }

}  // namespace

// ---------------------------------------------------------------- SSZ

Bytes encode_ssz(const BlockAccessList& list) {
    std::vector<Bytes> items;
    items.reserve(list.size());
    for (const auto& a : list) items.push_back(encode_account(a));
    return encode_variable_list(items);
}

std::optional<BlockAccessList> decode_ssz(std::span<const uint8_t> b) { return decode_impl(b, kEipLimits); }
std::optional<BlockAccessList> decode_ssz_collapsed(std::span<const uint8_t> b) {
    return decode_impl(b, kCollapsedLimits);
}

evmc::bytes32 hash_tree_root(const BlockAccessList& list) {
    std::vector<Chunk> items;
    items.reserve(list.size());
    for (const auto& a : list) items.push_back(htr_account(a));
    const Chunk root = mix_in_length(merkleize(std::move(items), kDepthAccounts), list.size());
    evmc::bytes32 out;
    std::memcpy(out.bytes, root.data(), 32);
    return out;
}

Bytes encode_rlp(const BlockAccessList& list) {
    Bytes payload;
    for (const auto& a : list) rlp_account(payload, a);
    Bytes o;
    rlp_list(o, payload);
    return o;
}

evmc::bytes32 rlp_hash(const BlockAccessList& list) {
    const Bytes rlp = encode_rlp(list);
    return std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{rlp}));
}

namespace {
    constexpr uint8_t kStoredRowMagic[3] = {'B', 'A', 'L'};
}  // namespace

Bytes stored_row(const BlockAccessList& list) {
    const auto h = rlp_hash(list);
    Bytes o;
    o.append(kStoredRowMagic, 3);
    o.push_back(kStoredRowVersion);
    o.append(h.bytes, 32);
    o.append(encode_ssz(list));
    return o;
}

std::optional<StoredRow> decode_stored_row(std::span<const uint8_t> row) {
    StoredRow r;
    if (row.size() >= 36 && std::memcmp(row.data(), kStoredRowMagic, 3) == 0 && row[3] == kStoredRowVersion) {
        r.version = kStoredRowVersion;
        std::memcpy(r.hash.bytes, row.data() + 4, 32);
        r.ssz = row.subspan(36);
        return r;
    }
    // A row from before the prefix: hash_tree_root(32) ‖ SSZ. (A root that
    // began with the magic would be misread; the odds are 2^-32 a row, and
    // the misread SSZ then fails the decoder rather than passing.)
    if (row.size() < 32) return std::nullopt;
    r.version = 0;
    std::memcpy(r.hash.bytes, row.data(), 32);
    r.ssz = row.subspan(32);
    return r;
}

std::optional<evmc::bytes32> stored_bal_hash(const HostDb& db, const HostDb::Txn& txn, uint64_t n) {
    const auto row = db.get_bal(txn, n);
    if (!row) return std::nullopt;
    const auto r = decode_stored_row(std::span<const uint8_t>{row->data(), row->size()});
    if (!r) return std::nullopt;
    if (r->version == kStoredRowVersion) return r->hash;
    const auto list = decode_ssz(r->ssz);  // a version-0 row holds the SSZ root: the EIP's hash is computed
    if (!list) return std::nullopt;
    return rlp_hash(*list);
}

std::optional<evmc::bytes32> stored_bal_htr(const HostDb& db, const HostDb::Txn& txn, uint64_t n) {
    const auto row = db.get_bal(txn, n);
    if (!row) return std::nullopt;
    const auto r = decode_stored_row(std::span<const uint8_t>{row->data(), row->size()});
    if (!r) return std::nullopt;
    if (r->version == 0) return r->hash;
    const auto list = decode_ssz(r->ssz);
    if (!list) return std::nullopt;
    return hash_tree_root(*list);
}

std::optional<Bytes> stored_bal_ssz(const HostDb& db, const HostDb::Txn& txn, uint64_t n) {
    const auto row = db.get_bal(txn, n);
    if (!row) return std::nullopt;
    const auto r = decode_stored_row(std::span<const uint8_t>{row->data(), row->size()});
    if (!r) return std::nullopt;
    return Bytes{r->ssz.data(), r->ssz.size()};
}

// ---------------------------------------------------------------- the diff in memory

Result<DiffSet> collect_diff(const HostDb& db, const HostDb::Txn& txn, uint64_t from, uint64_t to) {
    auto c = collect(db, txn, from, to, nullptr);
    if (!c) return std::unexpected(c.error());
    return to_diff_set(db, txn, *c, from, to);
}

BlockAccessList to_collapsed(const DiffSet& ds) {
    std::map<evmc::address, AccountChanges> acc;
    for (const auto& [addr, row] : ds.accounts) {
        AccountChanges& a = acc[addr];
        a.address = addr;
        if (!row) continue;  // a deletion: no changes at all
        // Truncation here is unreachable from collect_diff, which refuses a
        // balance over uint128; a hand-built DiffSet is the caller's to check.
        a.balance_changes.push_back(BalanceChange{kIndexCollapsed, static_cast<intx::uint128>(row->balance)});
        a.nonce_changes.push_back(NonceChange{kIndexCollapsed, row->nonce});
        if (evmc::is_zero(row->code_hash)) {
            // kept: the receiver's code
        } else if (row->code_hash == silkworm::kEmptyHash) {
            a.code_changes.push_back(CodeChange{kIndexCollapsed, {}});
        } else if (auto it = ds.codes.find(row->code_hash); it != ds.codes.end()) {
            a.code_changes.push_back(CodeChange{kIndexCollapsed, it->second});
        }
        // A changed code whose bytes the set lacks cannot be carried; it is
        // omitted (reads as kept). write_diff checks for this before encoding.
    }
    for (const auto& [key, value] : ds.slots) {
        if (auto it = ds.accounts.find(key.first); it != ds.accounts.end() && !it->second) continue;
        AccountChanges& a = acc[key.first];
        a.address = key.first;
        // ds.slots ascends by (address, slot), so the slots arrive in order.
        a.storage_changes.push_back(SlotChanges{key.second, {StorageChange{kIndexCollapsed, value}}});
    }
    BlockAccessList out;
    out.reserve(acc.size());
    for (auto& [addr, a] : acc) out.push_back(std::move(a));
    return out;
}

Result<void> from_collapsed(const BlockAccessList& list, DiffSet& out) {
    for (const auto& a : list) {
        const bool row_part =
            !a.balance_changes.empty() || !a.nonce_changes.empty() || !a.code_changes.empty();
        if (!row_part && a.storage_changes.empty()) {
            out.accounts.insert_or_assign(a.address, std::nullopt);
            continue;
        }
        if (row_part) {
            if (a.balance_changes.size() != 1 || a.nonce_changes.size() != 1 || a.code_changes.size() > 1) {
                return std::unexpected(Error::kBadSnapshot);
            }
            if (a.balance_changes[0].block_access_index != kIndexCollapsed ||
                a.nonce_changes[0].block_access_index != kIndexCollapsed ||
                (!a.code_changes.empty() && a.code_changes[0].block_access_index != kIndexCollapsed)) {
                return std::unexpected(Error::kBadSnapshot);
            }
            AccountRow row;
            row.nonce = a.nonce_changes[0].new_nonce;
            row.balance = intx::uint256{a.balance_changes[0].post_balance};
            row.storage_root = silkworm::kEmptyRoot;
            if (a.code_changes.empty()) {
                row.code_hash = evmc::bytes32{};  // kept
            } else if (a.code_changes[0].new_code.empty()) {
                row.code_hash = silkworm::kEmptyHash;
            } else {
                const Bytes& code = a.code_changes[0].new_code;
                row.code_hash =
                    std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()}));
                out.codes.insert_or_assign(row.code_hash, code);
            }
            out.accounts.insert_or_assign(a.address, row);
        }
        for (const auto& s : a.storage_changes) {
            if (s.changes.size() != 1 || s.changes[0].block_access_index != kIndexCollapsed) {
                return std::unexpected(Error::kBadSnapshot);
            }
            out.slots.insert_or_assign(SlotKey{a.address, s.slot}, s.changes[0].new_value);
        }
        // storage_reads carry no state.
    }
    return {};
}

Result<BlockAccessList> block_access_list(const HostDb& db, const HostDb::Txn& txn, uint64_t n,
                                          ListSource* source) {
    if (n == 0) return std::unexpected(Error::kBadPayload);
    if (n > db.get_meta(txn).head) return std::unexpected(Error::kNotFound);
    if (const auto row = db.get_bal(txn, n)) {
        // Recorded as the block ran: the only source that knows the reads and
        // the transaction each change belongs to.
        const auto r = decode_stored_row(std::span<const uint8_t>{row->data(), row->size()});
        if (!r) return std::unexpected(Error::kBadSnapshot);
        auto list = decode_ssz(r->ssz);
        if (!list) return std::unexpected(Error::kBadSnapshot);
        if (source != nullptr) *source = ListSource::kStored;
        return std::move(*list);
    }
    BlockAccessList out;
    auto c = collect(db, txn, n - 1, n, [&](uint64_t block, const BlockAccessList& l) -> Result<void> {
        if (block == n) out = l;
        return {};
    });
    if (!c) return std::unexpected(c.error());
    if (source != nullptr) *source = ListSource::kJournal;
    return out;
}

// ---------------------------------------------------------------- files

Result<DiffReport> write_diff(const HostDb& db, const WriteOptions& o) {
    if (o.to <= o.from) return std::unexpected(Error::kBadPayload);
    auto txn = db.begin_read();
    if (!txn) return std::unexpected(txn.error());

    // The walk hands out per-block lists newest first; the section wants
    // them oldest first, so they are held encoded until the walk is done.
    std::vector<Bytes> per_block;
    size_t per_block_stored = 0, per_block_journal = 0;
    PerBlockFn fn;
    if (o.per_block) {
        per_block.resize(o.to - o.from);
        fn = [&](uint64_t n, const BlockAccessList& l) -> Result<void> {
            // A block this store executed has its recorded list (reads and
            // indices); the walk's list stands in for the others.
            if (auto stored = stored_bal_ssz(db, *txn, n)) {
                per_block[n - o.from - 1] = std::move(*stored);
                ++per_block_stored;
            } else {
                per_block[n - o.from - 1] = encode_ssz(l);
                ++per_block_journal;
            }
            return {};
        };
    }
    auto c = collect(db, *txn, o.from, o.to, fn);
    if (!c) return std::unexpected(c.error());
    auto ds = to_diff_set(db, *txn, *c, o.from, o.to);
    if (!ds) return std::unexpected(ds.error());
    for (const auto& [addr, row] : ds->accounts) {
        if (row && !evmc::is_zero(row->code_hash) && row->code_hash != silkworm::kEmptyHash &&
            !ds->codes.contains(row->code_hash)) {
            return std::unexpected(Error::kBadSnapshot);  // a changed code with no bytes to carry
        }
    }

    DiffReport rep{};
    rep.chain_id = ds->chain_id;
    rep.from_block = o.from;
    rep.to_block = o.to;
    rep.from_state_root = ds->from_state_root;
    rep.to_state_root = ds->to_state_root;

    z6s::Header h;
    h.magic = {{'Z', '6', 'S', 'D'}};
    h.chain_id = ds->chain_id;
    h.block_number = o.to;
    h.from_block = o.from;
    h.state_root = ds->to_state_root;
    {
        const auto bh = decode_header(ds->headers.back().second);
        if (!bh) return std::unexpected(Error::kBadRlp);
        h.timestamp = bh->timestamp;
        h.block_hash = bh->hash();
    }

    z6s::Writer w;
    if (auto r = w.open(o.out, h); !r) return std::unexpected(r.error());

    const BlockAccessList list = to_collapsed(*ds);
    {
        const Bytes ssz = encode_ssz(list);
        if (auto r = w.begin_section(z6s::kind::kBalX); !r) return std::unexpected(r.error());
        w.put(ssz.data(), ssz.size());
        if (auto r = w.end_section(list.size()); !r) return std::unexpected(r.error());
    }
    if (o.per_block) {
        if (auto r = w.begin_section(z6s::kind::kBal); !r) return std::unexpected(r.error());
        for (size_t i = 0; i < per_block.size(); ++i) {
            Bytes rec;
            rec.reserve(8 + per_block[i].size());
            append_u64(rec, o.from + 1 + i);
            rec.append(per_block[i]);
            z6s::put_record(w, std::span<const uint8_t>{rec.data(), rec.size()});
        }
        if (auto r = w.end_section(per_block.size()); !r) return std::unexpected(r.error());
    }
    {
        if (auto r = w.begin_section(z6s::kind::kCode); !r) return std::unexpected(r.error());
        uint8_t len[4];
        for (const auto& [hash, code] : ds->codes) {
            w.put(hash.bytes, 32);
            z6s::put_u32_le(static_cast<uint32_t>(code.size()), len);
            w.put(len, 4);
            w.put(code.data(), code.size());
            ++rep.codes;
            rep.code_bytes += code.size();
        }
        if (auto r = w.end_section(rep.codes); !r) return std::unexpected(r.error());
    }
    {
        if (auto r = w.begin_section(z6s::kind::kHdrs); !r) return std::unexpected(r.error());
        uint8_t hdr[12];
        for (const auto& [num, rlp] : ds->headers) {
            z6s::put_u64_le(num, hdr);
            z6s::put_u32_le(static_cast<uint32_t>(rlp.size()), hdr + 8);
            w.put(hdr, 12);
            w.put(rlp.data(), rlp.size());
            ++rep.headers;
        }
        if (auto r = w.end_section(rep.headers); !r) return std::unexpected(r.error());
    }
    for (const auto& [addr, row] : ds->accounts) {
        if (row) ++rep.accounts; else ++rep.accounts_gone;
    }
    for (const auto& [key, value] : ds->slots) {
        if (evmc::is_zero(value)) ++rep.slots_gone; else ++rep.slots;
    }

    nlohmann::json j;
    j["producer"] = "z6m bal::write_diff";
    j["generated_at"] = utc_now();
    j["chain_id"] = ds->chain_id;
    j["from"] = o.from;
    j["to"] = o.to;
    j["roots"] = {{"from", hex32(ds->from_state_root)}, {"to", hex32(ds->to_state_root)}};
    j["per_block"] = o.per_block;
    j["counts"] = {{"accounts", rep.accounts},   {"accounts_deleted", rep.accounts_gone},
                   {"slots", rep.slots},         {"slots_deleted", rep.slots_gone},
                   {"codes", rep.codes},         {"code_bytes", rep.code_bytes},
                   {"headers", rep.headers},     {"blocks", o.per_block ? per_block.size() : size_t{0}},
                   {"blocks_stored", per_block_stored}, {"blocks_journal", per_block_journal},
                   {"list_accounts", list.size()}};
    if (auto r = w.close(j.dump()); !r) return std::unexpected(r.error());
    return rep;
}

Result<DiffSet> read_diff(const std::filesystem::path& p) {
    z6s::Reader r;
    if (auto o = r.open(p); !o) return std::unexpected(o.error());
    if (!r.header().is_diff()) return std::unexpected(Error::kBadSnapshot);
    if (r.verify_all().has_value()) return std::unexpected(Error::kBadSnapshot);

    DiffSet ds;
    ds.chain_id = r.header().chain_id;
    ds.from_block = r.header().from_block;
    ds.to_block = r.header().block_number;
    ds.to_state_root = r.header().state_root;
    if (ds.to_block <= ds.from_block) return std::unexpected(Error::kBadSnapshot);

    const auto* bx = r.find(z6s::kind::kBalX);
    if (bx == nullptr) return std::unexpected(Error::kBadSnapshot);
    const auto list = decode_ssz_collapsed(r.body(*bx));
    if (!list) return std::unexpected(Error::kBadSnapshot);
    if (auto f = from_collapsed(*list, ds); !f) return std::unexpected(f.error());

    if (const auto* ce = r.find(z6s::kind::kCode)) {
        const auto body = r.body(*ce);
        size_t pos = 0;
        while (pos < body.size()) {
            if (body.size() - pos < 36) return std::unexpected(Error::kBadSnapshot);
            evmc::bytes32 hash;
            std::memcpy(hash.bytes, body.data() + pos, 32);
            const uint32_t len = z6s::get_u32_le(body.data() + pos + 32);
            pos += 36;
            if (body.size() - pos < len) return std::unexpected(Error::kBadSnapshot);
            Bytes code{body.data() + pos, len};
            pos += len;
            // The section is keyed by hash and apply writes it by that key:
            // a record that does not hash to its key would poison the table.
            if (std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()})) != hash) {
                return std::unexpected(Error::kBadSnapshot);
            }
            ds.codes.insert_or_assign(hash, std::move(code));
        }
    }
    // HDRS is exactly from+1..to, and it is the chain the container header
    // names: the last header hashes to block_hash and carries state_root, and
    // every header's parent_hash is the hash of the one before it. Without
    // this a file could carry one chain's state under another chain's hash,
    // and the receiver's own parent-hash check (apply_diff_set) would be
    // checking a number it had not verified.
    {
        const auto* he = r.find(z6s::kind::kHdrs);
        if (he == nullptr) return std::unexpected(Error::kBadSnapshot);
        const auto body = r.body(*he);
        size_t pos = 0;
        uint64_t prev = ds.from_block;
        std::optional<evmc::bytes32> prev_hash;
        while (pos < body.size()) {
            if (body.size() - pos < 12) return std::unexpected(Error::kBadSnapshot);
            const uint64_t num = z6s::get_u64_le(body.data() + pos);
            const uint32_t len = z6s::get_u32_le(body.data() + pos + 8);
            pos += 12;
            if (body.size() - pos < len) return std::unexpected(Error::kBadSnapshot);
            if (num != prev + 1 || num > ds.to_block) {
                sys_println("{\"read_diff\":\"headers not contiguous\",\"expected\":" + std::to_string(prev + 1) +
                            ",\"found\":" + std::to_string(num) + "}");
                return std::unexpected(Error::kBadSnapshot);
            }
            Bytes rlp{body.data() + pos, len};
            pos += len;
            const auto bh = decode_header(rlp);
            if (!bh || bh->number != num) return std::unexpected(Error::kBadSnapshot);
            const evmc::bytes32 hash = bh->hash();
            if (prev_hash && bh->parent_hash != *prev_hash) {
                sys_println("{\"read_diff\":\"parent hash mismatch\",\"block\":" + std::to_string(num) +
                            ",\"parent_hash\":\"" + hex32(bh->parent_hash) + "\",\"hash_of_previous\":\"" +
                            hex32(*prev_hash) + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            if (!prev_hash) ds.from_block_hash = bh->parent_hash;
            if (num == ds.to_block) {
                if (hash != r.header().block_hash) {
                    sys_println("{\"read_diff\":\"block hash mismatch\",\"block\":" + std::to_string(num) +
                                ",\"header_hash\":\"" + hex32(hash) + "\",\"claimed\":\"" +
                                hex32(r.header().block_hash) + "\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
                if (bh->state_root != r.header().state_root) {
                    sys_println("{\"read_diff\":\"state root mismatch\",\"block\":" + std::to_string(num) +
                                ",\"header_root\":\"" + hex32(bh->state_root) + "\",\"claimed\":\"" +
                                hex32(r.header().state_root) + "\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
            }
            ds.headers.emplace_back(num, std::move(rlp));
            prev = num;
            prev_hash = hash;
        }
        if (prev != ds.to_block) {
            sys_println("{\"read_diff\":\"headers end early\",\"last\":" + std::to_string(prev) +
                        ",\"to\":" + std::to_string(ds.to_block) + "}");
            return std::unexpected(Error::kBadSnapshot);
        }
    }

    // The base root has no slot in the container header; it travels in the
    // metadata (not checksummed, like the header itself).
    try {
        const auto doc = nlohmann::json::parse(r.metadata());
        const auto from_root = parse_hex32(doc.at("roots").at("from").get<std::string>());
        if (!from_root) return std::unexpected(Error::kBadSnapshot);
        ds.from_state_root = *from_root;
        if (const auto to_root = parse_hex32(doc.at("roots").at("to").get<std::string>());
            !to_root || *to_root != ds.to_state_root) {
            return std::unexpected(Error::kBadSnapshot);
        }
    } catch (...) {
        return std::unexpected(Error::kBadSnapshot);
    }
    return ds;
}

Result<DiffReport> apply_diff(HostDb& db, const std::filesystem::path& p, unsigned warm_threads) {
    auto ds = read_diff(p);
    if (!ds) return std::unexpected(ds.error());
    return apply_diff_set(db, *ds, warm_threads);
}

}  // namespace zilkworm::host::bal

#endif  // HOST_EXEC
