// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "direct_state.hpp"

#include <zilk_core/core/common_zz/bytes_cmp.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <utility>

#include <evmone/test/state/state_diff.hpp>
#include <evmone_precompiles/keccak.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/print.hpp>

#if ZILK_SEAL_CODE_STORE
#include <zilk_core/core/state_zz/code_store_seal.hpp>
#endif

#if USE_HASH_KEY
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>     // nibbles64, BranchNode
#include <zilk_core/core/trie_zz/rlp_sw.hpp>  // decode_node
#endif
namespace zilkworm {

#ifdef HOST_EXEC
thread_local CodeStoreVerified g_code_store_verified;

std::atomic<bool> ProbeProfile::on{false};
std::atomic<uint64_t> ProbeProfile::ns[ProbeProfile::kParts]{};
std::atomic<uint64_t> ProbeProfile::n[ProbeProfile::kParts]{};
#else
CodeStoreVerified g_code_store_verified;
#endif

namespace trie = ::silkworm::trie;
using ::silkworm::keccak256;
using ::silkworm::to_bytes32;
using ::silkworm::zeroless_view;
namespace rlp = ::silkworm::rlp;
namespace eip7702 = ::silkworm::eip7702;

namespace {

    // Bounds + alignment + magic/version checks against malicious blob input.
    // Run once before any field of the blob is dereferenced.
    bool validate_prestate_layout(std::span<const uint8_t> blob) noexcept {
        if (blob.size() < sizeof(PreStateMeta)) [[unlikely]] {
            sys_println("DirectState: blob smaller than PreStateMeta");
            return false;
        }
        if ((reinterpret_cast<uintptr_t>(blob.data()) % 8u) != 0) [[unlikely]] {
            sys_println("DirectState: blob start not 8-byte aligned");
            return false;
        }

        const auto* meta = reinterpret_cast<const PreStateMeta*>(blob.data());
        const uint64_t blob_size = blob.size();

        if (meta->magic != kMagic) [[unlikely]] {
            sys_println("DirectState: bad PreStateMeta magic");
            return false;
        }
        if (meta->version != kVersion) [[unlikely]] {
            sys_println("DirectState: bad PreStateMeta version");
            return false;
        }

        auto bound_bytes = [&](uint64_t off, uint64_t byte_count, const char* msg) -> bool {
            if (off > blob_size || byte_count > blob_size || off + byte_count > blob_size) [[unlikely]] {
                sys_println(msg);
                return false;
            }
            return true;
        };

        auto bound_typed = [&](uint64_t off, uint64_t count, uint64_t elem_size,
                               uint64_t align, const char* msg) -> bool {
            uint64_t total;
            if (__builtin_mul_overflow(count, elem_size, &total)) [[unlikely]] {
                sys_println(msg);
                return false;
            }
            if ((off % align) != 0) [[unlikely]] {
                sys_println(msg);
                return false;
            }
            if (!bound_bytes(off, total, msg)) [[unlikely]]
                return false;
            return true;
        };

        if (!bound_typed(meta->addr_hashes_offset, meta->n_accounts, sizeof(AddrHashEntry),
                         alignof(AddrHashEntry),
                         "DirectState: addr_hashes section out of range")) [[unlikely]]
            return false;
        if (!bound_typed(meta->block_hashes_offset, meta->n_block_hashes, sizeof(BlockHashEntry),
                         alignof(BlockHashEntry),
                         "DirectState: block_hashes section out of range")) [[unlikely]]
            return false;
        // The addr map runs from prestate_offset up to addr_hashes_offset; a size-0
        // region would skip validate_mphf.
        if (meta->n_accounts > 0) {
            if (meta->addr_hashes_offset <= meta->prestate_offset) [[unlikely]] {
                sys_println("DirectState: prestate MphfMap region empty");
                return false;
            }
            if (!validate_mphf<20>(blob, meta->prestate_offset,
                                   meta->addr_hashes_offset - meta->prestate_offset,
                                   kMphfAddrMapMagic)) [[unlikely]] {
                return false;
            }
            const auto* m = reinterpret_cast<const MphfMapHeader*>(blob.data() + meta->prestate_offset);
            if (m->n_keys == 0) [[unlikely]] {
                sys_println("DirectState: prestate MphfMapHeader has zero keys but n_accounts > 0");
                return false;
            }
        }
        if (!validate_mphf<32>(blob, meta->code_store_offset, meta->code_store_size,
                               kMphfCodeStoreMagic)) [[unlikely]] {
            return false;
        }

        // The sections must not overlap. The account map's data is written through (Account
        // scratch, EVM state), so code-store bytes inside it, hashed and bound by sanitize(),
        // could change after it, and so could the code the EVM runs in place.
        {
            struct Section { uint64_t lo, hi; };
            const uint64_t n_acc = meta->n_accounts;
            const Section sections[] = {
                {0, sizeof(PreStateMeta)},
                {meta->prestate_offset, n_acc > 0 ? uint64_t{meta->addr_hashes_offset} : 0},
                {meta->addr_hashes_offset, meta->addr_hashes_offset + n_acc * sizeof(AddrHashEntry)},
                {meta->block_hashes_offset,
                 meta->block_hashes_offset + uint64_t{meta->n_block_hashes} * sizeof(BlockHashEntry)},
                {meta->code_store_offset, uint64_t{meta->code_store_offset} + meta->code_store_size},
            };
            for (size_t i = 0; i < std::size(sections); ++i) {
                for (size_t j = i + 1; j < std::size(sections); ++j) {
                    const Section& a = sections[i];
                    const Section& b = sections[j];
                    if (a.lo < a.hi && b.lo < b.hi && a.lo < b.hi && b.lo < a.hi) [[unlikely]] {
                        sys_println("DirectState: prestate sections overlap");
                        return false;
                    }
                }
            }
        }

        if (meta->n_accounts > 0) {
            const auto* mhdr = reinterpret_cast<const MphfMapHeader*>(
                blob.data() + meta->prestate_offset);
            const uint8_t* mbase = reinterpret_cast<const uint8_t*>(mhdr);
            const uint8_t* data = mbase + mhdr->data_offset;
            const auto* slot_offsets = reinterpret_cast<const uint32_t*>(
                mbase + mhdr->slot_offsets_offset);
            // Account-specific, on top of validate_mphf<20>: 8-alignment for the in-place
            // Account, and the Account plus its inline slots must fit in the body its
            // header declares.
            auto check_entry = [&](uint64_t off) -> bool {
                if ((off % alignof(Account)) != 0) [[unlikely]] {
                    sys_println("DirectState: addr-map entry misaligned for Account");
                    return false;
                }
                uint64_t body_len; std::memcpy(&body_len, data + off, 8);
                if (body_len < sizeof(Account)) [[unlikely]] {
                    sys_println("DirectState: addr-map entry body smaller than Account");
                    return false;
                }
                const auto* acc = reinterpret_cast<const Account*>(data + off + 8u);
                const uint64_t slots_bytes = static_cast<uint64_t>(acc->slot_count) * sizeof(Slot);
                if (slots_bytes > body_len - sizeof(Account)) [[unlikely]] {
                    sys_println("DirectState: addr-map entry slots exceed body");
                    return false;
                }
                return true;
            };
            for (uint32_t i = 0; i < mhdr->n_keys; ++i) {
                const uint32_t off = slot_offsets[i];
                if (off == 0) continue;
                if (!check_entry(off)) [[unlikely]]
                    return false;
            }
            if (mhdr->collisions_size > 0) {
                const auto* entries = reinterpret_cast<const MphfCollisionEntry*>(
                    mbase + mhdr->collisions_offset);
                const uint32_t n_coll = mhdr->collisions_size /
                                        static_cast<uint32_t>(sizeof(MphfCollisionEntry));
                for (uint32_t i = 0; i < n_coll; ++i) {
                    if (!check_entry(entries[i].offset)) [[unlikely]]
                        return false;
                }
            }
        }
        return true;
    }

    // The node store is the third MphfMap this class builds. Checked here so every
    // caller of the constructor is covered, not only load_flat_bundle.
    bool validate_nodestore_layout(std::span<const uint8_t> ns) noexcept {
        if (ns.empty()) return true;
        if ((reinterpret_cast<uintptr_t>(ns.data()) % alignof(MphfMapHeader)) != 0) [[unlikely]] {
            sys_println("DirectState: node store not 8-byte aligned");
            return false;
        }
        if (ns.size() > UINT32_MAX) [[unlikely]] {
            sys_println("DirectState: node store larger than an MphfMap region");
            return false;
        }
        return validate_mphf<32>(ns, 0, static_cast<uint32_t>(ns.size()), kMphfNodeStoreMagic);
    }

    inline const PreStateMeta* validate_or_abort(std::span<const uint8_t> v) noexcept {
        if (!validate_prestate_layout(v)) [[unlikely]] {
            std::abort();
        }
        return reinterpret_cast<const PreStateMeta*>(v.data());
    }

    // Balance is stored native-endian — see pre_state.cpp::rlp_into.
    inline void store_be_u256(uint8_t (&out)[32], const intx::uint256& v) noexcept {
        std::memcpy(out, &v, 32);
    }

    inline intx::uint256 load_be_u256(const uint8_t (&in)[32]) noexcept {
        intx::uint256 v;
        std::memcpy(&v, in, 32);
        return v;
    }

    inline void copy32(uint8_t (&dst)[32], const evmc::bytes32& src) noexcept {
        std::memcpy(dst, src.bytes, 32);
    }

    /// The slot std::lower_bound finds for `key` (memcmp order) if it holds `key`, else null.
    /// lower_bound's position is that of the last probe that moved left, so the equality of
    /// that comparison answers without a second compare. With strict alignment (rv32 Airbender)
    /// memcmp is a call per probe; the slot keys are 8-aligned, and a word-aligned key, the
    /// usual case, is compared a word at a time inline instead.
    template <typename S>
    [[gnu::always_inline]] inline S* find_slot(S* first, uint32_t n, const evmc::bytes32& key) noexcept {
        auto len = static_cast<std::ptrdiff_t>(n);
#if defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32
        if ((reinterpret_cast<uintptr_t>(key.bytes) & 3) == 0) [[likely]] {
            typedef uint32_t __attribute__((may_alias)) w32;
            const w32* const k = reinterpret_cast<const w32*>(key.bytes);
            bool eq = false;
            while (len > 0) {
                const std::ptrdiff_t half = len >> 1;
                S* const mid = first + half;
                const w32* const s = reinterpret_cast<const w32*>(mid->key);
                uint32_t a = 0, b = 0;
                int i = 0;
                for (; i < 8; ++i) {
                    a = s[i];
                    b = k[i];
                    if (a != b) break;
                }
                if (i == 8) {
                    len = half;
                    eq = true;
                    continue;
                }
                // Little-endian words: the first differing byte is the lowest nonzero byte of
                // a ^ b and the bytes below it are equal, so a and b masked up to the end of that
                // byte order as memcmp does (rv32im has no byte swap).
                const uint32_t d = a ^ b;
                const uint32_t m = (d & 0xffu)       ? 0xffu
                                   : (d & 0xffffu)   ? 0xffffu
                                   : (d & 0xffffffu) ? 0xffffffu
                                                     : ~uint32_t{0};
                if ((a & m) < (b & m)) {
                    first = mid + 1;
                    len = len - half - 1;
                } else {
                    len = half;
                    eq = false;
                }
            }
            return eq ? first : nullptr;
        }
#endif
        int last = 1;
        while (len > 0) {
            const std::ptrdiff_t half = len >> 1;
            S* const mid = first + half;
            const int c = std::memcmp(mid->key, key.bytes, 32);
            if (c < 0) {
                first = mid + 1;
                len = len - half - 1;
            } else {
                len = half;
                last = c;
            }
        }
        return last == 0 ? first : nullptr;
    }

    /// Whether slot key `a` sorts before slot key `b` (memcmp order), the order find_slot() searches in.
    /// Both are 8-aligned, as every slot is; with strict alignment (rv32 Airbender) they are compared a
    /// word at a time inline, as find_slot() does, instead of by a call to memcmp.
    [[gnu::always_inline]] inline bool key_below(const uint8_t* a, const uint8_t* b) noexcept {
        return ::zilkworm::lt_bytes32(a, b);
    }

    // SOUNDNESS-CRITICAL: the entries of an MphfMap must tile its data section exactly as the
    // MphfBuilder lays them out — contiguous from offset 8 (the reserved sentinel it leaves so
    // slot_offsets[idx] == 0 means "empty"), each 8-aligned, with no gaps and no overlaps.
    // find() and for_each() read bodies in place and sanitize() and the EVM write through the
    // addr-map bodies, so an entry whose body overlapped another's would let a write into one
    // change the other after it was bound. Checked once, before anything is written; validate_mphf
    // has already bounded every entry inside the data region, so each [len] read here is in range.
    [[nodiscard]] bool mphf_entries_tile(const MphfMap& m) {
        if (!m.valid() || m.n_keys() == 0) return true;
        std::vector<uint32_t> offsets;
        offsets.reserve(m.n_keys());
        m.for_each_offset([&](uint64_t off) { offsets.push_back(static_cast<uint32_t>(off)); });
        std::sort(offsets.begin(), offsets.end());
        const uint8_t* const data = m.data_base();
        uint64_t expect = 8u;  // data[0..8) is the sentinel the builder reserves
        for (const uint32_t off : offsets) {
            if (off != expect) return false;  // a gap, an overlap, or a misaligned start
            const uint64_t body_len = load_u64_le(data + off);
            expect = off + mphf_align8(static_cast<uint32_t>(8u + body_len));
        }
        return expect == m.data_size();
    }

}  // namespace

namespace detail {
    // Forces single-pass linkers to pull this TU when direct_state_builder.cpp is.
    std::array<uint8_t, 32> keccak_addr(const evmc::address& addr) noexcept {
        const auto h = silkworm::keccak256(ByteView{addr.bytes, 20});
        std::array<uint8_t, 32> out;
        std::memcpy(out.data(), h.bytes, 32);
        return out;
    }
}  // namespace detail

DirectState::DirectState(std::span<uint8_t> prestate_bytes) noexcept
    : DirectState{prestate_bytes, std::span<uint8_t>{}} {}

// Both layouts are validated before any field is read or any MphfMap is built.
// On failure it aborts; future wiring will route `false` to a 0-gas proof.
DirectState::DirectState(std::span<uint8_t> prestate_bytes,
                         std::span<uint8_t> nodestore_bytes) noexcept
    : prestate_view_{prestate_bytes},
      pre_state_meta_{validate_or_abort(prestate_view_)},
      pre_state_map_{pre_state_meta_->n_accounts > 0
                         ? reinterpret_cast<MphfMapHeader*>(prestate_view_.data() + pre_state_meta_->prestate_offset)
                         : nullptr},
      code_store_map_{pre_state_meta_->code_store_size > 0
                          ? reinterpret_cast<MphfMapHeader*>(prestate_view_.data() + pre_state_meta_->code_store_offset)
                          : nullptr},
      addr_hashes_{reinterpret_cast<const AddrHashEntry*>(prestate_view_.data() + pre_state_meta_->addr_hashes_offset), pre_state_meta_->n_accounts},
      block_hashes_{reinterpret_cast<const BlockHashEntry*>(prestate_view_.data() + pre_state_meta_->block_hashes_offset), pre_state_meta_->n_block_hashes} {
    if (!nodestore_bytes.empty()) {
        if (!validate_nodestore_layout(nodestore_bytes)) [[unlikely]] {
            std::abort();
        }
        node_store_map_.reset(reinterpret_cast<MphfMapHeader*>(nodestore_bytes.data()));
        node_verified_.assign((node_store_map_.data_size() / 8 + 31) / 32, 0u);
#if USE_HASH_KEY
        // The states are written before they are read (verify_and_snap()); only the tags need clearing.
        walk_states_.reset(new kprefix::StateRow[kprefix::kAddrRows]);
        walk_tags_.reset(new const uint8_t*[kprefix::kAddrRows]());
        walk_sb_.reset(new uint8_t[kprefix::kAddrRows]());
#endif
    }
    reserve_block_maps_();
}

void DirectState::reserve_block_maps_() noexcept {
    created_accounts_.reserve(256);
    overflow_slots_.reserve(128);
    absent_reads_.reserve(1024);
    created_code_.reserve(64);
    touched_.reserve(512);
    headers_.reserve(256);
}

// Rebuilds typed sub-views; blob bytes are caller-owned and pointer-stable.
DirectState::DirectState(DirectState&& other) noexcept
    : prestate_view_{other.prestate_view_} {
    pre_state_meta_ = reinterpret_cast<const PreStateMeta*>(prestate_view_.data());
    if (pre_state_meta_->n_accounts > 0) {
        pre_state_map_.reset(reinterpret_cast<MphfMapHeader*>(prestate_view_.data() + pre_state_meta_->prestate_offset));
    }
    addr_hashes_ = {reinterpret_cast<const AddrHashEntry*>(prestate_view_.data() + pre_state_meta_->addr_hashes_offset),
                    pre_state_meta_->n_accounts};
    block_hashes_ = {reinterpret_cast<const BlockHashEntry*>(prestate_view_.data() + pre_state_meta_->block_hashes_offset),
                     pre_state_meta_->n_block_hashes};
    if (pre_state_meta_->code_store_size > 0) {
        code_store_map_.reset(reinterpret_cast<MphfMapHeader*>(prestate_view_.data() + pre_state_meta_->code_store_offset));
    }
#if ZILK_SEAL_CODE_STORE
    code_store_sealed_ = std::exchange(other.code_store_sealed_, false);
    sealed_code_index_ = std::move(other.sealed_code_index_);
#endif
    node_store_map_ = other.node_store_map_;
    node_verified_ = std::move(other.node_verified_);
#if USE_HASH_KEY
    recovered_accounts_ = std::move(other.recovered_accounts_);
    recovered_slots_ = std::move(other.recovered_slots_);
    recovery_ended_ = other.recovery_ended_;
    walk_states_ = std::move(other.walk_states_);
    walk_tags_ = std::move(other.walk_tags_);
    walk_sb_ = std::move(other.walk_sb_);
#endif

    created_accounts_ = std::move(other.created_accounts_);
    overflow_slots_ = std::move(other.overflow_slots_);
    wiped_storage_ = std::move(other.wiped_storage_);
    absent_reads_ = std::move(other.absent_reads_);
    created_code_ = std::move(other.created_code_);
    created_code_collisions_ = std::move(other.created_code_collisions_);
    headers_ = std::move(other.headers_);
#ifdef HOST_EXEC
    created_block_hashes_ = std::move(other.created_block_hashes_);
    rebase_acct_ = other.rebase_acct_;
    flat_slots_ = std::move(other.flat_slots_);
    flat_probed_ = std::move(other.flat_probed_);
    flat_resident_ = std::move(other.flat_resident_);
#endif
    ancestor_missing_ = other.ancestor_missing_;
#ifdef HOST_EXEC
    ancestor_missing_number_ = other.ancestor_missing_number_;
#endif
    ancestors_ = std::move(other.ancestors_);
    ancestors_number_ = other.ancestors_number_;
    ancestors_end_ = other.ancestors_end_;
    witness_incomplete_ = other.witness_incomplete_;
    require_block_hash_headers_ = other.require_block_hash_headers_;
    touched_ = std::move(other.touched_);
    changed_addresses_journal_ = std::move(other.changed_addresses_journal_);
    changed_storage_journal_ = std::move(other.changed_storage_journal_);
    multi_block_ = other.multi_block_;
    other.prestate_view_ = {};
    other.pre_state_meta_ = nullptr;
    other.pre_state_map_ = {};
    other.node_store_map_ = {};
    other.addr_hashes_ = {};
    other.block_hashes_ = {};
    other.code_store_map_ = {};
}

#if ZILK_SEAL_CODE_STORE
DirectState::~DirectState() {
    // The blob may be freed and its memory reused next (not on the guest, whose heap never reuses
    // a byte), and other bytes there need not stay zero.
    if (code_store_sealed_) evmone::baseline::set_in_place_code_region(nullptr, nullptr);
}
#endif

evmc::bytes32 DirectState::read_storage(const evmc::address& addr,
                                        const evmc::bytes32& key) const noexcept {
    // Materializing: a storage read must leave the same record an account read
    // does. Only blob records carry inline slots; overlay records fall through.
    return read_storage(*observe_account_(addr), addr, key);
}

evmc::bytes32 DirectState::read_storage(const Account& pa, const evmc::address& addr,
                                        const evmc::bytes32& key) const noexcept {
    if (pa.slot_count > 0) {
        if (pa.deleted) [[unlikely]]
            return {};
        if (const Slot* s = find_slot(slots_for(pa).data(), pa.slot_count, key)) {
            return std::bit_cast<evmc::bytes32>(s->current);
        }
    }

    if (const evmc::bytes32* v = overflow_slot_(addr, key)) return *v;
#ifdef HOST_EXEC
    if (db_ != nullptr) {
        if (!pa.deleted && probed_slot_insert_(addr, key)) {
            evmc::bytes32 v{};
            db_->get_storage(addr, key, v);  // absent leaves v zero
            if (recorder_ != nullptr) recorder_->note_storage(addr, key, v);
            // Recorded even when zero: the read still has to be provable, and
            // the zero-write rule below keys off the pre-block value.
            set_initial_slot_(addr, key, v);
            if (!evmc::is_zero(v)) set_overflow_slot_(addr, key, v);
            return v;
        }
        // The host's reads are recorded above and proven by its own fold of the DB's trie: a slot the DB
        // does not hold reads as zero here with no AbsentRead note.
        return {};
    }
#endif
#if USE_HASH_KEY
    if (!pa.deleted) {
        if (const auto* rs = recover_slot_from_nodestore(pa, addr, key); rs != nullptr) {
            return rs->current;  // zero where the walk showed the key absent
        }
    }
#endif
    if (!pa.deleted) note_absent_read_(pa, key);
    return {};
}

// SOUNDNESS-CRITICAL: a slot the witness does not carry reads as zero, and only check_root's walk of the
// key, against the storage root the zero was read under, shows that the witness did not leave it out.
// Under the empty root (no storage; a record created or revived by the block) every key is absent. The
// root of a pre-state record is the one its account leaf commits to until the block wipes its storage,
// which hands its reads over with its witness slots (note_wiped_storage_). Out of line: read_storage() is
// on the SLOAD path, and some 840 of its reads per block come here.
[[gnu::noinline]] void DirectState::note_absent_read_(const Account& pa, const evmc::bytes32& key) const {
    if (eq_hash32(std::assume_aligned<8>(pa.storage_root), kEmptyRoot.bytes)) return;
    absent_reads_.push_back({key, pa.absent_reads});
    pa.absent_reads = static_cast<uint32_t>(absent_reads_.size());
}

// "Not in state" is a materialized record, not a null pointer: the read itself
// must be provable (non-membership) at root-check time.
Account* DirectState::materialize_absent_account_(const evmc::address& addr) const {
#ifdef HOST_EXEC
    // The one place a DB read enters the account path. Because observe_account_
    // and find_or_create_account both route here, this single hook gives
    // read_code / read_storage / has_storage / get_balance / get_nonce and every
    // mutating accessor their DB backing with no call-site changes.
    if (db_ != nullptr && probed_insert_(addr)) {
        Account rec{};
        if (db_->get_account(addr, rec)) {
            // rec.acc_rlp_buf now holds the PRE-block leaf RLP (seam A).
            if (recorder_ != nullptr) recorder_->note_account(addr, rec);
            resident_insert_(addr);
            return &created_accounts_.emplace(addr, rec).first->second;
        }
        if (recorder_ != nullptr) recorder_->note_absent_account(addr);
    }
#endif
    Account fresh{};
    std::memcpy(fresh.addr, addr.bytes, 20);
    copy32(fresh.code_hash, kEmptyHash);
    copy32(fresh.storage_root, kEmptyRoot);
    fresh.deleted = true;
    auto [ins, _] = created_accounts_.emplace(addr, fresh);
    return &ins->second;
}

#ifdef HOST_EXEC

// The account as evmone's StateView would answer it, plus whether any slot of
// it is held in memory -- has_storage's answer, which a materializing read
// computes exactly this way: from the record, then the overlays. A record from
// the database carries no inline slots (slot_count 0), so there the record's
// pre-block storage root answers, as has_storage consults it too
// (direct_state.hpp) -- the two must agree, or the hold check would refuse a
// capture whose execution saw the record's root.
static evmone::state::StateView::Account view_of_(const Account& pa, bool has_storage) noexcept {
    intx::uint256 balance;
    std::memcpy(&balance, pa.balance, 32);
    evmc::bytes32 code_hash;
    std::memcpy(code_hash.bytes, pa.code_hash, 32);
    return evmone::state::StateView::Account{.nonce = pa.nonce,
                                  .balance = balance,
                                  .code_hash = code_hash,
                                  .has_storage = has_storage};
}

ProbeJournal::Acc& DirectState::peek_account_ref(const evmc::address& addr) noexcept {
    ProbeJournal& j = probe_journal_;
    if (const auto it = j.index.find(addr); it != j.index.end()) return j.accs[it->second];
    ProbeJournal::Acc acc;
    acc.addr = addr;
    const Account* pa = find_pre_account_unchecked(addr);
    if (pa == nullptr) pa = find_created_account(addr);
    if (pa != nullptr) {
        // The state holds it: the answer is the record's, and nothing is
        // committed -- the account was recorded when it first arrived.
        acc.known = true;
        acc.exists = !pa->deleted;
        // has_storage as the execution's view answers it (zilkworm #53: by the storage root, then what the
        // block wrote under an empty one), so that the check compares like with like.
        if (acc.exists) acc.view = view_of_(*pa, has_storage(addr, *pa));
    } else if (db_ != nullptr) {
        // The database answers, into the journal: no db_probed_ mark, no
        // db_resident_, no created record, no recorder note. A read of this
        // account the real execution makes still goes through
        // materialize_absent_account_, which records it.
        if (db_->get_account(addr, acc.rec)) {
            acc.exists = true;
            // A record the block has not touched: has_storage is its storage root's answer (zilkworm #53,
            // with the host's all-zero root read as none), which a first touch would give it too.
            evmc::bytes32 root;
            std::memcpy(root.bytes, acc.rec.storage_root, 32);
            acc.view = view_of_(acc.rec, root != kEmptyRoot && !evmc::is_zero(root));
        }
    }
    j.accs.push_back(std::move(acc));
    j.index.emplace(j.accs.back().addr, static_cast<uint32_t>(j.accs.size() - 1));
    return j.accs.back();
}

//! The const view of a peek, for the check's comparisons: the same entry, and
//! (like every reference into the journal) valid only until the next peek.
const ProbeJournal::Acc& DirectState::peek_account(const evmc::address& addr) noexcept {
    return peek_account_ref(addr);
}

//! The position in the journal of the account's entry, for the slot entries.
uint32_t DirectState::peek_account_at(const evmc::address& addr) noexcept {
    return static_cast<uint32_t>(probe_journal_.index.find(addr)->second);
}

evmc::bytes32 DirectState::peek_storage(const evmc::address& addr, const evmc::bytes32& key) noexcept {
    // read_storage's resolution, minus every write. The account is peeked
    // first because a first touch of the slot materializes it too
    // (read_storage's observe_account_), so its record is what the commit
    // must record beside the slot's.
    const ProbeJournal::Acc& acc = peek_account(addr);
    const uint32_t acc_at = peek_account_at(addr);
    if (!acc.known) {
        // Loaded (or absent): only the database can answer, and only for an
        // account it has -- a first touch of an absent account materializes it
        // as deleted and answers zero without asking for the slot.
        if (!acc.exists || db_ == nullptr) return {};
        evmc::bytes32 v{};
        db_->get_storage(addr, key, v);
        probe_journal_.slots.push_back(ProbeJournal::Slot{acc_at, key, v, true});
        return v;
    }
    const Account* pa = find_pre_account_unchecked(addr);
    if (pa == nullptr) pa = find_created_account(addr);
    if (pa->deleted) [[unlikely]]
        return {};
    if (pa->slot_count > 0) {
        const auto storage_slots = slots_for(*pa);
        auto it = std::lower_bound(storage_slots.cbegin(), storage_slots.cend(), key,
                                   [](const Slot& s, const evmc::bytes32& k) {
                                       return std::memcmp(s.key, k.bytes, 32) < 0;
                                   });
        if (it != storage_slots.cend() && eq_hash32(it->key, key.bytes)) {
            return std::bit_cast<evmc::bytes32>(it->current);
        }
    }
    if (const evmc::bytes32* v = overflow_slot_(addr, key)) return *v;
    if (db_ == nullptr) return {};
    if (probed_slot_contains_(addr, key)) {
        // Asked of the database before this block: nothing to record (it was
        // recorded then), and the value a non-zero answer would have put in
        // the overlays is answered above. What is left is a zero.
        return {};
    }
    evmc::bytes32 v{};
    db_->get_storage(addr, key, v);
    probe_journal_.slots.push_back(ProbeJournal::Slot{acc_at, key, v, true});
    return v;
}

ByteView DirectState::peek_code(const evmc::address& addr) noexcept {
    // read_code's resolution, minus every write. The account is peeked first:
    // a first touch of the code materializes it too (read_code's
    // observe_account_), even when the account is reached only through it. The
    // answer is memoized on the account's journal entry: a capture can ask for
    // an account's code more than once, and the answer is one read's.
    ProbeJournal& j = probe_journal_;
    ProbeJournal::Acc& acc = peek_account_ref(addr);
    if (acc.code_asked) return acc.code_bytes;
    acc.code_asked = true;
    if (!acc.exists) return {};
    const Account* pa = nullptr;
    if (acc.known) {
        pa = find_pre_account_unchecked(addr);
        if (pa == nullptr) pa = find_created_account(addr);
    } else {
        pa = &acc.rec;
    }
    if (pa->code_store_len > 0) {
        if (pa->code_store_offset == kCreatedCodeOffset) [[unlikely]] {
            const auto& h = *reinterpret_cast<const evmc::bytes32*>(pa->code_hash);
            const uint64_t k8 = hash_key8(h);
            if (auto it = created_code_.find(k8); it != created_code_.end() &&
                                                  std::memcmp(it->second.full_hash.bytes, h.bytes, 32) == 0) [[likely]] {
                acc.code_bytes = ByteView{it->second.bytes.data(), it->second.bytes.size()};
                return acc.code_bytes;
            }
            if (auto cit = created_code_collisions_.find(h); cit != created_code_collisions_.end()) {
                acc.code_bytes = ByteView{cit->second.data(), cit->second.size()};
                return acc.code_bytes;
            }
            return {};
        }
        acc.code_bytes = code_for(*pa);
        return acc.code_bytes;
    }
    if (eq_hash32(pa->code_hash, kEmptyHash.bytes)) return {};  // read_code: no hash, no code, no database read
    const auto& ch = *reinterpret_cast<const evmc::bytes32*>(pa->code_hash);
    acc.code_hash = ch;
    if (const auto it = j.code_index.find(ch); it != j.code_index.end()) {
        // Another account of the same bytes was peeked before: the database
        // answered once, and its answer is what this account's code is.
        const ProbeJournal::Acc& first = j.accs[it->second];
        acc.code_from_db = first.code_from_db;
        acc.code_bytes = first.code_bytes;
        return acc.code_bytes;
    }
    if (const auto it = host_code_cache_.find(ch); it != host_code_cache_.end()) {
        // Recorded when the cache was filled.
        acc.code_bytes = ByteView{it->second.data(), it->second.size()};
        return acc.code_bytes;
    }
    if (db_ == nullptr) return {};
    const ByteView code = db_->get_code(ch);
    if (!code.empty()) {
        acc.code_from_db = true;
        acc.code_bytes = code;
        j.code_index.emplace(ch, static_cast<uint32_t>(&acc - j.accs.data()));
    }
    return code;
}

void DirectState::commit_probe_journal() noexcept {
    if (rebase_acct_) {
        commit_probe_journal_flat_();
    } else {
        commit_probe_journal_nested_();
    }
}

void DirectState::commit_probe_journal_nested_() noexcept {
    ProbeJournal& j = probe_journal_;
    using P = ProbeProfile;
    const auto clock_now = []() noexcept { return std::chrono::steady_clock::now(); };
    const bool prof = P::on.load(std::memory_order_relaxed);
    const auto p_t0 = clock_now();
    uint64_t p_acc_ins = 0, p_acc_rec = 0, p_slot_maps = 0, p_slot_rec = 0, p_code_rec = 0, p_code_cache = 0;
    const auto span = [](auto a, auto b) noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count());
    };
    for (auto& acc : j.accs) {
        if (acc.known) continue;
        // Materialized since the probe (nothing does, between the check and
        // this commit -- but a twin record is as good as the probe's own):
        // its first touch recorded it.
        const auto p_a0 = clock_now();
        if (!db_probed_.insert(acc.addr).second) {
            p_acc_ins += span(p_a0, clock_now());
            continue;
        }
        const auto p_r0 = clock_now();
        if (acc.exists) {
            if (recorder_ != nullptr) recorder_->note_account(acc.addr, acc.rec);
        } else {
            if (recorder_ != nullptr) recorder_->note_absent_account(acc.addr);
        }
        const auto p_r1 = clock_now();
        p_acc_rec += span(p_r0, p_r1);
        if (acc.exists) {
            db_resident_.insert(acc.addr);
            created_accounts_.emplace(acc.addr, std::move(acc.rec));
        } else {
            Account fresh{};
            std::memcpy(fresh.addr, acc.addr.bytes, 20);
            copy32(fresh.code_hash, kEmptyHash);
            copy32(fresh.storage_root, kEmptyRoot);
            fresh.deleted = true;
            created_accounts_.emplace(acc.addr, fresh);
        }
        p_acc_ins += span(p_a0, p_r0) + span(p_r1, clock_now());
    }
    // The three per-address containers, resolved once per journaled account (unordered_map's mapped
    // values are pointer-stable, so the pointers survive the outer inserts of later slots).
    struct SlotOuter {
        FlatHashSet<evmc::bytes32>* probed{nullptr};
        FlatHashMap<evmc::bytes32, evmc::bytes32>* initial{nullptr};
        FlatHashMap<evmc::bytes32, evmc::bytes32>* overflow{nullptr};
    };
    const auto p_sm0 = clock_now();
    std::vector<SlotOuter> outer(j.accs.size());
    p_slot_maps += span(p_sm0, clock_now());
    for (const auto& s : j.slots) {
        if (!s.from_db) continue;
        const auto p_s0 = clock_now();
        SlotOuter& o = outer[s.acc];
        const evmc::address& addr = j.accs[s.acc].addr;
        if (o.probed == nullptr) {
            o.probed = &db_probed_slots_[addr];
            o.initial = &db_initial_slots_[addr];
            o.overflow = &overflow_slots_[addr];
        }
        if (!o.probed->insert(s.key).second) {  // recorded on its first touch
            p_slot_maps += span(p_s0, clock_now());
            continue;
        }
        const auto p_s1 = clock_now();
        if (recorder_ != nullptr) recorder_->note_storage(addr, s.key, s.value);
        const auto p_s2 = clock_now();
        p_slot_rec += span(p_s1, p_s2);
        // Recorded even when zero: the read still has to be provable, and the
        // zero-write rule below keys off the pre-block value.
        (*o.initial)[s.key] = s.value;
        if (!evmc::is_zero(s.value)) (*o.overflow)[s.key] = s.value;
        p_slot_maps += span(p_s0, p_s1) + span(p_s2, clock_now());  // outer + guard + the two inner maps
    }
    for (const auto& acc : j.accs) {
        if (!acc.code_from_db) continue;
        const auto p_c0 = clock_now();
        if (recorder_ != nullptr) recorder_->note_code(acc.code_hash, acc.code_bytes);
        const auto p_c1 = clock_now();
        p_code_rec += span(p_c0, p_c1);
        // Interned: the mdbx view dies with its transaction, and evmone
        // expects the bytes to outlive the call.
        auto [it, ins] = host_code_cache_.try_emplace(acc.code_hash);
        if (ins) it->second.assign(acc.code_bytes.data(), acc.code_bytes.size());
        p_code_cache += span(p_c1, clock_now());
    }
    j.clear();
    if (prof) {
        P::ns[P::kAccIns].fetch_add(p_acc_ins, std::memory_order_relaxed);
        P::ns[P::kAccRec].fetch_add(p_acc_rec, std::memory_order_relaxed);
        P::ns[P::kSlotMaps].fetch_add(p_slot_maps, std::memory_order_relaxed);
        P::ns[P::kSlotRec].fetch_add(p_slot_rec, std::memory_order_relaxed);
        P::ns[P::kCodeRec].fetch_add(p_code_rec, std::memory_order_relaxed);
        P::ns[P::kCodeCache].fetch_add(p_code_cache, std::memory_order_relaxed);
        P::ns[P::kTotal].fetch_add(span(p_t0, clock_now()), std::memory_order_relaxed);
        P::n[P::kTotal].fetch_add(1, std::memory_order_relaxed);
    }
}

void DirectState::commit_probe_journal_flat_() noexcept {
    ProbeJournal& j = probe_journal_;
    using P = ProbeProfile;
    const auto clock_now = []() noexcept { return std::chrono::steady_clock::now(); };
    const bool prof = P::on.load(std::memory_order_relaxed);
    const auto p_t0 = clock_now();
    uint64_t p_acc_ins = 0, p_acc_rec = 0, p_slot_maps = 0, p_slot_rec = 0, p_code_rec = 0, p_code_cache = 0;
    const auto span = [](auto a, auto b) noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count());
    };
    for (auto& acc : j.accs) {
        if (acc.known) continue;
        const auto p_a0 = clock_now();
        if (!flat_probed_.insert(acc.addr)) {
            p_acc_ins += span(p_a0, clock_now());
            continue;
        }
        const auto p_r0 = clock_now();
        if (acc.exists) {
            if (recorder_ != nullptr) recorder_->note_account(acc.addr, acc.rec);
        } else {
            if (recorder_ != nullptr) recorder_->note_absent_account(acc.addr);
        }
        const auto p_r1 = clock_now();
        p_acc_rec += span(p_r0, p_r1);
        if (acc.exists) {
            flat_resident_.insert(acc.addr);
            created_accounts_.emplace(acc.addr, std::move(acc.rec));
        } else {
            Account fresh{};
            std::memcpy(fresh.addr, acc.addr.bytes, 20);
            copy32(fresh.code_hash, kEmptyHash);
            copy32(fresh.storage_root, kEmptyRoot);
            fresh.deleted = true;
            created_accounts_.emplace(acc.addr, fresh);
        }
        p_acc_ins += span(p_a0, p_r0) + span(p_r1, clock_now());
    }
    uint32_t last_acc = UINT32_MAX;
    ProbeLeaf* acc_leaf = nullptr;
    for (const auto& s : j.slots) {
        if (!s.from_db) continue;
        const evmc::address& addr = j.accs[s.acc].addr;
        if (s.acc != last_acc) {  // the journal groups a capture's slots by account
            last_acc = s.acc;
            acc_leaf = &flat_slots_.leaf_for(addr);
        }
        const auto p_s0 = clock_now();
        if (!acc_leaf->probe(s.key, s.value)) {  // recorded on its first touch
            p_slot_maps += span(p_s0, clock_now());
            continue;
        }
        const auto p_s1 = clock_now();
        if (recorder_ != nullptr) recorder_->note_storage(addr, s.key, s.value);
        const auto p_s2 = clock_now();
        p_slot_rec += span(p_s1, p_s2);
        // probe() recorded the pre-block value beside the probed mark, and the overlay value
        // when non-zero -- both the same values the nested containers hold.
        p_slot_maps += span(p_s0, p_s1) + span(p_s2, clock_now());
    }
    for (const auto& acc : j.accs) {
        if (!acc.code_from_db) continue;
        const auto p_c0 = clock_now();
        if (recorder_ != nullptr) recorder_->note_code(acc.code_hash, acc.code_bytes);
        const auto p_c1 = clock_now();
        p_code_rec += span(p_c0, p_c1);
        // Interned: the mdbx view dies with its transaction, and evmone
        // expects the bytes to outlive the call.
        auto [it, ins] = host_code_cache_.try_emplace(acc.code_hash);
        if (ins) it->second.assign(acc.code_bytes.data(), acc.code_bytes.size());
        p_code_cache += span(p_c1, clock_now());
    }
    j.clear();
    if (prof) {
        P::ns[P::kAccIns].fetch_add(p_acc_ins, std::memory_order_relaxed);
        P::ns[P::kAccRec].fetch_add(p_acc_rec, std::memory_order_relaxed);
        P::ns[P::kSlotMaps].fetch_add(p_slot_maps, std::memory_order_relaxed);
        P::ns[P::kSlotRec].fetch_add(p_slot_rec, std::memory_order_relaxed);
        P::ns[P::kCodeRec].fetch_add(p_code_rec, std::memory_order_relaxed);
        P::ns[P::kCodeCache].fetch_add(p_code_cache, std::memory_order_relaxed);
        P::ns[P::kTotal].fetch_add(span(p_t0, clock_now()), std::memory_order_relaxed);
        P::n[P::kTotal].fetch_add(1, std::memory_order_relaxed);
    }
}

#endif  // HOST_EXEC

void DirectState::set_account_from_diff(Account& pa, uint64_t nonce,
                                        const intx::uint256& balance) noexcept {
    bool changed = false;
    if (pa.nonce != nonce) {
        pa.nonce = nonce;
        changed = true;
    }
    if (load_be_u256(pa.balance) != balance) {
        store_be_u256(pa.balance, balance);
        changed = true;
    }
    if (changed) {
        pa.modified = true;
        // Invalidate acc_rlp_buf cache — forces rlp_into() to re-encode.
        pa.acc_rlp_sroot_off = 0;
    }
}

// Caller guarantees pa.deleted; reset to a fresh account.
bool DirectState::revive_if_deleted_slow(const evmc::address& addr, Account& pa) {
    pa.deleted = false;
    copy32(pa.code_hash, kEmptyHash);
    copy32(pa.storage_root, kEmptyRoot);
    pa.slot_count = 0;  // destruct() noted them for check_root
    pa.code_store_len = 0;
    pa.nonce = 0;
    store_be_u256(pa.balance, intx::uint256{0});
    erase_overflow_address_(addr);
#if USE_HASH_KEY
    recovered_slots_.erase(addr);
#endif
    // db_initial_slots_[addr] is deliberately NOT erased: those slots exist in
    // the pre-block trie, and their deletion still has to reach check_root.
    // Post-EIP-6780 this only fires for same-transaction creations, which are
    // never db_resident_ -- but it is cheap to get right and easy to get wrong.
    // created_code_ is hash-keyed and possibly shared across addresses.
    pa.modified = true;
    pa.acc_rlp_sroot_off = 0;
    return true;
}

void DirectState::set_storage_slot(const evmc::address& addr, Account& pa,
                                   const evmc::bytes32& key, const evmc::bytes32& value) {
    pa.modified = true;
    if (pa.slot_count > 0) {
        if (Slot* s = find_slot(slots_for(pa).data(), pa.slot_count, key)) {
            copy32(s->current, value);
            return;
        }
        // Builder enforces slot_capacity == slot_count, so no in-place insert.
    }

#if USE_HASH_KEY
    // Negative entries fall through to overflow.
    if (auto* r = find_recovered_slot(addr, key); r != nullptr && r->found) {
        r->current = value;
        return;
    }
#endif

    // Zero writes must remove from overflow so storage-trie iteration never
    // sees a stale zero slot.
    if (evmc::is_zero(value)) {
#ifdef HOST_EXEC
        // ...except on the host path, where a slot that was non-zero in the
        // pre-block trie has a leaf that must be DELETED, not merely forgotten.
        // Keeping current == 0 is what makes check_root emit the 0x80 deletion.
        // This is the one place overflow_slots_ may legitimately hold a zero.
        if (db_ != nullptr) {
            if (const evmc::bytes32* init = initial_slot_(addr, key);
                init != nullptr && !evmc::is_zero(*init)) {
                set_overflow_slot_(addr, key, evmc::bytes32{});
                return;
            }
        }
#endif
        erase_overflow_slot_(addr, key);
        return;
    }
    set_overflow_slot_(addr, key, value);
}

void DirectState::apply_code_diff(const evmc::address& addr, Account& pa,
                                  const evmc::bytes& code, const evmc::bytes32* code_hash) {
    if (code.empty()) [[unlikely]] {
        // Empty = a cleared EIP-7702 delegation; the authority's storage survives it.
        copy32(pa.code_hash, kEmptyHash);
        pa.code_store_len = 0;
        pa.modified = true;
        pa.acc_rlp_sroot_off = 0;
        return;
    }

    // Creation is the only transition that wipes storage, and post-London EIP-3541 keeps
    // deployed code off the 0xef prefix, so it can never look like a designation.
    if (!eip7702::is_code_delegated(code)) {
        note_wiped_storage_(pa);
        pa.slot_count = 0;
        // What is left is the empty trie, and what the block writes into it after: a read finds every
        // other key absent there (with USE_HASH_KEY too, whose recovery walks this root), and check_root
        // commits the post-state's storage from it. The pre-state's root went with the wiped storage.
        // (EIP-7610 makes a creation over a non-empty storage root collide, so a block can only get here
        // with the root empty already; DirectState does not rely on it.)
        copy32(pa.storage_root, kEmptyRoot);
        erase_overflow_address_(addr);
#if USE_HASH_KEY
        recovered_slots_.erase(addr);
#endif
    }

    // The hash the EVM's State computed as it set the code, in this guest with the same keccak (evmone's
    // Host::create() and its EIP-7702 delegations): created code is hashed once, not again here. It names the code in
    // the account leaf and in the code stores below, as the hash computed here did.
    const evmc::bytes32 h = code_hash != nullptr ? *code_hash : std::bit_cast<evmc::bytes32>(silkworm::keccak256(code));
#if defined(NO_THREAD_LOCAL) || defined(SP1) || defined(QEMU_DEBUG) || defined(AIRBENDER)
    // The guests take the hash as it is.
#else
    if (code_hash != nullptr && std::bit_cast<evmc::bytes32>(silkworm::keccak256(code)) != h) [[unlikely]]
        fatal("ERROR: apply_code_diff: the diff's code hash is not the code's");
#endif
    std::memcpy(pa.code_hash, h.bytes, 32);
    pa.code_store_len = static_cast<uint32_t>(code.size());

    // Dedup against the witness code_store; otherwise insert into created_code_
    // keyed by key8(hash). key8 collisions spill into created_code_collisions_.
    std::optional<std::span<uint8_t>> b;
#if ZILK_SEAL_CODE_STORE
    // Once sealed, the keys and lengths of the code store are partly zeroed: no lookup by hash,
    // created code goes to created_code_ even if the witness carries the same bytes.
    if (!code_store_sealed_)
#endif
        b = code_store_map_.find<32, 0, &hash_key8>(h.bytes);
    if (b) {
        pa.code_store_offset = static_cast<uint32_t>(b->data() - code_store_map_.data());
    } else {
        pa.code_store_offset = kCreatedCodeOffset;
        const uint64_t k8 = hash_key8(h);
        if (auto [it, inserted] = created_code_.try_emplace(k8); inserted) {
            it->second.full_hash = h;
            it->second.bytes.assign(code.begin(), code.end());
        } else if (bytes_equal<32>(it->second.full_hash.bytes, h.bytes)) {
            // Exact dedup hit (same hash, possibly different addr). Skip insert.
        } else {
            if (auto [cit, cins] = created_code_collisions_.try_emplace(h);
                cins) {
                cit->second.assign(code.begin(), code.end());
            }
        }
    }

    pa.modified = true;
    pa.acc_rlp_sroot_off = 0;
}

intx::uint256 DirectState::get_balance(const evmc::address& addr) const noexcept {
    const auto* pa = lookup_account_(addr);
    if (pa == nullptr || pa->deleted) return 0;
    return load_be_u256(pa->balance);
}

uint64_t DirectState::get_nonce(const evmc::address& addr) const noexcept {
    const auto* pa = lookup_account_(addr);
    if (pa == nullptr || pa->deleted) return 0;
    return pa->nonce;
}

void DirectState::set_balance(const evmc::address& addr, const intx::uint256& value) {
    auto* pa = find_or_create_account(addr);
    revive_if_deleted(addr, *pa);
    bool changed = false;
    if (load_be_u256(pa->balance) != value) {
        store_be_u256(pa->balance, value);
        changed = true;
    }
    if (changed) {
        pa->modified = true;
        pa->acc_rlp_sroot_off = 0;
        journal_address_changed(addr);
    }
    touched_.insert(addr);
}

void DirectState::add_to_balance(const evmc::address& addr, const intx::uint256& addend) {
    auto* pa = find_or_create_account(addr);
    revive_if_deleted(addr, *pa);
    const auto cur = load_be_u256(pa->balance);
    bool changed = false;
    if (addend != 0) {
        store_be_u256(pa->balance, cur + addend);
        changed = true;
    }
    if (changed) {
        pa->modified = true;
        pa->acc_rlp_sroot_off = 0;
        journal_address_changed(addr);
    }
    touched_.insert(addr);
}

void DirectState::subtract_from_balance(const evmc::address& addr, const intx::uint256& subtrahend) {
    auto* pa = find_or_create_account(addr);
    revive_if_deleted(addr, *pa);
    const auto cur = load_be_u256(pa->balance);
    bool changed = false;
    if (subtrahend != 0) {
        store_be_u256(pa->balance, cur - subtrahend);
        changed = true;
    }
    if (changed) {
        pa->modified = true;
        pa->acc_rlp_sroot_off = 0;
        journal_address_changed(addr);
    }
    touched_.insert(addr);
}

void DirectState::set_nonce(const evmc::address& addr, uint64_t nonce) {
    auto* pa = find_or_create_account(addr);
    revive_if_deleted(addr, *pa);
    bool changed = false;
    if (pa->nonce != nonce) {
        pa->nonce = nonce;
        changed = true;
    }
    if (changed) {
        pa->modified = true;
        pa->acc_rlp_sroot_off = 0;
        journal_address_changed(addr);
    }
    touched_.insert(addr);
}

// Out of line: since Cancun no account a block wipes carries witness slots, and inlined into
// apply_state_diff() the record cost its loop 0.31M cycles over the 200-block corpus.
[[gnu::noinline]] void DirectState::note_wiped_storage_(const Account& pa) {
    if (pa.slot_count == 0 && pa.absent_reads == 0) return;
    wiped_storage_.push_back({slots_for(pa), std::bit_cast<evmc::bytes32>(pa.storage_root), pa.absent_reads});
    // Handed over: a destructed record reads nothing, a revived one, or one a deployment wiped, reads under
    // the empty root.
    pa.absent_reads = 0;
}

void DirectState::destruct(const evmc::address& addr) {
    // Flag every record (blob AND overlay twin); none existing means nothing to mask.
    if (auto* pa = find_pre_account_unchecked(addr)) {
        // Once: a deleted record keeps its slots until revive_if_deleted() drops them.
        if (!pa->deleted) note_wiped_storage_(*pa);
        pa->deleted = true;
    }
    if (auto it = created_accounts_.find(addr); it != created_accounts_.end())
        it->second.deleted = true;
    erase_overflow_address_(addr);
#if USE_HASH_KEY
    for (auto& up : recovered_accounts_) {
        if (std::memcmp(up->addr, addr.bytes, sizeof(addr.bytes)) == 0) up->deleted = true;
    }
    recovered_slots_.erase(addr);
#endif
    // created_code_ is hash-keyed and shared across addresses; do not erase here.
    touched_.insert(addr);
    journal_address_changed(addr);
}

bool DirectState::is_deleted(const evmc::address& addr) const noexcept {
    const auto* pa = lookup_account_(addr);
    return pa == nullptr || pa->deleted;
}

bool DirectState::is_empty_account(const evmc::address& addr) const noexcept {
    const auto* pa = lookup_account_(addr);
    if (pa == nullptr || pa->deleted) [[unlikely]]
        return false;
    return pa->nonce == 0 && eq_hash32(pa->code_hash, kEmptyHash.bytes) && load_be_u256(pa->balance) == 0;
}

bool DirectState::is_dead(const evmc::address& addr) const noexcept {
    return is_deleted(addr) || is_empty_account(addr);
}

void DirectState::destruct_dead_among(const FlatHashSet<evmc::address>& addrs) {
    for (const auto& addr : addrs) {
        if (is_dead(addr)) destruct(addr);
    }
}

evmc::bytes32 DirectState::account_storage_root(const evmc::address& addr) const {
    // Merge first-map slots with overflow_slots_ (overflow wins), drop zero
    // values per Yellow-Paper trie semantics.
    std::map<evmc::bytes32, evmc::bytes32> live;

    if (const auto* pa = find_pre_account_unchecked(addr);
        pa != nullptr && !pa->deleted && pa->slot_count > 0) {
        const auto sl = slots_for(*pa);
        for (uint32_t i = 0; i < pa->slot_count; ++i) {
            const auto k = std::bit_cast<evmc::bytes32>(sl[i].key);
            const auto v = std::bit_cast<evmc::bytes32>(sl[i].current);
            if (!evmc::is_zero(v)) live.emplace(k, v);
        }
    }
    for (const auto& [k, v] : overflow_slots_view_(addr)) {
        // Zero-current entries are erased on write, so anything here is live.
        live[k] = v;
    }
#if USE_HASH_KEY
    if (auto it = recovered_slots_.find(addr); it != recovered_slots_.end()) {
        // Keys never collide with flat/overflow (preimage was missing there).
        for (const auto& [k, rs] : it->second) {
            if (rs.found && !evmc::is_zero(rs.current)) live[k] = rs.current;
        }
    }
#endif

    if (live.empty()) return kEmptyRoot;

    std::map<evmc::bytes32, Bytes> storage_rlp;
    Bytes buffer;
    for (const auto& [location, value] : live) {
        const ethash::hash256 hash{silkworm::keccak256({location.bytes, 32})};
        buffer.clear();
        rlp::encode(buffer, zeroless_view(value.bytes));
        storage_rlp[to_bytes32(hash.bytes)] = buffer;
    }

    trie::HashBuilder hb;
    for (const auto& [hash, rlp_bytes] : storage_rlp) {
        hb.add_leaf(trie::unpack_nibbles(hash.bytes), rlp_bytes);
    }
    return hb.root_hash();
}

std::optional<evmc::bytes32> DirectState::state_root_hash() const {
    // HashBuilder requires leaves in keccak(addr) order.
    std::map<evmc::bytes32, Bytes> account_rlp;

    auto emit = [&](const evmc::address& addr, const Account& pa) {
        if (pa.deleted) [[unlikely]]
            return;
        const auto sr = account_storage_root(addr);
        const ethash::hash256 hash{silkworm::keccak256({addr.bytes, 20})};
        account_rlp[to_bytes32(hash.bytes)] = pa.rlp(sr);
    };

    if (pre_state_meta_->n_accounts > 0) {
        auto handle = [&](std::span<const uint8_t> body) {
            const auto* pa = reinterpret_cast<const Account*>(body.data());  // sized by validate_prestate_layout
            evmc::address addr;
            std::memcpy(addr.bytes, pa->addr, 20);
            emit(addr, *pa);
        };
        pre_state_map_.for_each<20>(
            [&](const uint8_t* /*key_ptr*/, std::span<uint8_t> body) {
                handle(std::span<const uint8_t>{body.data(), body.size()});
            });
    }
    for (const auto& [addr, pa] : created_accounts_) {
        emit(addr, pa);
    }
#if USE_HASH_KEY
    // The accounts recovered from the node store are in the state as well, though the witness carries no
    // record of them. No hash of theirs is a key above, see check_root_new_block().
    for (const auto& up : recovered_accounts_) {
        evmc::address addr;
        std::memcpy(addr.bytes, up->addr, sizeof(addr.bytes));
        emit(addr, *up);
    }
#endif

    if (account_rlp.empty()) return kEmptyRoot;

    trie::HashBuilder hb;
    for (const auto& [hash, rlp_bytes] : account_rlp) {
        hb.add_leaf(trie::unpack_nibbles(hash.bytes), rlp_bytes);
    }
    return hb.root_hash();
}

void DirectState::apply_state_diff(const evmone::state::StateDiff& diff) {
    for (const auto& m : diff.modified_accounts) {
        // The handle is the record of get_account(), which find_or_create_account() would return.
#if !defined(AIRBENDER)
        check_account_handle(m.addr, m.view_handle);
#endif
        auto* pa = m.view_handle ? const_cast<Account*>(static_cast<const Account*>(m.view_handle))
                                 : find_or_create_account(m.addr);
        revive_if_deleted(m.addr, *pa);
        journal_address_changed(m.addr);
        if (m.code) apply_code_diff(m.addr, *pa, *m.code, m.code_hash ? &*m.code_hash : nullptr);
        set_account_from_diff(*pa, m.nonce, m.balance);
        for (const auto& [k, v] : m.modified_storage) {
            journal_slot_changed(m.addr, k);
            set_storage_slot(m.addr, *pa, k, v);
        }
    }
    for (const auto& a : diff.deleted_accounts) {
        journal_address_changed(a);
        destruct(a);
    }
}

std::optional<BlockHeader> DirectState::read_header(BlockNum,
                                                    const evmc::bytes32& block_hash) const noexcept {
    const auto it = headers_.find(block_hash);
    if (it == headers_.end()) return std::nullopt;
    return it->second;
}

#if USE_HASH_KEY
bool DirectState::walk_verify_and_snap(const uint8_t* node, size_t size, unsigned blocks,
                                       const uint8_t* want) const noexcept {
    const size_t r = kprefix::addr_row(node);
    return kprefix::verify_and_snap(node, size, walk_states_[r].lanes, walk_tags_[r], walk_sb_[r], blocks, want);
}

// Returned view may alias embedded_scratch.
std::expected<ByteView, DirectState::WalkMiss>
DirectState::walk_nodestore_leaf(const evmc::bytes32& root, const nibbles64& want,
                                 std::array<uint8_t, 32>& embedded_scratch) const {
    if (is_zero_quick(root) || root == kEmptyRoot) return std::unexpected{WalkMiss::kAbsent};

    evmc::bytes32 node_hash = root;
    ByteView node_rlp;
    bool node_is_embedded = false;
    size_t depth = 0;

    for (unsigned guard = 0; guard < 70; ++guard) {
        if (!node_is_embedded) {
            // A full branch verified here keeps the keccak state of its blocks before the slot the key goes
            // through, as check_root's walks keep theirs: an SSTORE after the SLOAD of a key changes that slot, and
            // check_root's fold of the branch then resumes from the state (see take_walk_state()).
            auto rlp = find_node_rlp(node_hash, [&]() noexcept {
                return kprefix::SnapRequest{depth < 64 ? want[depth] : kprefix::kNoSlot, kprefix::kAddrRow};
            });
            if (!rlp) return std::unexpected{WalkMiss::kInvalid};  // witness incomplete
            node_rlp = *rlp;
        }

        auto outer = silkworm::rlp::decode_header(node_rlp);
        if (!outer || !outer->list) return std::unexpected{WalkMiss::kInvalid};
        ByteView nbody = node_rlp.substr(0, outer->payload_length);

        BranchNode br{};
        bool is_leaf = false;
        std::array<uint8_t, 64> ext_path{};
        uint8_t plen = 0;
        ByteView second{};
        const Kind kind = decode_node(nbody, br, is_leaf, ext_path, plen, second);
        if (kind == ::zilkworm::kInvalid) return std::unexpected{WalkMiss::kInvalid};

        if (kind == kBranch) {
            if (depth >= 64) return std::unexpected{WalkMiss::kInvalid};
            const uint8_t nib = want[depth];
            if ((br.mask & (1u << nib)) == 0) return std::unexpected{WalkMiss::kAbsent};  // 0x80 child
            const uint8_t clen = br.child_len[nib];
            ++depth;
            if (clen == 32) {
                // child_ptr set only for 0xa0 hash refs
                const uint8_t* href = br.child_ptr[nib] ? br.child_ptr[nib] : br.child[nib].bytes;
                std::memcpy(node_hash.bytes, href, 32);
                node_is_embedded = false;
            } else {
                std::memcpy(embedded_scratch.data(), br.child[nib].bytes, clen);
                node_rlp = ByteView{embedded_scratch.data(), clen};
                node_is_embedded = true;
            }
            continue;
        }

        if (depth + plen > 64) return std::unexpected{WalkMiss::kInvalid};
        for (uint8_t i = 0; i < plen; ++i) {
            if (want[depth + i] != ext_path[i]) return std::unexpected{WalkMiss::kAbsent};  // path diverges
        }
        depth += plen;

        if (is_leaf) {
            if (depth != 64) return std::unexpected{WalkMiss::kInvalid};
            return second;
        }

        if (second.size() == 32) {
            std::memcpy(node_hash.bytes, second.data(), 32);
            node_is_embedded = false;
        } else {
            if (second.size() > embedded_scratch.size()) return std::unexpected{WalkMiss::kInvalid};
            // memmove: second may already alias embedded_scratch
            std::memmove(embedded_scratch.data(), second.data(), second.size());
            node_rlp = ByteView{embedded_scratch.data(), second.size()};
            node_is_embedded = true;
        }
    }
    return std::unexpected{WalkMiss::kInvalid};
}

const Account*
DirectState::recover_account_from_nodestore(const evmc::address& addr) const {
    if (!node_store_map_.valid() || headers_.empty()) return nullptr;

    // Dedupe: a fresh walk would lose in-place writes and reallocate recovered_accounts_ under live iterators.
    for (const auto& up : recovered_accounts_) {
        if (std::memcmp(up->addr, addr.bytes, sizeof(addr.bytes)) == 0) {
            return up.get();
        }
    }
    if (recovery_ended_) return nullptr;  // a later block: the address is absent, see end_recovery()

    // Account-trie pre-root = parent block's state_root. get_account has no
    // header context here; the highest-numbered header in headers_ is the
    // pre-state parent (ancestors are inserted before execution).
    const BlockHeader* parent = nullptr;
    for (const auto& [h, hdr] : headers_) {
        if (!parent || hdr.number > parent->number) parent = &hdr;
    }
    if (!parent) return nullptr;

    const auto hashed = to_bytes32(keccak256(ByteView{addr.bytes, sizeof(addr.bytes)}).bytes);
    // Never an address the witness carries a record of (sanitize() bound addr_hashes_, ascending, to the
    // records): its lookup missed that record, which only a forged address map does. The absent record the
    // caller materializes for it then clashes with the witness's in check_root, as without USE_HASH_KEY;
    // a recovered one would put a second update for its key into the walk of the account trie.
    if (const auto it = std::lower_bound(addr_hashes_.begin(), addr_hashes_.end(), hashed,
                                         [](const AddrHashEntry& e, const evmc::bytes32& h) {
                                             return std::memcmp(e.addr_hash, h.bytes, 32) < 0;
                                         });
        it != addr_hashes_.end() && std::memcmp(it->addr_hash, hashed.bytes, 32) == 0) [[unlikely]] {
        return nullptr;
    }
    const nibbles64 want = nibbles64::from_bytes32(hashed);

    std::array<uint8_t, 32> embedded_scratch;  // embedded RLP outlives walker-local BranchNode
    const auto leaf = walk_nodestore_leaf(parent->state_root, want, embedded_scratch);
    if (!leaf) {
        if (leaf.error() == WalkMiss::kAbsent) return nullptr;  // valid empty; caller materializes
        [[unlikely]] fatal("ERROR: USE_HASH_KEY: account walk hit missing/malformed node");
    }

    auto acc = std::make_unique<Account>();
    std::memset(acc.get(), 0, sizeof(Account));
    std::memcpy(acc->addr, addr.bytes, sizeof(addr.bytes));
    std::memcpy(acc->storage_root, kEmptyRoot.bytes, 32);
    if (!decode_trie_account(*leaf, *acc)) [[unlikely]]
        fatal("ERROR: USE_HASH_KEY: malformed account leaf RLP");
    if (std::memcmp(acc->code_hash, kEmptyHash.bytes, 32) != 0) {
        // Setting acc->code_store_len is fine here, checked in read_code
        if (auto b = code_entry_by_hash_(acc->code_hash)) {
            acc->code_store_offset = static_cast<uint32_t>(b->data() - code_store_map_.data());
            acc->code_store_len    = static_cast<uint32_t>(b->size() - FlatKv::kPayloadOffset);
        }
    }
    // Snapshot the pre-state leaf RLP before execution mutates the copy (mutators only clear acc_rlp_sroot_off).
    acc->rlp_into_cache();
    sys_println("USE_HASH_KEY: recovered account " +
                to_hex(ByteView{addr.bytes, sizeof(addr.bytes)}, true) +
                " from node-store (preimage missing from keys)");
    // The leaf is already in prev_root; this account is treated as a
    // read-only prestate account (not in addr_hashes / created), so it is
    // intentionally excluded from the state-root recompute updates. Cache
    // the owned copy so the returned pointer outlives the call.
    const Account* ret = acc.get();
    recovered_accounts_.push_back(std::move(acc));
    return ret;
}

const DirectState::RecoveredSlot*
DirectState::recover_slot_from_nodestore(const Account& pa, const evmc::address& addr,
                                         const evmc::bytes32& key) const {
    if (!node_store_map_.valid()) return nullptr;

    if (recovery_ended_) [[unlikely]] {
        // A later block: what was recovered stays, and any other key is absent, see end_recovery().
        const auto it = recovered_slots_.find(addr);
        if (it == recovered_slots_.end()) return nullptr;
        const auto kv = it->second.find(key);
        return kv != it->second.end() ? &kv->second : nullptr;
    }
    auto& per_acct = recovered_slots_[addr];
    if (auto it = per_acct.find(key); it != per_acct.end()) {
        return &it->second;
    }

    const auto sroot = std::bit_cast<evmc::bytes32>(pa.storage_root);
    // A trie with no root has no key: the walk below would say so before reading anything, so the
    // key's hash (a keccak permutation for each new key) is not taken for it.
    if (is_zero_quick(sroot) || sroot == kEmptyRoot) return &per_acct[key];  // negative, as the walk's kAbsent
    const nibbles64 want = nibbles64::from_bytes32(keccak_bytes32(key));
    std::array<uint8_t, 32> embedded_scratch;  // embedded RLP outlives walker-local BranchNode
    const auto leaf = walk_nodestore_leaf(sroot, want, embedded_scratch);
    if (!leaf) {
        if (leaf.error() == WalkMiss::kAbsent) return &per_acct[key];  // negative: walk proved absence
        [[unlikely]] fatal("ERROR: USE_HASH_KEY: slot walk hit missing/malformed node");
    }

    intx::uint256 v;
    ByteView body = *leaf;
    if (!silkworm::rlp::decode(body, v)) [[unlikely]]
        fatal("ERROR: USE_HASH_KEY: malformed slot leaf RLP");
    const auto value = intx::be::store<evmc::bytes32>(v);

    auto& e = per_acct[key];
    e.initial = value;
    e.current = value;
    e.found = true;
    sys_println("USE_HASH_KEY: recovered slot " + to_hex(ByteView{key.bytes, 32}, true) +
                " of account " + to_hex(ByteView{addr.bytes, sizeof(addr.bytes)}, true) +
                " = " + to_hex(ByteView{value.bytes, 32}, true) +
                " from node-store (preimage missing from keys)");
    return &e;
}
#endif

void DirectState::insert_header(const BlockHeader& header) {
    headers_[header.hash()] = header;
    ancestors_.clear();  // The header may lead get_block_hash() further now.
}

#ifdef HOST_EXEC
void DirectState::insert_header(const BlockHeader& header, const evmc::bytes32& hash) {
    headers_[hash] = header;
    ancestors_.clear();  // The header may lead get_block_hash() further now.
    insert_block_hash(header.number, hash);
}

void DirectState::insert_block_hash(BlockNum number, const evmc::bytes32& hash) {
    // created_block_hashes_ stays sorted ascending for the log-n lookup in get_block_hash.
    auto it = std::lower_bound(created_block_hashes_.begin(), created_block_hashes_.end(), number,
                               [](const BlockHashEntry& e, uint64_t n) { return e.block_number < n; });
    if (it != created_block_hashes_.end() && it->block_number == number) {
        std::memcpy(it->block_hash, hash.bytes, 32);
    } else {
        BlockHashEntry e{};
        e.block_number = number;
        std::memcpy(e.block_hash, hash.bytes, 32);
        created_block_hashes_.insert(it, e);
    }
}

void DirectState::insert_block_hashes(std::span<const BlockHashEntry> entries) {
    // A speculative worker's list is empty and the window arrives as BlockPipeline keeps it,
    // ascending with one entry per number: that is a copy. Anything else goes in one entry at a
    // time, so the result is what repeated insert_header calls would have left whatever the order.
    const auto not_ascending = [](const BlockHashEntry& a, const BlockHashEntry& b) {
        return a.block_number >= b.block_number;
    };
    if (created_block_hashes_.empty() &&
        std::adjacent_find(entries.begin(), entries.end(), not_ascending) == entries.end()) {
        created_block_hashes_.assign(entries.begin(), entries.end());
        return;
    }
    for (const auto& e : entries) insert_block_hash(e.block_number, std::bit_cast<evmc::bytes32>(e.block_hash));
}
#endif  // HOST_EXEC

bool DirectState::read_body(BlockNum, const evmc::bytes32&, BlockBody&) const noexcept {
    return false;
}

std::optional<intx::uint256> DirectState::total_difficulty(uint64_t, const evmc::bytes32&) const noexcept {
    return std::nullopt;
}

bool DirectState::sanitize() {
    // SOUNDNESS-CRITICAL: the pre-state blob's sections lie in builder order and do not overlap —
    // meta | prestate MphfMap | addr_hashes | block_hashes | code store — each ending at or before
    // the next begins and the last within the blob. validate_prestate_layout bounds every section on
    // its own; this rules out a producer pointing one into another, e.g. the code store onto a
    // record's writable slots, which would let the initial->current copy below (or an SSTORE) change
    // code after it was hashed, or a record's slots over another record's bound initial value.
    {
        const PreStateMeta& m = *pre_state_meta_;
        const uint64_t blob_size = prestate_view_.size();
        if (sizeof(PreStateMeta) > m.prestate_offset ||
            m.prestate_offset > m.addr_hashes_offset ||
            uint64_t{m.addr_hashes_offset} + uint64_t{m.n_accounts} * sizeof(AddrHashEntry) >
                m.block_hashes_offset ||
            uint64_t{m.block_hashes_offset} + uint64_t{m.n_block_hashes} * sizeof(BlockHashEntry) >
                m.code_store_offset ||
            uint64_t{m.code_store_offset} + m.code_store_size > blob_size) [[unlikely]] {
            sys_println("sanitize: pre-state sections overlap or out of builder order");
            return false;
        }
        // Within the addr map and the code store, every record/entry starts on an entry boundary and
        // none overlaps another (the node store is a separate, disjoint bundle section, and its nodes
        // are bound to their keccak on use, so an overlapping node cannot be mistaken for another).
        if (!mphf_entries_tile(pre_state_map_) || !mphf_entries_tile(code_store_map_)) [[unlikely]] {
            sys_println("sanitize: witness MphfMap entries overlap or leave gaps");
            return false;
        }
    }

    // SOUNDNESS-CRITICAL: binds each leaf's identity to its trie-key hash.
    //
    // The input reader may have hashed entries as it read them, see CodeStoreVerified. Its bits
    // stand for the bytes as read, so they apply only to this very data section, to the 8-aligned
    // offsets they were set for, and once: they are dropped here, before anything is written.
    const CodeStoreVerified verified = std::exchange(g_code_store_verified, CodeStoreVerified{});
    const bool verified_here = verified.data != nullptr && verified.data == code_store_map_.data() &&
                               verified.data_size == code_store_map_.data_size();
#if ZILK_SEAL_CODE_STORE
    // Code the EVM runs in place must lie in this blob, see the end.
    evmone::baseline::set_in_place_code_region(nullptr, nullptr);
    if (code_store_sealed_) [[unlikely]] {
        sys_println("sanitize: called again, after the code store was sealed");
        return false;
    }
    // Walked here, before anything is written, so that the hashing below tests on the way that
    // every entry the map refers to is an entry of the walk. With no keys validate_mphf has not
    // checked the data section, and nothing refers to it.
    const code_store_seal::DenseLayout layout =
        code_store_map_.n_keys() > 0
            ? code_store_seal::DenseLayout{code_store_map_.data(), code_store_map_.data_size()}
            : code_store_seal::DenseLayout{nullptr, 0};
    bool entries_in_layout = layout.dense();
#endif
    bool code_keccak_ok = true;
    const uint8_t* const code_data = code_store_map_.data();
    code_store_map_.for_each_offset([&](uint64_t off) {
#if ZILK_SEAL_CODE_STORE
        entries_in_layout = entries_in_layout && layout.is_entry(off);
#endif
        // A misaligned offset is never one the reader walked: it would share the bit of the entry
        // it lies inside.
        if (verified_here && (off & 7) == 0 && (off >> 3) < verified.n_bits &&
            ((verified.bits[off >> 8] >> ((off >> 3) & 31)) & 1) != 0)
            return;
        const uint8_t* const body = code_data + off + 8u;
        const auto body_len = static_cast<size_t>(load_u64_le(code_data + off));
        code_keccak_ok &= bytes_equal<32>(
            silkworm::keccak256(FlatKv::payload(ByteView{body, body_len})).bytes, body);
    });
#if ZILK_SEAL_CODE_STORE
    // Every entry is bound to its key now (the reader's bits stood for the same bytes), and the
    // seal below takes the lengths and keys; read_code() and recover_account_from_nodestore()
    // look code up here.
    sealed_code_index_.clear();
    if (code_keccak_ok) {
        sealed_code_index_.reserve(code_store_map_.n_keys());
        code_store_map_.for_each_offset([&](uint64_t off) {
            SealedCodeEntry e;
            std::memcpy(e.key, code_data + off + 8u, 32);
            e.body_off = static_cast<uint32_t>(off + 8u);
            e.body_len = static_cast<uint32_t>(load_u64_le(code_data + off));
            sealed_code_index_.push_back(e);
        });
    }
#endif
    if (!code_keccak_ok) {
        sys_println("sanitize: code-hash mismatch in witness bundle ");
        return false;
    }

    // Trie nodes are bound to their hash on first lookup, see find_node_rlp(): a corrupt node
    // fails there as a missing one, and an unused one is never read.

    bool acc_walk_ok = true;
    auto handle_account_body = [&](std::span<uint8_t> body) {
        if (!acc_walk_ok) return;
        auto* pa = reinterpret_cast<Account*>(body.data());  // sized by validate_prestate_layout
        if (pa->code_store_len > 0) {
            const auto code_hash = std::bit_cast<evmc::bytes32>(pa->code_hash);
            if (auto b = code_store_map_.find<32, 0, &hash_key8>(code_hash.bytes)) {
                if (b->size() < FlatKv::kPayloadOffset ||
                    pa->code_store_len > b->size() - FlatKv::kPayloadOffset) [[unlikely]] {
                    sys_println("sanitize: code_len exceeds code store entry size");
                    acc_walk_ok = false;
                    return;
                }
                pa->code_store_offset = static_cast<uint32_t>(b->data() - code_store_map_.data());
                pa->code_store_len    = static_cast<uint32_t>(b->size() - FlatKv::kPayloadOffset);
            } else {
                sys_println("sanitize: code missing for non-zero code_len account");
                acc_walk_ok = false;
                return;
            }
        }
        pa->deleted = false;
        pa->modified = true;    // To be unset during addr_hashes loop
        pa->absent_reads = 0;
        pa->rlp_into_cache();
        // Execution reads a slot's current value, but check_root binds only its initial one to the
        // storage root: the block starts from that, whatever current value the witness carries. Copied
        // by words (a Slot is 8-aligned): with strict alignment a 32-byte memcpy is a call per slot.
        //
        // SOUNDNESS-CRITICAL: find_slot() binary-searches the slots by key, so their keys have to ascend
        // strictly, which also rules out a key held twice. Out of order, a search can miss a slot the record
        // holds, and the block would read zero for it, whatever value check_root binds.
        typedef uint32_t __attribute__((may_alias)) w32;
        const std::span<Slot> slots = slots_for(*pa);
        for (size_t s = 0; s < slots.size(); ++s) {
            if (s > 0 && !key_below(slots[s - 1].key, slots[s].key)) [[unlikely]] {
                sys_println("sanitize: witness slot keys not in ascending order");
                acc_walk_ok = false;
                return;
            }
            const w32* const from = reinterpret_cast<const w32*>(slots[s].initial);
            w32* const to = reinterpret_cast<w32*>(slots[s].current);
            for (size_t i = 0; i < 8; ++i) to[i] = from[i];
        }
    };
    if (pre_state_meta_->n_accounts > 0) {
        pre_state_map_.for_each<20>(
            [&](const uint8_t* /*key_ptr*/, std::span<uint8_t> body) {
                handle_account_body(body);
            });
    }
    if (!acc_walk_ok) return false;

    const uint32_t data_size = pre_state_map_.valid() ? pre_state_map_.header()->data_size : 0u;
    const uint8_t* prev_hash = nullptr;
    for (const auto& e : addr_hashes_) {
        if (prev_hash != nullptr && std::memcmp(prev_hash, e.addr_hash, 32) >= 0) return false;
        const auto h = silkworm::keccak256(ByteView{e.addr, 20});
        if (!bytes_equal<32>(h.bytes, e.addr_hash)) return false;
        if (static_cast<uint64_t>(e.entry_offset) + 8u + sizeof(Account) > data_size) return false;
        auto* pa = account_at_offset(e.entry_offset);
        if (!pa || !eq_addr20(pa->addr, e.addr)) return false;
        pa->modified = false;  // This account's hash now checked
        prev_hash = e.addr_hash;
    }

    bool addr_hash_skipped = false;
    if (pre_state_meta_->n_accounts > 0) {
        pre_state_map_.for_each<20>(
            [&](const uint8_t* /*key_ptr*/, std::span<uint8_t> body) {
                auto* pa = reinterpret_cast<Account*>(body.data());
                addr_hash_skipped = pa->modified || addr_hash_skipped;   // Should be all false
            });
    }
    if (addr_hash_skipped) return false;

#if ZILK_SEAL_CODE_STORE
    // Every payload is hashed and every account bound to its entry: the lengths and keys are not
    // read again. Zeroing the bytes after each payload but the last pads it for the EVM in place,
    // see code_store_seal.hpp. The region ends at the last entry, so the 36 bytes after any code
    // in it lie in the data section.
    if (entries_in_layout) {
        uint8_t* const data = code_store_map_.data();
        code_store_seal::zero_tails(data, layout.last());
        evmone::baseline::set_in_place_code_region(data + 8, data + layout.last());
        code_store_sealed_ = true;
    }
#endif
    return true;
}

#if USE_HASH_KEY || ZILK_SEAL_CODE_STORE
std::optional<std::span<const uint8_t>>
DirectState::code_entry_by_hash_(const uint8_t (&hash)[32]) const noexcept {
#if ZILK_SEAL_CODE_STORE
    if (code_store_sealed_) {
        // The map's lengths and keys are zeroed: sanitize() kept them, each key bound to its payload.
        for (const auto& e : sealed_code_index_) {
            if (e.body_len >= FlatKv::kPayloadOffset && bytes_equal<32>(e.key, hash))
                return std::span<const uint8_t>{code_store_map_.data() + e.body_off, e.body_len};
        }
        return std::nullopt;
    }
#endif
    if (auto b = code_store_map_.find<32, 0, &hash_key8>(hash)) return std::span<const uint8_t>{*b};
    return std::nullopt;
}
#endif

// SOUNDNESS-CRITICAL: an ancestor's hash is the parent hash of its child, from `header` back, and each child
// is the header keyed by the hash the one after it names (insert_header keys a header by its own hash), so
// every hash returned is bound to `header`. Neither the witness's block-hash section nor the numbers of the
// headers it carries are, and neither is read.
evmc::bytes32 DirectState::get_block_hash(const BlockHeader& header, BlockNum n) const noexcept {
    if (n >= header.number) [[unlikely]]
        return {};
#ifdef HOST_EXEC
    // The host's own window (insert_block_hash(es)): the node's chain store vouches for these hashes. A state
    // that holds one answers from it alone, zero for a number it lacks, as the code the node was written against
    // did: the node's states must answer alike, and a speculative worker holds the window with no headers, the
    // main state the headers too. The walk below is the witness's binding (the guest's), for a state with none.
    if (!created_block_hashes_.empty()) {
        const auto it = std::lower_bound(created_block_hashes_.begin(), created_block_hashes_.end(), n,
                                         [](const BlockHashEntry& e, BlockNum k) { return e.block_number < k; });
        if (it != created_block_hashes_.end() && it->block_number == n) return std::bit_cast<evmc::bytes32>(it->block_hash);
        // A miss below a short window -- a store right after a snapshot import holds fewer than the 256
        // headers -- is not the spec's zero (that is only for a number older than 256 blocks): a read in the
        // legal range must be answered with the real hash, and what the caller would compute from ours is a
        // state root that cannot match the header's. So the flag goes up, like the header walk's miss below
        // does, and the caller decides what missing data is worth: the block was never ours to answer.
        if (header.number - 1 - n <= 255) {
            ancestor_missing_ = true;
            ancestor_missing_number_ = n;
        }
        return {};
    }
#endif
    // The walk is kept for the header, which BLOCKHASH asks again and again (up to 256 lookups each):
    // ancestors_ holds the hashes it found, the parent's first, so a hash is looked up once a block.
    if (ancestors_.empty() || ancestors_number_ != header.number || ancestors_[0] != header.parent_hash) {
        ancestors_.clear();
        ancestors_.reserve(257);  // The parent and the 256 blocks BLOCKHASH reaches.
        ancestors_.push_back(header.parent_hash);
        ancestors_number_ = header.number;
        ancestors_end_ = false;
    }
    const BlockNum depth = header.number - 1 - n;
    while (ancestors_.size() <= depth) {
        const auto it = ancestors_end_ ? headers_.end() : headers_.find(ancestors_.back());
        if (it == headers_.end()) [[unlikely]] {
            ancestors_end_ = true;
            ancestor_missing_ = true;
#ifdef HOST_EXEC
            ancestor_missing_number_ = n;
#endif
            return {};
        }
        ancestors_.push_back(it->second.parent_hash);
    }
    const evmc::bytes32& hash = ancestors_[static_cast<size_t>(depth)];
    if (require_block_hash_headers_ && !headers_.contains(hash)) [[unlikely]] {
        ancestor_missing_ = true;
#ifdef HOST_EXEC
        ancestor_missing_number_ = n;
#endif
        return {};
    }
    return hash;
}

}  // namespace zilkworm
