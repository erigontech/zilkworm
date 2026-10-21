// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_audit: pair every storage trie's leaves with the owner's flat slots on
// a schema-3 store, read-only, and report per owner what does not pair:
//   leaf_no_slot   a leaf (stub or full) whose key has no slot in the flat table
//   slot_no_leaf   a slot with no leaf at its key
//   disagree       a full leaf whose RLP is not what the slot rebuilds to
// The converter's counters summed these over the whole store (impl/18 §18.5);
// this says which owners, so the §18.3 damage can be told from anything new.
//
//   z6m_audit <state.mdbx> [--extent-dir D] [--from-id N] [--limit-owners N] [--top N] [--tmp D]
//
// Memory. The audit streams: per owner it holds the owner's sorted
// (keccak(slot), value) set, built when the owner's first row arrives, and two
// bitmaps over it; each trie row is paired as the node cursor yields it and
// nothing per leaf is kept. For the largest mainnet owner (0x06450dee…, id
// 2404248: 172 M slots, 230 M rows) the peak is
//   bitmaps          2 × ⌈n/8⌉ B                       = 43 MB
//   the slot set     ≤ kInMemory slots (2 M × 64 B)     = 128 MiB, in memory; past that
//                    the converter's external sort under --tmp: a 512 MiB
//                    sorter buffer, freed before pairing starts, and the merged
//                    file (n × 64 B = 11 GB for that owner) mapped read-only --
//                    clean page cache the kernel reclaims under pressure, never
//                    anonymous memory, never swapped.
// So anonymous memory per owner stays under ~600 MiB (sorter buffer + bitmaps)
// where the previous version held every leaf's key + RLP (14 GB+) plus the
// whole materialised, sorted slot vector (11 GB) at once.
// --tmp defaults to <db dir>/audit-tmp-<pid>: /tmp is often tmpfs, which would
// put the merged file back into RAM.
#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <mdbx.h>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;

namespace {

evmc::bytes32 keccak_of(ByteView v) { return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v)); }

struct OwnerReport {
    uint64_t id{0};
    evmc::bytes32 hashed{};
    evmc::address addr{};
    bool has_addr{false};
    uint64_t rows{0}, leaves{0}, stubs{0}, slots{0}, embedded{0};
    uint64_t leaf_no_slot{0}, slot_no_leaf{0}, disagree{0}, stub_slot_missing{0};
    //! Of `disagree`: rows whose slot another row paired cleanly (a stale
    //! duplicate, its value since changed) vs. rows whose slot nobody paired
    //! (an orphan: the damage candidates).
    uint64_t stale_dup{0}, orphan{0};
    uint64_t bad() const noexcept { return leaf_no_slot + slot_no_leaf + orphan + stub_slot_missing; }
};

//! One owner's slots sorted by keccak(slot): rec = keccak(slot)(32) ‖ value(32).
//! Read straight from the storage table's DUPSORT datums for the address, so
//! the slots are never all in memory as decoded pairs. Up to kInMemory slots
//! the sorted records live in a vector; past that they go through the
//! converter's ExternalSorter (dbcopy.cpp's SlotSet does the same) and the
//! merged file is mapped read-only and binary-searched.
//!
//! Unlike dbcopy's SlotSet, find() has no side effect: the audit marks a slot
//! taken (a stub, or a full leaf that rebuilds to its RLP) or claimed (a full
//! leaf that does not) itself, so a slot one row pairs cleanly and another
//! disagrees on is a stale duplicate whichever row the cursor yields first.
constexpr size_t kSlotRec = 32 + 32;
constexpr size_t kSorterBytes = 512ull << 20;

class SlotSet {
  public:
    static constexpr size_t kInMemory = 2'000'000;

    SlotSet() = default;
    ~SlotSet() { release(); }
    SlotSet(const SlotSet&) = delete;
    SlotSet& operator=(const SlotSet&) = delete;

    //! Load the slots of `a` from the storage table in `txn`. `tmp` is where
    //! an owner past kInMemory is sorted; nothing is created there otherwise.
    bool load(MDBX_txn* txn, MDBX_dbi dbi, const evmc::address& a, uint64_t owner_id,
              const std::filesystem::path& tmp) {
        release();
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(txn, dbi, &c) != MDBX_SUCCESS) return false;
        uint8_t ab[20];
        std::memcpy(ab, a.bytes, 20);
        MDBX_val k{ab, 20}, d{};
        int rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_KEY);
        size_t count = 0;
        if (rc == MDBX_SUCCESS) {
            if (mdbx_cursor_count(c, &count) != MDBX_SUCCESS) {
                mdbx_cursor_close(c);
                return false;
            }
        } else if (rc != MDBX_NOTFOUND) {
            mdbx_cursor_close(c);
            return false;
        }
        std::unique_ptr<ExternalSorter> sorter;
        if (count > kInMemory) {
            dir_ = tmp / ("slots_" + std::to_string(owner_id));
            std::error_code ec;
            std::filesystem::create_directories(dir_, ec);
            if (ec) {
                mdbx_cursor_close(c);
                return false;
            }
            sorter = std::make_unique<ExternalSorter>(dir_, kSlotRec, 32, kSorterBytes);
        } else {
            mem_.reserve(count);
        }
        Rec rec{};
        while (rc == MDBX_SUCCESS) {
            // Datum is slot[32] followed by the value with leading zeros
            // trimmed; decoded exactly as HostDb::storage_of does.
            const ByteView dv{static_cast<const uint8_t*>(d.iov_base), d.iov_len};
            if (dv.size() >= 32) {
                const evmc::bytes32 hk = keccak_of(dv.substr(0, 32));
                const evmc::bytes32 value = pad_left32(dv.substr(32));
                std::memcpy(rec.b, hk.bytes, 32);
                std::memcpy(rec.b + 32, value.bytes, 32);
                if (sorter) {
                    if (!sorter->add(rec.b)) {
                        mdbx_cursor_close(c);
                        return false;
                    }
                } else {
                    mem_.push_back(rec);
                }
                ++n_;
            }
            rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_DUP);
        }
        mdbx_cursor_close(c);
        if (rc != MDBX_NOTFOUND) return false;

        if (sorter) {
            if (!merge_to_file(*sorter)) return false;
            sorter.reset();  // frees the sort buffer and the run files
            if (n_ != 0 && !map_merged()) return false;
        } else {
            std::sort(mem_.begin(), mem_.end(),
                      [](const Rec& x, const Rec& y) { return std::memcmp(x.b, y.b, 32) < 0; });
        }
        taken_.assign((n_ + 7) / 8, 0);
        claimed_.assign((n_ + 7) / 8, 0);
        return true;
    }

    size_t size() const noexcept { return n_; }

    //! Binary search by keccak(slot): the index, or -1. No side effect.
    long find(const evmc::bytes32& key) const noexcept {
        size_t lo = 0, hi = n_;
        while (lo < hi) {
            const size_t mid = (lo + hi) / 2;
            const int c = std::memcmp(at(mid), key.bytes, 32);
            if (c == 0) return static_cast<long>(mid);
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        return -1;
    }
    evmc::bytes32 value(size_t i) const noexcept {
        evmc::bytes32 v{};
        std::memcpy(v.bytes, at(i) + 32, 32);
        return v;
    }
    void take(size_t i) noexcept { taken_[i >> 3] |= static_cast<uint8_t>(1u << (i & 7)); }
    void claim(size_t i) noexcept { claimed_[i >> 3] |= static_cast<uint8_t>(1u << (i & 7)); }

    //! Slots no row paired cleanly: (claimed by nobody, claimed by a
    //! disagreeing row) = (slot_no_leaf, orphan).
    std::pair<uint64_t, uint64_t> unpaired() const noexcept {
        uint64_t u = 0, o = 0;
        for (size_t i = 0; i < n_; ++i) {
            if (((taken_[i >> 3] >> (i & 7)) & 1) != 0) continue;
            if (((claimed_[i >> 3] >> (i & 7)) & 1) != 0) ++o; else ++u;
        }
        return {u, o};
    }

    //! Name each unpaired slot (keccak and flat value) for one owner: what a
    //! walk of the trie and a look at the flat row need to say which side is
    //! wrong. Bounded by `max` lines so a damaged giant does not flood the log.
    void print_unpaired(uint64_t owner_id, size_t max) const {
        size_t printed = 0;
        for (size_t i = 0; i < n_ && printed < max; ++i) {
            if (((taken_[i >> 3] >> (i & 7)) & 1) != 0) continue;
            const bool orphan = ((claimed_[i >> 3] >> (i & 7)) & 1) != 0;
            const uint8_t* r = at(i);
            std::printf("{\"audit\":\"%s\",\"id\":%llu,\"keccak\":\"%s\",\"flat_value\":\"%s\"}\n",
                        orphan ? "orphan_slot" : "slot_no_leaf", static_cast<unsigned long long>(owner_id),
                        silkworm::to_hex(ByteView{r, 32}).c_str(), silkworm::to_hex(ByteView{r + 32, 32}).c_str());
            ++printed;
        }
    }

    //! Drop the set: unmap and delete the merged file, free the vectors.
    void release() noexcept {
        if (map_ != nullptr) ::munmap(map_, map_len_);
        map_ = nullptr;
        map_len_ = 0;
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
        if (!dir_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(dir_, ec);
            dir_.clear();
        }
        std::vector<Rec>{}.swap(mem_);
        std::vector<uint8_t>{}.swap(taken_);
        std::vector<uint8_t>{}.swap(claimed_);
        n_ = 0;
    }

  private:
    struct Rec {
        uint8_t b[kSlotRec];
    };
    static_assert(sizeof(Rec) == kSlotRec);

    const uint8_t* at(size_t i) const noexcept { return map_ != nullptr ? map_ + i * kSlotRec : mem_[i].b; }

    bool merge_to_file(ExternalSorter& sorter) {
        const auto merged = dir_ / "merged.bin";
        std::FILE* f = std::fopen(merged.c_str(), "wb");
        if (f == nullptr) return false;
        constexpr size_t kFlushBytes = 16384 * kSlotRec;  // 1 MiB staging buffer
        std::vector<uint8_t> out;
        out.reserve(kFlushBytes);
        bool bad = false;
        auto m = sorter.merge([&](const uint8_t* r) {
            if (bad) return;
            out.insert(out.end(), r, r + kSlotRec);
            if (out.size() >= kFlushBytes) {
                if (std::fwrite(out.data(), 1, out.size(), f) != out.size()) bad = true;
                out.clear();
            }
        });
        if (!bad && !out.empty() && std::fwrite(out.data(), 1, out.size(), f) != out.size()) bad = true;
        if (std::fclose(f) != 0) bad = true;
        return m.has_value() && !bad;
    }

    bool map_merged() {
        const auto merged = dir_ / "merged.bin";
        fd_ = ::open(merged.c_str(), O_RDONLY);
        if (fd_ < 0) return false;
        map_len_ = n_ * kSlotRec;
        void* mm = ::mmap(nullptr, map_len_, PROT_READ, MAP_SHARED, fd_, 0);
        if (mm == MAP_FAILED) {
            map_len_ = 0;
            return false;
        }
        map_ = static_cast<uint8_t*>(mm);
        ::madvise(map_, map_len_, MADV_RANDOM);  // binary searches, not scans
        return true;
    }

    std::vector<Rec> mem_;  // sorted, in-memory case
    std::vector<uint8_t> taken_, claimed_;
    size_t n_{0};
    std::filesystem::path dir_;
    uint8_t* map_{nullptr};
    size_t map_len_{0};
    int fd_{-1};
};

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: z6m_audit <state.mdbx> [--extent-dir D] [--from-id N] [--limit-owners N] [--top N] [--tmp D]\n");
        return 2;
    }
    std::string db_path = argv[1], extent_dir;
    std::filesystem::path tmp;
    uint64_t from_id = 1, limit_owners = 0, top = 40;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--extent-dir" && i + 1 < argc) extent_dir = argv[++i];
        else if (a == "--from-id" && i + 1 < argc) from_id = std::stoull(argv[++i]);
        else if (a == "--limit-owners" && i + 1 < argc) limit_owners = std::stoull(argv[++i]);
        else if (a == "--top" && i + 1 < argc) top = std::stoull(argv[++i]);
        else if (a == "--tmp" && i + 1 < argc) tmp = argv[++i];
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; }
    }
    const bool tmp_is_default = tmp.empty();
    if (tmp_is_default) {
        auto parent = std::filesystem::path{db_path}.parent_path();
        if (parent.empty()) parent = ".";
        tmp = parent / ("audit-tmp-" + std::to_string(::getpid()));
    }
    HostDb::Options o{};
    o.read_only = true;
    o.extent_dir = extent_dir;
    o.stub_account_leaves = true;
    o.stub_storage_leaves = true;
    auto dbr = HostDb::open(db_path, o);
    if (!dbr) {
        std::fprintf(stderr, "open failed: %s\n", to_string(dbr.error()));
        return 1;
    }
    HostDb& db = **dbr;
    const auto t0 = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };

    auto r = db.begin_read();
    if (!r) return 1;
    auto cur = db.node_cursor(*r);
    if (!cur) return 1;
    // The storage table, for one address's slots as a DUPSORT run: HostDb only
    // offers the whole table or a materialised vector. The handle is the one
    // HostDb already holds (env-wide), so it is not closed here.
    MDBX_dbi storage_dbi = 0;
    if (int rc = mdbx_dbi_open(r->raw(), "storage", MDBX_DB_ACCEDE, &storage_dbi); rc != MDBX_SUCCESS) {
        std::fprintf(stderr, "open storage table: %s (%d)\n", mdbx_strerror(rc), rc);
        return 1;
    }
    // Seek to the first row of owner id from_id: the cursor API seeks by
    // keccak, so resolve the id first.
    auto first = db.owner_by_id(*r, from_id);
    if (!first) {
        std::fprintf(stderr, "no owner with id %llu\n", static_cast<unsigned long long>(from_id));
        return 1;
    }
    bool ok = cur->seek(first->hashed, {});
    uint64_t owners = 0, total_rows = 0;
    std::vector<OwnerReport> bad_owners;
    uint64_t sum_leaf_no_slot = 0, sum_slot_no_leaf = 0, sum_disagree = 0, sum_stub_missing = 0, sum_no_addr = 0,
             sum_stale_dup = 0, sum_orphan = 0;
    uint8_t synth[kLeafRlpMax];

    // Per owner: the slots sorted by keccak, loaded when the owner begins;
    // each leaf (stub or full, row or embedded) is paired as the cursor
    // yields it; the slots nobody paired are counted when the owner ends.
    SlotSet slots;
    OwnerReport rep{};

    // Each leaf looks its key up in the sorted slots. A one-way merge is
    // wrong here: a stale shallow row (a garbage position above the live
    // leaf of the same key, left by a restructure) sorts in path order
    // before deeper live leaves while its full key sorts after them, and
    // a merge pointer that advanced past it would skip those leaves' slots
    // and count both sides as unpaired. A slot no leaf claimed is counted
    // at the end; a slot two rows claim (a stale row and the live one)
    // is paired with whichever rebuilds to the stored RLP.
    auto pair_leaf = [&](const evmc::bytes32& key, bool stub, ByteView rlp, size_t depth) {
        if (!rep.has_addr) return;  // no slot set: the owner is counted as address-less at its end
        const long i = slots.find(key);
        if (i < 0) {
            if (stub) ++rep.stub_slot_missing; else ++rep.leaf_no_slot;
            // A full leaf with no slot is the trie's side of a key mismatch; name
            // the first few so a flipped flat key can be matched against them.
            if (!stub && rep.leaf_no_slot <= 16) {
                std::printf("{\"audit\":\"leaf_no_slot\",\"id\":%llu,\"keccak\":\"%s\",\"leaf_rlp\":\"%s\"}\n",
                            static_cast<unsigned long long>(rep.id), silkworm::to_hex(ByteView{key.bytes, 32}).c_str(),
                            silkworm::to_hex(rlp).c_str());
            }
            return;
        }
        const auto idx = static_cast<size_t>(i);
        if (stub) {
            slots.take(idx);
            return;
        }
        const size_t n = synth_storage_leaf(key, depth, slots.value(idx), synth);
        if (n == rlp.size() && std::memcmp(synth, rlp.data(), n) == 0) {
            slots.take(idx);
        } else {
            ++rep.disagree;
            slots.claim(idx);
        }
    };

    auto flush_owner = [&](OwnerReport& rp) {
        if (!rp.has_addr) {
            ++sum_no_addr;
            return;
        }
        const auto [unpaired, orphan] = slots.unpaired();
        rp.slot_no_leaf = unpaired;
        rp.orphan = orphan;
        rp.stale_dup = rp.disagree - rp.orphan;
        if (unpaired + orphan != 0) slots.print_unpaired(rp.id, 64);
        slots.release();
        sum_leaf_no_slot += rp.leaf_no_slot;
        sum_slot_no_leaf += rp.slot_no_leaf;
        sum_disagree += rp.disagree;
        sum_stub_missing += rp.stub_slot_missing;
        sum_stale_dup += rp.stale_dup;
        sum_orphan += rp.orphan;
        if (rp.bad() != 0) bad_owners.push_back(rp);
        // Name the damage candidates as they are found, whatever the --top cut:
        // an orphan or an unpaired slot is a per-owner fact worth a line of its own.
        if (rp.orphan != 0 || rp.slot_no_leaf != 0) {
            std::printf("{\"audit\":\"owner\",\"id\":%llu,\"hashed\":\"%s\",\"addr\":\"%s\",\"orphan\":%llu,\"slot_no_leaf\":%llu,\"disagree\":%llu,\"leaves\":%llu,\"slots\":%llu}\n",
                        static_cast<unsigned long long>(rp.id),
                        silkworm::to_hex(ByteView{rp.hashed.bytes, 32}).c_str(),
                        rp.has_addr ? silkworm::to_hex(ByteView{rp.addr.bytes, 20}).c_str() : "",
                        static_cast<unsigned long long>(rp.orphan), static_cast<unsigned long long>(rp.slot_no_leaf),
                        static_cast<unsigned long long>(rp.disagree), static_cast<unsigned long long>(rp.leaves),
                        static_cast<unsigned long long>(rp.slots));
            std::fflush(stdout);
        }
    };

    bool have = false;
    for (; ok; ok = cur->next()) {
        const uint64_t id = cur->owner_id();
        if (id == kAccountTrieId) continue;
        if (!have || id != rep.id) {
            if (have) {
                flush_owner(rep);
                ++owners;
                if (limit_owners != 0 && owners >= limit_owners) break;
                if ((owners % 1'000'000) == 0) {
                    std::printf("{\"audit\":\"progress\",\"owners\":%llu,\"rows\":%llu,\"bad_owners\":%zu,\"s\":%.0f}\n",
                                static_cast<unsigned long long>(owners), static_cast<unsigned long long>(total_rows),
                                bad_owners.size(), secs());
                    std::fflush(stdout);
                    r->reset_scratch();
                }
            }
            rep = OwnerReport{};
            rep.id = id;
            rep.hashed = cur->owner();
            if (auto ob = db.owner_by_id(*r, id); ob && ob->has_addr) {
                rep.has_addr = true;
                rep.addr = ob->addr;
                if (!slots.load(r->raw(), storage_dbi, rep.addr, id, tmp)) {
                    std::fprintf(stderr, "slot set of owner %llu failed (tmp %s)\n",
                                 static_cast<unsigned long long>(id), tmp.c_str());
                    return 1;
                }
                rep.slots = slots.size();
            }
            have = true;
        }
        ++rep.rows;
        ++total_rows;
        const ByteView raw = cur->raw();
        const ByteView payload = raw.substr(kRowHash);
        if (is_stub_payload(payload)) {
            if (payload[0] != kStubStorage) continue;
            evmc::bytes32 slot{};
            std::memcpy(slot.bytes, payload.data() + 1, 32);
            pair_leaf(keccak_of(ByteView{slot.bytes, 32}), true, {}, cur->path().size());
            ++rep.leaves;
            ++rep.stubs;
            continue;
        }
        LeafView leaf{};
        evmc::bytes32 key{};
        if (parse_leaf(payload, leaf) && leaf_full_key(cur->path(), leaf, key)) {
            pair_leaf(key, false, payload, cur->path().size());
            ++rep.leaves;
            continue;
        }
        // A branch may hold leaves inline: a child whose RLP is under 32 bytes
        // (a deep position with a one-byte value) is embedded in the branch by
        // the MPT rules and has no row of its own. Pair those too.
        {
            silkworm::ByteView v{payload};
            auto h = silkworm::rlp::decode_header(v);
            if (!h || !h->list) continue;
            size_t idx = 0;
            uint8_t child_path[64];
            const size_t plen = cur->path().size();
            std::memcpy(child_path, cur->path().data(), plen);
            while (!v.empty() && idx < 16) {
                auto ih = silkworm::rlp::decode_header(v);
                if (!ih || ih->payload_length > v.size()) break;
                const silkworm::ByteView item{v.data(), ih->payload_length};
                v.remove_prefix(ih->payload_length);
                if (ih->list && plen < 64) {
                    // the embedded node's whole RLP is the item including its header
                    const silkworm::ByteView emb{item.data() - (ih->payload_length < 56 ? 1 : 2), ih->payload_length + (ih->payload_length < 56 ? 1 : 2)};
                    LeafView el{};
                    evmc::bytes32 ek{};
                    child_path[plen] = static_cast<uint8_t>(idx);
                    if (parse_leaf(emb, el) && leaf_full_key({child_path, plen + 1}, el, ek)) {
                        pair_leaf(ek, false, emb, plen + 1);
                        ++rep.leaves;
                        ++rep.embedded;
                    }
                }
                ++idx;
            }
        }
    }
    if (have && (limit_owners == 0 || owners < limit_owners)) {
        flush_owner(rep);
        ++owners;
    }
    slots.release();
    if (tmp_is_default) {
        std::error_code ec;
        std::filesystem::remove(tmp, ec);  // only ever holds per-owner dirs, all gone by now
    }
    std::sort(bad_owners.begin(), bad_owners.end(), [](const auto& a, const auto& b) { return a.bad() > b.bad(); });
    std::printf("audit: %llu owners, %llu rows, %.0fs\n"
                "  leaf_no_slot %llu, slot_no_leaf %llu, disagree %llu (stale duplicates %llu, orphans %llu), "
                "stub_slot_missing %llu, owners without address %llu, owners with findings %zu\n",
                static_cast<unsigned long long>(owners), static_cast<unsigned long long>(total_rows), secs(),
                static_cast<unsigned long long>(sum_leaf_no_slot), static_cast<unsigned long long>(sum_slot_no_leaf),
                static_cast<unsigned long long>(sum_disagree), static_cast<unsigned long long>(sum_stale_dup),
                static_cast<unsigned long long>(sum_orphan), static_cast<unsigned long long>(sum_stub_missing),
                static_cast<unsigned long long>(sum_no_addr), bad_owners.size());
    for (size_t i = 0; i < bad_owners.size() && i < top; ++i) {
        const auto& b = bad_owners[i];
        std::printf("  id %llu %s rows %llu leaves %llu slots %llu: leaf_no_slot %llu slot_no_leaf %llu stale_dup %llu "
                    "orphan %llu stub_slot_missing %llu\n",
                    static_cast<unsigned long long>(b.id), silkworm::to_hex(ByteView{b.addr.bytes, 20}).c_str(),
                    static_cast<unsigned long long>(b.rows), static_cast<unsigned long long>(b.leaves),
                    static_cast<unsigned long long>(b.slots), static_cast<unsigned long long>(b.leaf_no_slot),
                    static_cast<unsigned long long>(b.slot_no_leaf), static_cast<unsigned long long>(b.stale_dup),
                    static_cast<unsigned long long>(b.orphan), static_cast<unsigned long long>(b.stub_slot_missing));
    }
    return 0;
}
