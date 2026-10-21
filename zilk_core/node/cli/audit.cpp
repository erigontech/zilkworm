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
//   z6m_audit <state.mdbx> [--extent-dir D] [--from-id N] [--limit-owners N] [--top N]
#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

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

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: z6m_audit <state.mdbx> [--extent-dir D] [--from-id N] [--limit-owners N] [--top N]\n");
        return 2;
    }
    std::string db_path = argv[1], extent_dir;
    uint64_t from_id = 1, limit_owners = 0, top = 40;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--extent-dir" && i + 1 < argc) extent_dir = argv[++i];
        else if (a == "--from-id" && i + 1 < argc) from_id = std::stoull(argv[++i]);
        else if (a == "--limit-owners" && i + 1 < argc) limit_owners = std::stoull(argv[++i]);
        else if (a == "--top" && i + 1 < argc) top = std::stoull(argv[++i]);
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; }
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

    // Per owner: collect (key, kind, rlp) of leaves in key order from the trie,
    // the slots sorted by keccak, then merge.
    struct Leaf {
        evmc::bytes32 key;
        bool stub;
        Bytes rlp;  // full leaves only
        size_t depth;
    };
    std::vector<Leaf> leaves;
    std::vector<std::pair<evmc::bytes32, evmc::bytes32>> hslots;  // (keccak(slot), value)

    auto flush_owner = [&](OwnerReport& rep) {
        if (!rep.has_addr) {
            ++sum_no_addr;
            return;
        }
        auto slots = db.storage_of(*r, rep.addr);
        hslots.clear();
        hslots.reserve(slots.size());
        for (const auto& [slot, value] : slots) hslots.emplace_back(keccak_of(ByteView{slot.bytes, 32}), value);
        std::sort(hslots.begin(), hslots.end(), [](const auto& a, const auto& b) {
            return std::memcmp(a.first.bytes, b.first.bytes, 32) < 0;
        });
        rep.slots = hslots.size();
        // Each leaf looks its key up in the sorted slots. A one-way merge is
        // wrong here: a stale shallow row (a garbage position above the live
        // leaf of the same key, left by a restructure) sorts in path order
        // before deeper live leaves while its full key sorts after them, and
        // a merge pointer that advanced past it would skip those leaves' slots
        // and count both sides as unpaired. A slot no leaf claimed is counted
        // at the end; a slot two rows claim (a stale row and the live one)
        // is paired with whichever rebuilds to the stored RLP.
        std::vector<uint8_t> taken(hslots.size(), 0), claimed(hslots.size(), 0);
        auto find = [&](const evmc::bytes32& key) -> long {
            size_t lo = 0, hi = hslots.size();
            while (lo < hi) {
                const size_t mid = (lo + hi) / 2;
                const int c = std::memcmp(hslots[mid].first.bytes, key.bytes, 32);
                if (c == 0) return static_cast<long>(mid);
                if (c < 0) lo = mid + 1; else hi = mid;
            }
            return -1;
        };
        for (const auto& lf : leaves) {
            const long i = find(lf.key);
            if (i < 0) {
                if (lf.stub) ++rep.stub_slot_missing; else ++rep.leaf_no_slot;
                continue;
            }
            if (lf.stub) {
                taken[static_cast<size_t>(i)] = 1;
                continue;
            }
            const size_t n = synth_storage_leaf(lf.key, lf.depth, hslots[static_cast<size_t>(i)].second, synth);
            if (n == lf.rlp.size() && std::memcmp(synth, lf.rlp.data(), n) == 0) {
                taken[static_cast<size_t>(i)] = 1;
            } else {
                ++rep.disagree;
                claimed[static_cast<size_t>(i)] = 1;
            }
        }
        for (size_t i = 0; i < hslots.size(); ++i) {
            if (taken[i] == 0) {
                rep.slot_no_leaf += claimed[i] == 0;
                rep.orphan += claimed[i] != 0;
            }
        }
        rep.stale_dup = rep.disagree - rep.orphan;
        sum_leaf_no_slot += rep.leaf_no_slot;
        sum_slot_no_leaf += rep.slot_no_leaf;
        sum_disagree += rep.disagree;
        sum_stub_missing += rep.stub_slot_missing;
        sum_stale_dup += rep.stale_dup;
        sum_orphan += rep.orphan;
        if (rep.bad() != 0) bad_owners.push_back(rep);
    };

    OwnerReport rep{};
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
            }
            leaves.clear();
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
            leaves.push_back(Leaf{keccak_of(ByteView{slot.bytes, 32}), true, {}, cur->path().size()});
            ++rep.leaves;
            ++rep.stubs;
            continue;
        }
        LeafView leaf{};
        evmc::bytes32 key{};
        if (parse_leaf(payload, leaf) && leaf_full_key(cur->path(), leaf, key)) {
            leaves.push_back(Leaf{key, false, Bytes{payload.begin(), payload.end()}, cur->path().size()});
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
                        leaves.push_back(Leaf{ek, false, Bytes{emb.begin(), emb.end()}, plen + 1});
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
