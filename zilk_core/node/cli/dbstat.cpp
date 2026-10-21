// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Read-only look at what a state database actually holds.
//
// Written for one question that kept coming back in a different disguise: does
// the trie stored on disk agree with the head the meta claims? A node row is
// keyed by position, so "the root the meta names" and "the node sitting at the
// root position" are two separate facts, and a mismatch between them is
// invisible from the outside until a fold several blocks later fails on a
// missing node far from the cause.

#include <bit>
#include <cstdio>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <vector>

#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;

namespace {

void usage() {
    std::puts(
        "z6m_dbstat --db <path> [--node-at <owner-hex> <path-nibbles>] [--undo <block>]\n"
        "\n"
        "  --db <path>        state database (opened read-only)\n"
        "  --node-at <o> <p>  the node row at a position; owner 32-byte hex or\n"
        "                     \"account\" for the account trie, path as nibbles\n"
        "                     (\"\" for the root, \"0a3\" for depth 3)\n"
        "  --undo <block>     summarise that block's undo record\n"
        "  --walk-sample <n>  walk the first <n> non-empty storage tries. This is\n"
        "                     the gate on --no-hash-nodes: one storage trie proves\n"
        "                     nothing. Add --walk account to include the account\n"
        "                     trie, which is 61.7M positions and minutes of I/O.\n"
        "  --walk <owner>     descend that trie from its root row, checking that\n"
        "                     every parent's child reference is the node actually\n"
        "                     stored at the child position; owner 32-byte hex or\n"
        "                     \"account\". One transaction, so the answer is a\n"
        "                     consistent snapshot rather than a tear across an\n"
        "                     advancing node.\n"
        "\n"
        "With no extra flags: meta, plus whether the account trie's root position\n"
        "holds the root the meta names.\n");
}

std::string hex32(const evmc::bytes32& h) {
    return silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
}

//! Descend `owner`'s trie breadth-first from its root row, checking every
//! reference against the node actually stored at the child's position.
//!
//! This is the question §17.9 keeps asking in different disguises. A node row is
//! keyed by position, and a reference is a hash; the two only agree if every
//! write landed. When they disagree the fold still succeeds, because the
//! hash-keyed table answers underneath -- so nothing fails and nothing is
//! logged, and the disagreement accumulates invisibly.
struct WalkStats {
    size_t checked{0}, refs{0}, stale{0}, absent{0}, inlined{0};
    size_t absent_in_hash{0}, stale_in_hash{0};
};

WalkStats walk_stats(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                     bool verbose = false);

int walk_trie(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
              bool verbose = true) {
    const auto w = walk_stats(db, txn, owner, verbose);
    std::printf("walk: %zu positions checked, %zu references, %zu stale, %zu absent, "
                "%zu inlined-or-short\n",
                w.checked, w.refs, w.stale, w.absent, w.inlined);
    std::printf("      of those: %zu/%zu absent and %zu/%zu stale had the wanted node in the\n"
                "      hash-keyed table -- present, but not where the path store says\n",
                w.absent_in_hash, w.absent, w.stale_in_hash, w.stale);
    return (w.stale != 0 || w.absent != 0) ? 1 : 0;
}

WalkStats walk_stats(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                     bool verbose) {
    WalkStats out{};
    auto root = db.get_node_at(txn, owner, {});
    if (!root) {
        if (verbose) std::printf("walk: no root row for this owner\n");
        return out;
    }
    struct Item {
        std::vector<uint8_t> path;
        evmc::bytes32 expect;
    };
    std::vector<Item> queue{{{}, root->first}};
    // Of the positions that came up empty or wrong, how many hold a node the
    // hash-keyed table still has? That separates "the node was lost" from "the
    // node exists and the path store has it filed somewhere else".

    size_t embedded_printed = 0;
    while (!queue.empty()) {
        const Item it = std::move(queue.back());
        queue.pop_back();
        auto row = db.get_node_at(txn, owner, {it.path.data(), it.path.size()});
        std::string ph;
        for (uint8_t n : it.path) ph.push_back("0123456789abcdef"[n & 0x0F]);
        if (!row) {
            ++out.absent;
            if (db.get_node(txn, it.expect)) ++out.absent_in_hash;
            if (verbose && out.absent <= 400) {
                std::printf("  ABSENT  /%s  expected %s\n", ph.c_str(), hex32(it.expect).c_str());
            }
            continue;
        }
        ++out.checked;
        if (!node_hash_matches(row->first, it.expect)) {
            ++out.stale;
            if (db.get_node(txn, it.expect)) ++out.stale_in_hash;
            if (verbose && out.stale <= 400) {
                std::printf("  STALE   /%s  parent wants %s, row holds %s (%zu bytes)\n",
                            ph.c_str(), hex32(it.expect).c_str(), hex32(row->first).c_str(),
                            row->second.size());
            }
            continue;  // below a stale node the positions mean nothing
        }
        // Decode just enough to find child references: a 17-item branch, or a
        // 2-item extension whose value is a hash.
        std::vector<silkworm::ByteView> items;
        {
            silkworm::ByteView v{row->second};
            auto h = silkworm::rlp::decode_header(v);
            if (!h || !h->list) continue;
            while (!v.empty()) {
                auto ih = silkworm::rlp::decode_header(v);
                if (!ih) break;
                if (ih->payload_length > v.size()) break;
                items.emplace_back(v.data(), ih->payload_length);
                v.remove_prefix(ih->payload_length);
                if (items.size() > 17) { items.clear(); break; }
            }
        }
        if (items.size() == 17) {
            for (size_t i = 0; i < 16; ++i) {
                if (items[i].empty()) continue;
                ++out.refs;
                if (items[i].size() != 32) {
                    ++out.inlined;
                    if (++embedded_printed <= 6) {
                        std::printf("  EMBEDDED /%s child %zu: %zu bytes %s\n", ph.c_str(), i, items[i].size(),
                                    silkworm::to_hex(items[i]).c_str());
                    }
                    continue;
                }
                Item child{};
                child.path = it.path;
                child.path.push_back(static_cast<uint8_t>(i));
                std::memcpy(child.expect.bytes, items[i].data(), 32);
                queue.push_back(std::move(child));
            }
        } else if (items.size() == 2) {
            // Extension: first item is the hex-prefix path, second the child.
            if (items[1].size() != 32 || items[0].empty()) { ++out.inlined; continue; }
            const uint8_t first = items[0][0];
            if ((first & 0x20) != 0) continue;  // leaf, not an extension
            ++out.refs;
            Item child{};
            child.path = it.path;
            const bool odd = (first & 0x10) != 0;
            if (odd) child.path.push_back(static_cast<uint8_t>(first & 0x0F));
            for (size_t i = 1; i < items[0].size(); ++i) {
                child.path.push_back(static_cast<uint8_t>(items[0][i] >> 4));
                child.path.push_back(static_cast<uint8_t>(items[0][i] & 0x0F));
            }
            std::memcpy(child.expect.bytes, items[1].data(), 32);
            queue.push_back(std::move(child));
        }
        // Stub leaves are expanded into the transaction's scratch; a walk over
        // hundreds of millions of them must hand it back as it goes.
        if ((out.checked & 0xFFFF) == 0) txn.reset_scratch();
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, owner_arg, path_arg, extent_dir;
    uint64_t owner_by_id = 0;
    bool want_node = false;
    uint64_t undo_block = 0;
    bool want_undo = false;
    std::string walk_arg;
    bool want_walk = false;
    std::string account_arg;
    std::string find_owner_arg;
    uint64_t walk_sample = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db_path = argv[++i];
        else if (a == "--node-at" && i + 2 < argc) {
            owner_arg = argv[++i];
            path_arg = argv[++i];
            want_node = true;
        } else if (a == "--account" && i + 1 < argc) {
            account_arg = argv[++i];
        } else if (a == "--extent-dir" && i + 1 < argc) {
            extent_dir = argv[++i];
        } else if (a == "--owner-by-id" && i + 1 < argc) {
            owner_by_id = std::stoull(argv[++i]);
        } else if (a == "--find-owner" && i + 1 < argc) {
            find_owner_arg = argv[++i];
        } else if (a == "--walk-sample" && i + 1 < argc) {
            walk_sample = std::stoull(argv[++i]);
        } else if (a == "--walk" && i + 1 < argc) {
            walk_arg = argv[++i];
            want_walk = true;
        } else if (a == "--undo" && i + 1 < argc) {
            undo_block = std::stoull(argv[++i]);
            want_undo = true;
        } else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); usage(); return 2; }
    }
    if (db_path.empty()) { usage(); return 2; }

    HostDb::Options o{};
    o.read_only = true;  // as the usage says: a look, safe next to a running node
    o.extent_dir = extent_dir;
    auto db = HostDb::open(db_path, o);
    if (!db) {
        std::fprintf(stderr, "cannot open %s: %s\n", db_path.c_str(), to_string(db.error()));
        return 1;
    }
    auto txn = (*db)->begin_read();
    if (!txn) { std::fprintf(stderr, "cannot read\n"); return 1; }

    const Meta m = (*db)->get_meta(*txn);
    std::printf("chain      %llu\nhead       %llu\nhead_hash  %s\nstate_root %s\n",
                static_cast<unsigned long long>(m.chain_id),
                static_cast<unsigned long long>(m.head), hex32(m.head_hash).c_str(),
                hex32(m.state_root).c_str());

    if (!want_node && !want_undo && !want_walk && walk_sample == 0 && account_arg.empty() &&
        find_owner_arg.empty() && owner_by_id == 0) {
        std::printf("\n%-11s %14s %12s %10s\n", "table", "rows", "pages", "MB");
        size_t total = 0;
        for (const auto& [name, st] : (*db)->table_stats(*txn)) {
            if (st.entries == 0 && st.pages == 0) continue;
            std::printf("%-11s %14zu %12zu %10.1f\n", name.c_str(), st.entries, st.pages,
                        static_cast<double>(st.bytes) / (1024.0 * 1024.0));
            total += st.bytes;
        }
        std::printf("%-11s %14s %12s %10.1f\n", "total", "", "",
                    static_cast<double>(total) / (1024.0 * 1024.0));
        if (const auto* reg = (*db)->extent_region(); reg != nullptr) {
            const auto es = reg->stats();
            std::printf("%-11s %14llu %12s %10.1f   (extent region, k=%u: %llu extents, %.1f MB of records, "
                        "%llu B of log)\n",
                        "region", static_cast<unsigned long long>(es.records), "",
                        static_cast<double>(es.file_bytes) / (1024.0 * 1024.0), (*db)->extent_k(),
                        static_cast<unsigned long long>(es.extents),
                        static_cast<double>(es.record_bytes) / (1024.0 * 1024.0),
                        static_cast<unsigned long long>(es.wal_bytes));
        }
        std::printf("\n");

        // The account trie's root position against the root the meta names. If
        // these differ, every fold from here descends into a different version
        // of the trie than the one the head claims.
        const evmc::bytes32 acct_owner{};
        auto row = (*db)->get_node_at(*txn, acct_owner, {});
        if (!row) {
            std::printf("root row   ABSENT -- nothing is stored at the account trie's root\n");
            return 1;
        }
        std::printf("root row   fp %s (%zu bytes)\n", hex32(row->first).c_str(), row->second.size());
        const auto root_hash = std::bit_cast<evmc::bytes32>(silkworm::keccak256(row->second));
        if (root_hash == m.state_root) {
            std::printf("           agrees with meta\n");
            return 0;
        }
        std::printf("           DISAGREES with meta.state_root\n");
        const bool in_hash = (*db)->get_node(*txn, m.state_root).has_value();
        std::printf("           the meta's root is%s in the hash-keyed table\n",
                    in_hash ? "" : " NOT");
        return 1;
    }

    if (walk_sample != 0) {
        // The account trie is 61.7M positions and takes minutes; the storage
        // tries are the ones that broke. --walk-sample 0 is not a thing, so
        // "account" as the owner asks for that walk on its own.
        int arc = 0;
        if (walk_arg == "account") {
            std::printf("account trie:\n");
            arc = walk_trie(**db, *txn, evmc::bytes32{}, /*verbose=*/false);
        }
        size_t tries = 0, dirty = 0, positions = 0, stale = 0, absent = 0;
        auto visit = [&](const evmc::address& addr, const AccountRow& row) {
            if (row.storage_root == silkworm::kEmptyRoot ||
                evmc::is_zero(row.storage_root)) {
                return true;
            }
            const auto owner = std::bit_cast<evmc::bytes32>(
                ::silkworm::keccak256(silkworm::ByteView{addr.bytes, 20}));
            const auto r = walk_stats(**db, *txn, owner);
            ++tries;
            positions += r.checked;
            stale += r.stale;
            absent += r.absent;
            if (r.stale != 0 || r.absent != 0) {
                ++dirty;
                std::printf("  %s  %zu stale, %zu absent (of %zu)\n",
                            silkworm::to_hex(silkworm::ByteView{addr.bytes, 20}).c_str(),
                            r.stale, r.absent, r.checked);
            }
            return tries < walk_sample;
        };
        (void)(**db).for_each_account(*txn, visit);
        std::printf("\n%zu storage tries, %zu positions: %zu stale, %zu absent  (%zu tries "
                    "dirty)\n",
                    tries, positions, stale, absent, dirty);
        return (arc != 0 || stale != 0 || absent != 0) ? 1 : 0;
    }

    if (owner_by_id != 0) {
        // Resolve an owner id (schema 3) to its keccak and address, and walk it.
        auto ob = (*db)->owner_by_id(*txn, owner_by_id);
        if (!ob) {
            std::fprintf(stderr, "no owner with id %llu\n", static_cast<unsigned long long>(owner_by_id));
            return 1;
        }
        std::printf("owner id %llu: keccak %s address %s\n", static_cast<unsigned long long>(owner_by_id),
                    hex32(ob->hashed).c_str(),
                    ob->has_addr ? silkworm::to_hex(ByteView{ob->addr.bytes, 20}).c_str() : "(unknown)");
        return walk_trie(**db, *txn, ob->hashed);
    }
    if (want_walk) {
        evmc::bytes32 owner{};
        if (walk_arg != "account") {
            const auto b = silkworm::from_hex(walk_arg);
            if (!b || b->size() != 32) {
                std::fprintf(stderr, "owner must be 32-byte hex or \"account\"\n");
                return 2;
            }
            std::memcpy(owner.bytes, b->data(), 32);
        }
        return walk_trie(**db, *txn, owner);
    }

    if (!find_owner_arg.empty()) {
        // Which address hashes to this storage-trie owner? A full scan of the
        // flat accounts table, one keccak per row -- the inverse the `owners`
        // table (unit 18) keeps for stub stores.
        const auto b = silkworm::from_hex(find_owner_arg);
        if (!b || b->size() != 32) { std::fprintf(stderr, "owner must be 32-byte hex\n"); return 2; }
        evmc::bytes32 want{};
        std::memcpy(want.bytes, b->data(), 32);
        uint64_t n = 0;
        bool found = false;
        auto r = (*db)->for_each_account(*txn, [&](const evmc::address& addr, const AccountRow& row) {
            ++n;
            const auto k = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{addr.bytes, 20}));
            if (k == want) {
                found = true;
                std::printf("owner %s\n  address %s\n  nonce %llu  code_hash %s  storage_root %s\n",
                            find_owner_arg.c_str(), silkworm::to_hex(ByteView{addr.bytes, 20}).c_str(),
                            static_cast<unsigned long long>(row.nonce), hex32(row.code_hash).c_str(),
                            hex32(row.storage_root).c_str());
                return false;
            }
            return true;
        });
        if (!r) { std::fprintf(stderr, "scan failed\n"); return 1; }
        if (!found) std::printf("owner %s  no account hashes to it (%llu scanned)\n", find_owner_arg.c_str(),
                                static_cast<unsigned long long>(n));
    }

    if (!account_arg.empty()) {
        const auto b = silkworm::from_hex(account_arg);
        if (!b || b->size() != 20) { std::fprintf(stderr, "address must be 20-byte hex\n"); return 2; }
        evmc::address addr{};
        std::memcpy(addr.bytes, b->data(), 20);
        const auto row = (*db)->get_account(*txn, addr);
        if (!row) {
            std::printf("account %s  ABSENT\n", account_arg.c_str());
        } else {
            std::printf("account %s\n  nonce %llu\n  balance %s\n  code_hash %s\n  storage_root %s\n",
                        account_arg.c_str(), static_cast<unsigned long long>(row->nonce),
                        intx::to_string(row->balance).c_str(), hex32(row->code_hash).c_str(),
                        hex32(row->storage_root).c_str());
        }
        const auto k = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{addr.bytes, 20}));
        std::printf("  keccak %s\n", hex32(k).c_str());
    }

    if (want_node) {
        evmc::bytes32 owner{};
        if (owner_arg != "account" && owner_arg != "0") {
            const auto b = silkworm::from_hex(owner_arg);
            if (!b || b->size() != 32) {
                std::fprintf(stderr, "owner must be 32-byte hex or \"account\"\n");
                return 2;
            }
            std::memcpy(owner.bytes, b->data(), 32);
        }
        std::vector<uint8_t> nibs;
        for (char c : path_arg) {
            const char* d = std::strchr("0123456789abcdef", std::tolower(c));
            if (d == nullptr) { std::fprintf(stderr, "path must be nibbles\n"); return 2; }
            nibs.push_back(static_cast<uint8_t>(d - "0123456789abcdef"));
        }
        auto row = (*db)->get_node_at(*txn, owner, {nibs.data(), nibs.size()});
        if (!row) {
            std::printf("node@%s/%s  ABSENT\n", owner_arg.c_str(), path_arg.c_str());
            return 1;
        }
        std::printf("node@%s/%s  %s (%zu bytes)\n  rlp %s\n", owner_arg.c_str(), path_arg.c_str(),
                    hex32(row->first).c_str(), row->second.size(),
                    row->second.size() <= 1024 ? silkworm::to_hex(row->second).c_str() : "(large)");
    }

    if (want_undo) {
        auto u = (*db)->get_undo(*txn, undo_block);
        if (!u) {
            std::printf("undo %llu   ABSENT (%s)\n", static_cast<unsigned long long>(undo_block),
                        to_string(u.error()));
            return 1;
        }
        std::printf("undo %llu   accounts %zu  storage %zu  nodes %zu  node_journal %s\n",
                    static_cast<unsigned long long>(undo_block), u->accounts.size(),
                    u->storage.size(), u->nodes.size(), u->has_node_journal ? "yes" : "NO");
        // Whether the block's own trie root position is in there is the thing
        // that decides if an unwind can put the trie back where it was.
        size_t roots = 0;
        for (const auto& n : u->nodes) {
            if (n.path_len == 0) {
                ++roots;
                std::printf("  root position owner %s -> %s\n", hex32(n.owner).c_str(),
                            n.present ? hex(ByteView{n.raw}.substr(0, kRowHash)).c_str() : "(was absent)");
            }
        }
        std::printf("  %zu root positions journalled\n", roots);
    }
    return 0;
}
