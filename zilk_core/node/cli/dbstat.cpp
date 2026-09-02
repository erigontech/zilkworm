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

#include <cstdio>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/host_db.hpp>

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
        "\n"
        "With no extra flags: meta, plus whether the account trie's root position\n"
        "holds the root the meta names.\n");
}

std::string hex32(const evmc::bytes32& h) {
    return silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, owner_arg, path_arg;
    bool want_node = false;
    uint64_t undo_block = 0;
    bool want_undo = false;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db_path = argv[++i];
        else if (a == "--node-at" && i + 2 < argc) {
            owner_arg = argv[++i];
            path_arg = argv[++i];
            want_node = true;
        } else if (a == "--undo" && i + 1 < argc) {
            undo_block = std::stoull(argv[++i]);
            want_undo = true;
        } else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); usage(); return 2; }
    }
    if (db_path.empty()) { usage(); return 2; }

    HostDb::Options o{};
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

    if (!want_node && !want_undo) {
        // The account trie's root position against the root the meta names. If
        // these differ, every fold from here descends into a different version
        // of the trie than the one the head claims.
        const evmc::bytes32 acct_owner{};
        auto row = (*db)->get_node_at(*txn, acct_owner, {});
        if (!row) {
            std::printf("root row   ABSENT -- nothing is stored at the account trie's root\n");
            return 1;
        }
        std::printf("root row   %s (%zu bytes)\n", hex32(row->first).c_str(), row->second.size());
        if (row->first == m.state_root) {
            std::printf("           agrees with meta\n");
            return 0;
        }
        std::printf("           DISAGREES with meta.state_root\n");
        const bool in_hash = (*db)->get_node(*txn, m.state_root).has_value();
        std::printf("           the meta's root is%s in the hash-keyed table\n",
                    in_hash ? "" : " NOT");
        return 1;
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
                    row->second.size() <= 128 ? silkworm::to_hex(row->second).c_str() : "(large)");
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
                            n.present ? hex32(n.hash).c_str() : "(was absent)");
            }
        }
        std::printf("  %zu root positions journalled\n", roots);
    }
    return 0;
}
