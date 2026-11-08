// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_rootdiag -- compare a store with an archive node's eth_getProof answers.
//
//   z6m_rootdiag <proofs.jsonl> --db <state.mdbx> [--extent-dir D] [--extent-k 5] [--verbose]
//
// One eth_getProof result per line, all at the block the store's head is at.
// For every account and slot in the file: the flat row against the proof's
// values, and every trie node on the proof's path against the row at that
// position -- so a store whose root is right but holds a wrong row somewhere
// below it (nothing recomputes that row until a block touches its subtree)
// names the row. Opens read-only; safe beside a running node.
//
// Prints one JSON line per difference and a summary. Exit 0 when nothing
// differs, 1 when something does, 2 on a usage or open failure.

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using json = nlohmann::json;

namespace {

Bytes unhex(std::string_view s) {
    auto v = silkworm::from_hex(s.size() % 2 == 0 ? std::string{s} : "0x0" + std::string{s.substr(2)});
    return v ? *v : Bytes{};
}

evmc::bytes32 keccak_of(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

std::string hex(ByteView v) { return "0x" + silkworm::to_hex(v); }
std::string hex(const evmc::bytes32& h) { return hex(ByteView{h.bytes, 32}); }

evmc::bytes32 word_of(ByteView v) {  // big-endian, left-padded
    evmc::bytes32 w{};
    if (v.size() <= 32) std::memcpy(w.bytes + 32 - v.size(), v.data(), v.size());
    return w;
}

std::vector<uint8_t> nibbles_of(const evmc::bytes32& h) {
    std::vector<uint8_t> n(64);
    for (size_t i = 0; i < 32; ++i) {
        n[2 * i] = h.bytes[i] >> 4;
        n[2 * i + 1] = h.bytes[i] & 0x0f;
    }
    return n;
}

std::string path_hex(std::span<const uint8_t> p) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t x : p) s.push_back(d[x & 0x0f]);
    return s;
}

// The payload of each item of an RLP list (a nested list comes back whole, with its header).
bool rlp_items(ByteView n, std::vector<ByteView>& out) {
    out.clear();
    if (n.empty() || n[0] < 0xc0) return false;
    size_t p = 1, end = n.size();
    if (n[0] >= 0xf8) {
        const size_t l = n[0] - 0xf7;
        if (1 + l > n.size()) return false;
        size_t len = 0;
        for (size_t i = 0; i < l; ++i) len = (len << 8) | n[1 + i];
        p = 1 + l;
        if (p + len > n.size()) return false;
        end = p + len;
    }
    while (p < end) {
        const uint8_t b = n[p];
        size_t hdr = 0, len = 0;
        bool list = false;
        if (b < 0x80) { hdr = 0; len = 1; }
        else if (b <= 0xb7) { hdr = 1; len = b - 0x80; }
        else if (b <= 0xbf) {
            const size_t l = b - 0xb7;
            hdr = 1 + l;
            for (size_t i = 0; i < l; ++i) len = (len << 8) | n[p + 1 + i];
        } else if (b <= 0xf7) { hdr = 1; len = b - 0xc0; list = true; }
        else {
            const size_t l = b - 0xf7;
            hdr = 1 + l;
            for (size_t i = 0; i < l; ++i) len = (len << 8) | n[p + 1 + i];
            list = true;
        }
        if (p + hdr + len > end) return false;
        out.push_back(list ? n.substr(p, hdr + len) : n.substr(p + hdr, len));
        p += hdr + len;
    }
    return true;
}

struct Totals {
    uint64_t accounts{0}, slots{0}, nodes{0}, nodes_stub{0};
    uint64_t account_flat_bad{0}, slot_flat_bad{0}, node_diff{0}, node_absent{0}, stub_bad{0}, owner_bad{0}, bad_proof{0};
    uint64_t lines{0};
};

class Differ {
public:
    Differ(const HostDb& db, const HostDb::Txn& rt, bool verbose) : db_{db}, rt_{rt}, verbose_{verbose} {}
    Totals t;

    void report(json j) {
        ++t.lines;
        std::cout << j.dump() << "\n";
    }

    // One proof: `owner` is zero for the account trie, keccak(address) for a storage trie.
    void walk(const evmc::bytes32& owner, const evmc::bytes32& key, const json& proof, const json& who) {
        const auto want = nibbles_of(key);
        std::vector<uint8_t> at;
        std::vector<ByteView> items;
        for (size_t i = 0; i < proof.size(); ++i) {
            const Bytes node = unhex(proof[i].get<std::string>());
            const auto truth_hash = keccak_of(node);
            ++t.nodes;
            check_node(owner, at, node, truth_hash, who, i);

            if (!rlp_items(node, items)) {
                ++t.bad_proof;
                report({{"bad_proof", who}, {"index", i}});
                return;
            }
            if (items.size() == 17) {
                if (at.size() >= 64) return;
                at.push_back(want[at.size()]);
                continue;
            }
            if (items.size() != 2 || items[0].empty()) {
                ++t.bad_proof;
                report({{"bad_proof", who}, {"index", i}, {"items", items.size()}});
                return;
            }
            const uint8_t flag = items[0][0] >> 4;
            if (flag >= 2) return;  // a leaf ends the path, on this key or not
            size_t q = at.size();
            std::vector<uint8_t> shared;
            if (flag & 1) shared.push_back(items[0][0] & 0x0f);
            for (size_t b = 1; b < items[0].size(); ++b) {
                shared.push_back(items[0][b] >> 4);
                shared.push_back(items[0][b] & 0x0f);
            }
            for (uint8_t n : shared) {
                if (q >= 64 || want[q] != n) return;  // the key leaves the extension: absent
                ++q;
            }
            at.insert(at.end(), shared.begin(), shared.end());
        }
    }

    void check_node(const evmc::bytes32& owner, std::span<const uint8_t> at, ByteView truth, const evmc::bytes32& truth_hash,
                    const json& who, size_t index) {
        const auto raw = db_.get_node_row_raw(rt_, owner, at);
        if (!raw) {
            ++t.node_absent;
            report({{"node_absent", who}, {"depth", at.size()}, {"path", path_hex(at)}, {"index", index},
                    {"truth_hash", hex(truth_hash)}, {"truth_rlp", hex(truth)}});
            return;
        }
        const ByteView stored_hash = raw->substr(0, kRowHash);
        const ByteView payload = raw->substr(kRowHash);
        const bool stub = is_stub_payload(payload);
        if (stub) ++t.nodes_stub;
        const auto got = db_.get_node_at(rt_, owner, at);
        const bool same = got && got->second == truth;
        const bool hash_same = stored_hash == ByteView{truth_hash.bytes, kRowHash};
        if (same && hash_same) {
            if (verbose_) report({{"ok", who}, {"path", path_hex(at)}, {"stub", stub}});
            return;
        }
        if (stub && hash_same) ++t.stub_bad;  // the row is right, the flat row it is rebuilt from is not
        else ++t.node_diff;
        report({{stub && hash_same ? "stub_flat_disagrees" : "node_diff", who},
                {"depth", at.size()}, {"path", path_hex(at)}, {"index", index}, {"stub", stub},
                {"stored_hash", hex(stored_hash)}, {"truth_hash", hex(truth_hash)},
                {"stored_payload", hex(payload)},
                {"stored_rlp", got ? hex(got->second) : std::string{"unavailable"}},
                {"truth_rlp", hex(truth)}});
    }

private:
    const HostDb& db_;
    const HostDb::Txn& rt_;
    bool verbose_;
};

}  // namespace

int main(int argc, char** argv) {
    std::string proofs, db_path, extent_dir;
    int extent_k = 5;
    bool verbose = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db_path = argv[++i];
        else if (a == "--extent-dir" && i + 1 < argc) extent_dir = argv[++i];
        else if (a == "--extent-k" && i + 1 < argc) extent_k = std::stoi(argv[++i]);
        else if (a == "--verbose") verbose = true;
        else proofs = a;
    }
    if (proofs.empty() || db_path.empty()) {
        std::cerr << "usage: z6m_rootdiag <proofs.jsonl> --db <state.mdbx> [--extent-dir D] [--extent-k 5] [--verbose]\n";
        return 2;
    }
    HostDb::Options o{};
    o.read_only = true;
    o.extent_dir = extent_dir;
    o.extent_k = static_cast<uint8_t>(extent_k);
    o.stub_account_leaves = true;
    o.stub_storage_leaves = true;
    auto dbr = HostDb::open(db_path, o);
    if (!dbr) {
        std::cerr << "open failed: " << to_string(dbr.error()) << "\n";
        return 2;
    }
    HostDb& db = **dbr;
    auto rt = db.begin_read();
    if (!rt) return 2;
    const auto meta = db.get_meta(*rt);
    std::cout << json{{"store_head", meta.head}, {"state_root", hex(meta.state_root)}, {"head_hash", hex(meta.head_hash)}}.dump() << "\n";

    Differ d{db, *rt, verbose};
    std::ifstream f(proofs);
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        const auto p = json::parse(line);
        const Bytes addr_b = unhex(p["address"].get<std::string>());
        evmc::address addr{};
        std::memcpy(addr.bytes, addr_b.data(), 20);
        const auto hashed = keccak_of(ByteView{addr.bytes, 20});
        const auto addr_s = hex(ByteView{addr.bytes, 20});
        ++d.t.accounts;

        const auto nonce = word_of(unhex(p["nonce"].get<std::string>()));
        const auto balance = word_of(unhex(p["balance"].get<std::string>()));
        auto code_hash = word_of(unhex(p["codeHash"].get<std::string>()));
        auto storage_root = word_of(unhex(p["storageHash"].get<std::string>()));
        if (evmc::is_zero(code_hash)) code_hash = silkworm::kEmptyHash;
        if (evmc::is_zero(storage_root)) storage_root = silkworm::kEmptyRoot;
        const bool truth_exists = !evmc::is_zero(nonce) || !evmc::is_zero(balance) || code_hash != silkworm::kEmptyHash ||
                                  storage_root != silkworm::kEmptyRoot;

        const auto row = db.get_account(*rt, addr);
        if (row.has_value() != truth_exists) {
            ++d.t.account_flat_bad;
            d.report({{"account_presence", addr_s}, {"store_has", row.has_value()}, {"truth_has", truth_exists}});
        } else if (row) {
            const auto b = intx::be::store<evmc::bytes32>(row->balance);
            evmc::bytes32 n{};
            for (int i = 0; i < 8; ++i) n.bytes[31 - i] = static_cast<uint8_t>(row->nonce >> (8 * i));
            if (n != nonce || b != balance || row->code_hash != code_hash || row->storage_root != storage_root) {
                ++d.t.account_flat_bad;
                d.report({{"account_flat", addr_s},
                          {"store", {{"nonce", row->nonce}, {"balance", hex(b)}, {"code_hash", hex(row->code_hash)}, {"storage_root", hex(row->storage_root)}}},
                          {"truth", {{"nonce", hex(nonce)}, {"balance", hex(balance)}, {"code_hash", hex(code_hash)}, {"storage_root", hex(storage_root)}}}});
            }
        }
        d.walk(evmc::bytes32{}, hashed, p["accountProof"], json{{"account", addr_s}});

        const auto oid = db.owner_id(*rt, hashed);
        const auto owner = db.get_owner(*rt, hashed);
        if (!p["storageProof"].empty() && storage_root != silkworm::kEmptyRoot) {
            if (!oid) {
                ++d.t.owner_bad;
                d.report({{"owner_id_missing", addr_s}});
            }
            if (owner && *owner != addr) {
                ++d.t.owner_bad;
                d.report({{"owner_wrong_address", addr_s}, {"store", hex(ByteView{owner->bytes, 20})}});
            }
        }
        for (const auto& s : p["storageProof"]) {
            ++d.t.slots;
            const auto key = word_of(unhex(s["key"].get<std::string>()));
            const auto value = word_of(unhex(s["value"].get<std::string>()));
            const auto got = db.get_storage(*rt, addr, key);
            const auto have = got.value_or(evmc::bytes32{});
            if (have != value) {
                ++d.t.slot_flat_bad;
                d.report({{"slot_flat", addr_s}, {"slot", hex(key)}, {"store", hex(have)}, {"store_row", got.has_value()}, {"truth", hex(value)}});
            }
            if (storage_root != silkworm::kEmptyRoot) {
                d.walk(hashed, keccak_of(ByteView{key.bytes, 32}), s["proof"], json{{"account", addr_s}, {"slot", hex(key)}});
            }
        }
    }
    const auto& t = d.t;
    std::cout << json{{"summary",
                       {{"accounts", t.accounts}, {"slots", t.slots}, {"trie_nodes", t.nodes}, {"of_which_stubs", t.nodes_stub},
                        {"account_flat_bad", t.account_flat_bad}, {"slot_flat_bad", t.slot_flat_bad}, {"node_diff", t.node_diff},
                        {"node_absent", t.node_absent}, {"stub_flat_disagrees", t.stub_bad}, {"owner_bad", t.owner_bad}, {"bad_proof", t.bad_proof}}}}.dump()
              << "\n";
    return (t.lines == 0) ? 0 : 1;
}
