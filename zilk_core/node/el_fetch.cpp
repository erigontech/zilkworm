// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "el_fetch.hpp"

#include <bit>
#include <cstring>
#include <span>
#include <unordered_map>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/core/types_zz/witness_trie.hpp>

namespace zilkworm::host {

namespace {

using silkworm::nibbles_to_bytes32;

    std::vector<uint8_t> unhex(std::string_view s) {
        if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
        auto v = silkworm::from_hex(s);
        return v ? std::vector<uint8_t>{v->begin(), v->end()} : std::vector<uint8_t>{};
    }

    evmc::bytes32 keccak_of(ByteView v) {
        return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v));
    }

    std::string hex_num(uint64_t n) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "\"0x%llx\"", static_cast<unsigned long long>(n));
        return buf;
    }

}  // namespace

Result<std::string> ElFetch::call(std::string_view method, std::string_view params) {
    std::string body;
    body.reserve(method.size() + params.size() + 64);
    body += R"({"jsonrpc":"2.0","method":")";
    body += method;
    body += R"(","params":)";
    body += params;
    body += R"(,"id":1})";
    return http_.post_json(body);
}

Result<uint64_t> ElFetch::block_number() {
    auto raw = call("eth_blockNumber", "[]");
    if (!raw) return std::unexpected(raw.error());
    try {
        auto doc = nlohmann::json::parse(*raw);
        if (!doc.contains("result") || !doc["result"].is_string()) {
            return std::unexpected(Error::kUpstream);
        }
        return std::stoull(doc["result"].get<std::string>(), nullptr, 16);
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
}

Result<uint64_t> ElFetch::chain_id() {
    auto raw = call("eth_chainId", "[]");
    if (!raw) return std::unexpected(raw.error());
    try {
        auto doc = nlohmann::json::parse(*raw);
        if (!doc.contains("result") || !doc["result"].is_string()) {
            return std::unexpected(Error::kUpstream);
        }
        return std::stoull(doc["result"].get<std::string>(), nullptr, 16);
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
}

Result<Bytes> ElFetch::raw_block(uint64_t n) {
    // debug_getRawBlock hands back the canonical RLP, so there is no
    // JSON -> types -> RLP round trip to drop a field in.
    auto raw = call("debug_getRawBlock", "[" + hex_num(n) + "]");
    if (!raw) return std::unexpected(raw.error());
    try {
        auto doc = nlohmann::json::parse(*raw);
        if (!doc.contains("result") || !doc["result"].is_string()) {
            return std::unexpected(Error::kUpstream);
        }
        auto bytes = unhex(doc["result"].get<std::string>());
        if (bytes.empty()) return std::unexpected(Error::kUpstream);
        return Bytes{bytes.begin(), bytes.end()};
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
}

Result<Bytes> ElFetch::raw_block_by_hash(const evmc::bytes32& h) {
    auto raw = call("debug_getRawBlock",
                    "[\"0x" + silkworm::to_hex(ByteView{h.bytes, 32}) + "\"]");
    if (!raw) return std::unexpected(raw.error());
    try {
        auto doc = nlohmann::json::parse(*raw);
        if (!doc.contains("result") || !doc["result"].is_string()) {
            return std::unexpected(Error::kUpstream);
        }
        auto bytes = unhex(doc["result"].get<std::string>());
        if (bytes.empty()) return std::unexpected(Error::kUpstream);
        return Bytes{bytes.begin(), bytes.end()};
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
}

Result<ExecutionWitness> ElFetch::execution_witness(uint64_t n) {
    auto raw = call("debug_executionWitness", "[" + hex_num(n) + "]");
    if (!raw) return std::unexpected(raw.error());
    try {
        auto doc = nlohmann::json::parse(*raw);
        if (!doc.contains("result") || !doc["result"].is_object()) {
            return std::unexpected(Error::kUpstream);
        }
        const auto& r = doc["result"];
        ExecutionWitness w{};
        auto take = [&](const char* key, std::vector<Bytes>& out) {
            for (const auto& s : r.value(key, nlohmann::json::array())) {
                if (!s.is_string()) continue;
                auto b = unhex(s.get<std::string>());
                out.emplace_back(b.begin(), b.end());
            }
        };
        take("state", w.state);
        take("codes", w.codes);
        take("keys", w.keys);
        for (const auto& s : r.value("headers", nlohmann::json::array())) {
            if (!s.is_string()) continue;
            auto b = unhex(s.get<std::string>());
            BlockHeader h;
            ByteView v{b.data(), b.size()};
            if (silkworm::rlp::decode(v, h, silkworm::rlp::Leftover::kProhibit)) {
                w.headers.push_back(h);
            }
        }
        if (w.headers.empty()) return std::unexpected(Error::kUpstream);
        return w;
    } catch (...) {
        return std::unexpected(Error::kUpstream);
    }
}

Result<ImportStats> import_witness(HostDb& db, const ExecutionWitness& w,
                                   const BlockHeader& parent, uint64_t chain_id) {
    ImportStats st{};

    zilkworm::witness::NodeMap nodes;
    nodes.reserve(w.state.size());
    for (const auto& n : w.state) {
        ByteView v{n.data(), n.size()};
        nodes.emplace(keccak_of(v), v);
    }
    std::unordered_map<evmc::bytes32, ByteView, zilkworm::witness::NodeHash> preimages;
    preimages.reserve(w.keys.size());
    for (const auto& k : w.keys) {
        ByteView v{k.data(), k.size()};
        preimages.emplace(keccak_of(v), v);
    }
    std::unordered_map<evmc::bytes32, ByteView, zilkworm::witness::NodeHash> codes;
    for (const auto& c : w.codes) {
        if (c.empty()) continue;
        ByteView v{c.data(), c.size()};
        codes.emplace(keccak_of(v), v);
    }

    auto txn = db.begin_write();
    if (!txn) return std::unexpected(txn.error());

    // Only when the database still keeps a hash-keyed table: seeding one here would undo the move to path-keyed rows.
    if (db.options().write_hash_nodes) {
        for (const auto& [h, rlp] : nodes) {
            if (auto r = db.put_node(*txn, h, rlp); !r) return std::unexpected(r.error());
        }
    }
    st.nodes = nodes.size();

    // Path-keyed rows (unit 17). Written by walking down from the state root so
    // each node is placed at its real trie position. These are the store; the
    // hash-keyed rows above are written only where one still exists.
    bool put_failed = false;
    zilkworm::witness::for_each_node(
        nodes, parent.state_root,
        [&](std::span<const uint8_t> path, const evmc::bytes32& h, ByteView rlp) {
            if (put_failed) return;
            if (!db.put_node_at(*txn, evmc::bytes32{}, path, h, rlp)) put_failed = true;
            else ++st.nodes_at;
        });
    if (put_failed) return std::unexpected(Error::kDbIo);
    for (const auto& [h, code] : codes) {
        if (auto r = db.put_code(*txn, h, code); !r) return std::unexpected(r.error());
    }
    st.codes = codes.size();

    bool failed = false;
    zilkworm::witness::for_each_leaf(
        nodes, parent.state_root, [&](std::span<const uint8_t> nibbles, ByteView account_rlp) {
            if (failed || nibbles.size() != 64) return;
            const auto addr_hash = nibbles_to_bytes32(nibbles);

            // Storage nodes are keyed by position under this account, and that
            // needs only the account's hash -- so it runs before the preimage
            // lookup below, which can legitimately miss.
            {
                zilkworm::Account sacc{};
                if (zilkworm::decode_trie_account(account_rlp, sacc)) {
                    const auto& sroot = *reinterpret_cast<const evmc::bytes32*>(sacc.storage_root);
                    if (sroot != silkworm::kEmptyRoot && !evmc::is_zero(sroot)) {
                        zilkworm::witness::for_each_node(
                            nodes, sroot,
                            [&](std::span<const uint8_t> spath, const evmc::bytes32& sh,
                                ByteView srlp) {
                                if (failed) return;
                                if (!db.put_node_at(*txn, addr_hash, spath, sh, srlp)) {
                                    failed = true;
                                } else {
                                    ++st.nodes_at;
                                }
                            });
                    }
                }
            }

            const auto pit = preimages.find(addr_hash);
            if (pit == preimages.end() || pit->second.size() != 20) {
                // Normal: the witness trie carries whole subtries, so it holds
                // leaves for accounts nothing touched and whose preimage was
                // never needed.
                ++st.preimage_misses;
                return;
            }
            zilkworm::Account acc{};
            if (!zilkworm::decode_trie_account(account_rlp, acc)) return;

            evmc::address addr{};
            std::memcpy(addr.bytes, pit->second.data(), 20);

            AccountRow row{};
            row.nonce = acc.nonce;
            std::memcpy(&row.balance, acc.balance, 32);  // native-endian, see host_types.cpp
            std::memcpy(row.code_hash.bytes, acc.code_hash, 32);
            std::memcpy(row.storage_root.bytes, acc.storage_root, 32);
            if (auto r = db.put_account(*txn, addr, row); !r) {
                failed = true;
                return;
            }
            ++st.accounts;

            if (row.storage_root != silkworm::kEmptyRoot && !evmc::is_zero(row.storage_root)) {
                zilkworm::witness::for_each_leaf(
                    nodes, row.storage_root,
                    [&](std::span<const uint8_t> snibs, ByteView slot_rlp) {
                        if (failed || snibs.size() != 64) return;
                        const auto sit = preimages.find(nibbles_to_bytes32(snibs));
                        if (sit == preimages.end() || sit->second.size() != 32) return;
                        intx::uint256 val;
                        ByteView vv = slot_rlp;
                        if (!silkworm::rlp::decode(vv, val)) return;
                        evmc::bytes32 key{}, value{};
                        std::memcpy(key.bytes, sit->second.data(), 32);
                        intx::be::store(value.bytes, val);
                        if (evmc::is_zero(value)) return;
                        if (auto r = db.put_storage(*txn, addr, key, value); !r) {
                            failed = true;
                            return;
                        }
                        ++st.slots;
                    });
            }
        });
    if (failed) return std::unexpected(Error::kDbIo);

    for (const auto& h : w.headers) {
        Bytes hr;
        silkworm::rlp::encode(hr, h);
        if (auto r = db.put_header(*txn, h.number, hr); !r) return std::unexpected(r.error());
        if (auto r = db.put_canonical(*txn, h.number, h.hash()); !r) {
            return std::unexpected(r.error());
        }
    }

    Meta m = db.get_meta(*txn);
    m.head = parent.number;
    m.head_hash = parent.hash();
    m.state_root = parent.state_root;
    if (m.chain_id == 0) m.chain_id = chain_id;
    if (auto r = db.put_meta(*txn, m); !r) return std::unexpected(r.error());
    if (auto r = txn->commit(); !r) return std::unexpected(r.error());
    return st;
}

}  // namespace zilkworm::host
