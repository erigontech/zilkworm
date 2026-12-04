// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Test tool: forges a Chiado witness JSON on stdin (modes in rollup_witness_negatives_test.sh).

#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <intx/intx.hpp>
#include <nlohmann/json.hpp>
#include <evmone_precompiles/keccak.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/witness_trie.hpp>

namespace {

std::string g_mode;
evmc::address g_addr{};

void forge_accounts(auto& accounts);

}  // namespace

#define Z6M_CONVERTER_FORGE_ACCOUNTS(a) forge_accounts(a)
#include "../witness_converter.cpp"

namespace {

using silkworm::ByteView;
using nlohmann::json;

[[noreturn]] void die(const char* msg) {
    std::fprintf(stderr, "witness_forge: %s\n", msg);
    std::exit(2);
}

bool unhex(std::string_view s, std::vector<uint8_t>& out) {
    if (s.rfind("0x", 0) == 0) s.remove_prefix(2);
    const auto silkworm_bytes = silkworm::from_hex(s);
    if (!silkworm_bytes) return false;
    out.assign(silkworm_bytes->begin(), silkworm_bytes->end());
    return true;
}

std::string to_hex0x(ByteView v) { return silkworm::to_hex(v, true); }

evmc::bytes32 keccak32(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

void forge_accounts(auto& accounts) {
    using Info = std::remove_reference_t<decltype(accounts)>::value_type;
    if (g_mode == "flat-balance") {
        for (auto& a : accounts) {
            if (a.addr != g_addr) continue;
            intx::uint256 b;
            std::memcpy(&b, a.account.balance, 32);
            b += 1;
            std::memcpy(a.account.balance, &b, 32);
            return;
        }
        die("flat-balance: sender not in the flat state");
    } else if (g_mode.rfind("flat-other-", 0) == 0) {
        size_t want = std::stoul(g_mode.substr(11)), seen = 0;
        for (auto& a : accounts) {
            if (a.addr == g_addr || seen++ != want) continue;
            intx::uint256 b;
            std::memcpy(&b, a.account.balance, 32);
            b += 1;
            std::memcpy(a.account.balance, &b, 32);
            return;
        }
        die("flat-other: index out of range");
    } else if (g_mode.rfind("flat-slot-", 0) == 0) {
        size_t want = std::stoul(g_mode.substr(10)), seen = 0;
        for (auto& a : accounts) {
            for (auto& sl : a.storage) {
                if (seen++ != want) continue;
                sl.second.bytes[31] ^= 1;
                return;
            }
        }
        die("flat-slot: index out of range");
    } else if (g_mode == "flat-slot") {
        for (auto& a : accounts) {
            if (a.storage.empty()) continue;
            a.storage.front().second.bytes[31] ^= 1;
            return;
        }
        die("flat-slot: no account with a slot");
    } else if (g_mode == "flat-invent") {
        Info inv{};
        inv.addr = g_addr;
        inv.addr.bytes[0] ^= 0xFF;
        inv.account.nonce = 0;
        const intx::uint256 b = 1000;
        std::memcpy(inv.account.balance, &b, 32);
        std::memcpy(inv.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(inv.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        accounts.push_back(std::move(inv));
    }
}

int run_json(const std::string& mode) {
    const std::string in{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    json doc = json::parse(in);
    if (mode == "extra-header") {
        std::vector<uint8_t> raw;
        if (!unhex(doc.at("headers").back().get<std::string>(), raw)) die("bad header hex");
        silkworm::BlockHeader h;
        ByteView v{raw.data(), raw.size()};
        if (!silkworm::rlp::decode(v, h, silkworm::rlp::Leftover::kProhibit)) die("header decode");
        h.number += 1000;
        h.state_root.bytes[0] ^= 0xFF;
        silkworm::Bytes enc;
        silkworm::rlp::encode(enc, h);
        auto& hs = doc["headers"];
        hs.insert(hs.begin(), to_hex0x(ByteView{enc.data(), enc.size()}));
        std::cout << doc.dump();
        return 0;
    }

    std::vector<uint8_t> raw;
    if (!unhex(doc.at("headers").back().get<std::string>(), raw)) die("bad header hex");
    silkworm::BlockHeader parent;
    ByteView pv{raw.data(), raw.size()};
    if (!silkworm::rlp::decode(pv, parent, silkworm::rlp::Leftover::kProhibit)) die("header decode");

    std::vector<std::vector<uint8_t>> recs;
    zilkworm::witness::NodeMap nodes;
    for (const auto& s : doc.at("state")) {
        recs.emplace_back();
        if (!unhex(s.get<std::string>(), recs.back())) die("bad state hex");
    }
    for (const auto& r : recs) nodes.emplace(keccak32(ByteView{r.data(), r.size()}), ByteView{r.data(), r.size()});

    const evmc::bytes32 hashed = keccak32(ByteView{g_addr.bytes, 20});
    evmc::bytes32 best{};
    size_t best_len = 0;
    bool found = false;
    zilkworm::witness::for_each_node(nodes, parent.state_root,
        [&](std::span<const uint8_t> path, const evmc::bytes32& h, ByteView) {
            for (size_t i = 0; i < path.size(); ++i) {
                const uint8_t nib = (i % 2 == 0) ? hashed.bytes[i / 2] >> 4 : hashed.bytes[i / 2] & 0xF;
                if (path[i] != nib) return;
            }
            if (!found || path.size() >= best_len) { best = h; best_len = path.size(); found = true; }
        });
    if (!found) die("no node on the account path");

    auto& st = doc["state"];
    for (size_t i = 0; i < st.size(); ++i) {
        if (keccak32(ByteView{recs[i].data(), recs[i].size()}) != best) continue;
        if (mode == "alter-node") {
            recs[i].back() ^= 0x01;
            st[i] = to_hex0x(ByteView{recs[i].data(), recs[i].size()});
        } else if (mode == "omit-account") {
            st.erase(st.begin() + static_cast<std::ptrdiff_t>(i));
            auto& ks = doc["keys"];
            for (size_t k = 0; k < ks.size();) {
                std::vector<uint8_t> kb;
                unhex(ks[k].get<std::string>(), kb);
                if (kb.size() == 20 && std::memcmp(kb.data(), g_addr.bytes, 20) == 0) ks.erase(ks.begin() + static_cast<std::ptrdiff_t>(k));
                else ++k;
            }
        } else {
            die("unknown mode");
        }
        std::cout << doc.dump();
        return 0;
    }
    die("node not in the witness");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) die("usage: witness_forge <mode> <address>");
    g_mode = argv[1];
    std::vector<uint8_t> a;
    if (!unhex(argv[2], a) || a.size() != 20) die("address must be 20 bytes of hex");
    std::memcpy(g_addr.bytes, a.data(), 20);
    if (g_mode.rfind("flat-", 0) == 0) {
        std::string in{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
        uint8_t* data = nullptr;
        size_t len = 0;
        char* err = nullptr;
        if (z6m_json_witness_to_mfbd(reinterpret_cast<const uint8_t*>(in.data()), in.size(), &data, &len, &err) != 0) {
            std::fprintf(stderr, "witness_forge: convert: %s\n", err != nullptr ? err : "?");
            return 1;
        }
        std::fwrite(data, 1, len, stdout);
        z6m_mfbd_free(data);
        return 0;
    }
    return run_json(g_mode);
}
