// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "root_mismatch.hpp"

#include <cstdio>
#include <map>
#include <string>
#include <system_error>
#include <utility>

#include <intx/intx.hpp>

#include <zilk_core/core/common/util.hpp>

namespace zilkworm::host {

namespace {

    using ::silkworm::ByteView;

    std::string hex(ByteView v) { return "0x" + ::silkworm::to_hex(v); }
    std::string hex(const evmc::bytes32& h) { return hex(ByteView{h.bytes, 32}); }
    std::string hex(const evmc::address& a) { return hex(ByteView{a.bytes, 20}); }
    evmc::bytes32 keccak_of(ByteView v) { return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v)); }

    std::string q(const std::string& s) { return "\"" + s + "\""; }

    std::string row_json(const std::optional<AccountRow>& r) {
        if (!r) return "null";
        return "{\"nonce\":" + std::to_string(r->nonce) + ",\"balance\":" + q(intx::to_string(r->balance)) +
               ",\"code_hash\":" + q(hex(r->code_hash)) + ",\"storage_root\":" + q(hex(r->storage_root)) + "}";
    }

    std::string b(bool v) { return v ? "true" : "false"; }

}  // namespace

std::optional<std::filesystem::path> write_root_mismatch(const std::filesystem::path& dir, const RootMismatchInfo& i,
                                                         const BlockWriteSet& ws) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return std::nullopt;
    const auto path = dir / ("root-mismatch-" + std::to_string(i.number) + "-" +
                             ::silkworm::to_hex(ByteView{i.block_hash.bytes, 4}) + ".jsonl");
    std::FILE* f = std::fopen(path.c_str(), "w");
    if (f == nullptr) return std::nullopt;
    const auto line = [f](const std::string& s) {
        std::fwrite(s.data(), 1, s.size(), f);
        std::fputc('\n', f);
    };

    line("{\"root_mismatch\":" + std::to_string(i.number) + ",\"block_hash\":" + q(hex(i.block_hash)) +
         ",\"expected\":" + q(hex(i.expected_root)) + ",\"computed\":" + q(hex(i.computed_root)) +
         ",\"prev_root\":" + q(hex(i.prev_root)) + ",\"prev_root_valid\":" + b(i.prev_root_valid) +
         ",\"missing_nodes\":" + std::to_string(i.missing_nodes) + ",\"path_checks\":" + std::to_string(i.path_checks) +
         ",\"path_walk_bad\":" + std::to_string(i.path_walk_bad) +
         ",\"path_consumed_drift\":" + std::to_string(i.path_consumed_drift) +
         ",\"path_hash_bad\":" + std::to_string(i.path_hash_bad) + ",\"hash_fallbacks\":" + std::to_string(i.hash_fallbacks) +
         ",\"stub_reads\":" + std::to_string(i.stub_reads) + ",\"stub_unresolved\":" + std::to_string(i.stub_unresolved) +
         ",\"stub_hash_bad\":" + std::to_string(i.stub_hash_bad) + ",\"reuse_used\":" + b(i.reuse_used) +
         ",\"flat_served\":" + b(i.flat_served) + ",\"shared_nodes\":" + b(i.shared_nodes) +
         ",\"accounts\":" + std::to_string(ws.accounts.size()) + ",\"slots\":" + std::to_string(ws.storage.size()) +
         ",\"nodes_put\":" + std::to_string(ws.nodes_put.size()) + "}");

    std::map<std::string, const std::optional<AccountRow>*> pre_acc;
    for (const auto& [addr, row] : ws.undo.accounts) pre_acc.emplace(hex(addr), &row);
    std::map<std::pair<std::string, std::string>, evmc::bytes32> pre_slot;
    for (const auto& [addr, key, value] : ws.undo.storage) pre_slot.emplace(std::make_pair(hex(addr), hex(key)), value);

    for (const auto& [addr, row] : ws.accounts) {
        const auto a = hex(addr);
        const auto it = pre_acc.find(a);
        line("{\"a\":" + q(a) + ",\"hashed\":" + q(hex(keccak_of(ByteView{addr.bytes, 20}))) +
             ",\"pre\":" + (it == pre_acc.end() ? std::string{"\"unknown\""} : row_json(*it->second)) +
             ",\"post\":" + row_json(row) + "}");
    }
    for (const auto& [addr, key, value] : ws.storage) {
        const auto a = hex(addr);
        const auto k = hex(key);
        const auto it = pre_slot.find({a, k});
        line("{\"s\":" + q(a) + ",\"k\":" + q(k) + ",\"hashed\":" + q(hex(keccak_of(ByteView{key.bytes, 32}))) +
             ",\"pre\":" + (it == pre_slot.end() ? std::string{"\"unknown\""} : q(hex(it->second))) +
             ",\"post\":" + q(hex(value)) + "}");
    }
    static constexpr char kNib[] = "0123456789abcdef";
    for (const auto& n : ws.nodes_put) {
        std::string p;
        for (size_t x = 0; x < n.path_len; ++x) p.push_back(kNib[n.path[x] & 0x0f]);
        line("{\"n\":" + q(hex(n.owner)) + ",\"path\":" + q(p) + ",\"hash\":" + q(hex(n.hash)) +
             ",\"rlp\":" + q(hex(ByteView{n.rlp})) + "}");
    }
    const bool ok = std::ferror(f) == 0;
    std::fclose(f);
    if (!ok) return std::nullopt;
    return path;
}

}  // namespace zilkworm::host
