// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_replay_block -- drive BlockPipeline with a real mainnet block.
//
//   z6m_replay_block <witness.json> <rawblock.json> <db-path>
//
// The witness JSON is an Erigon/geth `debug_executionWitness` response: the
// pre-state for executing that block, as trie nodes plus code plus key
// preimages. It is loaded into a HostDb exactly as a snapshot import would
// leave it, and then the block is executed through the ordinary pipeline.
//
// This is the end-to-end check the whole HOST_EXEC path exists for: if the
// computed state root equals the block header's, then reading state from a
// database, executing a real block against it, folding the trie and recording
// the witness all agree with mainnet consensus.

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/core/types_zz/witness_trie.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/network_name.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using silkworm::nibbles_to_bytes32;

namespace {

std::string read_file(const char* p) {
    std::ifstream f(p);
    return std::string{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

std::vector<uint8_t> unhex(std::string_view s) {
    if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
    auto v = silkworm::from_hex(s);
    return v ? std::vector<uint8_t>{v->begin(), v->end()} : std::vector<uint8_t>{};
}

evmc::bytes32 keccak_of(ByteView v) {
    return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 6 || std::string_view{argv[4]} != "--chain") {
        std::cerr << "usage: z6m_replay_block <witness.json> <rawblock.json> <db-path> --chain ID\n";
        return 2;
    }
    char* end = nullptr;
    const uint64_t chain_id = std::strtoull(argv[5], &end, 10);
    if (end == argv[5] || *end != '\0') {
        std::cerr << "--chain: '" << argv[5] << "' is not a number\n";
        return 2;
    }
    const auto* const chain_cfg = silkworm::kKnownChainConfigs.find(chain_id);
    const char* const network = network_name_for_chain(chain_id);
    if (chain_cfg == nullptr || network == nullptr) {
        std::cerr << "unknown chain id " << chain_id << "\n";
        return 2;
    }

    // ---- parse inputs ------------------------------------------------------
    auto wdoc = nlohmann::json::parse(read_file(argv[1]));
    auto bdoc = nlohmann::json::parse(read_file(argv[2]));
    if (!wdoc.contains("result") || !bdoc.contains("result")) {
        std::cerr << "input JSON has no .result (an RPC error response?)\n";
        return 2;
    }
    const auto& w = wdoc["result"];

    std::vector<std::vector<uint8_t>> node_bytes, code_bytes, key_bytes, header_bytes;
    for (const auto& s : w.value("state", nlohmann::json::array())) {
        node_bytes.push_back(unhex(s.get<std::string>()));
    }
    for (const auto& s : w.value("codes", nlohmann::json::array())) {
        code_bytes.push_back(unhex(s.get<std::string>()));
    }
    for (const auto& s : w.value("keys", nlohmann::json::array())) {
        key_bytes.push_back(unhex(s.get<std::string>()));
    }
    for (const auto& s : w.value("headers", nlohmann::json::array())) {
        header_bytes.push_back(unhex(s.get<std::string>()));
    }

    const auto raw_block = unhex(bdoc["result"].get<std::string>());
    silkworm::Block block;
    {
        ByteView v{raw_block.data(), raw_block.size()};
        if (!silkworm::rlp::decode(v, block, silkworm::rlp::Leftover::kAllow)) {
            std::cerr << "block RLP decode failed\n";
            return 2;
        }
    }

    std::vector<silkworm::BlockHeader> ancestors;
    for (const auto& hb : header_bytes) {
        silkworm::BlockHeader h;
        ByteView v{hb.data(), hb.size()};
        if (silkworm::rlp::decode(v, h, silkworm::rlp::Leftover::kProhibit)) ancestors.push_back(h);
    }
    if (ancestors.empty()) {
        std::cerr << "witness carries no ancestor headers; cannot resolve the parent root\n";
        return 2;
    }
    const silkworm::BlockHeader& parent = ancestors.back();
    if (parent.number + 1 != block.header.number || parent.hash() != block.header.parent_hash) {
        std::cerr << "witness headers.back() is not this block's parent\n";
        return 2;
    }

    std::printf("block      %llu  txs=%zu  gas=%llu\n",
                static_cast<unsigned long long>(block.header.number),
                block.transactions.size(),
                static_cast<unsigned long long>(block.header.gas_used));
    std::printf("parent root %s\n", silkworm::to_hex(parent.state_root).c_str());
    std::printf("expected    %s\n", silkworm::to_hex(block.header.state_root).c_str());

    // ---- rebuild the flat state from the witness trie ----------------------
    zilkworm::witness::NodeMap nodes;
    nodes.reserve(node_bytes.size());
    for (const auto& n : node_bytes) {
        ByteView v{n.data(), n.size()};
        nodes.emplace(keccak_of(v), v);
    }
    std::unordered_map<evmc::bytes32, ByteView, zilkworm::witness::NodeHash> preimages;
    for (const auto& k : key_bytes) {
        ByteView v{k.data(), k.size()};
        preimages.emplace(keccak_of(v), v);
    }
    std::unordered_map<evmc::bytes32, ByteView, zilkworm::witness::NodeHash> codes;
    for (const auto& c : code_bytes) {
        if (c.empty()) continue;
        ByteView v{c.data(), c.size()};
        codes.emplace(keccak_of(v), v);
    }

    auto db_res = HostDb::open(argv[3]);
    if (!db_res) {
        std::cerr << "cannot open db: " << to_string(db_res.error()) << "\n";
        return 2;
    }
    auto& db = **db_res;

    // Optional 4th arg: write "<addr> <nonce>" per imported account, for
    // diagnosing which accounts the partial witness trie failed to yield.
    std::FILE* dump = (argc > 4) ? std::fopen(argv[4], "w") : nullptr;
    std::vector<evmc::address> imported_addrs;
    std::vector<std::pair<evmc::address, evmc::bytes32>> imported_slots;
    size_t n_accounts = 0, n_slots = 0, n_missing_preimage = 0;
    {
        auto w_txn = db.begin_write();
        if (!w_txn) return 2;

        for (const auto& [h, rlp] : nodes) {
            if (!db.put_node(*w_txn, h, rlp)) return 2;
        }
        for (const auto& [h, code] : codes) {
            if (!db.put_code(*w_txn, h, code)) return 2;
        }

        zilkworm::witness::for_each_leaf(
            nodes, parent.state_root,
            [&](std::span<const uint8_t> nibbles, ByteView account_rlp) {
                if (nibbles.size() != 64) return;
                const auto addr_hash = nibbles_to_bytes32(nibbles);
                const auto pit = preimages.find(addr_hash);
                if (pit == preimages.end() || pit->second.size() != 20) {
                    ++n_missing_preimage;
                    return;
                }
                zilkworm::Account acc{};
                if (!zilkworm::decode_trie_account(account_rlp, acc)) return;

                evmc::address addr{};
                std::memcpy(addr.bytes, pit->second.data(), 20);

                AccountRow row{};
                row.nonce = acc.nonce;
                std::memcpy(&row.balance, acc.balance, 32);  // native-endian
                std::memcpy(row.code_hash.bytes, acc.code_hash, 32);
                std::memcpy(row.storage_root.bytes, acc.storage_root, 32);
                if (!db.put_account(*w_txn, addr, row)) return;
                ++n_accounts;
                imported_addrs.push_back(addr);
                if (dump != nullptr) {
                    std::fprintf(dump, "%s %llu %s\n",
                                 silkworm::to_hex(ByteView{addr.bytes, 20}).c_str(),
                                 static_cast<unsigned long long>(row.nonce),
                                 silkworm::to_hex(row.storage_root).c_str());
                }

                if (row.storage_root != silkworm::kEmptyRoot &&
                    !evmc::is_zero(row.storage_root)) {
                    zilkworm::witness::for_each_leaf(
                        nodes, row.storage_root,
                        [&](std::span<const uint8_t> snibs, ByteView slot_rlp) {
                            if (snibs.size() != 64) return;
                            const auto slot_hash = nibbles_to_bytes32(snibs);
                            const auto sit = preimages.find(slot_hash);
                            if (sit == preimages.end() || sit->second.size() != 32) return;
                            intx::uint256 val;
                            ByteView vv = slot_rlp;
                            if (!silkworm::rlp::decode(vv, val)) return;
                            evmc::bytes32 key{}, value{};
                            std::memcpy(key.bytes, sit->second.data(), 32);
                            intx::be::store(value.bytes, val);
                            if (evmc::is_zero(value)) return;
                            if (db.put_storage(*w_txn, addr, key, value)) {
                                ++n_slots;
                                imported_slots.emplace_back(addr, key);
                            }
                        });
                }
            });

        // Headers, so the pipeline can resolve the parent and BLOCKHASH.
        for (const auto& h : ancestors) {
            Bytes hr;
            silkworm::rlp::encode(hr, h);
            if (!db.put_header(*w_txn, h.number, hr)) return 2;
            if (!db.put_canonical(*w_txn, h.number, h.hash())) return 2;
        }
        Meta m{};
        m.head = parent.number;
        m.head_hash = parent.hash();
        m.state_root = parent.state_root;
        m.chain_id = chain_id;
        if (!db.put_meta(*w_txn, m)) return 2;
        if (!w_txn->commit()) return 2;
    }
    if (dump != nullptr) std::fclose(dump);
    std::printf("imported   accounts=%zu slots=%zu nodes=%zu codes=%zu (preimage misses=%zu)\n",
                n_accounts, n_slots, nodes.size(), codes.size(), n_missing_preimage);
    {
        // Slot counts for the two contracts whose storage tries reported a
        // missing node, so the preload can be checked against the witness.
        for (const char* hex : {"1f9840a85d5af5bf1d1762f925bdaddc4201f984",
                                "61a7ebc69a34e72005a195b42b5d5577c20032ad"}) {
            auto b = silkworm::from_hex(hex);
            evmc::address a{};
            if (b) std::memcpy(a.bytes, b->data(), 20);
            size_t c = 0;
            for (const auto& [ad, k] : imported_slots) { (void)k; if (ad == a) ++c; }
            std::printf("  witness slots for %s: %zu\n", hex, c);
        }
    }

    // ---- run the block through the pipeline --------------------------------
    BlockPipeline::Config cfg{};
    cfg.chain = *chain_cfg;
    cfg.network = network;
    cfg.emit_witness = true;
    cfg.ancestors = 256;
    // Preload is OFF by default: it was a crutch for a bug (absent-and-unchanged
    // slots entering the update set), not a real requirement. Z6M_PRELOAD=1
    // re-enables it for comparison.
    if (std::getenv("Z6M_PRELOAD") != nullptr) {
        cfg.preload = imported_addrs;
        cfg.preload_storage = imported_slots;
    }
    if (const char* dr = std::getenv("Z6M_DUMP_READS")) cfg.dump_reads_path = dr;

    BlockPipeline pipeline{db, cfg};
    const auto outcome = pipeline.execute(std::move(block));

    const char* status = "?";
    switch (outcome.status) {
        case BlockPipeline::Outcome::Status::kValid: status = "VALID"; break;
        case BlockPipeline::Outcome::Status::kInvalid: status = "INVALID"; break;
        case BlockPipeline::Outcome::Status::kSyncing: status = "SYNCING"; break;
        case BlockPipeline::Outcome::Status::kInternalError: status = "INTERNAL_ERROR"; break;
    }
    std::printf("status     %s\n", status);
    std::printf("computed   %s\n", silkworm::to_hex(outcome.state_root).c_str());
    std::printf("missing    %u\n", outcome.missing_nodes);
    for (const auto& h : outcome.missing_node_hashes) {
        std::printf("  MISSING NODE %s\n", silkworm::to_hex(h).c_str());
    }
    std::printf("witness    %zu bytes\n", outcome.witness_bytes);
    if (!outcome.validation_error.empty()) {
        std::printf("error      %s\n", outcome.validation_error.c_str());
    }
    if (outcome.status == BlockPipeline::Outcome::Status::kInternalError) {
        std::printf("internal   %s\n", to_string(outcome.internal));
    }
    return outcome.status == BlockPipeline::Outcome::Status::kValid ? 0 : 1;
}
