// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Prefix state roots and candidate hashes of an EEZ1 input's last block, through the guest's own
// re-execution path, for comparison with recorded checkpoints. Usage: eez_checkpoint_probe FILE COUNT...

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/dev/eez/eez_checkpoints.hpp>
#include <zilk_core/dev/eez/eez_envelope.hpp>

#if !defined(Z6M_EEZ) || defined(Z6M_HASH_STATE)
int main() { return 77; }
#else

namespace {

int fail(const std::string& why) {
    std::cerr << "eez_checkpoint_probe: " << why << "\n";
    return 1;
}

std::string hex(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); }

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return fail("usage: eez_checkpoint_probe FILE COUNT...");
    std::ifstream in(argv[1], std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto env = zilkworm::eez::parse_envelope(std::span<uint8_t>{bytes});
    if (!env) return fail("not an EEZ1 envelope");
    const silkworm::ChainConfig cfg = zilkworm::eez::chain_config(env->rules);
    const std::vector<uint8_t> mfbd(env->mfbd.begin(), env->mfbd.end());
    uint64_t n = 0;
    std::memcpy(&n, mfbd.data() + 8, 8);
    size_t cursor = zilkworm::kInputHeaderSizeMFBD;
    std::vector<uint8_t> tail;
    for (uint64_t i = 0; i < n; ++i) {
        tail.assign(mfbd.begin() + static_cast<std::ptrdiff_t>(cursor), mfbd.end());
        std::vector<uint8_t> scratch = tail;
        const auto fb = zilkworm::load_flat_bundle(std::span<uint8_t>{scratch});
        if (!fb) return fail("bundle parse");
        if (i + 1 < n) cursor = (cursor + fb->blob.size() + 7) & ~size_t{7};
    }
    std::vector<uint8_t> scratch = tail;
    const auto fb = zilkworm::load_flat_bundle(std::span<uint8_t>{scratch});
    silkworm::Block block;
    silkworm::ByteView view{fb->block_rlps.at(0)};
    if (!silkworm::rlp::decode(view, block)) return fail("block decode");
    const evmc_revision rev = cfg.revision(block.header.number, block.header.timestamp);
    for (const auto& t : block.transactions) {
        if (silkworm::protocol::pre_validate_transaction(t, rev, cfg.chain_id, block.header.base_fee_per_gas,
                                                         block.header.blob_gas_price(cfg), true) !=
            silkworm::ValidationResult::kOk)
            return fail("transaction pre-validation");
    }

    std::vector<silkworm::Receipt> receipts;
    const auto root = zilkworm::eez::run_prefix(tail, cfg, block, receipts, {}, nullptr);
    if (!root || *root != block.header.state_root) return fail("full block does not re-execute to its root");
    std::cout << "block " << block.header.number << " " << hex(block.header.hash()) << " txs "
              << block.transactions.size() << "\n";

    std::vector<evmc::address> proxies;
    for (const auto& r : receipts) {
        for (const auto& log : r.logs) {
            if (log.address != silkworm::protocol::eez::kL2Address || log.topics.size() != 3) continue;
            evmc::address a;
            std::memcpy(a.bytes, log.topics[2].bytes + 12, 20);
            proxies.push_back(a);
        }
    }
    std::vector<zilkworm::eez::ProxyRecord> words;
    std::vector<silkworm::Receipt> again;
    if (!zilkworm::eez::run_prefix(tail, cfg, block, again, proxies, &words)) return fail("second run");
    for (const auto& w : words) {
        std::cout << "proxy 0x" << silkworm::to_hex(silkworm::ByteView{w.proxy.bytes, 20}) << " word " << hex(w.word)
                  << "\n";
    }

    for (int a = 2; a < argc; ++a) {
        const size_t count = std::stoul(argv[a]);
        if (count > block.transactions.size()) return fail("count past the block");
        const auto r = count == block.transactions.size()
                           ? root
                           : zilkworm::eez::prefix_state_root(tail, cfg, block, receipts, count);
        if (!r) return fail("prefix " + std::to_string(count) + " did not re-execute");
        const auto c = zilkworm::eez::candidate_hash(
            block.header, std::span<const silkworm::Transaction>{block.transactions}.first(count),
            std::span<const silkworm::Receipt>{receipts}.first(count), *r);
        std::cout << "prefix " << count << " root " << hex(*r) << " candidate " << (c ? hex(*c) : "none") << "\n";
    }
    return 0;
}

#endif
