// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Ground-truth check for payload_to_block: take a real canonical block, build
// the Engine API payload a consensus client would send for it, convert that
// back, and require the recomputed header hash to equal the real one.
//
// A field-mapping bug here makes every newPayload fail, and this catches it
// against mainnet rather than against a fixture written by the same hand.

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/engine_api.hpp>

using namespace zilkworm::host;
using nlohmann::json;

namespace {

//! The whole of `v` as an unsigned decimal in [lo, hi]. The std::sto* this replaces
//! took "12abc" as 12 and threw on anything else, uncaught: std::terminate.
bool parse_u64(const char* flag, const std::string& v, uint64_t lo, uint64_t hi, uint64_t& out) {
    uint64_t x = 0;
    const char* const last = v.data() + v.size();
    const auto [stop, ec] = std::from_chars(v.data(), last, x);
    if (ec != std::errc{} || stop != last || x < lo || x > hi) {
        std::fprintf(stderr, "%s: '%s' is not a whole number from %llu to %llu\n", flag, v.c_str(),
                     static_cast<unsigned long long>(lo), static_cast<unsigned long long>(hi));
        return false;
    }
    out = x;
    return true;
}

std::string hexq(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}
std::string hexd(silkworm::ByteView v) { return "0x" + silkworm::to_hex(v); }
std::string hexh(const evmc::bytes32& h) { return hexd(silkworm::ByteView{h.bytes, 32}); }

//! Needs the EL's real config.
int payload_version_of(const silkworm::ChainConfig& chain, const silkworm::BlockHeader& h) {
    return payload_version_for(chain.revision(h.number, h.timestamp));
}

//! The payload a CL would send for this block. Everything here is a field the
//! Engine API carries; anything the header has that a payload does not
//! (difficulty, nonce, ommers hash, the roots we recompute) is deliberately
//! absent, which is exactly what payload_to_block has to reconstruct.
json payload_of(const silkworm::Block& b) {
    const auto& h = b.header;
    json p;
    p["parentHash"] = hexh(h.parent_hash);
    p["feeRecipient"] = hexd(silkworm::ByteView{h.beneficiary.bytes, 20});
    p["stateRoot"] = hexh(h.state_root);
    p["receiptsRoot"] = hexh(h.receipts_root);
    p["logsBloom"] = hexd(silkworm::ByteView{h.logs_bloom.data(), h.logs_bloom.size()});
    p["prevRandao"] = hexh(h.prev_randao);
    p["blockNumber"] = hexq(h.number);
    p["gasLimit"] = hexq(h.gas_limit);
    p["gasUsed"] = hexq(h.gas_used);
    p["timestamp"] = hexq(h.timestamp);
    p["extraData"] = hexd(silkworm::ByteView{h.extra_data.data(), h.extra_data.size()});
    {
        uint8_t be[32];
        intx::be::store(be, h.base_fee_per_gas.value_or(0));
        size_t off = 0;
        while (off < 31 && be[off] == 0) ++off;
        p["baseFeePerGas"] = hexd(silkworm::ByteView{be + off, 32 - off});
    }
    p["blockHash"] = hexh(h.hash());

    json txs = json::array();
    for (const auto& t : b.transactions) {
        silkworm::Bytes raw;
        // wrap_eip2718_into_string=false: a payload carries the bare
        // type-prefixed bytes, and that is also the trie value.
        silkworm::rlp::encode(raw, t, /*wrap_eip2718_into_string=*/false);
        txs.push_back(hexd(silkworm::ByteView{raw.data(), raw.size()}));
    }
    p["transactions"] = txs;

    if (h.withdrawals_root.has_value()) {
        json ws = json::array();
        for (const auto& w : b.withdrawals.value_or(std::vector<silkworm::Withdrawal>{})) {
            ws.push_back(json{{"index", hexq(w.index)},
                              {"validatorIndex", hexq(w.validator_index)},
                              {"address", hexd(silkworm::ByteView{w.address.bytes, 20})},
                              {"amount", hexq(w.amount)}});
        }
        p["withdrawals"] = ws;
    }
    if (h.blob_gas_used.has_value()) p["blobGasUsed"] = hexq(*h.blob_gas_used);
    if (h.excess_blob_gas.has_value()) p["excessBlobGas"] = hexq(*h.excess_blob_gas);
    return p;
}

}  // namespace

int main(int argc, char** argv) {
    std::string host{"127.0.0.1"};
    uint16_t port = 8545;
    uint64_t from = 0, to = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--el" && i + 1 < argc) {
            const std::string v = argv[++i];
            const auto c = v.rfind(':');
            uint64_t p = 0;
            if (c == std::string::npos || c == 0) {
                std::fprintf(stderr, "--el: '%s' must be host:port\n", v.c_str());
                return 2;
            }
            if (!parse_u64("--el port", v.substr(c + 1), 1, 65535, p)) return 2;
            host = v.substr(0, c);
            port = static_cast<uint16_t>(p);
        } else if (a == "--from" && i + 1 < argc) {
            if (!parse_u64("--from", argv[++i], 0, UINT64_MAX, from)) return 2;
        } else if (a == "--to" && i + 1 < argc) {
            if (!parse_u64("--to", argv[++i], 0, UINT64_MAX, to)) return 2;
        } else {
            std::fprintf(stderr, "usage: z6m_payload_check --el host:port --from N [--to N]\n");
            return 2;
        }
    }
    if (from == 0) {
        std::fprintf(stderr, "--from is required\n");
        return 2;
    }
    if (to < from) to = from;

    HttpClient::Options ho{};
    ho.host = host;
    ho.port = port;
    ElFetch el{ho};

    const auto chain_id = el.chain_id();
    if (!chain_id) {
        std::fprintf(stderr, "cannot reach the EL at %s:%u\n", host.c_str(), port);
        return 2;
    }
    const auto* const chain_cfg = silkworm::kKnownChainConfigs.find(*chain_id);
    if (chain_cfg == nullptr) {
        std::fprintf(stderr, "unknown chain id %llu\n", static_cast<unsigned long long>(*chain_id));
        return 2;
    }

    size_t ok = 0, bad = 0;
    for (uint64_t n = from; n <= to; ++n) {
        auto raw = el.raw_block(n);
        if (!raw) {
            std::printf("block %llu  FETCH_ERR\n", static_cast<unsigned long long>(n));
            ++bad;
            continue;
        }
        silkworm::Block b;
        silkworm::ByteView v{raw->data(), raw->size()};
        if (!silkworm::rlp::decode(v, b, silkworm::rlp::Leftover::kProhibit)) {
            std::printf("block %llu  DECODE_ERR\n", static_cast<unsigned long long>(n));
            ++bad;
            continue;
        }
        const auto want = b.header.hash();

        evmc::bytes32 claimed{};
        bool hash_ok = false;
        auto rebuilt = payload_to_block(payload_of(b),
                                        b.header.parent_beacon_block_root,
                                        b.header.requests_hash, claimed,
                                        nullptr, nullptr, &hash_ok,
                                        nullptr, payload_version_of(**chain_cfg, b.header));
        // A blockHash that does not commit to the rebuilt contents was, and
        // stays, a rejection.
        if (!rebuilt || !hash_ok) {
            std::printf("block %llu  REJECTED err=%d  txs=%zu\n",
                        static_cast<unsigned long long>(n), static_cast<int>(rebuilt.error()),
                        b.transactions.size());
            ++bad;
            continue;
        }
        const auto got = rebuilt->header.hash();
        const bool match = got == want && claimed == want;
        std::printf("block %llu  %s  txs=%-4zu %s\n", static_cast<unsigned long long>(n),
                    match ? "OK  " : "FAIL",
                    b.transactions.size(),
                    match ? "" : ("got " + silkworm::to_hex(silkworm::ByteView{got.bytes, 32}) +
                                  " want " + silkworm::to_hex(silkworm::ByteView{want.bytes, 32}))
                                     .c_str());
        if (match) ++ok; else ++bad;
    }
    std::printf("ok=%zu bad=%zu\n", ok, bad);
    return bad == 0 ? 0 : 1;
}
