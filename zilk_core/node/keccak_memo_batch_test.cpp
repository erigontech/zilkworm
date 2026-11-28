// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The batched hashing the node ships, against the plain scalar hash. The
// reference everywhere is ethash::keccak256 -- NOT silkworm::keccak256 or
// keccak256_memo, which route sizes 1..32 through the memo table and would
// check a batch against the slots it filled itself.
//
//   - zilkworm::keccak256_memo_batch (zilk_core/core/common_zz/keccak_memo.hpp):
//     per-input equality, duplicates inside one batch (which hash twice: their
//     probes run before any fill lands), and a repeat call that must come
//     straight from the filled memo.
//   - ethash::keccak256_x4 (evmone_precompiles/keccak4.hpp): four lanes in one
//     permutation, mixed and multi-block lengths, unaligned buffers.
//   - silkworm::Transaction::recover_senders: 4-way sighash batches where the
//     lengths agree, scalar where they do not, pre-set senders untouched.

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include <evmone_precompiles/keccak4.hpp>
#include <evmone_precompiles/secp256k1.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/keccak_memo.hpp>
#include <zilk_core/core/types/transaction.hpp>

#include <cstring>
#include <random>
#include <vector>

using namespace intx::literals;

namespace {

std::vector<uint8_t> random_bytes(std::mt19937_64& rng, size_t n) {
    std::vector<uint8_t> k(n);
    for (auto& b : k) b = static_cast<uint8_t>(rng());
    return k;
}

// A real secp256k1 key and the sender recovery makes it a real signature: the
// deterministic-keccak key derivation of ancestor_cache_test.cpp, cut down.
struct Signer {
    intx::uint256 d{};
    evmc::address addr{};

    explicit Signer(uint64_t seed) {
        const std::string tag = "z6m sender batch test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(
            silkworm::ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes);
        d %= evmone::crypto::secp256k1::Curve::ORDER - 1;
        d += 1;
        const auto pub = evmone::crypto::ecc::mul(G(), d);
        addr = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(pub));
    }

    // Signs tx in place (deterministic nonce from the key and the message;
    // retries the rare degenerate k).
    void sign(silkworm::Transaction& tx) const {
        using Curve = evmone::crypto::secp256k1::Curve;
        using Fr = Curve::Fr;
        constexpr const auto& n = Curve::ORDER;
        silkworm::Bytes preimage;
        tx.encode_for_signing(preimage);
        const auto h = silkworm::keccak256(preimage);
        const intx::uint256 z = intx::be::load<intx::uint256>(h.bytes) % n;
        for (uint64_t attempt = 0;; ++attempt) {
            uint8_t seed[72];
            intx::be::unsafe::store(seed, d);
            intx::be::unsafe::store(seed + 32, z);
            std::memcpy(seed + 64, &attempt, 8);
            const auto kh = silkworm::keccak256(silkworm::ByteView{seed, sizeof seed});
            const intx::uint256 k = intx::be::load<intx::uint256>(kh.bytes) % (n - 1) + 1;
            const auto R =
                evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(G(), k));
            const intx::uint256 rx = R.x.value();
            if (rx == 0 || rx >= n) continue;
            const Fr s = Fr{k}.inv() * (Fr{z} + Fr{rx} * Fr{d});
            intx::uint256 sv = s.value();
            if (sv == 0) continue;
            bool odd = (R.y.value() & 1) != 0;
            if (sv > n / 2) {
                sv = n - sv;
                odd = !odd;
            }
            tx.r = rx;
            tx.s = sv;
            tx.odd_y_parity = odd;
            tx.reset();
            return;
        }
    }

    static const evmone::crypto::secp256k1::AffinePoint& G() {
        static const evmone::crypto::secp256k1::AffinePoint g{
            evmone::crypto::secp256k1::Curve::Fp{
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
            evmone::crypto::secp256k1::Curve::Fp{
                0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
        return g;
    }
};

// A legacy transaction of `data_len` data bytes, signed by `s`.
silkworm::Transaction signed_tx(const Signer& s, uint64_t nonce, size_t data_len,
                               std::mt19937_64& rng) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kLegacy;
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 2'000'000'000;
    tx.gas_limit = 30'000'000;
    tx.to = s.addr;  // a self-call: valid, never executed here
    const auto d = random_bytes(rng, data_len);
    tx.set_data(silkworm::Bytes(d.begin(), d.end()));
    s.sign(tx);
    return tx;
}

}  // namespace

TEST_CASE("keccak256_memo_batch matches the scalar hash", "[node][keccak]") {
    std::mt19937_64 rng{0x4b4b};

    for (unsigned round = 0; round < 200; ++round) {
        // The same-size runs the callers produce: at least four distinct
        // 20-byte addresses, then at least four distinct 32-byte slots, so the
        // miss loop meets four equal-size misses and a real 4-way group forms
        // (the fill loop runs after the batch's hashes). Mixed in: repeats,
        // which inside one batch are misses too -- their probes ran before any
        // fill landed -- and hash twice.
        std::vector<std::vector<uint8_t>> keys;
        std::vector<size_t> sizes;
        const unsigned naddrs = 4 + rng() % 6;
        for (unsigned a = 0; a < naddrs; ++a) {
            keys.push_back(random_bytes(rng, 20));
            sizes.push_back(20);
            if ((rng() & 3) == 0) {  // a repeat: a miss in this call, a hit in the next
                keys.push_back(keys.back());
                sizes.push_back(20);
            }
        }
        const unsigned nslots = 4 + rng() % 14;
        for (unsigned s = 0; s < nslots; ++s) {
            keys.push_back(random_bytes(rng, 32));
            sizes.push_back(32);
            if ((rng() & 7) == 0) {
                keys.push_back(keys.back());
                sizes.push_back(32);
            }
        }

        std::vector<const uint8_t*> data;
        std::vector<ethash::hash256> got;
        data.reserve(keys.size());
        for (const auto& k : keys) data.push_back(k.data());
        got.resize(keys.size());
        zilkworm::keccak256_memo_batch(data.data(), sizes.data(), got.data(), keys.size());

        for (size_t i = 0; i < keys.size(); ++i) {
            const auto want = ethash::keccak256(keys[i].data(), sizes[i]);
            REQUIRE(std::memcmp(got[i].bytes, want.bytes, 32) == 0);
        }

        // And once more: everything must come from the memo now (same values).
        std::vector<ethash::hash256> again(keys.size());
        zilkworm::keccak256_memo_batch(data.data(), sizes.data(), again.data(), keys.size());
        for (size_t i = 0; i < keys.size(); ++i) {
            const auto want = ethash::keccak256(keys[i].data(), sizes[i]);
            REQUIRE(std::memcmp(again[i].bytes, want.bytes, 32) == 0);
        }
    }
}

TEST_CASE("keccak256_memo_batch matches the scalar hash at every memo size", "[node][keccak]") {
    std::mt19937_64 rng{0x9e37};
    // Every legal memo size, at unaligned pointers: the batch and the single-key
    // path pad unaligned inputs to their words identically.
    std::vector<std::vector<uint8_t>> keys;
    std::vector<size_t> sizes;
    std::vector<size_t> offsets;
    for (unsigned i = 0; i < 40; ++i) {
        const size_t sz = 1 + rng() % 32;
        // 7 slack bytes in front so the pointer takes every misalignment.
        std::vector<uint8_t> k(sz + 7);
        for (auto& b : k) b = static_cast<uint8_t>(rng());
        keys.push_back(std::move(k));
        sizes.push_back(sz);
        offsets.push_back(rng() % 8);
    }
    std::vector<const uint8_t*> data;
    for (size_t i = 0; i < keys.size(); ++i) data.push_back(keys[i].data() + offsets[i]);
    std::vector<ethash::hash256> got(keys.size());
    zilkworm::keccak256_memo_batch(data.data(), sizes.data(), got.data(), keys.size());
    for (size_t i = 0; i < keys.size(); ++i) {
        const auto want = ethash::keccak256(data[i], sizes[i]);
        REQUIRE(std::memcmp(got[i].bytes, want.bytes, 32) == 0);
    }
}

TEST_CASE("ethash::keccak256_x4 mixed and multi-block lengths", "[node][keccak]") {
    std::mt19937_64 rng{0x9e37};
    // The AVX2 body must agree with the scalar hash for any four lanes: the
    // phase machine lets a lane stop absorbing while the others continue.
    const size_t lengths[] = {0, 1, 31, 32, 33, 135, 136, 137, 271, 272, 700};
    for (const size_t len : lengths) {
        // By construction a 4-way group: four lanes of the same length (the
        // per-lane paddings land on the same words), data at unaligned
        // pointers.
        std::vector<std::vector<uint8_t>> bufs;
        const uint8_t* dp[4];
        size_t sp[4];
        ethash::hash256 got[4];
        for (unsigned l = 0; l < 4; ++l) {
            bufs.push_back(random_bytes(rng, len + 8));
            dp[l] = bufs.back().data() + (rng() % 8);
            sp[l] = len;
        }
        ethash::keccak256_x4(dp, sp, got);
        for (unsigned l = 0; l < 4; ++l) {
            const auto want = ethash::keccak256(dp[l], len);
            INFO("len " << len << " lane " << l);
            REQUIRE(std::memcmp(got[l].bytes, want.bytes, 32) == 0);
        }
    }
    // Mixed lanes: four different lengths, multi-block among them, so lanes
    // end on different blocks of the shared permutation.
    std::vector<std::vector<uint8_t>> bufs;
    const uint8_t* dp[4];
    size_t sp[4];
    ethash::hash256 got[4];
    for (unsigned l = 0; l < 4; ++l) {
        const size_t len = lengths[l * 2 % std::size(lengths)] + 96 * l;
        bufs.push_back(random_bytes(rng, len + 8));
        dp[l] = bufs.back().data() + (rng() % 8);
        sp[l] = len;
    }
    ethash::keccak256_x4(dp, sp, got);
    for (unsigned l = 0; l < 4; ++l) {
        const auto want = ethash::keccak256(dp[l], sp[l]);
        INFO("mixed lane " << l << " len " << sp[l]);
        REQUIRE(std::memcmp(got[l].bytes, want.bytes, 32) == 0);
    }
}

TEST_CASE("Transaction::recover_senders", "[node][keccak]") {
    std::mt19937_64 rng{0x5e6e};

    // Signing RLPs of very different lengths, so the 4-way lanes differ in
    // keccak block count where the caller lets them: data sizes 0, 1, 32 and
    // over a rate-block apart (133 to clear 136 with the RLP framing).
    const size_t data_lens[] = {0, 1, 32, 133, 200};
    std::vector<silkworm::Transaction> txs;
    std::vector<Signer> signers;
    for (unsigned i = 0; i < 13; ++i) {
        signers.emplace_back(i + 1);
        txs.push_back(signed_tx(signers.back(), 100 + i, data_lens[i % std::size(data_lens)], rng));
    }

    // Then the run the cycle above never forms: nine more transactions whose
    // signing RLPs all come out the SAME length, with a stamped sender in
    // their middle (index 17 of 13..21). The batcher chunks the run of
    // unrecovered txs from its start in fours: [9..12] is the cycle's mixed
    // lengths (per-lane scalar fallback), [13..16] and, after the stamp,
    // [18..21] are the equal-length batches, and both take the keccak256_x4
    // branch by construction -- the length agreement the branch checks is
    // REQUIRED below. r and s carry a rare leading zero that would shift a
    // length, so a draw that misses the first tx's signing-RLP length is
    // redrawn (new data bytes; the signature follows from them).
    size_t rlp_len = 0;
    for (unsigned i = 13; i < 22; ++i) {
        signers.emplace_back(i + 1);
        silkworm::Transaction tx;
        silkworm::Bytes rlp;
        do {
            tx = signed_tx(signers.back(), 100 + i, 133, rng);
            rlp.clear();
            tx.encode_for_signing(rlp);
        } while (rlp_len != 0 && rlp.size() != rlp_len);
        if (rlp_len == 0) rlp_len = rlp.size();
        txs.push_back(std::move(tx));
    }
    // The construction proof, pinned: all nine signing RLPs measure the same
    // length, so the [13..16] and [18..21] batches above enter keccak256_x4.
    for (size_t i = 13; i < 22; ++i) {
        silkworm::Bytes rlp;
        txs[i].encode_for_signing(rlp);
        REQUIRE(rlp.size() == rlp_len);
    }

    // The scalar result each tx must end at: one sender() call per copy.
    std::vector<evmc::address> scalar;
    std::vector<silkworm::Transaction> copies;
    copies.reserve(txs.size());
    for (const auto& tx : txs) {
        copies.push_back(tx);
        scalar.push_back(copies.back().sender().value());
    }

    // Pre-set senders stay untouched: a deliberately WRONG value, which
    // re-recovering would overwrite with the right one.
    const evmc::address wrong = signers.back().addr;
    for (size_t i : {size_t{1}, size_t{5}, size_t{8}, size_t{17}}) {
        txs[i].set_sender(wrong);
    }

    std::vector<silkworm::Transaction*> ptrs;
    ptrs.reserve(txs.size());
    for (auto& tx : txs) ptrs.push_back(&tx);
    silkworm::Transaction::recover_senders(ptrs.data(), ptrs.size());

    for (size_t i = 0; i < txs.size(); ++i) {
        if (i == 1 || i == 5 || i == 8 || i == 17) {
            CHECK(txs[i].sender() == wrong);  // untouched, wrong value and all
            CHECK_FALSE(scalar[i] == wrong);  // recovery would have replaced it
        } else {
            CHECK(txs[i].sender() == scalar[i]);
        }
    }
}
