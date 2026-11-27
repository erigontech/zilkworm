// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// The host build recovers secp256k1 signatures with libsecp256k1, the guest
// builds with evmone's evmmax. A block both run must recover the same senders
// and ECRECOVER must return the same bytes, so the two are run side by side
// here on valid signatures and on every edge the recovery can fail on.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <optional>
#include <random>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <evmone_precompiles/secp256k1.hpp>
#include <intx/intx.hpp>
#include <zilk_core/core/crypto/ecdsa.h>
#include <zilk_core/core/crypto/ecdsa_backends.hpp>
#include <zilk_core/core/crypto/secp256k1n.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <evmone/test/state/authorization.hpp>

namespace silkworm::crypto {
namespace {

    using intx::uint256;
    using intx::operator""_u256;

    constexpr uint256 kN = kSecp256k1n;
    constexpr uint256 kP = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f_u256;

    using Address = std::array<uint8_t, 20>;

    struct Input {
        std::array<uint8_t, 32> hash{};
        std::array<uint8_t, 64> sig{};  // r || s
        bool parity{false};
    };

    std::optional<Address> run_evmmax(const Input& in) {
        Address a{};
        if (!recover_address_evmmax(a.data(), in.hash.data(), in.sig.data(), in.parity)) return std::nullopt;
        return a;
    }

    std::optional<Address> run_libsecp(const Input& in) {
        Address a{};
        if (!recover_address_libsecp256k1(a.data(), in.hash.data(), in.sig.data(), in.parity)) return std::nullopt;
        return a;
    }

    Input make(const uint256& hash, const uint256& r, const uint256& s, bool parity) {
        Input in;
        intx::be::unsafe::store(in.hash.data(), hash);
        intx::be::unsafe::store(in.sig.data(), r);
        intx::be::unsafe::store(in.sig.data() + 32, s);
        in.parity = parity;
        return in;
    }

    uint256 load(const uint8_t* p) { return intx::be::unsafe::load<uint256>(p); }

    struct Rng {
        std::mt19937_64 g{0x5ec9256b1u};
        uint256 u256() { return uint256{g(), g(), g(), g()}; }
        std::array<uint8_t, 32> b32() {
            std::array<uint8_t, 32> b{};
            intx::be::unsafe::store(b.data(), u256());
            return b;
        }
        //! A valid secret key: [1, n-1].
        std::array<uint8_t, 32> key() {
            for (;;) {
                const uint256 k = u256();
                if (k != 0 && k < kN) {
                    std::array<uint8_t, 32> b{};
                    intx::be::unsafe::store(b.data(), k);
                    return b;
                }
            }
        }
    };

    //! A signing context, test-only: the node itself never signs.
    secp256k1_context* signing_ctx() {
        static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        return ctx;
    }

    Address address_of(const std::array<uint8_t, 32>& key) {
        secp256k1_pubkey pk;
        REQUIRE(secp256k1_ec_pubkey_create(signing_ctx(), &pk, key.data()) == 1);
        uint8_t ser[65];
        size_t len = sizeof(ser);
        secp256k1_ec_pubkey_serialize(signing_ctx(), ser, &len, &pk, SECP256K1_EC_UNCOMPRESSED);
        const auto addr = evmone::crypto::secp256k1::to_address(std::span<const uint8_t, 64>{&ser[1], 64});
        Address a{};
        std::memcpy(a.data(), addr.bytes, 20);
        return a;
    }

    //! A valid (low-s, as libsecp256k1 signs) signature of `hash` by `key`.
    Input sign(const std::array<uint8_t, 32>& key, const std::array<uint8_t, 32>& hash) {
        secp256k1_ecdsa_recoverable_signature sig;
        REQUIRE(secp256k1_ecdsa_sign_recoverable(signing_ctx(), &sig, hash.data(), key.data(), nullptr, nullptr) == 1);
        Input in;
        in.hash = hash;
        int recid = 0;
        secp256k1_ecdsa_recoverable_signature_serialize_compact(signing_ctx(), in.sig.data(), &recid, &sig);
        REQUIRE((recid == 0 || recid == 1));  // 2 and 3 need r >= n: probability ~2^-127
        in.parity = recid == 1;
        return in;
    }

    //! The two must agree exactly: both fail, or both succeed with the same address.
    void check_same(const Input& in) {
        const auto a = run_evmmax(in);
        const auto b = run_libsecp(in);
        REQUIRE(a.has_value() == b.has_value());
        if (a) REQUIRE(*a == *b);
    }

    //! ECRECOVER as the guest computes it: the precompile's checks, then evmmax.
    Bytes ecrecover_reference(ByteView input) {
        Bytes d{input};
        if (d.size() < 128) d.resize(128, 0);
        const uint256 v = load(&d[32]);
        const uint256 r = load(&d[64]);
        const uint256 s = load(&d[96]);
        if (!is_valid_signature(r, s, /*homestead=*/false)) return {};
        if (v != 27 && v != 28) return {};
        Bytes out(32, 0);
        if (!recover_address_evmmax(&out[12], &d[0], &d[64], v != 27)) return {};
        return out;
    }

    Bytes precompile_input(const Input& in, const uint256& v) {
        Bytes d(128, 0);
        std::memcpy(&d[0], in.hash.data(), 32);
        intx::be::unsafe::store(&d[32], v);
        std::memcpy(&d[64], in.sig.data(), 64);
        return d;
    }

    void check_precompile(ByteView input) {
        const auto got = precompile::ecrec_run(input);
        REQUIRE(got.has_value());
        REQUIRE(*got == ecrecover_reference(input));
    }

}  // namespace

TEST_CASE("secp256k1 recovery: libsecp256k1 and evmmax agree on valid signatures", "[crypto][secp256k1]") {
    Rng rng;
    for (int i = 0; i < 2000; ++i) {
        const auto key = rng.key();
        const auto hash = rng.b32();
        const Input in = sign(key, hash);
        const auto want = address_of(key);

        const auto a = run_evmmax(in);
        const auto b = run_libsecp(in);
        REQUIRE(a.has_value());
        REQUIRE(b.has_value());
        REQUIRE(*a == want);
        REQUIRE(*b == want);

        // The other parity recovers the other key: a different address, still agreed on.
        Input flipped = in;
        flipped.parity = !in.parity;
        check_same(flipped);
        REQUIRE(run_libsecp(flipped).value() != want);

        // High s: (r, n - s) with the parity flipped is the same signer. Recovery
        // is malleable in both; the EIP-2 rule lives in the callers.
        const uint256 s = load(in.sig.data() + 32);
        Input high = in;
        intx::be::unsafe::store(high.sig.data() + 32, kN - s);
        high.parity = !in.parity;
        REQUIRE(kN - s > kSecp256k1Halfn);
        REQUIRE(run_evmmax(high).value() == want);
        REQUIRE(run_libsecp(high).value() == want);

        // The silkworm entry point (the node's sender() path) recovers the signer.
        Address c{};
        REQUIRE(silkworm_recover_address(c.data(), in.hash.data(), in.sig.data(), in.parity ? 1 : 0));
        REQUIRE(c == want);
    }
}

TEST_CASE("secp256k1 recovery: libsecp256k1 and evmmax agree on random and edge inputs", "[crypto][secp256k1]") {
    Rng rng;

    SECTION("uniformly random r, s, hash and parity") {
        size_t ok = 0;
        size_t failed = 0;
        for (int i = 0; i < 20000; ++i) {
            const Input in = make(rng.u256(), rng.u256(), rng.u256(), (rng.g() & 1) != 0);
            check_same(in);
            (run_libsecp(in) ? ok : failed) += 1;
        }
        // r is a curve x about half the time; random r, s >= n are rarer than 2^-127.
        CHECK(ok > 5000);
        CHECK(failed > 5000);
    }

    SECTION("r and s on and around the bounds") {
        const uint256 edges[] = {0,      1,      2,      kSecp256k1Halfn - 1, kSecp256k1Halfn, kSecp256k1Halfn + 1,
                                 kN - 2, kN - 1, kN,     kN + 1,              kP - 1,          kP,
                                 kP + 1, ~uint256{0}, ~uint256{0} - 1};
        const uint256 hashes[] = {0, 1, kN - 1, kN, kN + 1, ~uint256{0}, rng.u256()};
        size_t ok = 0;
        for (const auto& r : edges) {
            for (const auto& s : edges) {
                for (const auto& h : hashes) {
                    for (const bool parity : {false, true}) {
                        const Input in = make(h, r, s, parity);
                        check_same(in);
                        const bool rec = run_libsecp(in).has_value();
                        if (r == 0 || s == 0 || r >= kN || s >= kN) {
                            REQUIRE_FALSE(rec);
                        }
                        ok += rec ? 1 : 0;
                    }
                }
            }
        }
        CHECK(ok > 0);
    }

    SECTION("r that is not the x coordinate of a curve point") {
        size_t off_curve = 0;
        for (int i = 0; i < 2000 && off_curve < 200; ++i) {
            uint256 r = rng.u256() % kN;
            if (r == 0) continue;
            const auto x = evmone::crypto::secp256k1::Curve::Fp{r};
            if (evmone::crypto::secp256k1::calculate_y(x, false).has_value()) continue;
            ++off_curve;
            for (const bool parity : {false, true}) {
                const Input in = make(rng.u256(), r, rng.u256() % (kN - 1) + 1, parity);
                REQUIRE_FALSE(run_evmmax(in).has_value());
                REQUIRE_FALSE(run_libsecp(in).has_value());
            }
        }
        CHECK(off_curve == 200);
    }

    SECTION("the recovered key is the point at infinity") {
        // Q = r^-1 (s R - z G). With R = k G and z = s k mod n, Q is infinity.
        for (int i = 0; i < 200; ++i) {
            const auto kb = rng.key();
            const uint256 k = load(kb.data());
            secp256k1_pubkey pk;
            REQUIRE(secp256k1_ec_pubkey_create(signing_ctx(), &pk, kb.data()) == 1);
            uint8_t ser[33];
            size_t len = sizeof(ser);
            secp256k1_ec_pubkey_serialize(signing_ctx(), ser, &len, &pk, SECP256K1_EC_COMPRESSED);
            const uint256 r = load(&ser[1]);
            if (r >= kN) continue;
            const bool parity = ser[0] == 0x03;
            const uint256 s = rng.u256() % (kN - 1) + 1;
            const uint256 z = intx::mulmod(s, k, kN);
            const Input in = make(z, r, s, parity);
            REQUIRE_FALSE(run_evmmax(in).has_value());
            REQUIRE_FALSE(run_libsecp(in).has_value());
            // The same signature on any other hash recovers.
            const Input other = make(z + 1, r, s, parity);
            check_same(other);
            REQUIRE(run_libsecp(other).has_value());
        }
    }

    SECTION("recovery id: any nonzero id means odd y at the C entry point") {
        const auto key = rng.key();
        const Input in = sign(key, rng.b32());
        const auto want_odd = run_evmmax(Input{in.hash, in.sig, true});
        const auto want_even = run_evmmax(Input{in.hash, in.sig, false});
        for (const uint8_t id : {uint8_t{0}, uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{27}, uint8_t{255}}) {
            Address got{};
            const bool rec = silkworm_recover_address(got.data(), in.hash.data(), in.sig.data(), id);
            const auto& want = id != 0 ? want_odd : want_even;
            REQUIRE(rec == want.has_value());
            if (rec) REQUIRE(got == *want);
        }
    }
}

TEST_CASE("EIP-7702 authority recovery: libsecp256k1 and evmmax strict mode agree", "[crypto][secp256k1][eip7702]") {
    // recover_authority goes through libsecp256k1 on host builds and checks
    // EIP-2's low s itself; evmmax's strict mode is the reference.
    Rng rng;
    const auto check = [](const evmone::state::Authorization& a, const std::array<uint8_t, 32>& signing_hash) {
        const auto got = evmone::state::recover_authority(a);
        const auto r = intx::be::store<evmc::bytes32>(a.r);
        const auto s = intx::be::store<evmc::bytes32>(a.s);
        const auto want = a.y_parity > 1 ? std::nullopt
                                         : evmone::crypto::secp256k1::ecrecover(
                                               std::span<const uint8_t, 32>{signing_hash.data(), 32},
                                               std::span<const uint8_t, 32>{r.bytes, 32},
                                               std::span<const uint8_t, 32>{s.bytes, 32}, a.y_parity == 1,
                                               evmone::crypto::secp256k1::RecoveryMode::strict);
        REQUIRE(got.has_value() == want.has_value());
        if (got) REQUIRE(*got == *want);
        return got.has_value();
    };
    // The signing hash: keccak256(0x05 || rlp([chain_id, address, nonce])).
    const auto signing_hash = [](const evmone::state::Authorization& a) {
        Bytes rlp_payload;
        rlp::encode(rlp_payload, a.chain_id);
        rlp::encode(rlp_payload, ByteView{a.addr.bytes, 20});
        rlp::encode(rlp_payload, a.nonce);
        Bytes enc{0x05};
        rlp::encode_header(enc, {.list = true, .payload_length = rlp_payload.size()});
        enc += rlp_payload;
        const auto h = keccak256(enc);
        std::array<uint8_t, 32> out{};
        std::memcpy(out.data(), h.bytes, 32);
        return out;
    };

    size_t ok = 0;
    const uint256 s_edges[] = {0, 1, kSecp256k1Halfn - 1, kSecp256k1Halfn, kSecp256k1Halfn + 1, kN - 1, kN, ~uint256{0}};
    for (int i = 0; i < 500; ++i) {
        evmone::state::Authorization a;
        a.chain_id = i % 3 == 0 ? uint256{0} : uint256{1};
        const auto ab = rng.b32();
        std::memcpy(a.addr.bytes, ab.data(), 20);
        a.nonce = rng.g() % 1000;
        const auto h = signing_hash(a);
        const Input in = sign(rng.key(), h);
        a.r = load(in.sig.data());
        a.s = load(in.sig.data() + 32);
        a.y_parity = in.parity ? 1 : 0;
        ok += check(a, h) ? 1u : 0u;            // a valid low-s signature
        a.s = kN - a.s;                          // the same signature, high s: strict rejects it
        a.y_parity ^= 1;
        REQUIRE_FALSE(check(a, h));
        a.s = kN - a.s;
        a.y_parity ^= 1;
        for (const uint8_t yp : {uint8_t{2}, uint8_t{27}}) {  // out-of-range parity
            auto b = a;
            b.y_parity = yp;
            REQUIRE_FALSE(check(b, h));
        }
        for (const auto& s : s_edges) {  // s on and around the bounds, with this r
            auto b = a;
            b.s = s;
            check(b, h);
        }
        auto b = a;  // random r and s
        b.r = rng.u256();
        b.s = rng.u256() % kN;
        check(b, h);
    }
    CHECK(ok == 500);
}

TEST_CASE("ECRECOVER precompile: same bytes as the evmmax reference", "[crypto][secp256k1][precompile]") {
    Rng rng;
    const uint256 vs[] = {0, 1, 26, 27, 28, 29, 27 + (uint256{1} << 255), ~uint256{0}};

    for (int i = 0; i < 300; ++i) {
        const auto key = rng.key();
        const Input in = sign(key, rng.b32());
        for (const auto& v : vs) {
            check_precompile(precompile_input(in, v));
        }
        // A valid signature succeeds with the signer, left-padded to 32 bytes.
        const auto out = precompile::ecrec_run(precompile_input(in, in.parity ? 28 : 27));
        REQUIRE(out->size() == 32);
        REQUIRE(std::all_of(out->begin(), out->begin() + 12, [](uint8_t b) { return b == 0; }));
        REQUIRE(std::equal(out->begin() + 12, out->end(), address_of(key).begin()));

        // High s is accepted by the precompile (EIP-2 does not apply to it).
        Input high = in;
        intx::be::unsafe::store(high.sig.data() + 32, kN - load(in.sig.data() + 32));
        const auto hout = precompile::ecrec_run(precompile_input(high, in.parity ? 27 : 28));
        REQUIRE(*hout == *out);
    }

    // Failures give empty output, never an error.
    const Input bad_r = make(rng.u256(), 0, 1, false);
    const Input big_r = make(rng.u256(), kN, 1, false);
    const Input bad_s = make(rng.u256(), 1, kN, false);
    for (const auto* in : {&bad_r, &big_r, &bad_s}) {
        const auto out = precompile::ecrec_run(precompile_input(*in, 27));
        REQUIRE(out.has_value());
        REQUIRE(out->empty());
    }

    // Short input is right-padded with zeros; random bytes of every length.
    for (size_t len = 0; len <= 160; ++len) {
        Bytes d(len, 0);
        for (auto& b : d) b = static_cast<uint8_t>(rng.g());
        if (len > 63) d[63] = static_cast<uint8_t>(27 + (rng.g() & 1));  // a plausible v, half the time
        if (len > 62 && (rng.g() & 1)) std::fill(d.begin() + 32, d.begin() + 63, 0);
        check_precompile(d);
    }
    for (int i = 0; i < 2000; ++i) {
        Bytes d(128, 0);
        for (auto& b : d) b = static_cast<uint8_t>(rng.g());
        std::fill(d.begin() + 32, d.begin() + 63, 0);
        d[63] = static_cast<uint8_t>(27 + (rng.g() & 1));
        check_precompile(d);
    }
}

TEST_CASE("secp256k1 recovery: libsecp256k1 vs evmmax, us per recovery", "[.][bench][secp256k1]") {
    Rng rng;
    std::vector<Input> inputs;
    std::vector<Address> want;
    for (int i = 0; i < 1000; ++i) {
        const auto key = rng.key();
        inputs.push_back(sign(key, rng.b32()));
        want.push_back(address_of(key));
    }

    using clock = std::chrono::steady_clock;
    auto best_us = [&](bool (*fn)(uint8_t*, const uint8_t*, const uint8_t*, bool) noexcept) {
        double best = 1e300;
        for (int round = 0; round < 5; ++round) {
            const auto t0 = clock::now();
            for (size_t i = 0; i < inputs.size(); ++i) {
                Address a{};
                const bool ok = fn(a.data(), inputs[i].hash.data(), inputs[i].sig.data(), inputs[i].parity);
                if (!ok || a != want[i]) FAIL("recovery failed in the benchmark");
            }
            const double us =
                std::chrono::duration<double, std::micro>(clock::now() - t0).count() / static_cast<double>(inputs.size());
            best = std::min(best, us);
        }
        return best;
    };

    const double evmmax_us = best_us(&recover_address_evmmax);
    const double libsecp_us = best_us(&recover_address_libsecp256k1);
    std::cout << "secp256k1 recovery (best of 5 x " << inputs.size() << ", one thread):\n"
              << "  evmmax        " << evmmax_us << " us\n"
              << "  libsecp256k1  " << libsecp_us << " us\n"
              << "  speedup       " << evmmax_us / libsecp_us << "x\n";
}

}  // namespace silkworm::crypto
