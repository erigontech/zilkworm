// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API auth (impl unit 10 §10.4). These are the classic JWT failure
// modes; each one, unpatched, is full control of the chain the node feeds.

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/jwt.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

std::string b64url(ByteView in) {
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (uint8_t c : in) {
        acc = (acc << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kAlpha[(acc >> bits) & 0x3F]);
        }
    }
    if (bits > 0) out.push_back(kAlpha[(acc << (6 - bits)) & 0x3F]);
    return out;
}

std::string b64url(std::string_view s) {
    return b64url(ByteView{reinterpret_cast<const uint8_t*>(s.data()), s.size()});
}

Bytes secret() {
    Bytes s(32, 0);
    for (size_t i = 0; i < 32; ++i) s[i] = static_cast<uint8_t>(i * 7 + 1);
    return s;
}

//! Sign whatever header/payload it is given, so a test can mint a token that is
//! correctly signed yet wrong in some other way.
std::string mint(std::string_view header_json, std::string_view payload_json,
                 ByteView key) {
    const std::string signing = b64url(header_json) + "." + b64url(payload_json);
    uint8_t mac[32];
    hmac_sha256(key, ByteView{reinterpret_cast<const uint8_t*>(signing.data()), signing.size()},
                mac);
    return signing + "." + b64url(ByteView{mac, 32});
}

}  // namespace

TEST_CASE("hmac_sha256 matches RFC 4231 vectors", "[node][jwt]") {
    // Vector 2: key "Jefe", data "what do ya want for nothing?".
    const std::string key = "Jefe";
    const std::string msg = "what do ya want for nothing?";
    uint8_t out[32];
    hmac_sha256(ByteView{reinterpret_cast<const uint8_t*>(key.data()), key.size()},
                ByteView{reinterpret_cast<const uint8_t*>(msg.data()), msg.size()}, out);
    CHECK(silkworm::to_hex(ByteView{out, 32}) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // Vector 4: 25-byte key, 50 bytes of 0xcd. Exercises no-hash-needed keying.
    Bytes k4;
    for (uint8_t i = 1; i <= 25; ++i) k4.push_back(i);
    Bytes m4(50, 0xcd);
    hmac_sha256(ByteView{k4.data(), k4.size()}, ByteView{m4.data(), m4.size()}, out);
    CHECK(silkworm::to_hex(ByteView{out, 32}) ==
          "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");

    // Vector 6: 131-byte key, longer than the 64-byte block, so it must be
    // hashed down first. A padding-only implementation passes 2 and 4 and fails
    // this one.
    Bytes k6(131, 0xaa);
    const std::string m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(ByteView{k6.data(), k6.size()},
                ByteView{reinterpret_cast<const uint8_t*>(m6.data()), m6.size()}, out);
    CHECK(silkworm::to_hex(ByteView{out, 32}) ==
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

TEST_CASE("jwt_sign produces a token jwt_verify accepts", "[node][jwt]") {
    // z6m signs a token when it is the client of another node's authrpc (the
    // getBlobs passthrough to Erigon). The proof it is well-formed is that the
    // same verifier that gates our own Engine API accepts it.
    const auto k = secret();
    const auto tok = jwt_sign(ByteView{k.data(), k.size()}, 1000);
    CHECK(jwt_verify(tok, ByteView{k.data(), k.size()}, 1000).has_value());
    CHECK(jwt_verify(tok, ByteView{k.data(), k.size()}, 1055).has_value());  // inside skew
    // Wrong key must fail, or the token would authenticate to anyone.
    auto other = secret();
    other[0] ^= 0xFF;
    CHECK_FALSE(jwt_verify(tok, ByteView{other.data(), other.size()}, 1000).has_value());
    // The iat is honoured: far outside the window is stale.
    CHECK_FALSE(jwt_verify(tok, ByteView{k.data(), k.size()}, 5000).has_value());
}

TEST_CASE("jwt_verify accepts a well-formed current token", "[node][jwt]") {
    const auto k = secret();
    const auto tok = mint(R"({"alg":"HS256","typ":"JWT"})", R"({"iat":1000})",
                          ByteView{k.data(), k.size()});
    CHECK(jwt_verify(tok, ByteView{k.data(), k.size()}, 1000).has_value());
    CHECK(jwt_verify(tok, ByteView{k.data(), k.size()}, 1060).has_value());   // edge of window
    CHECK(jwt_verify(tok, ByteView{k.data(), k.size()}, 940).has_value());    // and behind
}

TEST_CASE("jwt_verify rejects alg none and alg substitution", "[node][jwt]") {
    const auto k = secret();

    // alg:none with an empty signature -- the canonical JWT catastrophe.
    const std::string none_tok =
        b64url(R"({"alg":"none","typ":"JWT"})") + "." + b64url(R"({"iat":1000})") + ".";
    auto r = jwt_verify(none_tok, ByteView{k.data(), k.size()}, 1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kMalformed);  // empty third part

    // alg:none, correctly signed anyway. Must still be refused: the check is a
    // whitelist of one, not a dispatch on what the token asked for.
    const auto signed_none =
        mint(R"({"alg":"none","typ":"JWT"})", R"({"iat":1000})", ByteView{k.data(), k.size()});
    r = jwt_verify(signed_none, ByteView{k.data(), k.size()}, 1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kBadAlgorithm);

    for (const char* alg : {R"({"alg":"HS512","typ":"JWT"})", R"({"alg":"RS256","typ":"JWT"})",
                            R"({"alg":"hs256","typ":"JWT"})", R"({"typ":"JWT"})"}) {
        const auto t = mint(alg, R"({"iat":1000})", ByteView{k.data(), k.size()});
        auto e = jwt_verify(t, ByteView{k.data(), k.size()}, 1000);
        REQUIRE_FALSE(e.has_value());
        CHECK(e.error() == JwtError::kBadAlgorithm);
    }
}

TEST_CASE("jwt_verify rejects a tampered signature or a wrong key", "[node][jwt]") {
    const auto k = secret();
    auto tok = mint(R"({"alg":"HS256","typ":"JWT"})", R"({"iat":1000})",
                    ByteView{k.data(), k.size()});

    auto other = secret();
    other[0] ^= 0xFF;
    auto r = jwt_verify(tok, ByteView{other.data(), other.size()}, 1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kBadSignature);

    // Flip one character of the signature.
    tok[tok.size() - 1] = (tok.back() == 'A') ? 'B' : 'A';
    r = jwt_verify(tok, ByteView{k.data(), k.size()}, 1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kBadSignature);

    // A payload edited after signing must not verify -- otherwise iat is
    // attacker-controlled and the replay window is meaningless.
    const std::string forged = b64url(R"({"alg":"HS256","typ":"JWT"})") + "." +
                               b64url(R"({"iat":999999})") + "." +
                               tok.substr(tok.rfind('.') + 1);
    r = jwt_verify(forged, ByteView{k.data(), k.size()}, 999999);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kBadSignature);
}

TEST_CASE("jwt_verify enforces the iat freshness window", "[node][jwt]") {
    const auto k = secret();
    const auto tok = mint(R"({"alg":"HS256","typ":"JWT"})", R"({"iat":1000})",
                          ByteView{k.data(), k.size()});
    for (int64_t now : {1061, 939, 100000, 0}) {
        auto r = jwt_verify(tok, ByteView{k.data(), k.size()}, now);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == JwtError::kStaleIat);
    }

    const auto no_iat =
        mint(R"({"alg":"HS256","typ":"JWT"})", R"({"sub":"x"})", ByteView{k.data(), k.size()});
    auto r = jwt_verify(no_iat, ByteView{k.data(), k.size()}, 1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == JwtError::kMissingIat);
}

TEST_CASE("jwt_verify rejects structurally broken tokens", "[node][jwt]") {
    const auto k = secret();
    const ByteView kv{k.data(), k.size()};
    for (const char* bad : {"", ".", "a.b", "a.b.c.d", "a..c", ".b.c", "a.b."}) {
        CHECK_FALSE(jwt_verify(bad, kv, 1000).has_value());
    }
}

TEST_CASE("constant_time_eq is correct regardless of mismatch position", "[node][jwt]") {
    Bytes a(32, 0x5A), b(32, 0x5A);
    CHECK(constant_time_eq(ByteView{a.data(), a.size()}, ByteView{b.data(), b.size()}));
    for (size_t i = 0; i < 32; ++i) {
        Bytes c = b;
        c[i] ^= 0x01;
        CHECK_FALSE(constant_time_eq(ByteView{a.data(), a.size()}, ByteView{c.data(), c.size()}));
    }
    Bytes shorter(31, 0x5A);
    CHECK_FALSE(
        constant_time_eq(ByteView{a.data(), a.size()}, ByteView{shorter.data(), shorter.size()}));
}

TEST_CASE("the prepared key answers exactly as the secret does", "[node][jwt]") {
    // The server path (JwtKey): a prepared key must not change one answer.
    const auto k = secret();
    const ByteView kv{k.data(), k.size()};
    const JwtKey key{kv};
    const auto tok = mint(R"({"alg":"HS256","typ":"JWT"})", R"({"iat":1000})", kv);
    const auto none_tok = mint(R"({"alg":"none","typ":"JWT"})", R"({"iat":1000})", kv);
    auto tampered = tok;
    tampered.back() = (tampered.back() == 'A') ? 'B' : 'A';
    const auto reordered = mint(R"({"typ":"JWT", "alg":"HS256"})", R"({"iat":1000})", kv);
    const auto no_typ = mint(R"({"alg":"HS256"})", R"({"iat":1000})", kv);
    const std::array<const std::string*, 5> tokens{&tok, &none_tok, &tampered, &reordered, &no_typ};
    for (const std::string* t : tokens) {
        for (const int64_t now : {1000, 1059, 1061}) {
            const auto plain = jwt_verify(*t, kv, now);
            const auto prepared = jwt_verify(*t, key, now);
            CHECK(plain.has_value() == prepared.has_value());
            if (!plain.has_value()) CHECK(plain.error() == prepared.error());
        }
    }
    CHECK(jwt_verify(reordered, key, 1000).has_value());  // a header that is not the literal takes the DOM
    CHECK(jwt_verify(no_typ, key, 1000).has_value());
}

TEST_CASE("the iat fast path accepts exactly what the DOM does", "[node][jwt]") {
    const auto k = secret();
    const ByteView kv{k.data(), k.size()};
    struct Case {
        const char* payload;
        int64_t now;
        bool ok;
        JwtError err;
    };
    const Case cases[] = {
        {R"({"iat":1000})", 1000, true, JwtError::kMalformed},
        {R"({"iat": 1000})", 1000, true, JwtError::kMalformed},   // whitespace: the DOM
        {R"({"iat":1000,"x":1})", 1000, true, JwtError::kMalformed},  // another member: the DOM
        {R"({"iat":01000})", 1000, false, JwtError::kMissingIat},    // not JSON's number
        {R"({"iat":-5})", 1000, false, JwtError::kStaleIat},         // the DOM's negative integer
        {R"({"iat":9223372036854775807})", 1000, false, JwtError::kStaleIat},
        // Past uint64: the DOM throws, as it did before the fast path.
        {R"({"iat":99999999999999999999999})", 1000, false, JwtError::kMissingIat},
        {R"({"iat":1000.0})", 1000, false, JwtError::kMissingIat},
        {R"({"iat":"1000"})", 1000, false, JwtError::kMissingIat},
    };
    for (const auto& c : cases) {
        CAPTURE(c.payload);
        const auto tok = mint(R"({"alg":"HS256","typ":"JWT"})", c.payload, kv);
        for (const auto& r : {jwt_verify(tok, kv, c.now), jwt_verify(tok, JwtKey{kv}, c.now)}) {
            CHECK(r.has_value() == c.ok);
            if (!r.has_value()) CHECK(r.error() == c.err);
        }
    }
}
