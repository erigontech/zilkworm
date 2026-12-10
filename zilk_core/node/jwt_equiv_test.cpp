// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// jwt_verify (JwtKey pads, no-alloc decode, header/iat fast paths) vs the
// pre-29126b97 implementation, copied below: same accept/reject, same JwtError.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/jwt.hpp>

using namespace zilkworm::host;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

// ---- 29126b97^:zilk_core/node/jwt.cpp, verbatim but for names ----
namespace old_jwt {

    constexpr size_t kBlock = 64;

    void sha256_of(ByteView in, uint8_t out[32]) {
        ::evmone::crypto::sha256(reinterpret_cast<std::byte*>(out),
                                 reinterpret_cast<const std::byte*>(in.data()), in.size());
    }

    bool b64url_decode(std::string_view in, Bytes& out) {
        auto val = [](char c) -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '-') return 62;
            if (c == '_') return 63;
            return -1;
        };
        out.clear();
        out.reserve(in.size() * 3 / 4 + 3);
        uint32_t acc = 0;
        int bits = 0;
        for (char c : in) {
            if (c == '=') break;
            const int v = val(c);
            if (v < 0) return false;
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
            }
        }
        return bits < 6 && ((acc & ((1u << bits) - 1)) == 0 || bits == 0);
    }

    void hmac_sha256(ByteView key, ByteView msg, uint8_t out[32]) {
        uint8_t k0[kBlock];
        std::memset(k0, 0, kBlock);
        if (key.size() > kBlock) {
            uint8_t kh[32];
            sha256_of(key, kh);
            std::memcpy(k0, kh, 32);
        } else if (!key.empty()) {
            std::memcpy(k0, key.data(), key.size());
        }
        uint8_t ipad[kBlock], opad[kBlock];
        for (size_t i = 0; i < kBlock; ++i) {
            ipad[i] = static_cast<uint8_t>(k0[i] ^ 0x36);
            opad[i] = static_cast<uint8_t>(k0[i] ^ 0x5C);
        }
        Bytes inner;
        inner.reserve(kBlock + msg.size());
        inner.append(ipad, ipad + kBlock);
        inner.append(msg.begin(), msg.end());
        uint8_t ih[32];
        sha256_of(ByteView{inner.data(), inner.size()}, ih);
        Bytes outer;
        outer.reserve(kBlock + 32);
        outer.append(opad, opad + kBlock);
        outer.append(ih, ih + 32);
        sha256_of(ByteView{outer.data(), outer.size()}, out);
    }

    bool constant_time_eq(ByteView a, ByteView b) {
        if (a.size() != b.size()) return false;
        uint8_t diff = 0;
        for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
        return diff == 0;
    }

    std::expected<void, JwtError> jwt_verify(std::string_view token, ByteView secret,
                                             int64_t now_unix) {
        const size_t d1 = token.find('.');
        if (d1 == std::string_view::npos) return std::unexpected(JwtError::kMalformed);
        const size_t d2 = token.find('.', d1 + 1);
        if (d2 == std::string_view::npos) return std::unexpected(JwtError::kMalformed);
        if (token.find('.', d2 + 1) != std::string_view::npos) {
            return std::unexpected(JwtError::kMalformed);
        }
        const auto hdr_b64 = token.substr(0, d1);
        const auto pay_b64 = token.substr(d1 + 1, d2 - d1 - 1);
        const auto sig_b64 = token.substr(d2 + 1);
        if (hdr_b64.empty() || pay_b64.empty() || sig_b64.empty()) {
            return std::unexpected(JwtError::kMalformed);
        }
        Bytes hdr;
        if (!b64url_decode(hdr_b64, hdr)) return std::unexpected(JwtError::kBadHeader);
        try {
            const auto j = nlohmann::json::parse(std::string{hdr.begin(), hdr.end()});
            if (!j.contains("alg") || !j["alg"].is_string()) {
                return std::unexpected(JwtError::kBadAlgorithm);
            }
            if (j["alg"].get<std::string>() != "HS256") {
                return std::unexpected(JwtError::kBadAlgorithm);
            }
            if (j.contains("typ") && j["typ"].is_string() &&
                j["typ"].get<std::string>() != "JWT") {
                return std::unexpected(JwtError::kBadHeader);
            }
        } catch (...) {
            return std::unexpected(JwtError::kBadHeader);
        }
        Bytes want;
        if (!b64url_decode(sig_b64, want)) return std::unexpected(JwtError::kBadSignature);
        std::string signing;
        signing.reserve(hdr_b64.size() + 1 + pay_b64.size());
        signing.append(hdr_b64);
        signing.push_back('.');
        signing.append(pay_b64);
        uint8_t mac[32];
        hmac_sha256(secret,
                    ByteView{reinterpret_cast<const uint8_t*>(signing.data()), signing.size()},
                    mac);
        if (!constant_time_eq(ByteView{mac, 32}, ByteView{want.data(), want.size()})) {
            return std::unexpected(JwtError::kBadSignature);
        }
        Bytes pay;
        if (!b64url_decode(pay_b64, pay)) return std::unexpected(JwtError::kMalformed);
        try {
            const auto j = nlohmann::json::parse(std::string{pay.begin(), pay.end()});
            if (!j.contains("iat") || !j["iat"].is_number_integer()) {
                return std::unexpected(JwtError::kMissingIat);
            }
            const int64_t iat = j["iat"].get<int64_t>();
            const int64_t skew = now_unix > iat ? now_unix - iat : iat - now_unix;
            if (skew > 60) return std::unexpected(JwtError::kStaleIat);
        } catch (...) {
            return std::unexpected(JwtError::kMissingIat);
        }
        return {};
    }

}  // namespace old_jwt

constexpr int64_t kNow = 1'700'000'000;

ByteView bv(std::string_view s) { return ByteView{reinterpret_cast<const uint8_t*>(s.data()), s.size()}; }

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

std::string sig_of(std::string_view signing, ByteView key) {
    uint8_t mac[32];
    old_jwt::hmac_sha256(key, bv(signing), mac);
    return b64url(ByteView{mac, 32});
}

std::string mint(std::string_view hdr, std::string_view pay, ByteView key) {
    const std::string signing = b64url(bv(hdr)) + "." + b64url(bv(pay));
    return signing + "." + sig_of(signing, key);
}

struct Tally {
    size_t tokens = 0;
    size_t compares = 0;
    size_t accepted = 0;
};

//! old vs new (ByteView and JwtKey overloads): identical value or identical JwtError.
void same(std::string_view tok, ByteView key, const JwtKey& jk, int64_t now, Tally& t) {
    const auto o = old_jwt::jwt_verify(tok, key, now);
    const auto n1 = jwt_verify(tok, key, now);
    const auto n2 = jwt_verify(tok, jk, now);
    ++t.compares;
    if (o.has_value()) ++t.accepted;
    const bool eq = o.has_value() == n1.has_value() && o.has_value() == n2.has_value() &&
                    (o.has_value() || (o.error() == n1.error() && o.error() == n2.error()));
    if (!eq) {
        std::fprintf(stderr, "jwt-equiv MISMATCH now=%lld old=%d new=%d key=%d tok=%.*s\n",
                     static_cast<long long>(now), o ? -1 : static_cast<int>(o.error()), n1 ? -1 : static_cast<int>(n1.error()),
                     n2 ? -1 : static_cast<int>(n2.error()), static_cast<int>(std::min<size_t>(tok.size(), 400)), tok.data());
    }
    CHECK(eq);
}

std::vector<std::string> headers() {
    std::vector<std::string> h = {
        R"({"alg":"HS256","typ":"JWT"})",
        R"({"typ":"JWT","alg":"HS256"})",
        R"({"alg":"HS256"})",
        R"({ "alg" : "HS256" , "typ" : "JWT" })",
        R"({"alg":"HS256","typ":"JWT"} )",
        R"({"alg":"HS256","typ":"jwt"})",
        R"({"alg":"HS256","typ":5})",
        R"({"alg":"HS256","typ":null})",
        R"({"alg":"HS256","typ":"JWT","kid":"x"})",
        R"({"alg":"none","typ":"JWT"})",
        R"({"alg":"None"})",
        R"({"alg":"NONE"})",
        R"({"alg":""})",
        R"({"alg":"HS384","typ":"JWT"})",
        R"({"alg":"HS512","typ":"JWT"})",
        R"({"alg":"RS256","typ":"JWT"})",
        R"({"alg":"ES256","typ":"JWT"})",
        R"({"alg":"PS256","typ":"JWT"})",
        R"({"alg":"EdDSA","typ":"JWT"})",
        R"({"alg":"hs256","typ":"JWT"})",
        R"({"alg":"HS256 ","typ":"JWT"})",
        R"({"alg":"HS256","typ":"JWT"})",
        R"({"alg":["HS256"]})",
        R"({"alg":5})",
        R"({"alg":null})",
        R"({"typ":"JWT"})",
        R"({"alg":"none","alg":"HS256"})",
        R"({"alg":"HS256","alg":"none"})",
        R"({})",
        R"([])",
        R"(null)",
        R"("HS256")",
        R"()",
        R"(garbage)",
        R"({"alg":"HS256","typ":"JWT"}x)",
        R"({"alg":"HS256","typ":"JWT")",
        "{\"alg\":\"HS256\",\"typ\":\"JWT\"}\n",
        std::string("{\"alg\":\"HS256\"}\0", 16),
        std::string("\xEF\xBB\xBF{\"alg\":\"HS256\"}"),
        R"({"alg":"HS256","typ":"JWT","x":"\ud800"})",
    };
    // Around the 160-byte decode buffer: 158..163 decoded bytes, then large.
    for (const size_t len : std::initializer_list<size_t>{150, 158, 159, 160, 161, 162, 163, 400, 5000}) {
        const std::string base = R"({"alg":"HS256","typ":"JWT","p":")";
        const std::string tail = R"("})";
        h.push_back(base + std::string(len - base.size() - tail.size(), 'a') + tail);
    }
    {
        const std::string base = R"({"alg":"none","p":")";
        h.push_back(base + std::string(300, 'a') + R"("})");
    }
    return h;
}

std::vector<std::string> payloads() {
    std::vector<std::string> p;
    for (int64_t d = -62; d <= 62; ++d) p.push_back(R"({"iat":)" + std::to_string(kNow + d) + "}");
    const std::string n = std::to_string(kNow);
    const std::vector<std::string> fixed = {
        R"({"iat": )" + n + "}",
        R"({ "iat":)" + n + "}",
        R"({"iat":)" + n + " }",
        R"({"iat":)" + n + R"(,"x":1})",
        R"({"x":1,"iat":)" + n + "}",
        R"({"iat":0,"iat":)" + n + "}",
        R"({"iat":)" + n + R"(,"iat":0})",
        R"({"iat":")" + n + R"("})",
        R"({"iat":)" + n + ".0}",
        R"({"iat":)" + n + ".5}",
        R"({"iat":1.7e9})",
        R"({"iat":17e8})",
        R"({"iat":-)" + n + "}",
        R"({"iat":0)" + n + "}",
        R"({"iat":+)" + n + "}",
        R"({"iat":0})",
        R"({"iat":-0})",
        R"({"iat":00})",
        R"({"iat":-5})",
        R"({"iat":9223372036854775807})",
        R"({"iat":9223372036854775799})",
        R"({"iat":922337203685477580})",
        R"({"iat":18446744073709551615})",
        R"({"iat":18446744073709551616})",
        R"({"iat":99999999999999999999999})",
        R"({"iat":1)" + std::string(19, '0') + "}",
        R"({"iat":null})",
        R"({"iat":true})",
        R"({"iat":[1]})",
        R"({"iat":{}})",
        R"({"IAT":)" + n + "}",
        R"({"iat":})",
        R"({"iat":)",
        R"({"iat":)" + n,
        R"({"iat":)" + n + "}}",
        R"({"iat":)" + n + "}x",
        "{\"iat\":" + n + "}\n",
        std::string("{\"iat\":") + n + std::string("}\0", 2),
        R"({})",
        R"([])",
        R"(null)",
        R"()",
        R"(garbage)",
        n,
        R"({"exp":)" + n + "}",
    };
    p.insert(p.end(), fixed.begin(), fixed.end());
    for (const size_t len : std::initializer_list<size_t>{150, 158, 159, 160, 161, 162, 400, 5000}) {
        const std::string base = R"({"iat":)" + n + R"(,"p":")";
        p.push_back(base + std::string(len - base.size() - 2, 'a') + R"("})");
    }
    return p;
}

std::vector<Bytes> keys() {
    std::vector<Bytes> k;
    for (const size_t len : std::initializer_list<size_t>{0, 1, 31, 32, 33, 63, 64, 65, 131, 200}) {
        Bytes b(len, 0);
        for (size_t i = 0; i < len; ++i) b[i] = static_cast<uint8_t>(i * 7 + 1);
        k.push_back(b);
    }
    return k;
}

//! Signature-segment variants of one correctly signed token.
std::vector<std::string> mangles(const std::string& tok) {
    const size_t d2 = tok.rfind('.');
    const std::string head = tok.substr(0, d2 + 1);
    const std::string sig = tok.substr(d2 + 1);
    std::vector<std::string> v = {
        tok,
        head + sig + "=",
        head + sig + "==",
        head + sig + "=junk",
        head + sig + "A",
        head + sig + "AA",
        head + sig + "AAA",
        head + sig.substr(0, sig.size() - 1),
        head + sig.substr(0, sig.size() - 2),
        head + sig.substr(0, 1),
        head,
        head + sig + ".",
        head + sig + ".x",
        "." + tok,
        tok + " ",
        " " + tok,
        tok + "\r",
        head + sig + std::string(43, 'A'),    // 64 decoded bytes
        head + sig + std::string(44, 'A'),    // 65
        head + sig + std::string(100000, 'A'),
        tok.substr(0, tok.find('.')) + ".." + sig,
        tok.substr(tok.find('.')),
        tok.substr(0, tok.find('.')),
    };
    for (size_t i : {size_t{0}, sig.size() / 2, sig.size() - 1}) {
        for (char c : {'A', 'B', 'Q', 'g', 'w', '-', '_', '+', '/', '=', ' ', '\0', '.'}) {
            std::string s = sig;
            if (s[i] == c) continue;
            s[i] = c;
            v.push_back(head + s);
        }
    }
    // Last char carries 2 data bits + 4 must-be-zero bits: try all 64 values.
    for (char c : std::string_view{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"}) {
        std::string s = sig;
        s.back() = c;
        v.push_back(head + s);
    }
    // Header / payload segment edits under the original signature.
    const size_t d1 = tok.find('.');
    v.push_back(tok.substr(0, d1) + "=" + tok.substr(d1));
    v.push_back(tok.substr(0, d1) + "A" + tok.substr(d1));
    v.push_back(tok.substr(0, d2) + "=" + tok.substr(d2));
    v.push_back(tok.substr(0, d2) + "+" + tok.substr(d2));
    return v;
}

}  // namespace

TEST_CASE("jwt equivalence: new jwt_verify answers exactly as 29126b97^ did", "[node][jwt]") {
    Tally t;
    const auto ks = keys();
    const Bytes wrong(32, 0x55);
    const auto hs = headers();
    const auto ps = payloads();
    const int64_t nows[] = {kNow - 61, kNow - 60, kNow, kNow + 60, kNow + 61};

    for (const Bytes& k : ks) {
        const ByteView kv{k.data(), k.size()};
        const JwtKey jk{kv};
        for (const auto& h : hs) {
            for (const auto& p : ps) {
                for (const auto& tok : {mint(h, p, kv), mint(h, p, ByteView{wrong.data(), wrong.size()})}) {
                    ++t.tokens;
                    for (const int64_t now : nows) same(tok, kv, jk, now, t);
                }
            }
        }
    }

    // Signature/segment mangles on the CL's shape and on DOM-path shapes, 32-byte key.
    const ByteView kv{ks[3].data(), ks[3].size()};
    REQUIRE(kv.size() == 32);
    const JwtKey jk{kv};
    for (const auto& h : {hs[0], hs[1], hs[9], hs.back()}) {
        for (const auto& p : {ps[62], ps[0], ps[ps.size() - 1], ps[125 + 3]}) {
            for (const auto& tok : mangles(mint(h, p, kv))) {
                ++t.tokens;
                for (const int64_t now : nows) same(tok, kv, jk, now, t);
            }
        }
    }

    // Random edits of valid tokens over the token alphabet and its edge chars.
    std::mt19937_64 rng{0x6a77'7465'7175'6976ULL};
    const std::string alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \t\"{}:";
    const std::string seeds[] = {mint(hs[0], ps[62], kv), mint(hs[1], ps[70], kv),
                                 mint(hs[0], ps[125 + 3], kv)};
    for (int i = 0; i < 60000; ++i) {
        std::string tok = seeds[static_cast<size_t>(i) % 3];
        const int edits = 1 + static_cast<int>(rng() % 3);
        for (int e = 0; e < edits && !tok.empty(); ++e) {
            const size_t at = rng() % tok.size();
            const char c = alpha[rng() % alpha.size()];
            switch (rng() % 3) {
                case 0: tok[at] = c; break;
                case 1: tok.insert(tok.begin() + static_cast<std::ptrdiff_t>(at), c); break;
                default: tok.erase(at, 1); break;
            }
        }
        ++t.tokens;
        same(tok, kv, jk, kNow, t);
    }

    // Non-token strings.
    for (const std::string_view tok : {"", ".", "..", "...", "a.b", "a.b.c", "a.b.c.d", "Bearer a.b.c", "===.===.==="}) {
        ++t.tokens;
        same(tok, kv, jk, kNow, t);
    }

    std::fprintf(stderr, "jwt-equiv: %zu tokens, %zu old/new compares, %zu accepted\n", t.tokens,
                 t.compares, t.accepted);
    CHECK(t.accepted > 1000u);  // the corpus reaches the accept path, not only rejects
}

TEST_CASE("jwt equivalence: spec outcomes (HS256 only, iat +-60 s, signature)", "[node][jwt]") {
    const Bytes k = keys()[3];
    const ByteView kv{k.data(), k.size()};
    const std::string n = std::to_string(kNow);
    const auto ok = [&](const std::string& tok, int64_t now) { return jwt_verify(tok, JwtKey{kv}, now); };
    const std::string hdr = R"({"alg":"HS256","typ":"JWT"})";

    for (int64_t d = -61; d <= 61; ++d) {
        const auto r = ok(mint(hdr, R"({"iat":)" + std::to_string(kNow + d) + "}", kv), kNow);
        CHECK(r.has_value() == (d >= -60 && d <= 60));
        if (!r) CHECK(r.error() == JwtError::kStaleIat);
    }
    for (const char* alg : {"none", "None", "HS384", "HS512", "RS256", "ES256", "hs256"}) {
        const auto r = ok(mint(std::string(R"({"alg":")") + alg + R"("})", R"({"iat":)" + n + "}", kv), kNow);
        REQUIRE_FALSE(r);
        CHECK(r.error() == JwtError::kBadAlgorithm);
    }
    const Bytes other(32, 0x55);
    const auto wrong = ok(mint(hdr, R"({"iat":)" + n + "}", ByteView{other.data(), other.size()}), kNow);
    REQUIRE_FALSE(wrong);
    CHECK(wrong.error() == JwtError::kBadSignature);
    for (const char* pay : {R"({})", R"({"iat":"1"})", R"({"iat":1.5})", R"(nope)"}) {
        const auto r = ok(mint(hdr, pay, kv), kNow);
        REQUIRE_FALSE(r);
        CHECK(r.error() == JwtError::kMissingIat);
    }
    for (const char* tok : {"", "a", "a.b", "a.b.c.d", ".b.c", "a..c", "a.b."}) {
        const auto r = ok(tok, kNow);
        REQUIRE_FALSE(r);
        CHECK(r.error() == JwtError::kMalformed);
    }
}

TEST_CASE("jwt equivalence: hmac_sha256 (JwtKey pads) on RFC 4231 and vs the old HMAC", "[node][jwt]") {
    struct V {
        Bytes key;
        Bytes msg;
        const char* mac;
    };
    const auto s = [](std::string_view x) { return Bytes{bv(x).begin(), bv(x).end()}; };
    Bytes k2;
    for (uint8_t i = 1; i <= 25; ++i) k2.push_back(i);
    const V vs[] = {
        {Bytes(20, 0x0b), s("Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
        {s("Jefe"), s("what do ya want for nothing?"),
         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
        {Bytes(20, 0xaa), Bytes(50, 0xdd), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
        {k2, Bytes(50, 0xcd), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
        {Bytes(20, 0x0c), s("Test With Truncation"), "a3b6167473100ee06e0c796c2955552b"},  // 128-bit prefix
        {Bytes(131, 0xaa), s("Test Using Larger Than Block-Size Key - Hash Key First"),
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
        {Bytes(131, 0xaa),
         s("This is a test using a larger than block-size key and a larger than block-size data. The key "
           "needs to be hashed before being used by the HMAC algorithm."),
         "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
    };
    for (const auto& v : vs) {
        uint8_t out[32];
        hmac_sha256(ByteView{v.key.data(), v.key.size()}, ByteView{v.msg.data(), v.msg.size()}, out);
        const std::string want = v.mac;
        CHECK(silkworm::to_hex(ByteView{out, 32}).substr(0, want.size()) == want);
    }
    // Every key length 0..140 x message lengths across the 512-byte stack buffer.
    std::mt19937_64 rng{42};
    size_t n = 0;
    for (size_t kl = 0; kl <= 140; ++kl) {
        Bytes key(kl, 0);
        for (auto& b : key) b = static_cast<uint8_t>(rng());
        for (const size_t ml : std::initializer_list<size_t>{0, 1, 55, 56, 63, 64, 119, 447, 448, 449, 450, 1000, 5000}) {
            Bytes msg(ml, 0);
            for (auto& b : msg) b = static_cast<uint8_t>(rng());
            uint8_t a[32], b[32];
            old_jwt::hmac_sha256(ByteView{key.data(), key.size()}, ByteView{msg.data(), msg.size()}, a);
            hmac_sha256(ByteView{key.data(), key.size()}, ByteView{msg.data(), msg.size()}, b);
            CHECK(std::memcmp(a, b, 32) == 0);
            ++n;
        }
    }
    CHECK(n == 141u * 13u);
}
