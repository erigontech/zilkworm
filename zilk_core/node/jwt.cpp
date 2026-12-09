// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "jwt.hpp"

#ifdef HOST_EXEC

#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>

namespace zilkworm::host {

namespace {

    constexpr size_t kBlock = 64;

    void sha256_of(ByteView in, uint8_t out[32]) {
        ::evmone::crypto::sha256(reinterpret_cast<std::byte*>(out),
                                 reinterpret_cast<const std::byte*>(in.data()), in.size());
    }

    int b64_val(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    }

    //! Decode into the caller's buffer: the request path's parts are small and
    //! this way it allocates nothing. False: bad input, or more than cap bytes.
    bool b64url_decode_into(std::string_view in, uint8_t* out, size_t cap, size_t& n) {
        n = 0;
        uint32_t acc = 0;
        int bits = 0;
        for (char c : in) {
            if (c == '=') break;  // tolerate padding even though JWT omits it
            const int v = b64_val(c);
            if (v < 0) return false;
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (n == cap) return false;
                out[n++] = static_cast<uint8_t>((acc >> bits) & 0xFF);
            }
        }
        // Leftover bits must be zero padding, not data.
        return bits < 6 && ((acc & ((1u << bits) - 1)) == 0 || bits == 0);
    }

    //! base64url without padding, which is what JWT uses.
    bool b64url_decode(std::string_view in, Bytes& out) {
        out.clear();
        out.reserve(in.size() * 3 / 4 + 3);
        uint32_t acc = 0;
        int bits = 0;
        for (char c : in) {
            if (c == '=') break;  // tolerate padding even though JWT omits it
            const int v = b64_val(c);
            if (v < 0) return false;
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
            }
        }
        // Leftover bits must be zero padding, not data.
        return bits < 6 && ((acc & ((1u << bits) - 1)) == 0 || bits == 0);
    }

    //! base64url without padding, the inverse of the decoder above.
    std::string b64url_encode(ByteView in) {
        static constexpr char kAlpha[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string out;
        out.reserve((in.size() + 2) / 3 * 4);
        uint32_t acc = 0;
        int bits = 0;
        for (uint8_t b : in) {
            acc = (acc << 8) | b;
            bits += 8;
            while (bits >= 6) {
                bits -= 6;
                out.push_back(kAlpha[(acc >> bits) & 0x3F]);
            }
        }
        if (bits > 0) out.push_back(kAlpha[(acc << (6 - bits)) & 0x3F]);
        return out;  // no '=' padding, as JWT requires
    }

}  // namespace

JwtKey::JwtKey(ByteView secret) {
    uint8_t k0[kBlock];
    std::memset(k0, 0, kBlock);
    if (secret.size() > kBlock) {
        uint8_t kh[32];
        sha256_of(secret, kh);
        std::memcpy(k0, kh, 32);
    } else if (!secret.empty()) {
        std::memcpy(k0, secret.data(), secret.size());
    }
    for (size_t i = 0; i < kBlock; ++i) {
        ipad[i] = static_cast<uint8_t>(k0[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k0[i] ^ 0x5C);
    }
}

namespace {

    //! HMAC over up to three pieces, so a signing input that is three string_views
    //! is hashed where it lies: no request-path allocation.
    void hmac_parts(const JwtKey& k, ByteView a, ByteView b, ByteView c, uint8_t out[32]) {
        const size_t n = kBlock + a.size() + b.size() + c.size();
        uint8_t small[512];
        std::string big;
        uint8_t* inner = small;
        if (n > sizeof small) {
            big.resize(n);
            inner = reinterpret_cast<uint8_t*>(big.data());
        }
        std::memcpy(inner, k.ipad.data(), kBlock);
        size_t o = kBlock;
        for (const ByteView part : {a, b, c}) {
            if (part.empty()) continue;
            std::memcpy(inner + o, part.data(), part.size());
            o += part.size();
        }
        uint8_t ih[32];
        sha256_of(ByteView{inner, o}, ih);
        uint8_t outer[kBlock + 32];
        std::memcpy(outer, k.opad.data(), kBlock);
        std::memcpy(outer + kBlock, ih, 32);
        sha256_of(ByteView{outer, sizeof outer}, out);
    }

}  // namespace

void hmac_sha256(ByteView key, ByteView msg, uint8_t out[32]) {
    hmac_parts(JwtKey{key}, msg, {}, {}, out);
}

bool constant_time_eq(ByteView a, ByteView b) {
    // Length is not secret; the bytes are. Returning early on a length mismatch
    // leaks nothing an attacker does not already control.
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

namespace {

    ByteView bytes_of(std::string_view s) {
        return ByteView{reinterpret_cast<const uint8_t*>(s.data()), s.size()};
    }

    //! The algorithm is checked against a literal, never dispatched on. An
    //! implementation that honours whatever `alg` says accepts "none" and hands
    //! over the chain; this is that CVE, and the only safe shape is a whitelist
    //! of exactly one. The CL's own header takes a memcmp; every other form
    //! takes the DOM, as it always has.
    std::expected<void, JwtError> header_ok(const uint8_t* p, size_t n) {
        constexpr std::string_view kLiteral = R"({"alg":"HS256","typ":"JWT"})";
        if (n == kLiteral.size() && std::memcmp(p, kLiteral.data(), n) == 0) return {};
        try {
            const auto j = nlohmann::json::parse(reinterpret_cast<const char*>(p),
                                                reinterpret_cast<const char*>(p) + n);
            if (!j.contains("alg") || !j["alg"].is_string()) {
                return std::unexpected(JwtError::kBadAlgorithm);
            }
            if (j["alg"] != "HS256") {
                return std::unexpected(JwtError::kBadAlgorithm);
            }
            if (j.contains("typ") && j["typ"].is_string() && j["typ"] != "JWT") {
                return std::unexpected(JwtError::kBadHeader);
            }
        } catch (...) {
            return std::unexpected(JwtError::kBadHeader);
        }
        return {};
    }

    //! {"iat":<digits>}: what the DOM would read as an integer iat and nothing
    //! else, so the parse can be skipped. Anything else -- whitespace, another
    //! member, a sign, a leading zero, an overflow -- takes the DOM.
    std::optional<int64_t> plain_iat(const uint8_t* p, size_t n) {
        constexpr std::string_view kPrefix = R"({"iat":)";
        if (n < kPrefix.size() + 2 || std::memcmp(p, kPrefix.data(), kPrefix.size()) != 0) {
            return std::nullopt;
        }
        if (p[n - 1] != '}') return std::nullopt;
        const size_t digits = n - kPrefix.size() - 1;
        if (digits > 19 || (digits > 1 && p[kPrefix.size()] == '0')) return std::nullopt;
        int64_t v = 0;
        for (size_t i = 0; i < digits; ++i) {
            const uint8_t c = p[kPrefix.size() + i];
            if (c < '0' || c > '9') return std::nullopt;
            if (v > (INT64_MAX - 9) / 10) return std::nullopt;
            v = v * 10 + (c - '0');
        }
        return v;
    }

}  // namespace

std::expected<void, JwtError> jwt_verify(std::string_view token, ByteView secret,
                                         int64_t now_unix) {
    return jwt_verify(token, JwtKey{secret}, now_unix);
}

std::expected<void, JwtError> jwt_verify(std::string_view token, const JwtKey& key,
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

    // The three parts are small (a header of ~40 bytes, a signature of 43); the
    // heap is only for a token that is not the CL's shape.
    uint8_t hdr[160];
    size_t hdr_n = 0;
    if (b64url_decode_into(hdr_b64, hdr, sizeof hdr, hdr_n)) {
        if (auto r = header_ok(hdr, hdr_n); !r) return r;
    } else {
        Bytes big;
        if (!b64url_decode(hdr_b64, big)) return std::unexpected(JwtError::kBadHeader);
        if (auto r = header_ok(big.data(), big.size()); !r) return r;
    }

    uint8_t want[64];
    size_t want_n = 0;
    if (!b64url_decode_into(sig_b64, want, sizeof want, want_n)) {
        return std::unexpected(JwtError::kBadSignature);
    }

    uint8_t mac[32];
    hmac_parts(key, bytes_of(hdr_b64), bytes_of("."), bytes_of(pay_b64), mac);
    if (!constant_time_eq(ByteView{mac, 32}, ByteView{want, want_n})) {
        return std::unexpected(JwtError::kBadSignature);
    }

    // Signature is valid, so the payload can now be trusted enough to read.
    uint8_t pay[160];
    size_t pay_n = 0;
    if (b64url_decode_into(pay_b64, pay, sizeof pay, pay_n)) {
        if (const auto iat = plain_iat(pay, pay_n)) {
            const int64_t skew = now_unix > *iat ? now_unix - *iat : *iat - now_unix;
            // Without this a token captured once is replayable forever.
            if (skew > 60) return std::unexpected(JwtError::kStaleIat);
            return {};
        }
    }
    Bytes big;
    if (!b64url_decode(pay_b64, big)) return std::unexpected(JwtError::kMalformed);
    try {
        const auto j = nlohmann::json::parse(reinterpret_cast<const char*>(big.data()),
                                            reinterpret_cast<const char*>(big.data()) + big.size());
        if (!j.contains("iat") || !j["iat"].is_number_integer()) {
            return std::unexpected(JwtError::kMissingIat);
        }
        const int64_t iat = j["iat"].get<int64_t>();
        const int64_t skew = now_unix > iat ? now_unix - iat : iat - now_unix;
        // Without this a token captured once is replayable forever.
        if (skew > 60) return std::unexpected(JwtError::kStaleIat);
    } catch (...) {
        return std::unexpected(JwtError::kMissingIat);
    }
    return {};
}

Result<Bytes> jwt_secret_from_file(const std::filesystem::path& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f == nullptr) return std::unexpected(Error::kBadSnapshot);
    std::string text;
    char chunk[256];
    size_t n;
    while ((n = std::fread(chunk, 1, sizeof chunk, f)) > 0) text.append(chunk, n);
    std::fclose(f);

    std::string_view v{text};
    while (!v.empty() && (v.front() == ' ' || v.front() == '\n' || v.front() == '\r' ||
                          v.front() == '\t')) {
        v.remove_prefix(1);
    }
    while (!v.empty() && (v.back() == ' ' || v.back() == '\n' || v.back() == '\r' ||
                          v.back() == '\t')) {
        v.remove_suffix(1);
    }
    if (v.starts_with("0x") || v.starts_with("0X")) v.remove_prefix(2);
    auto bytes = silkworm::from_hex(v);
    if (!bytes || bytes->size() != 32) return std::unexpected(Error::kBadSnapshot);
    return Bytes{bytes->begin(), bytes->end()};
}

std::string jwt_sign(ByteView secret, int64_t now_unix) {
    auto enc = [](std::string_view s) {
        return b64url_encode(ByteView{reinterpret_cast<const uint8_t*>(s.data()), s.size()});
    };
    const std::string payload = std::string{"{\"iat\":"} + std::to_string(now_unix) + "}";
    const std::string signing_input =
        enc(R"({"alg":"HS256","typ":"JWT"})") + "." + enc(payload);
    uint8_t mac[32];
    hmac_sha256(secret,
                ByteView{reinterpret_cast<const uint8_t*>(signing_input.data()),
                         signing_input.size()},
                mac);
    return signing_input + "." + b64url_encode(ByteView{mac, 32});
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
