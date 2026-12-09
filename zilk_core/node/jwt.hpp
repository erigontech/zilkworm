// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API authentication. See docs/host-exec/impl/10 §10.4.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <string_view>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

//! HMAC-SHA256. Exposed for testing against published vectors.
void hmac_sha256(ByteView key, ByteView msg, uint8_t out[32]);

//! The secret's HMAC pads, computed once: a server checking a token per request
//! then runs its two SHA-256s without touching key material.
struct JwtKey {
    std::array<uint8_t, 64> ipad{};
    std::array<uint8_t, 64> opad{};

    explicit JwtKey(ByteView secret);
};

//! Byte comparison whose timing does not depend on where the mismatch is.
//! A short-circuiting compare on a MAC is a forgery oracle, and being on a
//! loopback socket makes it an easier one, not a harder one.
bool constant_time_eq(ByteView a, ByteView b);

enum class JwtError : uint8_t {
    kMalformed,     //!< not three dot-separated base64url parts
    kBadHeader,     //!< header undecodable, or typ is not JWT
    kBadAlgorithm,  //!< alg is absent, "none", or anything but HS256
    kBadSignature,
    kMissingIat,
    kStaleIat,  //!< outside the +/-60 s the Engine API spec allows
};

//! Verify an Engine API bearer token.
//!
//! `now_unix` is passed in rather than read from the clock so the skew window is
//! testable at its exact boundary.
std::expected<void, JwtError> jwt_verify(std::string_view token, ByteView secret, int64_t now_unix);

//! The same check with the pads prepared once (a server's per-request path).
//! The rules are jwt_verify's, exactly.
std::expected<void, JwtError> jwt_verify(std::string_view token, const JwtKey& key, int64_t now_unix);

//! Read a 32-byte hex secret from a file, as --jwt-secret expects. Tolerates
//! surrounding whitespace and an optional 0x, which is how CLs write it.
Result<Bytes> jwt_secret_from_file(const std::filesystem::path&);

//! Mint an Engine API bearer token: HS256 over {"alg":"HS256","typ":"JWT"} and
//! {"iat":now_unix}. This is what z6m presents when it is the CLIENT of another
//! node's authrpc -- the getBlobs passthrough to Erigon's txpool (impl 12).
//! `now_unix` is passed in so the issued-at claim is testable.
std::string jwt_sign(ByteView secret, int64_t now_unix);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
