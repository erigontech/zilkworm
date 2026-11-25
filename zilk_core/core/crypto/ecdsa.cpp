// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "ecdsa.h"

#include <cstring>
#include <span>

#include <evmone_precompiles/secp256k1.hpp>

#include "ecdsa_backends.hpp"

#if defined(HOST_EXEC)
#include <secp256k1.h>
#include <secp256k1_recovery.h>
#endif

namespace silkworm::crypto {

bool recover_address_evmmax(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                            bool odd_y_parity) noexcept {
    const auto hash = std::span<const uint8_t, 32>{message, 32};
    const auto r_bytes = std::span<const uint8_t, 32>{signature, 32};
    const auto s_bytes = std::span<const uint8_t, 32>{signature + 32, 32};
    const auto opt_address = evmone::crypto::secp256k1::ecrecover(hash, r_bytes, s_bytes, odd_y_parity);
    if (!opt_address) {
        return false;
    }
    std::memcpy(out, opt_address->bytes, 20);
    return true;
}

#if defined(HOST_EXEC)
bool recover_address_libsecp256k1(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                                  bool odd_y_parity) noexcept {
    // secp256k1_context_static suffices for recovery (it needs no signing
    // tables) and is immutable, so every thread may share it.
    //
    // parse_compact rejects r >= n or s >= n; it accepts r = 0 or s = 0, which
    // secp256k1_ecdsa_recover then rejects. recover also fails when r is not
    // on the curve or the key is infinity; it does not impose low-s. That is
    // exactly evmmax's malleable mode. recid is 0 or 1 only, so R.x = r.
    secp256k1_ecdsa_recoverable_signature sig;
    if (secp256k1_ecdsa_recoverable_signature_parse_compact(secp256k1_context_static, &sig, signature,
                                                            odd_y_parity ? 1 : 0) != 1) {
        return false;
    }
    secp256k1_pubkey pubkey;
    if (secp256k1_ecdsa_recover(secp256k1_context_static, &pubkey, &sig, message) != 1) {
        return false;
    }
    uint8_t serialized[65];
    size_t len = sizeof(serialized);
    secp256k1_ec_pubkey_serialize(secp256k1_context_static, serialized, &len, &pubkey, SECP256K1_EC_UNCOMPRESSED);
    // serialized[0] is the 0x04 prefix; the address hashes X || Y.
    const auto address = evmone::crypto::secp256k1::to_address(std::span<const uint8_t, 64>{&serialized[1], 64});
    std::memcpy(out, address.bytes, 20);
    return true;
}
#endif

}  // namespace silkworm::crypto

bool silkworm_recover_address(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                              uint8_t recovery_id) {
#if defined(HOST_EXEC)
    return silkworm::crypto::recover_address_libsecp256k1(out, message, signature, recovery_id != 0);
#else
    return silkworm::crypto::recover_address_evmmax(out, message, signature, recovery_id != 0);
#endif
}
