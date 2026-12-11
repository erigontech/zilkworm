// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "ecdsa.h"

#include <cstring>
#include <span>

#include <evmone_precompiles/secp256k1.hpp>

#include "ecdsa_backends.hpp"

#if defined(HOST_EXEC)
#include <cstdlib>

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

namespace {
    struct KnownAnswer {
        uint8_t hash[32];
        uint8_t sig[64];
        bool odd_y_parity;
        bool ok;
        uint8_t address[20];
    };

    // go-ethereum's ECRECOVER vector (v = 28, high s) -> 0xa94f...bf0b; (n - s, other parity) -> the same; r = 0, s = n fail.
    constexpr uint8_t kHash[32] = {0x18, 0xc5, 0x47, 0xe4, 0xf7, 0xb0, 0xf3, 0x25, 0xad, 0x1e, 0x56,
                                   0xf5, 0x7e, 0x26, 0xc7, 0x45, 0xb0, 0x9a, 0x3e, 0x50, 0x3d, 0x86,
                                   0xe0, 0x0e, 0x52, 0x55, 0xff, 0x7f, 0x71, 0x5d, 0x3d, 0x1c};
    constexpr uint8_t kR[32] = {0x73, 0xb1, 0x69, 0x38, 0x92, 0x21, 0x9d, 0x73, 0x6c, 0xab, 0xa5,
                                0x5b, 0xdb, 0x67, 0x21, 0x6e, 0x48, 0x55, 0x57, 0xea, 0x6b, 0x6a,
                                0xf7, 0x5f, 0x37, 0x09, 0x6c, 0x9a, 0xa6, 0xa5, 0xa7, 0x5f};
    constexpr uint8_t kS[32] = {0xee, 0xb9, 0x40, 0xb1, 0xd0, 0x3b, 0x21, 0xe3, 0x6b, 0x0e, 0x47,
                                0xe7, 0x97, 0x69, 0xf0, 0x95, 0xfe, 0x2a, 0xb8, 0x55, 0xbd, 0x91,
                                0xe3, 0xa3, 0x87, 0x56, 0xb7, 0xd7, 0x5a, 0x9c, 0x45, 0x49};
    constexpr uint8_t kN[32] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48,
                                0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};
    constexpr uint8_t kAddress[20] = {0xa9, 0x4f, 0x53, 0x74, 0xfc, 0xe5, 0xed, 0xbc, 0x8e, 0x2a,
                                      0x86, 0x97, 0xc1, 0x53, 0x31, 0x67, 0x7e, 0x6e, 0xbf, 0x0b};

    //! a - b, 32-byte big-endian, a >= b.
    void sub_be(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) noexcept {
        int borrow = 0;
        for (int i = 31; i >= 0; --i) {
            const int d = int{a[i]} - int{b[i]} - borrow;
            borrow = d < 0;
            out[i] = static_cast<uint8_t>(d + (borrow << 8));
        }
    }

    bool expect(const uint8_t hash[32], const uint8_t r[32], const uint8_t s[32], bool odd, bool ok) noexcept {
        uint8_t sig[64];
        std::memcpy(sig, r, 32);
        std::memcpy(sig + 32, s, 32);
        uint8_t got[20]{};
        uint8_t ref[20]{};
        const bool g = recover_address_libsecp256k1(got, hash, sig, odd);
        const bool e = recover_address_evmmax(ref, hash, sig, odd);
        if (g != ok || e != ok) return false;
        return !ok || (std::memcmp(got, kAddress, 20) == 0 && std::memcmp(ref, kAddress, 20) == 0);
    }
}  // namespace

bool libsecp256k1_known_answers() noexcept {
    // Test seam: z6m_node's refusal path (ecdsa_test).
    if (const char* f = std::getenv("Z6M_SECP256K1_FAIL_INIT"); f && *f == '1') return false;
    uint8_t high_s[32];
    sub_be(high_s, kN, kS);
    const uint8_t zero[32]{};
    return expect(kHash, kR, kS, true, true) && expect(kHash, kR, high_s, false, true) &&
           expect(kHash, zero, kS, true, false) && expect(kHash, kR, kN, true, false);
}
#endif

}  // namespace silkworm::crypto

bool silkworm_recover_address(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                              uint8_t recovery_id) {
#if defined(ZILK_SECP256K1_LIBSECP)
    return silkworm::crypto::recover_address_libsecp256k1(out, message, signature, recovery_id != 0);
#else
    return silkworm::crypto::recover_address_evmmax(out, message, signature, recovery_id != 0);
#endif
}
