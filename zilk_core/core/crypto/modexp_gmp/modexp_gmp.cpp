// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <gmp.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <vector>

#include <evmone/test/state/precompiles_gmp.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <zilk_core/core/crypto/modexp_gmp.hpp>

static_assert(__GNU_MP_VERSION == 6 && __GNU_MP_VERSION_MINOR == 3 && __GNU_MP_VERSION_PATCHLEVEL == 0);

namespace silkworm::modexp_gmp {

namespace {

    using Bytes = std::vector<uint8_t>;

    Bytes unhex(std::string_view s) {
        Bytes b(s.size() / 2);
        for (size_t i = 0; i < b.size(); ++i) {
            const auto nib = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); };
            b[i] = static_cast<uint8_t>(nib(s[2 * i]) << 4 | nib(s[2 * i + 1]));
        }
        return b;
    }

    // EIP-198 header (three 32-byte big-endian lengths) + base + exp + mod.
    Bytes encode(const Bytes& b, const Bytes& e, const Bytes& m) {
        Bytes in(96);
        for (size_t k = 0; k < 3; ++k) {
            const size_t len = k == 0 ? b.size() : k == 1 ? e.size() : m.size();
            for (size_t i = 0; i < 8; ++i) in[32 * k + 31 - i] = static_cast<uint8_t>(len >> (8 * i));
        }
        in.insert(in.end(), b.begin(), b.end());
        in.insert(in.end(), e.begin(), e.end());
        in.insert(in.end(), m.begin(), m.end());
        return in;
    }

    Bytes run(evmone::state::ExecutionResult (*fn)(const uint8_t*, size_t, uint8_t*, size_t), const Bytes& in,
              size_t mod_len) {
        Bytes out(mod_len, 0xa5);
        const auto r = fn(in.data(), in.size(), out.data(), out.size());
        if (r.status_code != EVMC_SUCCESS || r.output_size != mod_len) out.assign(1, 0xee);
        return out;
    }

    // base, exp, mod, expected (python pow): Fermat on secp256k1's p, small, even 64-byte mod, mod 1, exp len 0.
    struct Kat {
        std::string_view b, e, m, out;
    };
    constexpr Kat kKats[] = {
        {"03", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
         "0000000000000000000000000000000000000000000000000000000000000001"},
        {"02", "0a", "03e8", "0018"},
        {"5f2dd97f1cfb10f62827688de6a16a3b0d464138a62332553fc1ea36f17fd374",
         "3fd4235992edcf451a1afe878b33e968617959ce3f1f65a8de5271007814e8a2",
         "c6a5387777330bdbd7210dff076ce2ef87b0b125ec1d7da0a6eb8c9ebd69fe29d76d4330f1446beab0c11fdecb91ce375bc8fbbcbde5c09"
         "94164d8399f767c44",
         "5ea77296db45f5f9d8ea8aaed967666ccc506d88a809a4fc4768028b5a828d342cfe87192a27fd3fdbfba5e03aa95ca99d7a138c5fa120"
         "6d87aeadd2a971b858"},
        {"07", "09", "01", "00"},
        {"09", "", "05", "01"},
    };

    bool known_answers() {
        using namespace evmone::state;
        for (const auto& k : kKats) {
            const Bytes m = unhex(k.m);
            const Bytes in = encode(unhex(k.b), unhex(k.e), m);
            if (run(expmod_execute_gmp, in, m.size()) != unhex(k.out) || run(expmod_execute, in, m.size()) != unhex(k.out))
                return false;
        }
        // 2048-bit odd modulus: same bytes as evmone's own code.
        Bytes b(256), e(32), m(256);
        for (size_t i = 0; i < 256; ++i) {
            b[i] = static_cast<uint8_t>(i * 7 + 3);
            m[i] = static_cast<uint8_t>(i * 13 + 0x81);
        }
        for (size_t i = 0; i < 32; ++i) e[i] = static_cast<uint8_t>(i * 29 + 1);
        m[255] |= 1;
        const Bytes in = encode(b, e, m);
        return run(expmod_execute_gmp, in, 256) == run(expmod_execute_evmone, in, 256);
    }

    bool init_once() noexcept {
        // Test seam: z6m_node's refusal path (modexp_gmp_test).
        if (const char* f = std::getenv("Z6M_MODEXP_GMP_FAIL_INIT"); f && *f == '1') return false;
        if (std::strcmp(gmp_version, "6.3.0") != 0) return false;
        try {
            return known_answers();
        } catch (...) {
            return false;
        }
    }

}  // namespace

bool init() noexcept {
    static const bool ok = init_once();
    return ok;
}

const char* version() noexcept { return gmp_version; }

}  // namespace silkworm::modexp_gmp
