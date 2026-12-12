// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <vector>

#include <evmone/test/state/precompiles_internal.hpp>
#include <evmone_precompiles/modexp_x86.hpp>
#include <zilk_core/core/crypto/modexp_native.hpp>

namespace silkworm::modexp_native {

namespace {

    namespace x86 = evmone::crypto::x86;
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

    // MODEXP on kernel k for every modulus size.
    Bytes run(x86::Kernel k, const Bytes& in, size_t mod_len) {
        const x86::Override o{k, {1, 1, false}};
        x86::set_thread_override(&o);
        Bytes out(mod_len, 0xa5);
        const auto r = evmone::state::expmod_execute_evmone(in.data(), in.size(), out.data(), out.size());
        x86::set_thread_override(nullptr);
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

    bool known_answers(x86::Kernel k) {
        if (const char* f = std::getenv("Z6M_MODEXP_KAT_FAIL"); f && std::string_view{f} == x86::name(k))
            return false;  // Test seam: the fall-back path.
        for (const auto& kat : kKats) {
            const Bytes m = unhex(kat.m);
            if (run(k, encode(unhex(kat.b), unhex(kat.e), m), m.size()) != unhex(kat.out)) return false;
        }
        // Odd moduli of every kernel path (fixed 4/8 words, generic, IFMA) and an even 2048-bit one.
        for (const size_t len : {32u, 64u, 200u, 256u, 1024u}) {
            for (const uint8_t low : {uint8_t{1}, uint8_t{0}}) {
                Bytes b(len), e(32), m(len);
                for (size_t i = 0; i < len; ++i) {
                    b[i] = static_cast<uint8_t>(i * 7 + 3);
                    m[i] = static_cast<uint8_t>(i * 13 + 0x81);
                }
                for (size_t i = 0; i < 32; ++i) e[i] = static_cast<uint8_t>(i * 29 + 1);
                m[len - 1] = static_cast<uint8_t>((m[len - 1] & 0xf0) | low);
                const Bytes in = encode(b, e, m);
                if (run(k, in, len) != run(x86::Kernel::portable, in, len)) return false;
            }
        }
        return true;
    }

    const char* init_once() noexcept {
        if (!known_answers(x86::Kernel::portable)) return nullptr;
        // Highest kernel first: a failing one is capped off, the next one down is checked.
        for (auto k = x86::kernel(); k != x86::Kernel::portable; k = static_cast<x86::Kernel>(static_cast<int>(k) - 1)) {
            if (known_answers(k)) break;
            x86::set_kernel(static_cast<x86::Kernel>(static_cast<int>(k) - 1));
        }
        return x86::name(x86::kernel());
    }

}  // namespace

const char* init() noexcept {
    static const char* const name = init_once();
    return name;
}

}  // namespace silkworm::modexp_native
