// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Compiled without -march (own CMake target): it must run before the rest of the binary does.

#include "host_cpu.hpp"

#include <cstdio>
#include <cstdlib>

namespace zilkworm::host {

namespace {

#if defined(__GNUC__) && defined(__x86_64__)
// Runs before the default-priority initializers of every other TU (priority 101 < 102+):
// a too-high -march binary must refuse before another TU's static init can SIGILL.
[[gnu::constructor(101)]] void refuse_below_compiled_level() {
    if (const char* why = host_march_error(); why != nullptr) {
        std::fputs("z6m: ", stderr);
        std::fputs(why, stderr);
        std::fputc('\n', stderr);
        std::_Exit(1);
    }
}
#endif

}  // namespace


int compiled_march_level() noexcept {
#if defined(Z6M_HOST_MARCH_LEVEL) && Z6M_HOST_MARCH_LEVEL == 4
    return 4;
#elif defined(Z6M_HOST_MARCH_LEVEL) && Z6M_HOST_MARCH_LEVEL == 3
    return 3;
#else
    return -1;  // portable, native (not checkable), or a non-x86 build
#endif
}

int cpu_march_level() noexcept {
#if defined(__GNUC__) && defined(__x86_64__)
    __builtin_cpu_init();  // required when called from a static initializer (the guard is one)
    const bool v3 = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi2") && __builtin_cpu_supports("fma");
    if (v3) {
        const bool v4 = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw")
                        && __builtin_cpu_supports("avx512cd") && __builtin_cpu_supports("avx512dq")
                        && __builtin_cpu_supports("avx512vl");
        return v4 ? 4 : 3;
    }
#endif
    return 1;
}

const char* march_error_for(int built, int cpu) noexcept {
    if (built < 0 || cpu >= built) return nullptr;
    if (built == 4)
        return "built with -march=x86-64-v4 (AVX-512), but this CPU has no AVX-512; rebuild with -DZ6M_HOST_MARCH=v3";
    return "built with -march=x86-64-v3 (AVX2/BMI2/FMA), but this CPU lacks them; rebuild with -DZ6M_HOST_MARCH=OFF";
}

const char* host_march_error() noexcept { return march_error_for(compiled_march_level(), cpu_march_level()); }

}  // namespace zilkworm::host
