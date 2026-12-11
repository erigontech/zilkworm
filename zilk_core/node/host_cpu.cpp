// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Compiled without -march (top-level CMakeLists): it must run before the rest of the binary
// does, on any x86-64 CPU.

#include "host_cpu.hpp"

namespace zilkworm::host {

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
