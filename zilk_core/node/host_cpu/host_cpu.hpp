// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The node binaries are compiled for a CPU level (CMake Z6M_HOST_MARCH). Refuse to start
// below it with a message instead of dying with SIGILL somewhere in the hot path.

#pragma once

namespace zilkworm::host {

// -march level this binary was built with: 3, 4, or -1 for portable/native/unknown.
int compiled_march_level() noexcept;

// Fastest level this CPU can run: 4 (AVX-512F/BW/CD/DQ/VL), else 3 (AVX2/BMI2/FMA), else 1.
int cpu_march_level() noexcept;

// Why a binary built for `built` cannot run on a CPU of level `cpu`; nullptr when it can.
const char* march_error_for(int built, int cpu) noexcept;

// march_error_for(compiled_march_level(), cpu_march_level()).
const char* host_march_error() noexcept;

}  // namespace zilkworm::host
