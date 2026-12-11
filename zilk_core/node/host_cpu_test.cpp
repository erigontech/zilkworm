// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "host_cpu/host_cpu.hpp"

#include <catch2/catch_test_macros.hpp>

namespace zilkworm::host {

TEST_CASE("host march: the CPU meets the level this binary was built for", "[hostcpu]") {
    const int built = compiled_march_level();
    CHECK((built == -1 || built == 3 || built == 4));
    CHECK(cpu_march_level() >= 1);
    if (built > 0) CHECK(cpu_march_level() >= built);  // the suite runs, so this must hold
    CHECK(host_march_error() == nullptr);
}

TEST_CASE("host march: a missing level names the feature to rebuild for", "[hostcpu]") {
    CHECK(march_error_for(3, 1) != nullptr);
    CHECK(march_error_for(4, 3) != nullptr);
    CHECK(march_error_for(4, 4) == nullptr);
    CHECK(march_error_for(3, 4) == nullptr);
    CHECK(march_error_for(-1, 1) == nullptr);  // portable/native: nothing to check
}

}  // namespace zilkworm::host
