// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace zilk::rollup {

inline bool parse_u64(std::string_view s, uint64_t& out) {
    uint64_t v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || ec != std::errc{} || end != s.data() + s.size()) return false;
    out = v;
    return true;
}

}  // namespace zilk::rollup
