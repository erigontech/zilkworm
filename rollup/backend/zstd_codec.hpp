// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "result.hpp"

namespace zilk::rollup {

inline constexpr size_t kZstdMaxDecoded = size_t{512} << 20;
inline constexpr size_t kZstdMaxRatio = 50;
inline constexpr int kZstdMaxWindowLog = 24;

bool zstd_available();
Result<std::string> zstd_compress(std::string_view in, int level = 3);
// Frame header's content size; 0 if none.
uint64_t zstd_stated_size(std::string_view in);
// One sized frame within both caps.
Result<std::string> zstd_decompress(std::string_view in, size_t max_out = kZstdMaxDecoded, size_t max_ratio = kZstdMaxRatio);

}  // namespace zilk::rollup
