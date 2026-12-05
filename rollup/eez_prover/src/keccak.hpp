#pragma once
#include <array>
#include <cstddef>
#include <cstdint>

namespace eez {
using Hash = std::array<uint8_t, 32>;
Hash keccak256(const uint8_t* data, size_t len);
}  // namespace eez
