// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zilk::rollup {

using Bytes32 = std::array<uint8_t, 32>;

std::string to_hex(std::span<const uint8_t> bytes);  // "0x" prefixed, lowercase
std::optional<std::vector<uint8_t>> from_hex(std::string_view text);  // "0x" optional
std::optional<Bytes32> bytes32_from_hex(std::string_view text);

}  // namespace zilk::rollup
