// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

#include "hex.hpp"
#include "result.hpp"

namespace zilk::rollup {

Result<std::string> read_file(const std::filesystem::path& p);
Result<void> write_file(const std::filesystem::path& p, std::string_view bytes);
// Temp name in the same directory, fsync, rename, fsync of the directory.
Result<void> write_atomic(const std::filesystem::path& target, std::string_view bytes);
Bytes32 sha256_of(std::string_view bytes);
std::string sha256_hex(std::string_view bytes);
std::string sha256_hex(std::span<const uint8_t> bytes);

}  // namespace zilk::rollup
