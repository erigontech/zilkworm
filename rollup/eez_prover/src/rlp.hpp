#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include "keccak.hpp"

namespace eez {

struct HeaderInfo {
  Hash parent_hash;
  Hash state_root;
  uint64_t number = 0;
  uint64_t timestamp = 0;
  Hash hash;
};

// Parses a bare consensus header RLP; the hash is keccak of the input.
std::optional<HeaderInfo> parse_header(std::string_view header_rlp);

// Parses block RLP [header, ...] with no trailing bytes; the hash is the header hash.
std::optional<HeaderInfo> parse_block(std::string_view block_rlp);

}  // namespace eez
