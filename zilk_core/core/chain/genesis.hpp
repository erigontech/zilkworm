// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/types/block.hpp>

namespace silkworm {

std::vector<uint8_t> read_genesis_allocation(const nlohmann::json& alloc);

}  // namespace silkworm
