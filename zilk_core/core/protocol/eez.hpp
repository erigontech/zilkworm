// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef Z6M_EEZ

#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/validation.hpp>

namespace silkworm::protocol::eez {

//! Rollup0 blocks carry no withdrawals and a zero parent beacon root
ValidationResult check_block(const Block& block) noexcept;

}  // namespace silkworm::protocol::eez

#endif
