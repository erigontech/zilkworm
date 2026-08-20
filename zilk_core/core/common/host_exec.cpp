// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/core/common/host_exec.hpp>

namespace zilkworm::abi {

// Exactly one of these is defined, chosen by the flag this library was built
// with. See host_exec.hpp for why that is the guard.
template <>
const char BuildConfig<kHostExecBuild>::tag = 0;

}  // namespace zilkworm::abi
