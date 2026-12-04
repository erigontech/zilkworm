// SPDX-License-Identifier: Apache-2.0
// Local endpoints per chain: docs/rollup/driver.md.
#pragma once

#include <cstdint>

#include "public_values.hpp"

namespace zilk::rollup {

inline const char* default_rpc_url(uint64_t chain_id) {
    return chain_id == kGnosisChainId ? "http://127.0.0.1:28545" : "http://127.0.0.1:18545";
}

inline const char* default_node_url(uint64_t chain_id) {
    return chain_id == kGnosisChainId ? "http://127.0.0.1:28572" : "http://127.0.0.1:18572";
}

}  // namespace zilk::rollup
