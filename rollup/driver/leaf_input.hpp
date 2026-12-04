// SPDX-License-Identifier: Apache-2.0
// ZisK guest stdin frame of one MFBD bundle, shared by the driver and the prove server.
#pragma once

#include <string>
#include <string_view>

namespace zilk::rollup {

// [u64 LE length][bytes][zero pad to 8], as z6m_zisk_leaf.sh writes it.
std::string frame_zisk_input(std::string_view mfbd);

}  // namespace zilk::rollup
