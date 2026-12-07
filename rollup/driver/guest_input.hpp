// SPDX-License-Identifier: Apache-2.0
// ZisK guest stdin frame of one MFBD bundle, shared by the driver and the prove server.
#pragma once

#include <expected>
#include <span>
#include <string>
#include <string_view>

namespace zilk::rollup {

// [u64 LE length][bytes][zero pad to 8], as z6m_zisk_guest.sh writes it.
std::string frame_zisk_input(std::string_view mfbd);

// K single-block MFBD files framed as one K-bundle envelope: docs/rollup/public_inputs.md "Multi-block input".
std::expected<std::string, std::string> frame_mfbd_chain(std::span<const std::string> single_block_mfbd);

}  // namespace zilk::rollup
