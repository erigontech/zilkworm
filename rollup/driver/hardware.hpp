// SPDX-License-Identifier: Apache-2.0
// Host description for <store>/hardware.json and the events' hardwareId.
#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace zilk::rollup {

nlohmann::json probe_hardware(const std::filesystem::path& scratch, std::string_view zisk_tool);

// host:<hostname>/gpu:<model>x<count>[+<model>x<count>]/cuda:<ver> or host:<hostname>/cpu:<model>.
std::string hardware_id(const nlohmann::json& hw);

}  // namespace zilk::rollup
