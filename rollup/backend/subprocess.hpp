// SPDX-License-Identifier: Apache-2.0
// Runs one external command: argv vector, no shell, output to a log, wall-clock limit.
#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "result.hpp"

namespace zilk::rollup {

struct CommandRun {
    uint64_t ms = 0;
};

Result<CommandRun> run_command(const std::vector<std::string>& argv, const std::filesystem::path& log,
                               std::chrono::seconds timeout, const std::filesystem::path& stdout_file = {},
                               const std::function<bool()>& stop = {});

// Path with a slash, or a name found on PATH.
bool is_executable_command(const std::string& name);

// run_command plus NAME=VALUE entries added to the environment.
Result<CommandRun> run_command_env(const std::vector<std::string>& argv, const std::filesystem::path& log,
                                   std::chrono::seconds timeout, const std::filesystem::path& stdout_file,
                                   const std::function<bool()>& stop, const std::vector<std::string>& env);

}  // namespace zilk::rollup
