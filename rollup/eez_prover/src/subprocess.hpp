#pragma once
#include <string>
#include <vector>

namespace eez {

struct RunResult {
  int exit_code = -1;
  std::string output;  // stdout and stderr, interleaved
};

// Runs argv[0] (PATH lookup) to completion; false only if it could not be started.
bool run_process(const std::vector<std::string>& argv, RunResult* out);

}  // namespace eez
