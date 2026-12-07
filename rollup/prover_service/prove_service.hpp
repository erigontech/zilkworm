// SPDX-License-Identifier: Apache-2.0
// Proving service: block, fold and wrap jobs over ZiskBackend.
#pragma once

#include <iosfwd>
#include <string>
#include <vector>

namespace zilk::rollup {

// Exit: 0 signal, 1 runtime error, 2 usage.
int run_prove_server(const std::vector<std::string>& args, std::ostream& out, std::ostream& err);

}  // namespace zilk::rollup
