// SPDX-License-Identifier: Apache-2.0
#include <iostream>

#include "prove_service.hpp"

int main(int argc, char** argv) {
    return zilk::rollup::run_prove_server(std::vector<std::string>(argv + 1, argv + argc), std::cout, std::cerr);
}
