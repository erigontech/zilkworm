// SPDX-License-Identifier: Apache-2.0
#include <iostream>
#include <string>
#include <vector>

#include "driver.hpp"

int main(int argc, char** argv) {
    return zilk::rollup::run_cli(std::vector<std::string>(argv + 1, argv + argc), std::cout, std::cerr);
}
