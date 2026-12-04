// SPDX-License-Identifier: Apache-2.0
#include "leaf_input.hpp"

#include <cstdint>

namespace zilk::rollup {

std::string frame_zisk_input(std::string_view mfbd) {
    std::string framed(8, '\0');
    const uint64_t len = mfbd.size();
    for (size_t i = 0; i < 8; ++i) framed[i] = static_cast<char>(len >> (8 * i));
    framed += mfbd;
    framed.append((8 - framed.size() % 8) % 8, '\0');
    return framed;
}

}  // namespace zilk::rollup
