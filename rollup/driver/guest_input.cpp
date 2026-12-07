// SPDX-License-Identifier: Apache-2.0
#include "guest_input.hpp"

#include <cstdint>
#include <cstring>

namespace zilk::rollup {

std::string frame_zisk_input(std::string_view mfbd) {
    std::string framed(8, '\0');
    const uint64_t len = mfbd.size();
    for (size_t i = 0; i < 8; ++i) framed[i] = static_cast<char>(len >> (8 * i));
    framed += mfbd;
    framed.append((8 - framed.size() % 8) % 8, '\0');
    return framed;
}

std::expected<std::string, std::string> frame_mfbd_chain(std::span<const std::string> files) {
    constexpr size_t kHeader = 16;
    if (files.empty()) return std::unexpected("no block to frame");
    std::string env(kHeader, '\0');
    std::memcpy(env.data(), "MFBD", 4);
    const uint32_t version = 1;
    std::memcpy(env.data() + 4, &version, sizeof version);
    const uint64_t count = files.size();
    std::memcpy(env.data() + 8, &count, sizeof count);
    for (size_t i = 0; i < files.size(); ++i) {
        const std::string& f = files[i];
        uint32_t v = 0;
        uint64_t n = 0;
        if (f.size() <= kHeader || std::memcmp(f.data(), "MFBD", 4) != 0)
            return std::unexpected("block " + std::to_string(i) + " is not an MFBD file");
        std::memcpy(&v, f.data() + 4, sizeof v);
        std::memcpy(&n, f.data() + 8, sizeof n);
        if (v != 1 || n != 1) return std::unexpected("block " + std::to_string(i) + " must be MFBD version 1 with one bundle");
        env.append(f, kHeader, std::string::npos);
        env.append((8 - env.size() % 8) % 8, '\0');
    }
    return env;
}

}  // namespace zilk::rollup
