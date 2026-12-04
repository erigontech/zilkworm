// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// mfbd_chain [--count N] OUT IN...: frames K single-bundle MFBD files as one K-bundle MFBD envelope.
// --count writes N in the header instead of K, to build malformed inputs.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

constexpr char kMagic[4] = {'M', 'F', 'B', 'D'};
constexpr uint32_t kVersion = 1;
constexpr size_t kHeader = 16;

bool read_file(const char* path, std::vector<uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    int first = 1;
    bool has_count = false;
    uint64_t forced_count = 0;
    if (argc > 2 && std::strcmp(argv[1], "--count") == 0) {
        has_count = true;
        forced_count = std::strtoull(argv[2], nullptr, 10);
        first = 3;
    }
    if (argc <= first) {
        std::fprintf(stderr, "usage: mfbd_chain [--count N] OUT IN...\n");
        return 2;
    }
    const char* const out_path = argv[first];
    std::vector<uint8_t> envelope(kHeader, 0);
    std::memcpy(envelope.data(), kMagic, sizeof kMagic);
    std::memcpy(envelope.data() + 4, &kVersion, sizeof kVersion);
    const uint64_t count = has_count ? forced_count : static_cast<uint64_t>(argc - first - 1);
    std::memcpy(envelope.data() + 8, &count, sizeof count);

    for (int i = first + 1; i < argc; ++i) {
        std::vector<uint8_t> file;
        if (!read_file(argv[i], file)) {
            std::fprintf(stderr, "mfbd_chain: cannot read %s\n", argv[i]);
            return 1;
        }
        uint32_t version = 0;
        uint64_t n_bundles = 0;
        if (file.size() <= kHeader || std::memcmp(file.data(), kMagic, sizeof kMagic) != 0) {
            std::fprintf(stderr, "mfbd_chain: %s is not an MFBD file\n", argv[i]);
            return 1;
        }
        std::memcpy(&version, file.data() + 4, sizeof version);
        std::memcpy(&n_bundles, file.data() + 8, sizeof n_bundles);
        if (version != kVersion || n_bundles != 1) {
            std::fprintf(stderr, "mfbd_chain: %s must be MFBD version 1 with one bundle\n", argv[i]);
            return 1;
        }
        envelope.insert(envelope.end(), file.begin() + kHeader, file.end());
        envelope.resize((envelope.size() + 7u) & ~size_t{7u}, 0);
    }

    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(envelope.data()), static_cast<std::streamsize>(envelope.size()));
    if (!out) {
        std::fprintf(stderr, "mfbd_chain: cannot write %s\n", out_path);
        return 1;
    }
    return 0;
}
