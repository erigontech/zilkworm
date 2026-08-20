// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// ExternalSorter (impl unit 09 §9.4).

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

#include <zilk_core/node/external_sort.hpp>

using namespace zilkworm::host;

namespace {

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_sort_" + std::string{tag} + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

constexpr size_t kKey = 8;
constexpr size_t kRec = 8 + 4;  // key + payload

void put(std::vector<uint8_t>& rec, uint64_t key, uint32_t payload) {
    rec.assign(kRec, 0);
    for (int i = 0; i < 8; ++i) rec[7 - static_cast<size_t>(i)] = static_cast<uint8_t>(key >> (8 * i));
    std::memcpy(rec.data() + 8, &payload, 4);
}

uint64_t key_of(const uint8_t* r) {
    uint64_t k = 0;
    for (int i = 0; i < 8; ++i) k = (k << 8) | r[i];
    return k;
}

}  // namespace

TEST_CASE("ExternalSorter orders records across many spilled runs", "[node][sort][unit09]") {
    TempDir tmp{"spill"};
    constexpr size_t kN = 50000;
    // Buffer deliberately far smaller than the data, so the merge path runs.
    ExternalSorter s{tmp.path, kRec, kKey, 64 * kRec};

    std::mt19937_64 rng{12345};
    std::vector<uint64_t> expected;
    expected.reserve(kN);
    std::vector<uint8_t> rec;
    for (size_t i = 0; i < kN; ++i) {
        // Deliberately duplicate-heavy: a merge that mishandles equal keys at a
        // run boundary drops or repeats records, and unique keys hide that.
        const uint64_t k = rng() % 1000;
        expected.push_back(k);
        put(rec, k, static_cast<uint32_t>(i));
        REQUIRE(s.add(rec.data()).has_value());
    }
    REQUIRE(s.runs() > 1);
    CHECK(s.records() == kN);

    std::sort(expected.begin(), expected.end());
    std::vector<uint64_t> got;
    got.reserve(kN);
    REQUIRE(s.merge([&](const uint8_t* r) { got.push_back(key_of(r)); }).has_value());

    REQUIRE(got.size() == kN);   // nothing dropped
    CHECK(got == expected);      // and in order, duplicates included
}

TEST_CASE("ExternalSorter never touches disk when everything fits", "[node][sort][unit09]") {
    TempDir tmp{"mem"};
    ExternalSorter s{tmp.path, kRec, kKey, 1024 * kRec};
    std::vector<uint8_t> rec;
    for (uint64_t k : {5ull, 1ull, 9ull, 3ull}) {
        put(rec, k, 0);
        REQUIRE(s.add(rec.data()).has_value());
    }
    std::vector<uint64_t> got;
    REQUIRE(s.merge([&](const uint8_t* r) { got.push_back(key_of(r)); }).has_value());
    CHECK(got == std::vector<uint64_t>{1, 3, 5, 9});
    CHECK(s.runs() == 0);
    // A storage trie is usually a handful of slots; paying for a spill file per
    // account would dominate the import.
    CHECK(std::distance(std::filesystem::directory_iterator{tmp.path},
                        std::filesystem::directory_iterator{}) == 0);
}
