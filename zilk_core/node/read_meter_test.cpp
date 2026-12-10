// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// ReadMeter (read_meter.hpp): the store device's inflight samples, driven directly.

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>
#include <string>

#include <unistd.h>

#include <zilk_core/node/read_meter.hpp>

using namespace zilkworm::host;

TEST_CASE("read meter: samples one engine lookup in sixteen", "[warm][read-meter]") {
    ReadMeter meter;
    meter.set_inflight_for_test(5);  // the 5-8 bucket
    for (unsigned i = 0; i < 16; ++i) meter.sample();
    auto m = meter.meters();
    CHECK(m.samples == 1);
    CHECK(m.inflight[3] == 1);
    for (unsigned i = 0; i < 16; ++i) meter.sample();
    m = meter.meters();
    CHECK(m.samples == 2);
    CHECK(m.inflight[3] == 2);
}

TEST_CASE("read meter: an unopened meter samples nothing", "[warm][read-meter]") {
    ReadMeter meter;
    for (unsigned i = 0; i < 64; ++i) meter.sample();
    CHECK(meter.meters().samples == 0);
}

TEST_CASE("read meter: the device inflight file is read at one in sixteen", "[warm][read-meter]") {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("z6m_readmeter_" + std::to_string(::getpid()) + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    const auto path = dir / "inflight";
    {
        std::ofstream f{path};
        f << "7 0\n";  // reads in flight, writes in flight
    }
    ReadMeter meter;
    meter.open_meter(path.string(), std::string{});
    for (unsigned i = 0; i < 16; ++i) meter.sample();
    auto m = meter.meters();
    CHECK(m.samples == 1);
    CHECK(m.inflight[3] == 1);  // 7 is in the 5-8 bucket
    {
        std::ofstream f{path};
        f << "0 0\n";
    }
    for (unsigned i = 0; i < 16; ++i) meter.sample();
    m = meter.meters();
    CHECK(m.samples == 2);
    CHECK(m.inflight[0] == 1);
    std::filesystem::remove_all(dir, ec);
}
