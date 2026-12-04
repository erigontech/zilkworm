// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <sys/stat.h>

#include <cstdlib>
#include <fstream>
#include <string>

#include "hardware.hpp"

namespace fs = std::filesystem;
using zilk::rollup::hardware_id;
using zilk::rollup::probe_hardware;

namespace {

fs::path fresh(const std::string& name) {
    const fs::path d = fs::path(ROLLUP_DRIVER_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

struct PathOverride {
    std::string old;
    explicit PathOverride(const fs::path& dir) {
        if (const char* p = std::getenv("PATH")) old = p;
        setenv("PATH", dir.c_str(), 1);
    }
    ~PathOverride() { setenv("PATH", old.c_str(), 1); }
};

// Shell builtins only: PATH holds just the stub.
fs::path stub_smi(const fs::path& d, const std::string& rows, const std::string& banner, int code = 0) {
    const fs::path bin = d / "bin";
    fs::create_directories(bin);
    const fs::path smi = bin / "nvidia-smi";
    std::ofstream(smi) << "#!/bin/sh\nif [ \"$#\" -gt 0 ]; then printf '%s' '" << rows << "'\nelse printf '%s' '" << banner
                       << "'\nfi\nexit " << code << "\n";
    chmod(smi.c_str(), 0755);
    return bin;
}

nlohmann::json probe_with(const fs::path& d, const fs::path& bin) {
    PathOverride path(bin);
    return probe_hardware(d / "scratch", "fake");
}

}  // namespace

TEST_CASE("hardware without nvidia-smi is a cpu host", "[driver][hardware]") {
    const fs::path d = fresh("hw_none");
    nlohmann::json hw;
    {
        PathOverride path(d / "empty");
        hw = probe_hardware(d / "scratch", "fake");
    }
    CHECK_FALSE(hw["hostname"].get<std::string>().empty());
    CHECK(hw["cpuCores"].get<unsigned>() > 0);
    CHECK(hw["memGiB"].get<double>() > 0);
    CHECK(hw["gpus"].empty());
    CHECK(hw["cuda"].is_null());
    CHECK(hw["zisk"] == "fake");
    const std::string id = hardware_id(hw);
    CHECK(id == "host:" + hw["hostname"].get<std::string>() + "/cpu:" + hw["cpuModel"].get<std::string>());
    CHECK(nlohmann::json::parse(hw.dump()) == hw);
}

TEST_CASE("hardware with a stub nvidia-smi lists its gpus", "[driver][hardware]") {
    const fs::path d = fresh("hw_stub");
    const fs::path bin = d / "bin";
    fs::create_directories(bin);
    const fs::path smi = bin / "nvidia-smi";
    std::ofstream(smi) << "#!/bin/sh\n"
                          "if [ \"$#\" -gt 0 ]; then\n"
                          "  echo 'NVIDIA GeForce RTX 4090, 24564, 565.57.01'\n"
                          "  echo 'NVIDIA GeForce RTX 4090, 24564, 565.57.01'\n"
                          "else\n"
                          "  echo '| NVIDIA-SMI 565.57.01   Driver Version: 565.57.01   CUDA Version: 12.7     |'\n"
                          "fi\n";
    chmod(smi.c_str(), 0755);
    nlohmann::json hw;
    {
        PathOverride path(bin);
        hw = probe_hardware(d / "scratch", "cargo-zisk 1.4.0-alpha");
    }
    REQUIRE(hw["gpus"].size() == 2);
    CHECK(hw["gpus"][0]["model"] == "NVIDIA GeForce RTX 4090");
    CHECK(hw["gpus"][0]["memMiB"] == 24564);
    CHECK(hw["gpus"][0]["driver"] == "565.57.01");
    CHECK(hw["cuda"] == "12.7");
    CHECK(hardware_id(hw) == "host:" + hw["hostname"].get<std::string>() + "/gpu:NVIDIA GeForce RTX 4090x2/cuda:12.7");
}

TEST_CASE("hardware ignores a failing nvidia-smi", "[driver][hardware]") {
    const fs::path d = fresh("hw_fail");
    const auto hw = probe_with(d, stub_smi(d, "NVIDIA-SMI has failed, driver, not loaded\n", "", 9));
    CHECK(hw["gpus"].empty());
    CHECK(hw["cuda"].is_null());
    CHECK(hardware_id(hw).find("/cpu:") != std::string::npos);
}

TEST_CASE("hardware skips nvidia-smi error text that exits 0", "[driver][hardware]") {
    const fs::path d = fresh("hw_text");
    const auto hw = probe_with(d, stub_smi(d, "No devices were found, please check, the driver\n", "CUDA Version: 12.7\n"));
    CHECK(hw["gpus"].empty());
    CHECK(hw["cuda"].is_null());
    CHECK(hardware_id(hw).find("/cpu:") != std::string::npos);
}

TEST_CASE("hardware without a CUDA version says unknown", "[driver][hardware]") {
    const fs::path d = fresh("hw_nocuda");
    for (const std::string banner : {"| NVIDIA-SMI 565.57.01   Driver Version: 565.57.01 |\n", "CUDA Version: N/A\n"}) {
        const auto hw = probe_with(d, stub_smi(d, "NVIDIA L4, 23034, 565.57.01\n", banner));
        REQUIRE(hw["gpus"].size() == 1);
        CHECK(hw["cuda"].is_null());
        CHECK(hardware_id(hw).ends_with("/gpu:NVIDIA L4x1/cuda:unknown"));
    }
}

TEST_CASE("hardware id lists mixed gpu models", "[driver][hardware]") {
    const fs::path d = fresh("hw_mixed");
    const auto hw = probe_with(d, stub_smi(d, "NVIDIA A, 100, 1\nNVIDIA B, 200, 1\nNVIDIA A, 100, 1\n", "CUDA Version: 12.4\n"));
    CHECK(hardware_id(hw).ends_with("/gpu:NVIDIA Ax2+NVIDIA Bx1/cuda:12.4"));
}
