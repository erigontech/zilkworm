// SPDX-License-Identifier: Apache-2.0
#include "hardware.hpp"

#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>

#include <chrono>
#include <cmath>
#include <fstream>
#include <sstream>
#include <thread>
#include <utility>
#include <vector>

#include "subprocess.hpp"

namespace zilk::rollup {

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

std::string trim(std::string s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    std::istringstream in(s);
    while (std::getline(in, cur, sep)) out.push_back(trim(cur));
    return out;
}

std::string read_text(const fs::path& p) {
    std::ifstream in(p);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool all_digits(const std::string& s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); });
}

// Empty unless the command exits 0.
std::string run_text(const std::vector<std::string>& argv, const fs::path& scratch, const std::string& name) {
    const fs::path out = scratch / (name + ".out");
    if (!run_command(argv, scratch / (name + ".log"), std::chrono::seconds(10), out)) return "";
    return read_text(out);
}

}  // namespace

json probe_hardware(const fs::path& scratch, std::string_view zisk_tool) {
    json hw;
    char host[256] = {};
    hw["hostname"] = ::gethostname(host, sizeof(host) - 1) == 0 ? std::string(host) : std::string();

    std::string cpu_model, hardware;
    unsigned cores = 0;
    std::istringstream cpuinfo(read_text("/proc/cpuinfo"));
    for (std::string line; std::getline(cpuinfo, line);) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string key = trim(line.substr(0, colon));
        if (key == "processor") ++cores;
        if (key == "model name" && cpu_model.empty()) cpu_model = trim(line.substr(colon + 1));
        if (key == "Hardware" && hardware.empty()) hardware = trim(line.substr(colon + 1));
    }
    if (cpu_model.empty()) cpu_model = hardware;
    if (utsname u{}; cpu_model.empty() && ::uname(&u) == 0) cpu_model = u.machine;
    if (cores == 0) cores = std::thread::hardware_concurrency();
    hw["cpuModel"] = cpu_model;
    hw["cpuCores"] = cores;

    double mem_gib = 0;
    std::istringstream meminfo(read_text("/proc/meminfo"));
    for (std::string line; std::getline(meminfo, line);)
        if (line.starts_with("MemTotal:")) {
            mem_gib = std::strtod(line.c_str() + 9, nullptr) / (1024.0 * 1024.0);
            break;
        }
    hw["memGiB"] = std::round(mem_gib * 10) / 10;

    json gpus = json::array();
    json cuda = nullptr;
    if (is_executable_command("nvidia-smi")) {
        std::error_code ec;
        fs::create_directories(scratch, ec);
        std::istringstream rows(run_text({"nvidia-smi", "--query-gpu=name,memory.total,driver_version",
                                          "--format=csv,noheader,nounits"},
                                         scratch, "nvidia-smi-query"));
        for (std::string line; std::getline(rows, line);) {
            const auto f = split(line, ',');
            if (f.size() < 3 || f[0].empty() || !all_digits(f[1])) continue;
            json g;
            g["model"] = f[0];
            g["memMiB"] = std::strtoull(f[1].c_str(), nullptr, 10);
            g["driver"] = f[2];
            gpus.push_back(std::move(g));
        }
        const std::string banner = gpus.empty() ? "" : run_text({"nvidia-smi"}, scratch, "nvidia-smi");
        if (const auto at = banner.find("CUDA Version:"); at != std::string::npos) {
            std::istringstream v(banner.substr(at + 13));
            std::string ver;
            v >> ver;
            if (!ver.empty() && std::isdigit(static_cast<unsigned char>(ver[0]))) cuda = ver;
        }
    }
    hw["gpus"] = std::move(gpus);
    hw["cuda"] = std::move(cuda);
    hw["zisk"] = std::string(zisk_tool);
    return hw;
}

std::string hardware_id(const json& hw) {
    std::string id = "host:" + hw.value("hostname", std::string());
    const json& gpus = hw.at("gpus");
    if (gpus.empty()) return id + "/cpu:" + hw.value("cpuModel", std::string());
    std::vector<std::pair<std::string, size_t>> models;
    for (const json& g : gpus) {
        const std::string m = g.value("model", std::string());
        auto it = std::find_if(models.begin(), models.end(), [&](const auto& p) { return p.first == m; });
        if (it == models.end()) models.emplace_back(m, 1);
        else ++it->second;
    }
    id += "/gpu:";
    for (size_t i = 0; i < models.size(); ++i)
        id += (i ? "+" : "") + models[i].first + "x" + std::to_string(models[i].second);
    const json& cuda = hw.at("cuda");
    return id + "/cuda:" + (cuda.is_string() ? cuda.get<std::string>() : std::string("unknown"));
}

}  // namespace zilk::rollup
