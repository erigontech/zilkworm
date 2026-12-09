#include "events.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace eez {
namespace {
std::mutex g_mu;
std::string g_path;
uint64_t g_max = 0;
}  // namespace

void events_open(const std::string& path, uint64_t max_bytes) {
  std::lock_guard lk(g_mu);
  g_path = path;
  g_max = max_bytes;
}

std::string json_quote(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      o.push_back('\\');
      o.push_back(static_cast<char>(c));
    } else if (c < 0x20) {
      char b[8];
      std::snprintf(b, sizeof b, "\\u%04x", c);
      o += b;
    } else {
      o.push_back(static_cast<char>(c));
    }
  }
  return o + "\"";
}

void events_emit(const std::string& fields) {
  std::lock_guard lk(g_mu);
  if (g_path.empty()) return;
  std::error_code ec;
  if (g_max && std::filesystem::file_size(g_path, ec) > g_max && !ec) std::filesystem::rename(g_path, g_path + ".1", ec);
  const auto now = std::chrono::system_clock::now();
  const std::time_t t = std::chrono::system_clock::to_time_t(now);
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
  std::tm tm{};
  gmtime_r(&t, &tm);
  char ts[96];
  std::snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
                tm.tm_sec, static_cast<int>(ms));
  std::ofstream f(g_path, std::ios::app);
  f << "{\"ts\":\"" << ts << "\"," << fields << "}\n";
}

}  // namespace eez
