#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "events.hpp"

namespace {
std::string slurp(const std::filesystem::path& p) {
  std::ifstream f(p);
  return {std::istreambuf_iterator<char>(f), {}};
}
}  // namespace

TEST(Events, OneJsonLinePerEventAndOneRotatedFile) {
  const auto dir = std::filesystem::temp_directory_path() / ("eez_events_" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  const auto path = dir / "events.jsonl";
  eez::events_emit("\"event\":\"dropped\"");  // not opened yet
  eez::events_open(path.string(), 200);
  eez::events_emit("\"event\":\"proof\",\"leg\":\"zisk\",\"note\":" + eez::json_quote("a \"quoted\"\nline"));
  const std::string one = slurp(path);
  EXPECT_EQ(one.rfind("{\"ts\":\"20", 0), 0u);
  EXPECT_NE(one.find("\"event\":\"proof\",\"leg\":\"zisk\",\"note\":\"a \\\"quoted\\\"\\u000aline\"}\n"), std::string::npos);
  EXPECT_EQ(one.find("dropped"), std::string::npos);
  for (int i = 0; i < 8; ++i) eez::events_emit("\"event\":\"finalize\",\"ok\":true,\"from\":1,\"to\":24");
  EXPECT_TRUE(std::filesystem::exists(path.string() + ".1"));
  EXPECT_LT(std::filesystem::file_size(path), 400u);
  eez::events_open("", 0);
  std::filesystem::remove_all(dir);
}
