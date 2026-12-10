#include <gtest/gtest.h>

#include <unistd.h>

#include <fstream>

#include "gate.hpp"

using namespace eez;
using std::chrono::seconds;
using std::chrono::steady_clock;

TEST(FinalizeGate, MarkersBlock) {
  const std::string dir = ::testing::TempDir();
  const std::string pause = dir + "gate_pause", stop = dir + "gate_stop";
  ::unlink(pause.c_str());
  ::unlink(stop.c_str());
  FinalizeGate g(pause, stop, 300);
  EXPECT_TRUE(g.check_markers().empty());
  std::ofstream(pause).put('x');
  EXPECT_FALSE(g.check_markers().empty());
  ::unlink(pause.c_str());
  std::ofstream(stop).put('x');
  EXPECT_NE(g.check_markers().find("stopped"), std::string::npos);
  ::unlink(stop.c_str());
  EXPECT_TRUE(g.check_markers().empty());
}

TEST(FinalizeGate, CadenceWindowAndRelease) {
  FinalizeGate g("", "", 300);
  std::string why;
  bool fresh = false;
  const auto t0 = steady_clock::now();
  EXPECT_TRUE(g.reserve(t0, "a", &why, &fresh));
  EXPECT_TRUE(fresh);
  EXPECT_FALSE(g.reserve(t0 + seconds(299), "b", &why, &fresh));
  EXPECT_FALSE(why.empty());
  EXPECT_TRUE(g.reserve(t0 + seconds(300), "c", &why, &fresh));
  g.release();  // the failed attempt gives the window back
  EXPECT_TRUE(g.reserve(t0 + seconds(301), "d", &why, &fresh));
  EXPECT_FALSE(g.reserve(t0 + seconds(600), "e", &why, &fresh));
  EXPECT_TRUE(g.reserve(t0 + seconds(601), "f", &why, &fresh));
}

TEST(FinalizeGate, EveryAttesterOfTheAdmittedWindowPasses) {
  FinalizeGate g("", "", 300);
  std::string why;
  bool fresh = false;
  const auto t0 = steady_clock::now();
  EXPECT_TRUE(g.reserve(t0, "1-60:x", &why, &fresh));
  EXPECT_TRUE(fresh);
  EXPECT_TRUE(g.reserve(t0 + seconds(5), "1-60:x", &why, &fresh));
  EXPECT_FALSE(fresh);
  EXPECT_FALSE(g.reserve(t0 + seconds(6), "61-120:y", &why, &fresh));
  EXPECT_TRUE(g.reserve(t0 + seconds(300), "61-120:y", &why, &fresh));
  EXPECT_TRUE(fresh);
}
