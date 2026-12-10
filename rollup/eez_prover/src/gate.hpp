#pragma once
#include <chrono>
#include <mutex>
#include <string>

namespace eez {

// Refuses Finalize while a marker file exists and spaces admitted settlement windows by the cadence.
// Every attester of the admitted window (same key) is admitted too.
class FinalizeGate {
 public:
  static constexpr unsigned kMinCadenceS = 120;
  FinalizeGate(std::string pause_file, std::string stop_file, unsigned cadence_s)
      : pause_(std::move(pause_file)), stop_(std::move(stop_file)), cadence_(std::chrono::seconds(cadence_s)) {}

  // Empty when allowed. Only a reserve() that set *fresh may be given back by release().
  std::string check_markers() const;
  bool reserve(std::chrono::steady_clock::time_point now, const std::string& window, std::string* why, bool* fresh);
  void release();

 private:
  std::string pause_, stop_;
  std::chrono::seconds cadence_;
  std::mutex mu_;
  bool has_last_ = false, has_prev_ = false;
  std::chrono::steady_clock::time_point last_, prev_;
  std::string last_window_, prev_window_;
};

}  // namespace eez
