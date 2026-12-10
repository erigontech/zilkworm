#pragma once
#include <chrono>
#include <mutex>
#include <string>

namespace eez {

// Refuses Finalize while a marker file exists and spaces accepted Finalize calls by the cadence window.
class FinalizeGate {
 public:
  static constexpr unsigned kMinCadenceS = 120;
  FinalizeGate(std::string pause_file, std::string stop_file, unsigned cadence_s)
      : pause_(std::move(pause_file)), stop_(std::move(stop_file)), cadence_(std::chrono::seconds(cadence_s)) {}

  // Empty when allowed. A true result of reserve() must be followed by commit() or release().
  std::string check_markers() const;
  bool reserve(std::chrono::steady_clock::time_point now, std::string* why);
  void release();

 private:
  std::string pause_, stop_;
  std::chrono::seconds cadence_;
  std::mutex mu_;
  bool has_last_ = false, has_prev_ = false;
  std::chrono::steady_clock::time_point last_, prev_;
};

}  // namespace eez
