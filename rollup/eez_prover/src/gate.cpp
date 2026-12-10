#include "gate.hpp"

#include <sys/stat.h>

namespace eez {

namespace {
bool exists(const std::string& p) {
  struct stat st;
  return !p.empty() && ::stat(p.c_str(), &st) == 0;
}
}  // namespace

std::string FinalizeGate::check_markers() const {
  if (exists(stop_)) return "posting stopped: balance below the floor";
  if (exists(pause_)) return "proving paused";
  return "";
}

bool FinalizeGate::reserve(std::chrono::steady_clock::time_point now, const std::string& window, std::string* why,
                           bool* fresh) {
  std::lock_guard<std::mutex> g(mu_);
  *fresh = false;
  if (has_last_ && window == last_window_) return true;
  if (has_last_ && now - last_ < cadence_) {
    const auto left = std::chrono::duration_cast<std::chrono::seconds>(cadence_ - (now - last_)).count();
    *why = "cadence window: next finalize in " + std::to_string(left) + " s";
    return false;
  }
  prev_ = last_;
  prev_window_ = last_window_;
  has_prev_ = has_last_;
  last_ = now;
  last_window_ = window;
  has_last_ = true;
  *fresh = true;
  return true;
}

void FinalizeGate::release() {
  std::lock_guard<std::mutex> g(mu_);
  last_ = prev_;
  last_window_ = prev_window_;
  has_last_ = has_prev_;
}

}  // namespace eez
