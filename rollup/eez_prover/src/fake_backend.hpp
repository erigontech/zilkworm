#pragma once
#include <functional>
#include <map>
#include <set>
#include <string>

#include "backend.hpp"

namespace eez {

// Computes nothing: finalize answers come from a callback and the proof is a dummy.
class FakeBackend final : public ProvingBackend {
 public:
  using FinalizeFn = std::function<FinalizeOutcome(const FinalizeInput&)>;
  explicit FakeBackend(FinalizeFn fn, bool settles_blobs_and_live = false) : fn_(std::move(fn)), live_(settles_blobs_and_live) {}
  std::unique_ptr<SessionBackend> open_session(const SessionAnchor&) override;
  bool settles_blobs_and_live() const override { return live_; }

 private:
  FinalizeFn fn_;
  bool live_;
};

// Oracle answers loaded from the TSV written by tools/make_oracle.py.
class OracleTable {
 public:
  bool load(const std::string& path, std::string* error);
  FinalizeOutcome answer(const FinalizeInput& in) const;
  size_t size() const { return table_.size(); }

 private:
  std::map<std::string, std::string> table_;  // key -> public_inputs_hash
  std::set<size_t> calldata_sizes_;
};

}  // namespace eez
