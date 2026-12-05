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
  explicit FakeBackend(FinalizeFn fn) : fn_(std::move(fn)) {}
  std::unique_ptr<SessionBackend> open_session(const SessionAnchor&) override;

 private:
  FinalizeFn fn_;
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
