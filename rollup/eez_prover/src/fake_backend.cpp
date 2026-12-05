#include "fake_backend.hpp"

#include <fstream>
#include <sstream>

namespace eez {
namespace {
class FakeSession final : public SessionBackend {
 public:
  explicit FakeSession(const FakeBackend::FinalizeFn& fn) : fn_(fn) {}
  BlockOutcome add_block(const BlockInput& in) override {
    BlockOutcome out;
    out.post_state_root = in.header_post_state_root;
    return out;
  }
  FinalizeOutcome finalize(const FinalizeInput& in) override { return fn_(in); }
  void rewind(uint64_t) override {}

 private:
  const FakeBackend::FinalizeFn& fn_;
};

std::string from_hex(const std::string& hex) {
  std::string out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  return out;
}

std::string key_of(uint64_t from, uint64_t to, const std::string& terminal, const std::string& calldata) {
  return std::to_string(from) + ":" + std::to_string(to) + ":" + terminal + ":" + calldata;
}
}  // namespace

std::unique_ptr<SessionBackend> FakeBackend::open_session(const SessionAnchor&) {
  return std::make_unique<FakeSession>(fn_);
}

bool OracleTable::load(const std::string& path, std::string* error) {
  std::ifstream in(path);
  if (!in) {
    *error = "cannot open " + path;
    return false;
  }
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty() || line[0] == '#') continue;
    std::vector<std::string> col;
    std::stringstream ss(line);
    for (std::string c; std::getline(ss, c, '\t');) col.push_back(c);
    if (col.size() != 5) {
      *error = "bad oracle row: " + line.substr(0, 40);
      return false;
    }
    const std::string terminal = from_hex(col[2]);
    const std::string calldata = from_hex(col[3]);
    calldata_sizes_.insert(calldata.size());
    table_[key_of(std::stoull(col[0]), std::stoull(col[1]), terminal, calldata)] = from_hex(col[4]);
  }
  return true;
}

FinalizeOutcome OracleTable::answer(const FinalizeInput& in) const {
  FinalizeOutcome out;
  const auto& s = *in.settlement;
  const std::string terminal(reinterpret_cast<const char*>(in.terminal_hash.data()), 32);
  auto it = table_.find(key_of(in.from_block, in.to_block, terminal, s.abi_calldata()));
  if (it == table_.end()) {
    // Without ABI decoding, a size no oracle batch has is malformed and any other mismatch is semantic.
    const bool malformed = !calldata_sizes_.count(s.abi_calldata().size());
    out.status = {malformed ? kInvalidArgument : kFailedPrecondition,
                  malformed ? "malformed settlement calldata" : "settlement does not match the selected range"};
    return out;
  }
  out.public_inputs_hash = it->second;
  out.proof = std::string(256, '\x5a');  // dummy proof bytes
  return out;
}
}  // namespace eez
