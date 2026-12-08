#include "settlement.hpp"

#include <cstring>

namespace eez {
namespace {
constexpr size_t kWord = 32;
constexpr size_t kFixedWords = 42;
constexpr size_t kLenWord = 42;

struct Fixed {
  size_t index;
  uint32_t value;
};
// Nonzero head words of the encoding; every other fixed word is zero. Slots: 10, 20, 21, 25, 27, 28, 34, 37.
constexpr Fixed kFixed[] = {{0, 0x20},  {1, 0x180}, {2, 0x1a0}, {3, 0x3e0}, {4, 1},    {6, 0x400}, {7, 0x440},
                            {8, 0x500}, {9, 0x520}, {14, 1},    {15, 0x20}, {16, 0x100}, {18, 0x1a0}, {19, 0x1c0},
                            {22, 1},    {23, 0x1e0}, {24, 1},   {33, 1},    {35, 1},    {36, 0x20}, {38, 0x40},
                            {39, 1}};
constexpr uint8_t kSelector[4] = {0xe4, 0xa4, 0x80, 0xe4};

std::string u256(uint64_t v) {
  std::string s(32, '\0');
  for (int i = 0; i < 8; ++i) s[31 - i] = static_cast<char>(v >> (8 * i));
  return s;
}
std::string str(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }
Hash keccak(const std::string& s) { return keccak256(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
size_t pad32(size_t n) { return (n + 31) / 32 * 32; }

Hash rolling_hash(uint64_t rid, const Hash& anchor) {
  std::string seed(32, '\0');
  seed += std::string(8, '\0');
  for (int i = 0; i < 8; ++i) seed[32 + 7 - i] = static_cast<char>(rid >> (8 * i));
  seed += str(anchor);
  return keccak(str(keccak(seed)) + std::string(32, '\0'));
}

Hash shared_input(uint64_t rid, const Hash& anchor, const Hash& terminal, const std::string& call_data) {
  const std::string entry = u256(0x20) + u256(0x100) + u256(0) + u256(0x1a0) + u256(0x1c0) +
                            str(rolling_hash(rid, anchor)) + u256(rid) + u256(1) + u256(0x1e0) + u256(1) + u256(rid) +
                            u256(0) + str(anchor) + str(terminal) + u256(0) + u256(0) + u256(0);
  const Hash custom = keccak(u256(rid) + u256(0x40) + u256(0));
  return keccak(u256(0x20) + u256(1) + str(keccak(entry)) + u256(0x20) + u256(0) + u256(0x20) + u256(0) +
                str(keccak(call_data)) + u256(0x20) + u256(1) + str(custom) + std::string(20, '\0'));
}

Status bad(const char* why) { return {kFailedPrecondition, std::string{"settlement: "} + why}; }
}  // namespace

Status decode_settlement(const std::string& cd, uint64_t rid, Settlement* out) {
  const size_t head = 4 + (kLenWord + 1) * kWord;
  if (cd.size() < head) return {kInvalidArgument, "malformed settlement calldata"};
  if (std::memcmp(cd.data(), kSelector, 4) != 0) return bad("not a postAndVerifyBatch call");
  const auto word = [&](size_t i) { return cd.substr(4 + i * kWord, kWord); };
  const auto small = [&](size_t i, uint64_t* v) {
    const std::string w = word(i);
    for (size_t k = 0; k < 24; ++k)
      if (w[k] != 0) return false;
    *v = 0;
    for (size_t k = 24; k < 32; ++k) *v = *v << 8 | static_cast<uint8_t>(w[k]);
    return true;
  };
  uint64_t len = 0;
  if (!small(kLenWord, &len) || len > cd.size()) return {kInvalidArgument, "malformed settlement calldata"};
  const size_t padded = pad32(len);
  const size_t tail = head + padded;
  if (cd.size() < tail + kWord) return {kInvalidArgument, "malformed settlement calldata"};

  Settlement s;
  s.rollup_id = rid;
  std::memcpy(s.anchor.data(), cd.data() + 4 + 27 * kWord, 32);
  std::memcpy(s.terminal.data(), cd.data() + 4 + 28 * kWord, 32);
  s.call_data = cd.substr(head, len);

  std::string want(cd.data(), 4);
  std::string fixed[kFixedWords];
  for (auto& w : fixed) w.assign(kWord, '\0');
  for (const auto& f : kFixed) fixed[f.index] = u256(f.value);
  fixed[10] = u256(0x520 + 0x20 + padded);
  fixed[20] = str(rolling_hash(rid, s.anchor));
  fixed[21] = fixed[25] = fixed[37] = u256(rid);
  fixed[27] = str(s.anchor);
  fixed[28] = str(s.terminal);
  fixed[34] = word(34);  // proof system address
  for (const auto& w : fixed) want += w;
  want += u256(len);
  if (cd.compare(0, want.size(), want) != 0) return bad("not the single-anchor timeless batch of this rollup");
  for (size_t k = 0; k < 12; ++k)
    if (fixed[34][k] != 0) return bad("proof system is not an address");
  for (size_t i = len; i < padded; ++i)
    if (cd[head + i] != 0) return bad("callData padding");

  const auto tword = [&](size_t i) { return cd.substr(tail + i * kWord, kWord); };
  if (tword(0) == u256(0)) {
    if (cd.size() != tail + kWord) return bad("trailing bytes after empty proofs");  // the composer's prove copy carries no proofs
  } else {
    if (cd.size() < tail + 3 * kWord) return {kInvalidArgument, "malformed settlement calldata"};
    uint64_t plen = 0;
    if (tword(0) != u256(1) || tword(1) != u256(0x20)) return bad("proofs array shape");
    const std::string w = tword(2);
    for (size_t k = 0; k < 24; ++k)
      if (w[k] != 0) return bad("proof length");
    for (size_t k = 24; k < 32; ++k) plen = plen << 8 | static_cast<uint8_t>(w[k]);
    if (cd.size() != tail + 3 * kWord + pad32(plen)) return bad("trailing or missing bytes");
  }

  s.proof_system = fixed[34].substr(12);
  s.shared = shared_input(rid, s.anchor, s.terminal, s.call_data);
  *out = std::move(s);
  return {};
}

Hash settlement_digest(const Settlement& s, const Hash& vkey) {
  const Hash acc = keccak(std::string(32, '\0') + u256(s.rollup_id) + str(vkey));
  return keccak(str(s.shared) + str(acc));
}

}  // namespace eez
