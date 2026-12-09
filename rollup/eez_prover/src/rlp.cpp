#include "rlp.hpp"

#include <cstring>
#include <vector>

namespace eez {
namespace {
struct Item {
  bool list = false;
  std::string_view whole;
  std::string_view payload;
};

std::optional<Item> read_item(std::string_view in, size_t* consumed) {
  if (in.empty()) return std::nullopt;
  const auto b = static_cast<uint8_t>(in[0]);
  size_t head = 1, len = 0;
  Item it;
  if (b < 0x80) {
    len = 1;
    head = 0;
  } else if (b <= 0xb7) {
    len = b - 0x80;
  } else if (b <= 0xbf || (b >= 0xc0 && b > 0xf7)) {
    const size_t n = b <= 0xbf ? b - 0xb7 : b - 0xf7;
    if (n > 8 || in.size() < 1 + n) return std::nullopt;
    for (size_t i = 0; i < n; ++i) len = (len << 8) | static_cast<uint8_t>(in[1 + i]);
    head = 1 + n;
  } else {
    len = b - 0xc0;
  }
  it.list = b >= 0xc0;
  if (len > in.size() || head > in.size() - len) return std::nullopt;
  it.whole = in.substr(0, head + len);
  it.payload = in.substr(head, len);
  *consumed = head + len;
  return it;
}

bool read_list(std::string_view payload, std::vector<Item>* out) {
  while (!payload.empty()) {
    size_t used = 0;
    auto it = read_item(payload, &used);
    if (!it) return false;
    out->push_back(*it);
    payload.remove_prefix(used);
  }
  return true;
}

bool to_hash(const Item& it, Hash* out) {
  if (it.list || it.payload.size() != 32) return false;
  std::memcpy(out->data(), it.payload.data(), 32);
  return true;
}
}  // namespace

std::optional<HeaderInfo> parse_header(std::string_view header_rlp) {
  size_t used = 0;
  auto top = read_item(header_rlp, &used);
  if (!top || !top->list || used != header_rlp.size()) return std::nullopt;
  std::vector<Item> f;
  if (!read_list(top->payload, &f) || f.size() < 15) return std::nullopt;
  HeaderInfo h;
  if (!to_hash(f[0], &h.parent_hash) || !to_hash(f[3], &h.state_root)) return std::nullopt;
  const Item& num = f[8];
  if (num.list || num.payload.size() > 8) return std::nullopt;
  for (char c : num.payload) h.number = (h.number << 8) | static_cast<uint8_t>(c);
  const Item& ts = f[11];
  if (ts.list || ts.payload.size() > 8) return std::nullopt;
  for (char c : ts.payload) h.timestamp = (h.timestamp << 8) | static_cast<uint8_t>(c);
  h.hash = keccak256(reinterpret_cast<const uint8_t*>(header_rlp.data()), header_rlp.size());
  return h;
}

std::optional<HeaderInfo> parse_block(std::string_view block_rlp) {
  size_t used = 0;
  auto top = read_item(block_rlp, &used);
  if (!top || !top->list || used != block_rlp.size()) return std::nullopt;
  size_t hused = 0;
  auto header = read_item(top->payload, &hused);
  if (!header || !header->list) return std::nullopt;
  return parse_header(header->whole);
}

}  // namespace eez
