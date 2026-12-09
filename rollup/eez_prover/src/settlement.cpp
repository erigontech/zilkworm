#include "settlement.hpp"

#include <cstring>
#include <string_view>

namespace eez {
namespace {
constexpr size_t kWord = 32;
constexpr uint8_t kSelector[4] = {0xe4, 0xa4, 0x80, 0xe4};
constexpr size_t kMaxBlobs = 16;

struct Malformed {};

std::string u256(uint64_t v) {
  std::string s(32, '\0');
  for (int i = 0; i < 8; ++i) s[31 - i] = static_cast<char>(v >> (8 * i));
  return s;
}
std::string str(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }
Hash to_hash(std::string_view s) {
  Hash h;
  std::memcpy(h.data(), s.data(), 32);
  return h;
}
Hash keccak(const std::string& s) { return keccak256(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
size_t pad32(size_t n) { return (n + 31) / 32 * 32; }
std::string left_pad(const std::string& a20) { return std::string(12, '\0') + a20; }

Status bad(const std::string& why) { return {kFailedPrecondition, "settlement: " + why}; }

// Encoder: Solidity head/tail layout.
struct Part {
  bool dynamic;
  std::string data;
};
std::string tuple(const std::vector<Part>& parts) {
  size_t head = 0;
  for (const auto& p : parts) head += p.dynamic ? kWord : p.data.size();
  std::string h, t;
  for (const auto& p : parts) {
    if (p.dynamic) {
      h += u256(head + t.size());
      t += p.data;
    } else {
      h += p.data;
    }
  }
  return h + t;
}
Part sta(std::string d) { return {false, std::move(d)}; }
Part dyn(std::string d) { return {true, std::move(d)}; }
std::string enc_bytes(const std::string& b) { return u256(b.size()) + b + std::string(pad32(b.size()) - b.size(), '\0'); }
std::string enc_dyn_array(const std::vector<std::string>& elems) {
  std::vector<Part> ps;
  for (const auto& e : elems) ps.push_back(dyn(e));
  return u256(elems.size()) + tuple(ps);
}
std::string enc_static_array(const std::vector<std::string>& elems) {
  std::string o = u256(elems.size());
  for (const auto& e : elems) o += e;
  return o;
}

std::string enc_call(const Call& c) {
  return tuple({sta(u256(c.revert_next)), sta(u256(c.is_static)), sta(u256(c.gas)), sta(left_pad(c.source)),
                sta(u256(c.source_rollup)), sta(left_pad(c.target)), sta(c.value), dyn(enc_bytes(c.data))});
}
std::string enc_update(const Update& u) { return u256(u.rollup_id) + u.ether_delta + str(u.current) + str(u.next); }

// Decoder over a region; offsets are relative to the region start.
struct View {
  std::string_view d;
  std::string_view word(size_t off) const {
    if (off > d.size() || d.size() - off < kWord) throw Malformed{};
    return d.substr(off, kWord);
  }
  uint64_t u64(size_t off) const {
    const auto w = word(off);
    for (size_t k = 0; k < 24; ++k)
      if (w[k] != 0) throw Malformed{};
    uint64_t v = 0;
    for (size_t k = 24; k < 32; ++k) v = v << 8 | static_cast<uint8_t>(w[k]);
    return v;
  }
  uint64_t idx(size_t off) const {
    const uint64_t v = u64(off);
    if (v > d.size()) throw Malformed{};
    return v;
  }
  bool boolean(size_t off) const {
    const uint64_t v = u64(off);
    if (v > 1) throw Malformed{};
    return v == 1;
  }
  std::string address(size_t off) const {
    const auto w = word(off);
    for (size_t k = 0; k < 12; ++k)
      if (w[k] != 0) throw Malformed{};
    return std::string(w.substr(12));
  }
  View at(size_t off) const {
    if (off > d.size()) throw Malformed{};
    return {d.substr(off)};
  }
  // Dynamic member whose offset sits at head word `i`.
  View member(size_t i) const { return at(idx(i * kWord)); }
  // Array elements region and length; each element takes at least one word.
  View elements(size_t* n) const {
    *n = idx(0);
    if (*n > (d.size() - kWord) / kWord && *n != 0) throw Malformed{};
    return at(kWord);
  }
  std::string bytes() const {
    const size_t n = idx(0);
    if (d.size() < kWord || n > d.size() - kWord) throw Malformed{};
    return std::string(d.substr(kWord, n));
  }
};

Update dec_update(const View& v, size_t off) {
  Update u;
  u.rollup_id = v.u64(off);
  u.ether_delta = std::string(v.word(off + kWord));
  u.current = to_hash(v.word(off + 2 * kWord));
  u.next = to_hash(v.word(off + 3 * kWord));
  const auto& w = u.ether_delta;
  const char ext = (static_cast<uint8_t>(w[8]) & 0x80) ? '\xff' : '\0';
  for (size_t k = 0; k < 8; ++k)
    if (w[k] != ext) throw Malformed{};
  return u;
}

Call dec_call(const View& v) {
  Call c;
  const uint64_t rn = v.u64(0);
  if (rn > 0xffff) throw Malformed{};
  c.revert_next = static_cast<uint16_t>(rn);
  c.is_static = v.boolean(kWord);
  c.gas = v.u64(2 * kWord);
  c.source = v.address(3 * kWord);
  c.source_rollup = v.u64(4 * kWord);
  c.target = v.address(5 * kWord);
  c.value = std::string(v.word(6 * kWord));
  c.data = v.member(7).bytes();
  return c;
}

// Returns false when expectedL1ToL2Calls is not empty.
bool dec_entry(const View& v, Entry* e) {
  size_t n = 0;
  View a = v.member(0).elements(&n);
  for (size_t i = 0; i < n; ++i) e->updates.push_back(dec_update(a, i * 4 * kWord));
  e->proxy = to_hash(v.word(kWord));
  View c = v.member(2).elements(&n);
  for (size_t i = 0; i < n; ++i) e->calls.push_back(dec_call(c.at(c.idx(i * kWord))));
  v.member(3).elements(&n);
  const bool no_expected = n == 0;
  e->rolling = to_hash(v.word(4 * kWord));
  e->destination = v.u64(5 * kWord);
  e->success = v.boolean(6 * kWord);
  e->return_data = v.member(7).bytes();
  return no_expected;
}

std::string abi_empty_array() { return u256(0); }

std::string encode_body(const Settlement& s) {
  std::vector<std::string> entries;
  for (const auto& e : s.entries) entries.push_back(encode_entry(e));
  std::vector<std::string> ids;
  ids.push_back(tuple({sta(u256(s.rollup_id)), dyn(enc_static_array({u256(0)}))}));
  std::vector<std::string> blob_idx;
  for (uint64_t i : s.blob_indices) blob_idx.push_back(u256(i));
  std::vector<std::string> proofs;
  for (const auto& p : s.proofs) proofs.push_back(enc_bytes(p));
  return tuple({dyn(abi_empty_array()), dyn(enc_dyn_array(entries)), dyn(abi_empty_array()), sta(u256(s.immediate_entry_count)),
                sta(u256(0)), dyn(enc_static_array({left_pad(s.proof_system)})), dyn(enc_dyn_array(ids)),
                dyn(enc_static_array(blob_idx)), dyn(enc_bytes(s.call_data)), dyn(enc_dyn_array(proofs)),
                sta(u256(s.block_number)), sta(u256(0))});
}

constexpr char kSystem[20] = {'\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff',
                              '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xff', '\xfe'};

Status check_entries(Settlement& s) {
  const uint64_t rid = s.rollup_id;
  if (s.entries.empty()) return bad("no entries");
  bool seen_inbound = false;
  uint64_t leading = 0;
  bool in_run = true;
  for (size_t i = 0; i < s.entries.size(); ++i) {
    const Entry& e = s.entries[i];
    const std::string at = "entry " + std::to_string(i) + ": ";
    if (e.updates.size() != 1 || e.updates[0].rollup_id != rid) return bad(at + "needs exactly one update of this rollup");
    if (e.destination != rid) return bad(at + "destination is not this rollup");
    if (!e.success) return bad(at + "not successful");
    const Update& u = e.updates[0];
    const bool zero_proxy = e.proxy == Hash{};
    if (in_run && zero_proxy) ++leading;
    else in_run = false;
    if (i == 0) {
      if (!zero_proxy || !e.calls.empty() || !e.return_data.empty() || ether_delta_sign(u.ether_delta) != 0 ||
          e.rolling != l1_seed(rid, u.current, e.proxy))
        return bad("first entry is not the canonical anchor");
    } else if (zero_proxy) {
      if (seen_inbound) return bad(at + "outbound entry after an inbound entry");
      if (e.calls.size() != 1) return bad(at + "outbound entry needs exactly one call");
      const Call& c = e.calls[0];
      if (c.revert_next != 0 || c.is_static || c.gas != 0 || c.source_rollup != rid || c.source == std::string(kSystem, 20))
        return bad(at + "outbound call shape");
      if (!e.return_data.empty() || ether_delta_sign(u.ether_delta) > 0) return bad(at + "outbound return data or ether delta");
    } else {
      seen_inbound = true;
      if (!e.calls.empty()) return bad(at + "inbound entry carries calls");
      if (ether_delta_sign(u.ether_delta) < 0) return bad(at + "inbound ether delta is negative");
      if (e.rolling != l1_seed(rid, u.current, e.proxy)) return bad(at + "inbound rolling hash");
    }
    if (i > 0 && u.current != s.entries[i - 1].updates[0].next) return bad(at + "state chain is broken");
  }
  if (s.immediate_entry_count != leading) return bad("immediateEntryCount is not the leading run of zero proxy hashes");
  s.anchor = s.entries.front().updates[0].current;
  s.terminal = s.entries.back().updates[0].next;
  return {};
}
}  // namespace

std::string int192_word(int64_t v) {
  std::string w(32, v < 0 ? '\xff' : '\0');
  for (int i = 0; i < 8; ++i) w[31 - i] = static_cast<char>(static_cast<uint64_t>(v) >> (8 * i));
  return w;
}

int ether_delta_sign(const std::string& w) {
  if (w.size() != kWord) return 0;
  if (static_cast<uint8_t>(w[8]) & 0x80) return -1;
  for (size_t k = 8; k < 32; ++k)
    if (w[k]) return 1;
  return 0;
}

std::string encode_entry(const Entry& e) {
  std::vector<std::string> updates, calls;
  for (const auto& u : e.updates) updates.push_back(enc_update(u));
  for (const auto& c : e.calls) calls.push_back(enc_call(c));
  return tuple({dyn(enc_static_array(updates)), sta(str(e.proxy)), dyn(enc_dyn_array(calls)), dyn(abi_empty_array()),
                sta(str(e.rolling)), sta(u256(e.destination)), sta(u256(e.success)), dyn(enc_bytes(e.return_data))});
}

Hash entry_hash(const Entry& e) { return keccak(u256(0x20) + encode_entry(e)); }

std::string encode_settlement(const Settlement& s) {
  return std::string(reinterpret_cast<const char*>(kSelector), 4) + u256(0x20) + encode_body(s);
}

Hash l1_seed(uint64_t rid, const Hash& current, const Hash& proxy) {
  std::string state(32, '\0');
  state += std::string(8, '\0');
  for (int i = 0; i < 8; ++i) state[32 + 7 - i] = static_cast<char>(rid >> (8 * i));
  state += str(current);
  return keccak(str(keccak(state)) + str(proxy));
}

Status decode_settlement(const std::string& cd, uint64_t rid, Settlement* out) {
  if (cd.size() < 4 + 2 * kWord) return {kInvalidArgument, "malformed settlement calldata"};
  if (std::memcmp(cd.data(), kSelector, 4) != 0) return bad("not a postAndVerifyBatch call");
  Settlement s;
  s.rollup_id = rid;
  bool no_expected = true;
  size_t n = 0;
  try {
    const View top{std::string_view{cd}.substr(4)};
    const View b = top.member(0);
    const auto len_of = [&](size_t i) {
      size_t k = 0;
      b.member(i).elements(&k);
      return k;
    };
    if (len_of(0) != 0) return bad("expectedRootPerRollup is not empty");
    if (len_of(2) != 0) return bad("staticEntries is not empty");
    if (b.u64(4 * kWord) != 0) return bad("immediateStaticEntryCount is not zero");
    s.immediate_entry_count = b.u64(3 * kWord);
    s.block_number = b.u64(10 * kWord);
    if (b.boolean(11 * kWord)) return bad("bindMsgSenderInPublicInput is set");

    View e = b.member(1).elements(&n);
    for (size_t i = 0; i < n; ++i) {
      s.entries.emplace_back();
      no_expected = dec_entry(e.at(e.idx(i * kWord)), &s.entries.back()) && no_expected;
    }

    View ps = b.member(5).elements(&n);
    if (n != 1) return bad("proofSystems must hold exactly one address");
    s.proof_system = ps.address(0);

    View ids = b.member(6).elements(&n);
    if (n != 1) return bad("rollupIdsWithProofSystems must hold exactly one item");
    const View item = ids.at(ids.idx(0));
    if (item.u64(0) != rid) return bad("not this rollup");
    const View idxs = item.member(1);
    View ie = idxs.elements(&n);
    if (n != 1 || ie.u64(0) != 0) return bad("proofSystemIndexes must be [0]");

    View bi = b.member(7).elements(&n);
    for (size_t i = 0; i < n; ++i) s.blob_indices.push_back(bi.u64(i * kWord));
    s.call_data = b.member(8).bytes();

    View pr = b.member(9).elements(&n);
    if (n > 1) return bad("proofs array holds more than one proof");
    for (size_t i = 0; i < n; ++i) s.proofs.push_back(pr.at(pr.idx(i * kWord)).bytes());
  } catch (const Malformed&) {
    return {kInvalidArgument, "malformed settlement calldata"};
  }
  if (!no_expected) return bad("expectedL1ToL2Calls is not empty");
  if (s.block_number != 0 && s.block_number != kLiveBlockNumber) return bad("blockNumber is neither 0 nor uint64.max");
  if (!s.blob_indices.empty() && !s.call_data.empty()) return bad("callData must be empty when blobs are submitted");
  for (size_t i = 0; i < s.blob_indices.size(); ++i)
    if (s.blob_indices[i] != i) return bad("blobIndices must be [0..n)");
  if (s.blob_indices.size() > kMaxBlobs) return bad("too many blobs");
  if (Status st = check_entries(s); !st.ok()) return st;

  const std::string want = encode_settlement(s);
  if (want.size() != cd.size() || cd.compare(want) != 0) return bad("not the canonical encoding");
  for (const auto& e : s.entries) s.entry_hashes.push_back(entry_hash(e));
  *out = std::move(s);
  return {};
}

Status check_carrier(const Settlement& s, const Carrier& c) {
  if (c.blob_count != s.blob_indices.size()) return bad("blobIndices do not select every submitted blob");
  if (c.blob_count > 0 && !s.call_data.empty()) return bad("callData must be empty when blobs are submitted");
  const bool live = s.block_number == kLiveBlockNumber;
  if (live != c.has_context) return bad(live ? "live batch needs a posting context" : "timeless batch must not carry a posting context");
  if (!live && s.block_number != 0) return bad("blockNumber is neither 0 nor uint64.max");
  if (live && c.target_timestamp != c.terminal_timestamp) return bad("posting context timestamp is not the terminal L2 timestamp");
  return {};
}

std::string live_custom_data(uint64_t timestamp, const Hash& l1_parent) { return u256(timestamp) + str(l1_parent); }

Hash settlement_digest(const Settlement& s, const Hash& vkey, std::span<const Hash> blob_hashes, const std::string& custom_data) {
  std::string entries = u256(0x20) + u256(s.entry_hashes.size());
  for (const auto& h : s.entry_hashes) entries += str(h);
  std::string blobs = u256(0x20) + u256(blob_hashes.size());
  for (const auto& h : blob_hashes) blobs += str(h);
  const Hash custom = keccak(u256(s.rollup_id) + u256(0x40) + enc_bytes(custom_data));
  const Hash shared = keccak(entries + u256(0x20) + u256(0) + blobs + str(keccak(s.call_data)) + u256(0x20) + u256(1) + str(custom) +
                             std::string(20, '\0'));
  const Hash acc = keccak(std::string(32, '\0') + u256(s.rollup_id) + str(vkey));
  return keccak(str(shared) + str(acc));
}

}  // namespace eez
