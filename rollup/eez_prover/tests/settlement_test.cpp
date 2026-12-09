#include <cstdlib>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>

#include "settlement.hpp"
#include "test_util.hpp"

using namespace eez;
using namespace eez_test;

namespace {
constexpr uint64_t kRid = 1;

std::string W(uint64_t v) {
  std::string s(32, '\0');
  for (int i = 0; i < 8; ++i) s[31 - i] = static_cast<char>(v >> (8 * i));
  return s;
}
std::string Hh(char tag) { return std::string(32, tag); }
std::string Aa(char tag) { return std::string(20, tag); }
std::string left(const std::string& a) { return std::string(12, '\0') + a; }
std::string kecc(const std::string& s) { return str(keccak256(reinterpret_cast<const uint8_t*>(s.data()), s.size())); }
std::string padded(const std::string& b) { return b + std::string((32 - b.size() % 32) % 32, '\0'); }
std::string neg(uint64_t v) { return std::string(24, '\xff') + W(0 - v).substr(24); }
const std::string kSysAddr = std::string(19, '\xff') + std::string(1, '\xfe');

// Hand-laid L1 seed: keccak(keccak(0 || be8(rid) || current) || proxy).
std::string seed(const std::string& cur, const std::string& proxy) {
  return kecc(kecc(std::string(32, '\0') + W(kRid).substr(24) + cur) + proxy);
}

// Entry tuples laid out word by word, as the signer ABI fixes them.
std::string anchor(const std::string& cur, const std::string& next) {
  return W(0x100) + W(0) + W(0x1a0) + W(0x1c0) + seed(cur, W(0)) + W(kRid) + W(1) + W(0x1e0) +  // head
         W(1) + W(kRid) + W(0) + cur + next + W(0) + W(0) + W(0);
}

std::string outbound(const std::string& cur, const std::string& next, const std::string& src, uint64_t value, const std::string& data4) {
  const std::string call = W(0) + W(0) + W(0) + left(src) + W(kRid) + left(Aa('T')) + W(value) + W(0x100) + W(4) + padded(data4);
  return W(0x100) + W(0) + W(0x1a0) + W(0x320) + Hh('r') + W(kRid) + W(1) + W(0x340) +  // head
         W(1) + W(kRid) + neg(value) + cur + next +                                       // updates
         W(1) + W(0x20) + call +                                                         // calls
         W(0) + W(0);                                                                    // expected, returnData
}

std::string inbound(const std::string& cur, const std::string& next, const std::string& proxy, uint64_t value, const std::string& ret) {
  return W(0x100) + proxy + W(0x1a0) + W(0x1c0) + seed(cur, proxy) + W(kRid) + W(1) + W(0x1e0) +
         W(1) + W(kRid) + W(value) + cur + next + W(0) + W(0) + W(ret.size()) + padded(ret);
}

struct Batch {
  std::vector<std::string> entries;
  uint64_t immediate = 1;
  uint64_t block_number = 0;
  std::vector<uint64_t> blob_indices;
  std::string call_data = "\x01\x02\x03";
  std::string proof;  // empty: no proofs array element
};

// Hand-laid postAndVerifyBatch calldata; `body` is the struct start.
std::string build(const Batch& b) {
  std::string ents = W(b.entries.size());
  size_t off = 32 * b.entries.size();
  for (const auto& e : b.entries) {
    ents += W(off);
    off += e.size();
  }
  for (const auto& e : b.entries) ents += e;
  std::string bidx = W(b.blob_indices.size());
  for (uint64_t i : b.blob_indices) bidx += W(i);
  const std::string ids = W(1) + W(0x20) + W(kRid) + W(0x40) + W(1) + W(0);
  const std::string ps = W(1) + left(Aa('P'));
  const std::string cd = W(b.call_data.size()) + padded(b.call_data);
  const std::string proofs = b.proof.empty() ? W(0) : W(1) + W(0x20) + W(b.proof.size()) + padded(b.proof);
  const std::string secs[] = {W(0), ents, W(0), ps, ids, bidx, cd, proofs};  // dynamic members f0 f1 f2 f5 f6 f7 f8 f9
  size_t pos = 12 * 32;
  size_t at[8];
  for (int i = 0; i < 8; ++i) {
    at[i] = pos;
    pos += secs[i].size();
  }
  std::string head = W(at[0]) + W(at[1]) + W(at[2]) + W(b.immediate) + W(0) + W(at[3]) + W(at[4]) + W(at[5]) + W(at[6]) + W(at[7]) +
                     W(b.block_number) + W(0);
  std::string out = std::string("\xe4\xa4\x80\xe4", 4) + W(0x20) + head;
  for (const auto& s : secs) out += s;
  return out;
}

constexpr size_t kBody = 4 + 32;
size_t head_word(int i) { return kBody + 32 * i; }
void patch(std::string* cd, size_t at, uint64_t v) { cd->replace(at, 32, W(v)); }

const std::string P0 = Hh('a'), P1 = Hh('b'), P2 = Hh('c'), P3 = Hh('d'), P4 = Hh('e');

// anchor, one outbound, one inbound.
Batch effects() {
  Batch b;
  b.entries = {anchor(P0, P1), outbound(P1, P2, Aa('S'), 5, "abcd"), inbound(P2, P3, Hh('p'), 9, "xyz")};
  b.immediate = 2;
  return b;
}

Status decode(const std::string& cd, Settlement* s = nullptr) {
  Settlement tmp;
  return decode_settlement(cd, kRid, s ? s : &tmp);
}
}  // namespace

TEST(SettlementProfile, AnchorOnlyHandBuilt) {
  Batch b;
  b.entries = {anchor(P0, P1)};
  const std::string cd = build(b);
  Settlement s;
  ASSERT_TRUE(decode(cd, &s).ok());
  EXPECT_EQ(str(s.anchor), P0);
  EXPECT_EQ(str(s.terminal), P1);
  EXPECT_EQ(s.call_data, "\x01\x02\x03");
  EXPECT_EQ(s.proof_system, Aa('P'));
  EXPECT_EQ(encode_settlement(s), cd);
}

TEST(SettlementProfile, EffectEntriesDecodeAndRoundTrip) {
  const Batch b = effects();
  const std::string cd = build(b);
  Settlement s;
  ASSERT_TRUE(decode(cd, &s).ok());
  ASSERT_EQ(s.entries.size(), 3u);
  EXPECT_EQ(str(s.anchor), P0);
  EXPECT_EQ(str(s.terminal), P3);
  const Entry& out = s.entries[1];
  ASSERT_EQ(out.calls.size(), 1u);
  EXPECT_EQ(out.calls[0].source, Aa('S'));
  EXPECT_EQ(out.calls[0].target, Aa('T'));
  EXPECT_EQ(out.calls[0].data, "abcd");
  EXPECT_EQ(ether_delta_sign(out.updates[0].ether_delta), -1);
  EXPECT_EQ(out.updates[0].ether_delta, int192_word(-5));
  EXPECT_EQ(str(out.proxy), W(0));
  const Entry& in = s.entries[2];
  EXPECT_EQ(str(in.proxy), Hh('p'));
  EXPECT_EQ(in.return_data, "xyz");
  EXPECT_EQ(ether_delta_sign(in.updates[0].ether_delta), 1);
  EXPECT_EQ(encode_settlement(s), cd);
  ASSERT_EQ(s.entry_hashes.size(), 3u);
  for (size_t i = 0; i < 3; ++i) EXPECT_EQ(str(s.entry_hashes[i]), kecc(W(0x20) + b.entries[i])) << i;
  EXPECT_EQ(encode_entry(s.entries[1]), b.entries[1]);
  EXPECT_EQ(str(entry_hash(s.entries[2])), kecc(W(0x20) + b.entries[2]));
}

TEST(SettlementProfile, BlobAndLiveCarriersDecode) {
  Batch b = effects();
  b.call_data.clear();
  b.blob_indices = {0, 1, 2};
  b.block_number = UINT64_MAX;
  b.proof = std::string(65, 'z');
  Settlement s;
  ASSERT_TRUE(decode(build(b), &s).ok());
  EXPECT_EQ(s.blob_indices, (std::vector<uint64_t>{0, 1, 2}));
  EXPECT_EQ(s.block_number, kLiveBlockNumber);
  ASSERT_EQ(s.proofs.size(), 1u);
  EXPECT_EQ(s.proofs[0], std::string(65, 'z'));
}

TEST(SettlementProfile, DevnetCalldataRoundTrips) {
  const std::string cd = unhex(slurp(kDir + "/postbatch.hex"));
  Settlement s;
  ASSERT_TRUE(decode(cd, &s).ok());
  EXPECT_EQ(encode_settlement(s), cd);
}

TEST(SettlementProfile, MalformedEncodingsAreInvalidArgument) {
  const std::string cd = build(effects());
  EXPECT_EQ(decode(cd.substr(0, 60)).code, kInvalidArgument);
  EXPECT_EQ(decode(cd.substr(0, cd.size() - 40)).code, kInvalidArgument);
  std::string t = cd;
  t[head_word(10) + 3] = 1;  // dirty uint64 bits
  EXPECT_EQ(decode(t).code, kInvalidArgument);
  t = cd;
  patch(&t, head_word(1), cd.size() + 64);  // offset past the end
  EXPECT_EQ(decode(t).code, kInvalidArgument);
  t = cd;
  patch(&t, head_word(11), 2);  // bool 2
  EXPECT_EQ(decode(t).code, kInvalidArgument);
}

TEST(SettlementProfile, NonCanonicalEncodingsAreRefused) {
  const std::string cd = build(effects());
  EXPECT_EQ(decode(cd + "x").code, kFailedPrecondition);
  EXPECT_EQ(decode(cd + std::string(32, '\0')).code, kFailedPrecondition);
  const std::string gap = cd.substr(0, 4) + W(0x40) + W(0) + cd.substr(36);  // outer offset not minimal
  EXPECT_EQ(decode(gap).code, kFailedPrecondition);
}

TEST(SettlementProfile, CallDataPaddingMustBeZero) {
  Batch b = effects();
  b.call_data = "abc";
  std::string cd = build(b);
  const size_t at = cd.find("abc");
  ASSERT_NE(at, std::string::npos);
  cd[at + 5] = 1;
  EXPECT_EQ(decode(cd).code, kFailedPrecondition);
}

TEST(SettlementProfile, WrongSelectorAndRollup) {
  const std::string cd = build(effects());
  std::string t = cd;
  t[3] ^= 1;
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
  Settlement s;
  EXPECT_EQ(decode_settlement(cd, 2, &s).code, kFailedPrecondition);
}

TEST(SettlementProfile, HeaderRulesOneToTen) {
  const std::string cd = build(effects());
  const auto bad = [&](size_t at, uint64_t v) {
    std::string t = cd;
    patch(&t, at, v);
    return decode(t).code;
  };
  // rule 3 expectedRootPerRollup, rule 5 staticEntries, rule 6 immediateStaticEntryCount
  const size_t f0 = kBody + 12 * 32;  // first section: expectedRootPerRollup length
  EXPECT_EQ(bad(f0, 1), kFailedPrecondition);
  EXPECT_EQ(bad(head_word(4), 1), kFailedPrecondition);
  // rule 7
  EXPECT_EQ(bad(head_word(3), 1), kFailedPrecondition);
  EXPECT_EQ(bad(head_word(3), 3), kFailedPrecondition);
  EXPECT_EQ(bad(head_word(3), 0), kFailedPrecondition);
  // rule 8
  EXPECT_EQ(bad(head_word(10), 5), kFailedPrecondition);
  EXPECT_EQ(bad(head_word(10), UINT64_MAX - 1), kFailedPrecondition);
  // rule 10
  EXPECT_EQ(bad(head_word(11), 1), kFailedPrecondition);
  // rule 1 and 2: the section order is f0 f1 f2 f5 f6, find proofSystems by its address
  std::string t = cd;
  size_t ps = t.find(left(Aa('P')));
  ASSERT_NE(ps, std::string::npos);
  patch(&t, ps - 32, 2);
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
  patch(&t, ps - 32, 0);
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
  t = cd;
  patch(&t, ps + 32, 2);  // rollupIdsWithProofSystems length
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
  t = cd;
  patch(&t, ps + 96, 9);  // its rollupId
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
  t = cd;
  patch(&t, ps + 192, 1);  // proofSystemIndexes[0]
  EXPECT_EQ(decode(t).code, kFailedPrecondition);
}

TEST(SettlementProfile, BlobIndicesAndCallData) {
  Batch b = effects();
  b.blob_indices = {0};
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);  // callData must be empty with blobs
  b.call_data.clear();
  EXPECT_TRUE(decode(build(b)).ok());
  b.blob_indices = {1};
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);
  b.blob_indices = {0, 2};
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);
  b.blob_indices = {1, 0};
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);
  b.blob_indices = {0, 0};
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);
  b.blob_indices.assign(17, 0);
  for (size_t i = 0; i < 17; ++i) b.blob_indices[i] = i;
  EXPECT_EQ(decode(build(b)).code, kFailedPrecondition);
}

TEST(SettlementProfile, EntryShapesAndOrder) {
  const auto code = [](const Batch& b) { return decode(build(b)).code; };
  Batch b = effects();
  EXPECT_EQ(code(b), kOk);

  b = effects();  // outbound after inbound
  b.entries = {anchor(P0, P1), inbound(P1, P2, Hh('p'), 9, ""), outbound(P2, P3, Aa('S'), 5, "abcd")};
  b.immediate = 1;
  EXPECT_EQ(code(b), kFailedPrecondition);

  b = effects();  // two outbound then two inbound is fine
  b.entries = {anchor(P0, P1), outbound(P1, P2, Aa('S'), 5, "abcd"), outbound(P2, P3, Aa('S'), 0, "abcd"),
               inbound(P3, P4, Hh('p'), 9, ""), inbound(P4, P0, Hh('q'), 0, "")};
  b.immediate = 3;
  EXPECT_EQ(code(b), kOk);

  b = effects();  // second anchor: zero proxy, no calls
  b.entries = {anchor(P0, P1), anchor(P1, P2)};
  b.immediate = 2;
  EXPECT_EQ(code(b), kFailedPrecondition);

  b = effects();  // inbound first: no anchor
  b.entries = {inbound(P0, P1, Hh('p'), 0, "")};
  b.immediate = 0;
  EXPECT_EQ(code(b), kFailedPrecondition);

  b = effects();  // state chain broken
  b.entries = {anchor(P0, P1), outbound(P4, P2, Aa('S'), 5, "abcd")};
  b.immediate = 2;
  EXPECT_EQ(code(b), kFailedPrecondition);

  b = effects();  // no entries
  b.entries.clear();
  b.immediate = 0;
  EXPECT_EQ(code(b), kFailedPrecondition);

  b = effects();  // outbound from the system address
  b.entries = {anchor(P0, P1), outbound(P1, P2, kSysAddr, 5, "abcd")};
  b.immediate = 2;
  EXPECT_EQ(code(b), kFailedPrecondition);
}

TEST(SettlementProfile, EntryFieldsByteMutations) {
  const Batch good = effects();
  const auto with_entry = [&](size_t i, const std::function<void(std::string*)>& f) {
    Batch b = good;
    f(&b.entries[i]);
    return decode(build(b)).code;
  };
  // anchor: rolling hash, ether delta, destination, success
  EXPECT_EQ(with_entry(0, [](std::string* e) { (*e)[4 * 32] ^= 1; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(0, [](std::string* e) { (*e)[0x140 + 31] = 1; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(0, [](std::string* e) { (*e)[5 * 32 + 31] = 2; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(0, [](std::string* e) { (*e)[6 * 32 + 31] = 0; }), kFailedPrecondition);
  // outbound: positive delta, gas, revertNextNCalls, isStatic, source rollup, returnData
  EXPECT_EQ(with_entry(1, [](std::string* e) { e->replace(0x100 + 32 + 32, 32, W(5)); }), kFailedPrecondition);
  EXPECT_EQ(with_entry(1, [](std::string* e) { (*e)[0x1a0 + 64 + 2 * 32 + 31] = 1; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(1, [](std::string* e) { (*e)[0x1a0 + 64 + 31] = 1; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(1, [](std::string* e) { (*e)[0x1a0 + 64 + 32 + 31] = 1; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(1, [](std::string* e) { (*e)[0x1a0 + 64 + 4 * 32 + 31] = 9; }), kFailedPrecondition);
  EXPECT_EQ(with_entry(1, [](std::string* e) { e->replace(0x340, 32, W(1)); *e += std::string(32, 'x'); }), kFailedPrecondition);
  // inbound: negative delta, rolling hash, calls
  EXPECT_EQ(with_entry(2, [](std::string* e) { e->replace(0x100 + 32 + 32, 32, neg(1)); }), kFailedPrecondition);
  EXPECT_EQ(with_entry(2, [](std::string* e) { (*e)[4 * 32 + 1] ^= 1; }), kFailedPrecondition);
  // int192 word that is not sign extended
  EXPECT_EQ(with_entry(2, [](std::string* e) { (*e)[0x100 + 32 + 32 + 2] = 1; }), kInvalidArgument);
}

TEST(SettlementProfile, ExpectedL1ToL2CallsAreRefused) {
  Batch b = effects();
  std::string& e = b.entries[2];
  // expectedL1ToL2Calls length 1 with a minimal element appended is still outside the profile
  const size_t exp_at = 0x1c0;
  e.replace(exp_at, 32, W(1));
  EXPECT_NE(decode(build(b)).code, kOk);
}

TEST(SettlementProfile, ProofsArrayShapes) {
  Batch b = effects();
  b.proof = std::string(65, 'z');
  EXPECT_TRUE(decode(build(b)).ok());
  std::string cd = build(b);
  Settlement s;
  ASSERT_TRUE(decode(cd, &s).ok());
  // two proofs
  std::string two = cd;
  const std::string tail = W(1) + W(0x20) + W(65) + padded(std::string(65, 'z'));
  ASSERT_EQ(two.compare(two.size() - tail.size(), tail.size(), tail), 0);
  two.replace(two.size() - tail.size(), tail.size(), W(2) + W(0x40) + W(0xe0) + W(65) + padded(std::string(65, 'z')) + W(65) +
                                                          padded(std::string(65, 'y')));
  EXPECT_NE(decode(two).code, kOk);
}

TEST(SettlementCarrier, BlobsContextAndTimestamp) {
  Settlement t;  // timeless calldata
  t.block_number = 0;
  Settlement l = t;
  l.block_number = kLiveBlockNumber;
  Settlement blob = t;
  blob.blob_indices = {0, 1};
  EXPECT_TRUE(check_carrier(t, {0, false, 0, 99}).ok());
  EXPECT_TRUE(check_carrier(l, {0, true, 99, 99}).ok());
  EXPECT_TRUE(check_carrier(blob, {2, false, 0, 99}).ok());
  EXPECT_EQ(check_carrier(blob, {1, false, 0, 99}).code, kFailedPrecondition);  // fewer blobs than indices
  EXPECT_EQ(check_carrier(blob, {3, false, 0, 99}).code, kFailedPrecondition);  // extra blob
  EXPECT_EQ(check_carrier(t, {1, false, 0, 99}).code, kFailedPrecondition);     // blob without indices
  blob.call_data = "x";
  EXPECT_EQ(check_carrier(blob, {2, false, 0, 99}).code, kFailedPrecondition);
  EXPECT_EQ(check_carrier(l, {0, false, 0, 99}).code, kFailedPrecondition);     // live selector, no context
  EXPECT_EQ(check_carrier(t, {0, true, 99, 99}).code, kFailedPrecondition);     // context, timeless selector
  EXPECT_EQ(check_carrier(l, {0, true, 98, 99}).code, kFailedPrecondition);     // wrong timestamp
  Settlement odd = t;
  odd.block_number = 7;
  EXPECT_EQ(check_carrier(odd, {0, false, 0, 99}).code, kFailedPrecondition);
}

TEST(SettlementDigest, BlobHashesAndCustomDataMoveP) {
  Settlement s;
  ASSERT_TRUE(decode(build(effects()), &s).ok());
  const Hash vkey = hash_of("0x" + std::string(62, '0') + "07");
  const Hash base = settlement_digest(s, vkey);
  const Hash h1 = hash_of("0x01" + std::string(62, 'a'));
  const Hash h2 = hash_of("0x01" + std::string(62, 'b'));
  const Hash with1 = settlement_digest(s, vkey, std::span<const Hash>{&h1, 1});
  const Hash with2 = settlement_digest(s, vkey, std::span<const Hash>{&h2, 1});
  const std::string live = live_custom_data(1234, hash_of("0x" + std::string(64, '9')));
  EXPECT_EQ(live.size(), 64u);
  EXPECT_NE(base, with1);
  EXPECT_NE(with1, with2);
  EXPECT_NE(base, settlement_digest(s, vkey, {}, live));
  EXPECT_NE(settlement_digest(s, vkey, {}, live), settlement_digest(s, vkey, {}, live_custom_data(1235, hash_of("0x" + std::string(64, '9')))));
  EXPECT_NE(settlement_digest(s, vkey, {}, live), settlement_digest(s, vkey, {}, live_custom_data(1234, hash_of("0x" + std::string(64, '8')))));
  Settlement other = s;
  other.entry_hashes[1][0] ^= 1;  // one effect entry changes P
  EXPECT_NE(base, settlement_digest(other, vkey));
  Settlement reordered = s;
  std::swap(reordered.entry_hashes[1], reordered.entry_hashes[2]);
  EXPECT_NE(base, settlement_digest(reordered, vkey));
}

// Expected values come from an independent Python implementation of SPEC section 12.
TEST(SettlementDigest, MatchesIndependentVectors) {
  Batch bc = effects();
  Settlement s;
  ASSERT_TRUE(decode(build(bc), &s).ok());
  const Hash vkey = hash_of("0x" + std::string(62, '0') + "07");
  const Hash h1 = hash_of("0x01" + std::string(62, 'a'));
  const Hash h2 = hash_of("0x01" + std::string(62, 'b'));
  const std::string live = live_custom_data(1234, hash_of("0x" + std::string(64, '9')));
  const Hash hs[] = {h1, h2};
  EXPECT_EQ(hexs(str(settlement_digest(s, vkey))), "7568a5cbb85fc6a9e399e0f0da0f84fcb7d322411d896a4a0bf7480be1a71667");
  EXPECT_EQ(hexs(str(settlement_digest(s, vkey, {}, live))), "9e9c010b5b489b3ebd199c18e2b94c69c41f24968be417c6d34477f9ea6f1e74");
  bc.call_data.clear();
  bc.blob_indices = {0, 1};
  ASSERT_TRUE(decode(build(bc), &s).ok());
  EXPECT_EQ(hexs(str(settlement_digest(s, vkey, hs))), "6ec0dab4b4a03a019dedde41864e3fa42188c9f82146eb2a130f11c3a918f5ec");
  bc.blob_indices = {0};
  ASSERT_TRUE(decode(build(bc), &s).ok());
  EXPECT_EQ(hexs(str(settlement_digest(s, vkey, std::span<const Hash>{hs, 1}, live))),
            "60f4c9f209d111ca75e10b22aa76ccc64289fe3b66a9b06430dc1dbd0577386f");
}

namespace {
std::string hx(const std::string& b) { return "\"0x" + hexs(b) + "\""; }
const std::string kFixtures = EEZ_IT_FIXTURES;
const Hash kV7 = hash_of("0x" + std::string(62, '0') + "07");
const Hash kLiveParent = hash_of("0x" + std::string(64, '9'));
constexpr uint64_t kLiveTs = 1234;

struct Variant {
  const char* name;
  Batch batch;
  std::vector<Hash> blob_hashes;
  bool live;
};

std::vector<Variant> variants() {
  const Hash h1 = hash_of("0x01" + std::string(62, 'a'));
  const Hash h2 = hash_of("0x01" + std::string(62, 'b'));
  std::vector<Variant> v;
  v.push_back({"timeless", effects(), {}, false});
  Batch blob2 = effects();
  blob2.call_data.clear();
  blob2.blob_indices = {0, 1};
  v.push_back({"blob2", blob2, {h1, h2}, false});
  Batch live = effects();
  live.block_number = UINT64_MAX;
  v.push_back({"live", live, {}, true});
  Batch blob_live = blob2;
  blob_live.blob_indices = {0};
  blob_live.block_number = UINT64_MAX;
  v.push_back({"blobLive", blob_live, {h1}, true});
  return v;
}

Hash variant_p(const Variant& v, Settlement* s) {
  EXPECT_TRUE(decode(build(v.batch), s).ok());
  return settlement_digest(*s, kV7, v.blob_hashes, v.live ? live_custom_data(kLiveTs, kLiveParent) : std::string{});
}
}  // namespace

// Writes the shared vector file read by contracts/it when EEZ_FIXTURE_OUT names a directory.
TEST(SettlementVectors, Regenerate) {
  const char* out = std::getenv("EEZ_FIXTURE_OUT");
  if (!out) GTEST_SKIP() << "EEZ_FIXTURE_OUT not set";
  std::string j = "{\n  \"rollupId\": 1,\n  \"vkey\": " + hx(str(kV7)) + ",\n  \"liveTimestamp\": " + std::to_string(kLiveTs) +
                  ",\n  \"liveL1Parent\": " + hx(str(kLiveParent)) + ",\n";
  Settlement s;
  for (const auto& v : variants()) {
    const Hash p = variant_p(v, &s);
    j += "  \"" + std::string(v.name) + "Calldata\": " + hx(build(v.batch)) + ",\n  \"" + v.name + "P\": " + hx(str(p)) + ",\n";
    if (!v.blob_hashes.empty()) {
      j += "  \"" + std::string(v.name) + "BlobHashes\": [";
      for (size_t i = 0; i < v.blob_hashes.size(); ++i) j += (i ? ", " : "") + hx(str(v.blob_hashes[i]));
      j += "],\n";
    }
    if (std::string(v.name) == "timeless") {
      j += "  \"entryHashes\": [";
      for (size_t i = 0; i < s.entry_hashes.size(); ++i) j += (i ? ", " : "") + hx(str(s.entry_hashes[i]));
      j += "],\n";
    }
  }
  j.erase(j.size() - 2, 1);
  j += "}\n";
  std::ofstream(std::string(out) + "/eez_effect_vectors.json") << j;
}

TEST(SettlementVectors, CommittedFixtureAgrees) {
  const std::string j = slurp(kFixtures + "/eez_effect_vectors.json");
  ASSERT_FALSE(j.empty());
  Settlement s;
  for (const auto& v : variants()) {
    const Hash p = variant_p(v, &s);
    EXPECT_EQ(unhex(json_field(j, std::string(v.name) + "Calldata")), build(v.batch)) << v.name;
    EXPECT_EQ(unhex(json_field(j, std::string(v.name) + "P")), str(p)) << v.name;
    Settlement d;
    ASSERT_TRUE(decode_settlement(unhex(json_field(j, std::string(v.name) + "Calldata")), 1, &d).ok()) << v.name;
    EXPECT_EQ(encode_settlement(d), build(v.batch)) << v.name;
  }
  const auto hashes = json_list(j, "entryHashes");
  ASSERT_TRUE(decode(build(effects()), &s).ok());
  ASSERT_EQ(hashes.size(), s.entry_hashes.size());
  for (size_t i = 0; i < hashes.size(); ++i) EXPECT_EQ(hashes[i], str(s.entry_hashes[i]));
}

// The window batches of contracts/it: a real guest P for the blob batch, service digests for the live ones.
TEST(SettlementVectors, WindowFixtureAgrees) {
  const std::string j = slurp(kFixtures + "/eez_blob_window.json");
  if (j.empty()) GTEST_SKIP() << "no window fixture";
  const Hash vkey = hash_of(json_field(j, "rollupVkey"));
  const Hash vh = hash_of(json_field(j, "versionedHash"));
  Settlement blob;
  ASSERT_TRUE(decode_settlement(unhex(json_field(j, "blobCalldata")), 1, &blob).ok());
  EXPECT_EQ(str(blob.anchor), unhex(json_field(j, "parentHash")));
  EXPECT_EQ(str(blob.terminal), unhex(json_field(j, "terminalHash")));
  EXPECT_EQ(str(settlement_digest(blob, vkey, std::span<const Hash>{&vh, 1})), unhex(json_field(j, "blobP")));
  const std::string custom = live_custom_data(std::stoull(json_field(j, "liveTimestampDec")), hash_of(json_field(j, "liveL1Parent")));
  Settlement live;
  ASSERT_TRUE(decode_settlement(unhex(json_field(j, "liveCalldata")), 1, &live).ok());
  EXPECT_EQ(live.block_number, kLiveBlockNumber);
  EXPECT_EQ(str(settlement_digest(live, vkey, {}, custom)), unhex(json_field(j, "liveP")));
  Settlement bl;
  ASSERT_TRUE(decode_settlement(unhex(json_field(j, "blobLiveCalldata")), 1, &bl).ok());
  EXPECT_EQ(str(settlement_digest(bl, vkey, std::span<const Hash>{&vh, 1}, custom)), unhex(json_field(j, "blobLiveP")));
}
