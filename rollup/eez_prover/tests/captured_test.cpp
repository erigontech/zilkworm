// Captured devnet batches (live with 0x45 groups, timeless blob): the signer's calldata, the physical blob and the window.
#include <gtest/gtest.h>

#include <cstring>
#include <filesystem>
#include <fstream>

#include "proof_producer.hpp"
#include "real_backend.hpp"
#include "rlp.hpp"
#include "settlement.hpp"
#include "stream_handler.hpp"
#include "subprocess.hpp"
#include "test_util.hpp"

using namespace eez;
using namespace eez_test;
using prove::v1::ClientFrame;
namespace fs = std::filesystem;

namespace {
constexpr size_t kBlob = 131072;

struct Capture {
  std::string name;
  uint64_t from, to;
  bool live;
  size_t entries;
};
const Capture kCaptures[] = {
    {"capture-timeless-blob-205-210", 205, 210, false, 1},
    {"capture-live-both-211-216", 211, 216, true, 4},
    {"capture-live-out-217-222", 217, 222, true, 2},
};

std::string dir_of(const Capture& c) { return std::string(EEZ_TESTDATA_DIR) + "/" + c.name; }

uint64_t json_number(const std::string& js, const std::string& key) {
  const size_t i = js.find("\"" + key + "\"");
  return std::strtoull(js.c_str() + js.find(':', i) + 1, nullptr, 10);
}

struct Loaded {
  std::string oracle, calldata, blob;
  Hash signed_p, derived_vkey, raw_vkey, guest_p, l1_parent;
  uint64_t terminal_ts = 0;
  std::vector<Hash> versioned;
  Settlement s;
  std::string custom;
};

Loaded load(const Capture& c) {
  Loaded l;
  const std::string d = dir_of(c);
  l.oracle = slurp(d + "/oracle.json");
  l.calldata = unhex(slurp(d + "/postbatch.hex"));
  l.blob = slurp(d + "/blob-0.bin");
  l.signed_p = hash_of(json_field(l.oracle, "public_inputs_hash"));
  l.derived_vkey = hash_of(json_field(l.oracle, "derived_vkey"));
  l.raw_vkey = hash_of(json_field(l.oracle, "proof_system_vkey"));
  l.guest_p = hash_of(json_field(l.oracle, "guest_p_derived_vkey"));
  l.versioned.push_back(hash_of(json_list_raw(l.oracle, "blob_versioned_hashes")));
  EXPECT_TRUE(decode_settlement(l.calldata, 1, &l.s).ok()) << c.name;
  if (c.live) {
    l.terminal_ts = json_number(l.oracle, "terminal_timestamp");
    l.l1_parent = hash_of(json_field(l.oracle, "intended_parent_hash"));
    l.custom = live_custom_data(l.terminal_ts, l.l1_parent);
  }
  return l;
}
}  // namespace

TEST(Captured, SignerDigestAndGuestDigestFromTheCalldata) {
  for (const Capture& c : kCaptures) {
    const Loaded l = load(c);
    EXPECT_EQ(l.s.entries.size(), c.entries) << c.name;
    EXPECT_EQ(l.s.block_number == kLiveBlockNumber, c.live) << c.name;
    EXPECT_EQ(l.blob.size(), kBlob) << c.name;
    // The same calldata under the signer's raw vkey is what the reference signer signed.
    EXPECT_EQ(settlement_digest(l.s, l.raw_vkey, l.versioned, l.custom), l.signed_p) << c.name;
    // Under the guest-derived vkey it is the guest's P.
    EXPECT_EQ(settlement_digest(l.s, l.derived_vkey, l.versioned, l.custom), l.guest_p) << c.name;
  }
}

class RealCaptured : public ::testing::TestWithParam<size_t> {
 protected:
  void SetUp() override {
    const char* in = std::getenv("EEZ_TEST_EEZ_INPUT");
    const char* emu = std::getenv("EEZ_TEST_ZISKEMU");
    const char* elf = std::getenv("EEZ_TEST_ELF");
    if (!in || !emu || !elf) GTEST_SKIP() << "EEZ_TEST_EEZ_INPUT / EEZ_TEST_ZISKEMU / EEZ_TEST_ELF not set";
    c_ = kCaptures[GetParam()];
    l_ = load(c_);
    const char* w = std::getenv("EEZ_TEST_WORK");
    work_ = fs::path(w ? w : ".") / ("captured-" + c_.name);
    fs::remove_all(work_);
    fs::create_directories(work_);
    cfg_.eez_input = in;
    cfg_.ziskemu = emu;
    cfg_.elf = elf;
    cfg_.work_dir = work_.string();
    std::string cc = slurp(dir_of(c_) + "/chain-config.json");
    cc.insert(cc.rfind('}'), ",\"l2BlockTimeSecs\":2");
    cfg_.chain_config = (work_ / "chain-config.json").string();
    std::ofstream(cfg_.chain_config) << cc;
    cfg_.l1_chain_id = 7331;
    cfg_.registry = kRegistry;
    cfg_.producer = std::shared_ptr<ProofProducer>(make_mock_producer(hash_of("0x" + std::string(62, '0') + "01"), Hash{}));
  }

  // Streams the captured window into a RealBackend and finalizes it.
  Reply finalize(const std::string& calldata, const std::string& blob, std::optional<std::pair<uint64_t, Hash>> ctx) {
    RealBackend backend(cfg_);
    ServerConfig sc;
    SessionStore store;
    StreamHandler h(sc, backend, store);
    const std::string d = dir_of(c_);
    const auto parent = parse_header(json_list(slurp(d + "/witness-" + std::to_string(c_.from) + ".json"), "headers").back());
    ClientFrame b;
    b.set_request_id(1);
    auto* begin = b.mutable_begin();
    begin->set_rollup_id(1);
    begin->set_anchor_number(c_.from - 1);
    begin->set_anchor_hash(str(parent->hash));
    begin->set_anchor_state_root(str(parent->state_root));
    Reply r = h.handle(b);
    EXPECT_TRUE(r.frame.has_ready());
    const std::string sid = r.frame.session_id();
    std::string terminal;
    for (uint64_t n = c_.from; n <= c_.to; ++n) {
      const std::string raw = unhex(slurp(d + "/block-" + std::to_string(n) + ".rlp.hex"));
      const std::string wj = slurp(d + "/witness-" + std::to_string(n) + ".json");
      ClientFrame f;
      f.set_session_id(sid);
      f.set_request_id(10 + n);
      f.set_epoch(r.frame.epoch());
      auto* data = f.mutable_block()->mutable_data();
      const auto info = parse_block(raw);
      data->set_number(n);
      data->set_hash(str(info->hash));
      data->set_parent_hash(str(info->parent_hash));
      data->set_rlp(raw);
      auto* ew = data->mutable_witness();
      for (const auto& x : json_list(wj, "state")) ew->add_state(x);
      for (const auto& x : json_list(wj, "codes")) ew->add_codes(x);
      for (const auto& x : json_list(wj, "keys")) ew->add_keys(x);
      for (const auto& x : json_list(wj, "headers")) ew->add_headers(x);
      EXPECT_TRUE(h.handle(f).frame.has_validated()) << n;
      terminal = str(info->hash);
    }
    ClientFrame f;
    f.set_session_id(sid);
    f.set_request_id(99);
    f.set_epoch(r.frame.epoch());
    auto* fin = f.mutable_finalize();
    fin->set_from_block(c_.from);
    fin->set_to_block(c_.to);
    fin->set_terminal_hash(terminal);
    auto* s = fin->mutable_settlement();
    s->set_abi_calldata(calldata);
    s->add_blobs(blob);
    if (ctx) {
      auto* pc = s->mutable_posting_context();
      pc->set_target_timestamp(ctx->first);
      pc->set_parent_hash(str(ctx->second));
    }
    return h.handle(f);
  }
  std::optional<std::pair<uint64_t, Hash>> context() const {
    if (!c_.live) return std::nullopt;
    return std::make_pair(l_.terminal_ts, l_.l1_parent);
  }

  Capture c_;
  Loaded l_;
  fs::path work_;
  RealBackendConfig cfg_;
};

TEST_P(RealCaptured, GuestPEqualsTheSignedDigestOfTheCapturedCalldata) {
  cfg_.raw_vkey = l_.raw_vkey;  // the service then returns the digest under the signer's vkey word
  Reply r = finalize(l_.calldata, l_.blob, context());
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(l_.signed_p));
}

TEST_P(RealCaptured, GuestPUnderTheDerivedVkey) {
  Reply r = finalize(l_.calldata, l_.blob, context());
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(l_.guest_p));
}

TEST_P(RealCaptured, OneFlippedBlobByteIsRefused) {
  std::string b = l_.blob;
  size_t at = 0;
  while (b[at] == 0) ++at;
  b[at] ^= 1;
  Reply r = finalize(l_.calldata, b, context());
  EXPECT_TRUE(r.frame.has_rejected());
  EXPECT_FALSE(r.frame.has_proof());
  EXPECT_EQ(r.frame.rejected().code(), kFailedPrecondition);
}

TEST_P(RealCaptured, WrongContextIsRefused) {
  if (c_.live) {
    // L1 parent differs: the 0x45 source hashes no longer rebuild.
    Hash other = l_.l1_parent;
    other[0] ^= 1;
    Reply r = finalize(l_.calldata, l_.blob, std::make_pair(l_.terminal_ts, other));
    EXPECT_FALSE(r.frame.has_proof());
    EXPECT_EQ(r.frame.rejected().code(), kFailedPrecondition);
    // A live selector without a posting context.
    Reply none = finalize(l_.calldata, l_.blob, std::nullopt);
    EXPECT_FALSE(none.frame.has_proof());
    EXPECT_EQ(none.frame.rejected().code(), kFailedPrecondition);
    // Timestamp off by one.
    Reply ts = finalize(l_.calldata, l_.blob, std::make_pair(l_.terminal_ts + 1, l_.l1_parent));
    EXPECT_FALSE(ts.frame.has_proof());
  } else {
    // A timeless batch with a posting context.
    Reply r = finalize(l_.calldata, l_.blob, std::make_pair(uint64_t{1}, hash_of("0x" + std::string(64, '7'))));
    EXPECT_FALSE(r.frame.has_proof());
    EXPECT_EQ(r.frame.rejected().code(), kFailedPrecondition);
  }
}

INSTANTIATE_TEST_SUITE_P(Batches, RealCaptured, ::testing::Values(size_t{0}, size_t{1}, size_t{2}),
                         [](const auto& i) { return std::string(i.param == 0 ? "timeless" : i.param == 1 ? "live_both" : "live_out"); });
