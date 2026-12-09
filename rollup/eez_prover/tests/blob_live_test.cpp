#include <gtest/gtest.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>

#include "fake_backend.hpp"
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
const Hash kVkey = hash_of("0x" + std::string(62, 'c') + "d1");
const Hash kVhA = hash_of("0x01" + std::string(62, 'a'));
const Hash kVhB = hash_of("0x01" + std::string(62, 'b'));

fs::path work_dir() {
  const char* w = std::getenv("EEZ_TEST_WORK");
  const fs::path p = fs::path(w ? w : ".") / "blob-live";
  fs::create_directories(p);
  return p;
}

void write_exec(const fs::path& p, const std::string& body) {
  std::ofstream(p) << "#!/bin/sh\n" << body;
  fs::permissions(p, fs::perms::owner_all);
}

// A scripted eez_input and ziskemu: the first logs its arguments and prints fixed hashes, the second copies a frame.
struct Stubs {
  fs::path dir = work_dir();
  fs::path log = dir / "args.log";
  void install(const Hash& vkey, const std::vector<Hash>& versioned, const Hash& guest_p, int input_exit = 0) {
    fs::remove(log);
    std::string out = "echo \"$@\" >> " + log.string() + "\no=''\nwhile [ $# -gt 0 ]; do [ \"$1\" = --out ] && o=\"$2\"; shift; done\n";
    out += "[ -n \"$o\" ] && echo stub > \"$o\"\nprintf 'vkey 0x" + hexs(str(vkey)) + "\\n";
    for (const auto& h : versioned) out += "blob_versioned_hash 0x" + hexs(str(h)) + "\\n";
    out += "'\nexit " + std::to_string(input_exit) + "\n";
    write_exec(dir / "eez_input", out);
    const std::string form = eez_verifier_form(guest_p);
    std::string frame(256, '\0');
    for (size_t k = 0; k < 64; ++k) frame.replace(4 * k, 4, form.substr(8 * k, 4));
    std::ofstream(dir / "frame.bin", std::ios::binary).write(frame.data(), 256);
    write_exec(dir / "ziskemu", "o=''\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && o=\"$2\"; shift; done\ncp " + (dir / "frame.bin").string() +
                                    " \"$o\"\necho steps=7\n");
  }
  std::string args() const { return slurp(log.string()); }
  bool ran() const { return fs::exists(log); }
};

struct Window {
  std::string parent_hash, parent_root, terminal_hash;
  uint64_t terminal_ts = 0;
};

Window window() {
  Window w;
  const auto parent = parse_header(json_list(slurp(kDir + "/witness-211.json"), "headers").back());
  w.parent_hash = str(parent->hash);
  w.parent_root = str(parent->state_root);
  const auto last = parse_block(unhex(slurp(kDir + "/block-216.rlp.hex")));
  w.terminal_hash = str(last->hash);
  w.terminal_ts = last->timestamp;
  return w;
}

Settlement base_settlement(const Window& w, bool blob = false, bool live = false) {
  Settlement s;
  s.rollup_id = 1;
  Entry a;
  Update u;
  u.rollup_id = 1;
  u.ether_delta = int192_word(0);
  std::copy(w.parent_hash.begin(), w.parent_hash.end(), u.current.begin());
  std::copy(w.terminal_hash.begin(), w.terminal_hash.end(), u.next.begin());
  a.updates = {u};
  a.rolling = l1_seed(1, u.current, Hash{});
  a.destination = 1;
  s.entries = {a};
  s.immediate_entry_count = 1;
  s.proof_system = std::string(20, 'P');
  if (blob) s.blob_indices = {0};
  else s.call_data = "\x01\x02";
  if (live) s.block_number = kLiveBlockNumber;
  return s;
}

std::string blob_bytes(char tag = 'b') { return std::string(kBlob, tag); }

// Streams blocks 211..216 into a RealBackend and finalizes with the given settlement.
Reply run_window(const RealBackendConfig& cfg, const std::function<void(prove::v1::SettlementInput*)>& fill) {
  RealBackend backend(cfg);
  ServerConfig sc;
  SessionStore store;
  StreamHandler h(sc, backend, store);
  const Window w = window();
  ClientFrame b;
  b.set_request_id(1);
  auto* begin = b.mutable_begin();
  begin->set_rollup_id(1);
  begin->set_anchor_number(210);
  begin->set_anchor_hash(w.parent_hash);
  begin->set_anchor_state_root(w.parent_root);
  Reply r = h.handle(b);
  EXPECT_TRUE(r.frame.has_ready());
  const std::string sid = r.frame.session_id();
  for (uint64_t n = 211; n <= 216; ++n) {
    const std::string raw = unhex(slurp(kDir + "/block-" + std::to_string(n) + ".rlp.hex"));
    const std::string wj = slurp(kDir + "/witness-" + std::to_string(n) + ".json");
    ClientFrame f;
    f.set_session_id(sid);
    f.set_request_id(10 + n);
    f.set_epoch(r.frame.epoch());
    auto* d = f.mutable_block()->mutable_data();
    const auto info = parse_block(raw);
    d->set_number(n);
    d->set_hash(str(info->hash));
    d->set_parent_hash(str(info->parent_hash));
    d->set_rlp(raw);
    auto* ew = d->mutable_witness();
    for (const auto& x : json_list(wj, "state")) ew->add_state(x);
    for (const auto& x : json_list(wj, "codes")) ew->add_codes(x);
    for (const auto& x : json_list(wj, "keys")) ew->add_keys(x);
    for (const auto& x : json_list(wj, "headers")) ew->add_headers(x);
    EXPECT_TRUE(h.handle(f).frame.has_validated()) << n;
  }
  ClientFrame f;
  f.set_session_id(sid);
  f.set_request_id(99);
  f.set_epoch(r.frame.epoch());
  auto* fin = f.mutable_finalize();
  fin->set_from_block(211);
  fin->set_to_block(216);
  fin->set_terminal_hash(w.terminal_hash);
  fill(fin->mutable_settlement());
  return h.handle(f);
}

int code_of(const Reply& r) { return r.frame.has_rejected() ? r.frame.rejected().code() : 0; }

class Stubbed : public ::testing::Test {
 protected:
  void SetUp() override {
    cfg_.eez_input = (stubs_.dir / "eez_input").string();
    cfg_.ziskemu = (stubs_.dir / "ziskemu").string();
    cfg_.elf = "unused.elf";
    cfg_.work_dir = stubs_.dir.string();
    cfg_.chain_config = kDir + "/chain-config.json";
    cfg_.l1_chain_id = 7331;
    cfg_.registry = kRegistry;
    cfg_.producer = std::shared_ptr<ProofProducer>(make_mock_producer(hash_of("0x" + std::string(62, '0') + "01"), Hash{}));
    w_ = window();
  }
  // Guest output for the decoded settlement, as the guest builds P.
  Hash guest_p(const std::string& calldata, const std::vector<Hash>& vh, const std::string& custom) {
    Settlement d;
    EXPECT_TRUE(decode_settlement(calldata, 1, &d).ok());
    return settlement_digest(d, kVkey, vh, custom);
  }
  Stubs stubs_;
  RealBackendConfig cfg_;
  Window w_;
};
}  // namespace

TEST_F(Stubbed, TimelessCalldataBatchUnchanged) {
  const std::string cd = encode_settlement(base_settlement(w_));
  stubs_.install(kVkey, {}, guest_p(cd, {}, ""));
  Reply r = run_window(cfg_, [&](auto* s) { s->set_abi_calldata(cd); });
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(guest_p(cd, {}, "")));
  const std::string a = stubs_.args();
  EXPECT_EQ(a.find("--live"), std::string::npos);
  EXPECT_EQ(a.find("--blob-in"), std::string::npos);
}

TEST_F(Stubbed, BlobBatchIsAcceptedAndHashesFeedP) {
  const std::string cd = encode_settlement(base_settlement(w_, true));
  stubs_.install(kVkey, {kVhA}, guest_p(cd, {kVhA}, ""));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
  });
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(guest_p(cd, {kVhA}, "")));
  EXPECT_NE(r.frame.proof().public_inputs_hash(), str(guest_p(cd, {}, "")));
  EXPECT_NE(stubs_.args().find("--blob-in"), std::string::npos);
  EXPECT_EQ(stubs_.args().find("--live"), std::string::npos);
}

TEST_F(Stubbed, TwoBlobsFeedBothHashesInOrder) {
  Settlement st = base_settlement(w_, true);
  st.blob_indices = {0, 1};
  const std::string cd = encode_settlement(st);
  stubs_.install(kVkey, {kVhA, kVhB}, guest_p(cd, {kVhA, kVhB}, ""));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes('a'));
    s->add_blobs(blob_bytes('b'));
  });
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  // the same hashes in the other order is a different P
  stubs_.install(kVkey, {kVhB, kVhA}, guest_p(cd, {kVhA, kVhB}, ""));
  r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes('a'));
    s->add_blobs(blob_bytes('b'));
  });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
}

TEST_F(Stubbed, WrongVersionedHashRefusesAndGivesNoProof) {
  const std::string cd = encode_settlement(base_settlement(w_, true));
  stubs_.install(kVkey, {kVhB}, guest_p(cd, {kVhA}, ""));  // the guest bound A, the tool reports B
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
  });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_FALSE(r.frame.has_proof());
}

TEST_F(Stubbed, PhysicalBlobsThatAreNotThePackingAreRefused) {
  const std::string cd = encode_settlement(base_settlement(w_, true));
  stubs_.install(kVkey, {kVhA}, guest_p(cd, {kVhA}, ""), 3);
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
  });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_NE(r.frame.rejected().message().find("packing"), std::string::npos);
}

TEST_F(Stubbed, ToolFailureIsInternal) {
  const std::string cd = encode_settlement(base_settlement(w_, true));
  stubs_.install(kVkey, {kVhA}, guest_p(cd, {kVhA}, ""), 1);
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
  });
  EXPECT_EQ(code_of(r), kInternal);
}

TEST_F(Stubbed, WrongNumberOfVersionedHashesIsInternal) {
  const std::string cd = encode_settlement(base_settlement(w_, true));
  stubs_.install(kVkey, {kVhA, kVhB}, guest_p(cd, {kVhA}, ""));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
  });
  EXPECT_EQ(code_of(r), kInternal);
}

TEST_F(Stubbed, BlobCarrierRefusals) {
  Settlement st = base_settlement(w_, true);
  const std::string cd = encode_settlement(st);
  stubs_.install(kVkey, {kVhA}, guest_p(cd, {kVhA}, ""));
  const auto fin = [&](const std::string& calldata, const std::vector<std::string>& blobs) {
    return run_window(cfg_, [&](auto* s) {
      s->set_abi_calldata(calldata);
      for (const auto& b : blobs) s->add_blobs(b);
    });
  };
  // blobIndices [0] with two blobs, and with none
  EXPECT_EQ(code_of(fin(cd, {blob_bytes(), blob_bytes()})), kFailedPrecondition);
  EXPECT_EQ(code_of(fin(cd, {})), kFailedPrecondition);
  // two indices, one blob
  st.blob_indices = {0, 1};
  EXPECT_EQ(code_of(fin(encode_settlement(st), {blob_bytes()})), kFailedPrecondition);
  // indices not [0..n)
  st.blob_indices = {1};
  EXPECT_EQ(code_of(fin(encode_settlement(st), {blob_bytes()})), kFailedPrecondition);
  // callData with blobs
  st = base_settlement(w_, true);
  st.call_data = "\x01";
  EXPECT_EQ(code_of(fin(encode_settlement(st), {blob_bytes()})), kFailedPrecondition);
  // wrong blob length, empty calldata, too many blobs
  EXPECT_EQ(code_of(fin(cd, {std::string(kBlob - 1, 'x')})), kInvalidArgument);
  EXPECT_EQ(code_of(fin(cd, {std::string(kBlob + 1, 'x')})), kInvalidArgument);
  EXPECT_EQ(code_of(fin("", {blob_bytes()})), kInvalidArgument);
  EXPECT_EQ(code_of(fin(cd, std::vector<std::string>(17, blob_bytes()))), kInvalidArgument);
  EXPECT_FALSE(stubs_.ran());
}

TEST_F(Stubbed, LiveBatchPassesParentAndCustomData) {
  const std::string cd = encode_settlement(base_settlement(w_, false, true));
  const Hash l1 = hash_of("0x" + std::string(64, '7'));
  const std::string custom = live_custom_data(w_.terminal_ts, l1);
  stubs_.install(kVkey, {}, guest_p(cd, {}, custom));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    auto* pc = s->mutable_posting_context();
    pc->set_target_timestamp(w_.terminal_ts);
    pc->set_parent_hash(str(l1));
  });
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(guest_p(cd, {}, custom)));
  const std::string a = stubs_.args();
  EXPECT_NE(a.find("--live"), std::string::npos);
  EXPECT_NE(a.find("--l1-parent 0x" + hexs(str(l1))), std::string::npos);
  EXPECT_EQ(a.find("--blob-in"), std::string::npos);
}

TEST_F(Stubbed, LiveBlobBatchIsAccepted) {
  const std::string cd = encode_settlement(base_settlement(w_, true, true));
  const Hash l1 = hash_of("0x" + std::string(64, '7'));
  const std::string custom = live_custom_data(w_.terminal_ts, l1);
  stubs_.install(kVkey, {kVhA}, guest_p(cd, {kVhA}, custom));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    s->add_blobs(blob_bytes());
    auto* pc = s->mutable_posting_context();
    pc->set_target_timestamp(w_.terminal_ts);
    pc->set_parent_hash(str(l1));
  });
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(guest_p(cd, {kVhA}, custom)));
}

TEST_F(Stubbed, ContextMismatchesAreRefusedBeforeAnyTool) {
  const Hash l1 = hash_of("0x" + std::string(64, '7'));
  const std::string live_cd = encode_settlement(base_settlement(w_, false, true));
  const std::string timeless_cd = encode_settlement(base_settlement(w_));
  stubs_.install(kVkey, {}, guest_p(live_cd, {}, live_custom_data(w_.terminal_ts, l1)));
  const auto fin = [&](const std::string& cd, bool context, uint64_t ts) {
    return run_window(cfg_, [&](auto* s) {
      s->set_abi_calldata(cd);
      if (context) {
        auto* pc = s->mutable_posting_context();
        pc->set_target_timestamp(ts);
        pc->set_parent_hash(str(l1));
      }
    });
  };
  EXPECT_EQ(code_of(fin(live_cd, false, 0)), kFailedPrecondition);                    // live selector, no context
  EXPECT_EQ(code_of(fin(timeless_cd, true, w_.terminal_ts)), kFailedPrecondition);    // context, timeless selector
  EXPECT_EQ(code_of(fin(live_cd, true, w_.terminal_ts + 1)), kFailedPrecondition);    // wrong timestamp
  EXPECT_EQ(code_of(fin(live_cd, true, w_.terminal_ts - 1)), kFailedPrecondition);
  EXPECT_FALSE(stubs_.ran());
}

TEST_F(Stubbed, MalformedContextIsInvalidArgument) {
  const std::string cd = encode_settlement(base_settlement(w_, false, true));
  stubs_.install(kVkey, {}, guest_p(cd, {}, ""));
  const auto fin = [&](const std::function<void(prove::v1::L1PostingContext*)>& f) {
    return code_of(run_window(cfg_, [&](auto* s) {
      s->set_abi_calldata(cd);
      auto* pc = s->mutable_posting_context();
      pc->set_target_timestamp(w_.terminal_ts);
      pc->set_parent_hash(std::string(32, 'q'));
      f(pc);
    }));
  };
  EXPECT_EQ(fin([](auto* pc) { pc->set_parent_hash(std::string(32, '\0')); }), kInvalidArgument);
  EXPECT_EQ(fin([](auto* pc) { pc->set_parent_hash("short"); }), kInvalidArgument);
  EXPECT_EQ(fin([](auto* pc) { pc->set_chain_id(100); }), kInvalidArgument);
  EXPECT_EQ(fin([](auto* pc) { pc->set_parent_number(5); }), kInvalidArgument);
  EXPECT_EQ(fin([](auto* pc) { pc->set_target_timestamp(0); }), kInvalidArgument);
  EXPECT_FALSE(stubs_.ran());
}

TEST_F(Stubbed, GuestPThatDiffersFromTheSettlementIsRefused) {
  const Hash l1 = hash_of("0x" + std::string(64, '7'));
  const std::string cd = encode_settlement(base_settlement(w_, false, true));
  const std::string custom = live_custom_data(w_.terminal_ts, hash_of("0x" + std::string(64, '8')));  // another parent
  stubs_.install(kVkey, {}, guest_p(cd, {}, custom));
  Reply r = run_window(cfg_, [&](auto* s) {
    s->set_abi_calldata(cd);
    auto* pc = s->mutable_posting_context();
    pc->set_target_timestamp(w_.terminal_ts);
    pc->set_parent_hash(str(l1));
  });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_FALSE(r.frame.has_proof());
}

TEST_F(Stubbed, EffectEntriesInTheWrongOrderAreRefusedBeforeAnyTool) {
  Settlement st = base_settlement(w_);
  Entry in, out;
  Update u;
  u.rollup_id = 1;
  u.ether_delta = int192_word(1);
  u.current = st.entries[0].updates[0].next;
  u.next = st.entries[0].updates[0].next;
  in.updates = {u};
  in.proxy = hash_of("0x" + std::string(64, '5'));
  in.rolling = l1_seed(1, u.current, in.proxy);
  in.destination = 1;
  out = in;
  out.proxy = Hash{};
  out.updates[0].ether_delta = int192_word(-1);
  Call c;
  c.source = std::string(20, 'S');
  c.source_rollup = 1;
  c.target = std::string(20, 'T');
  c.value = std::string(31, '\0') + std::string(1, '\x01');
  out.calls = {c};
  out.rolling = Hash{};
  st.entries.push_back(in);
  st.entries.push_back(out);  // outbound after inbound
  st.immediate_entry_count = 1;
  stubs_.install(kVkey, {}, Hash{});
  Reply r = run_window(cfg_, [&](auto* s) { s->set_abi_calldata(encode_settlement(st)); });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_FALSE(stubs_.ran());
}

TEST_F(Stubbed, StateChainEndpointsMustMatchTheRange) {
  Settlement st = base_settlement(w_);
  st.entries[0].updates[0].next[0] ^= 1;
  st.entries[0].rolling = l1_seed(1, st.entries[0].updates[0].current, Hash{});
  stubs_.install(kVkey, {}, Hash{});
  Reply r = run_window(cfg_, [&](auto* s) { s->set_abi_calldata(encode_settlement(st)); });
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_FALSE(stubs_.ran());
}

// StreamHandler level, with a backend that settles blobs and live batches.
TEST(HandlerBlobLive, RequestChecksAndTerminalTimestamp) {
  uint64_t seen_ts = 0;
  FakeBackend capable{[&](const FinalizeInput& in) {
                        seen_ts = in.terminal_timestamp;
                        FinalizeOutcome o;
                        o.public_inputs_hash = std::string(32, 'h');
                        o.proof = "p";
                        return o;
                      },
                      true};
  FakeBackend plain{[](const FinalizeInput&) { return FinalizeOutcome{}; }};
  EXPECT_FALSE(plain.settles_blobs_and_live());
  EXPECT_TRUE(capable.settles_blobs_and_live());
  ServerConfig sc;
  SessionStore store;
  StreamHandler h(sc, capable, store);
  const Window w = window();
  ClientFrame b;
  b.set_request_id(1);
  auto* begin = b.mutable_begin();
  begin->set_rollup_id(1);
  begin->set_anchor_number(210);
  begin->set_anchor_hash(w.parent_hash);
  begin->set_anchor_state_root(w.parent_root);
  Reply r = h.handle(b);
  ASSERT_TRUE(r.frame.has_ready());
  for (uint64_t n = 211; n <= 216; ++n) {
    const std::string raw = unhex(slurp(kDir + "/block-" + std::to_string(n) + ".rlp.hex"));
    const std::string wj = slurp(kDir + "/witness-" + std::to_string(n) + ".json");
    ClientFrame f;
    f.set_session_id(r.frame.session_id());
    f.set_request_id(10 + n);
    f.set_epoch(r.frame.epoch());
    auto* d = f.mutable_block()->mutable_data();
    const auto info = parse_block(raw);
    d->set_number(n);
    d->set_hash(str(info->hash));
    d->set_parent_hash(str(info->parent_hash));
    d->set_rlp(raw);
    auto* ew = d->mutable_witness();
    for (const auto& x : json_list(wj, "headers")) ew->add_headers(x);
    ASSERT_TRUE(h.handle(f).frame.has_validated()) << n;
  }
  const auto fin = [&](const std::function<void(prove::v1::SettlementInput*)>& fill) {
    ClientFrame f;
    f.set_session_id(r.frame.session_id());
    f.set_request_id(99);
    f.set_epoch(r.frame.epoch());
    auto* fn = f.mutable_finalize();
    fn->set_from_block(211);
    fn->set_to_block(216);
    fn->set_terminal_hash(w.terminal_hash);
    fill(fn->mutable_settlement());
    return h.handle(f);
  };
  EXPECT_EQ(code_of(fin([](auto* s) { s->set_abi_calldata("x"); s->add_blobs(std::string(10, 'b')); })), kInvalidArgument);
  EXPECT_EQ(code_of(fin([](auto* s) { s->add_blobs(blob_bytes()); })), kInvalidArgument);  // blob without calldata
  EXPECT_TRUE(fin([](auto* s) { s->set_abi_calldata("x"); s->add_blobs(blob_bytes()); }).frame.has_proof());
  EXPECT_EQ(seen_ts, w.terminal_ts);
}

// Real tools: needs EEZ_TEST_EEZ_INPUT, EEZ_TEST_ZISKEMU, EEZ_TEST_ELF.
class RealBlob : public ::testing::Test {
 protected:
  void SetUp() override {
    const char* in = std::getenv("EEZ_TEST_EEZ_INPUT");
    const char* emu = std::getenv("EEZ_TEST_ZISKEMU");
    const char* elf = std::getenv("EEZ_TEST_ELF");
    if (!in || !emu || !elf) GTEST_SKIP() << "EEZ_TEST_EEZ_INPUT / EEZ_TEST_ZISKEMU / EEZ_TEST_ELF not set";
    cfg_.eez_input = in;
    cfg_.ziskemu = emu;
    cfg_.elf = elf;
    cfg_.work_dir = work_dir().string();
    std::string cc = slurp(kDir + "/chain-config.json");
    cc.insert(cc.rfind('}'), ",\"l2BlockTimeSecs\":2");
    cfg_.chain_config = cfg_.work_dir + "/chain-config-blob.json";
    std::ofstream(cfg_.chain_config) << cc;
    cfg_.l1_chain_id = 7331;
    cfg_.registry = kRegistry;
    cfg_.producer = std::shared_ptr<ProofProducer>(make_mock_producer(hash_of("0x" + std::string(62, '0') + "01"), Hash{}));
    w_ = window();
    // The physical blob of the window and its versioned hash, from the host tool.
    const fs::path out = work_dir() / "real-blobs";
    fs::remove_all(out);
    RunResult run;
    ASSERT_TRUE(run_process({cfg_.eez_input, "--fixture", kDir, "--rollup-id", "1", "--l1-chain-id", "7331", "--registry", kRegistry,
                             "--chain-config", cfg_.chain_config, "--blob", "--blob-out", out.string()},
                            &run));
    ASSERT_EQ(run.exit_code, 0) << run.output;
    blob_ = slurp((out / "blob-0.bin").string());
    ASSERT_EQ(blob_.size(), kBlob);
    const size_t at = run.output.find("blob_versioned_hash 0x");
    ASSERT_NE(at, std::string::npos);
    versioned_ = hash_of(run.output.substr(at + 20, 66));
  }
  // EEZ_FIXTURE_OUT: the vectors contracts/it posts through the real EEZ; the live P is the service digest.
  void write_window_fixture(const Hash& vkey, const std::string& blob_p) {
    const char* out = std::getenv("EEZ_FIXTURE_OUT");
    if (!out) return;
    const auto hx = [](const std::string& b) { return "\"0x" + hexs(b) + "\""; };
    const Hash l1 = hash_of("0x" + hexs(kecc_tag()));
    const std::string custom = live_custom_data(w_.terminal_ts, l1);
    Settlement live, bl;
    const std::string live_cd = encode_settlement(base_settlement(w_, false, true));
    const std::string bl_cd = encode_settlement(base_settlement(w_, true, true));
    EXPECT_TRUE(decode_settlement(live_cd, 1, &live).ok());
    EXPECT_TRUE(decode_settlement(bl_cd, 1, &bl).ok());
    const Hash vh[] = {versioned_};
    std::ofstream(std::string(out) + "/eez_blob_window.json")
        << "{\n  \"rollupId\": 1,\n  \"rollupVkey\": " << hx(str(vkey)) << ",\n  \"parentHash\": " << hx(w_.parent_hash)
        << ",\n  \"terminalHash\": " << hx(w_.terminal_hash) << ",\n  \"versionedHash\": " << hx(str(versioned_))
        << ",\n  \"blobCalldata\": " << hx(encode_settlement(base_settlement(w_, true))) << ",\n  \"blobP\": " << hx(blob_p)
        << ",\n  \"liveTimestampDec\": \"" << w_.terminal_ts << "\",\n  \"liveL1Parent\": " << hx(str(l1))
        << ",\n  \"liveCalldata\": " << hx(live_cd) << ",\n  \"liveP\": " << hx(str(settlement_digest(live, vkey, {}, custom)))
        << ",\n  \"blobLiveCalldata\": " << hx(bl_cd) << ",\n  \"blobLiveP\": " << hx(str(settlement_digest(bl, vkey, vh, custom)))
        << "\n}\n";
  }
  static std::string kecc_tag() {
    static const char* t = "eez live l1 parent";
    return str(keccak256(reinterpret_cast<const uint8_t*>(t), std::strlen(t)));
  }
  Reply finalize(const std::string& blob) {
    const std::string cd = encode_settlement(base_settlement(w_, true));
    return run_window(cfg_, [&](auto* s) {
      s->set_abi_calldata(cd);
      s->add_blobs(blob);
    });
  }
  RealBackendConfig cfg_;
  Window w_;
  std::string blob_;
  Hash versioned_{};
};

TEST_F(RealBlob, WindowBlobIsProvedAndBoundToItsVersionedHash) {
  Reply r = finalize(blob_);
  ASSERT_TRUE(r.frame.has_proof()) << r.frame.rejected().message();
  RunResult v;
  ASSERT_TRUE(run_process({cfg_.eez_input, "--fixture", kDir, "--rollup-id", "1", "--l1-chain-id", "7331", "--registry", kRegistry,
                           "--chain-config", cfg_.chain_config, "--print-vkey"},
                          &v));
  const size_t at = v.output.find("vkey 0x");
  ASSERT_NE(at, std::string::npos);
  Settlement s;
  ASSERT_TRUE(decode_settlement(encode_settlement(base_settlement(w_, true)), 1, &s).ok());
  const Hash vh[] = {versioned_};
  const Hash vkey = hash_of(v.output.substr(at + 5, 66));
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(settlement_digest(s, vkey, vh)));
  write_window_fixture(vkey, r.frame.proof().public_inputs_hash());
}

TEST_F(RealBlob, AnyChangedBlobIsRefused) {
  for (const size_t pos : {size_t{0}, size_t{31}, size_t{4000}, kBlob - 1}) {
    std::string b = blob_;
    b[pos] ^= 1;
    Reply r = finalize(b);
    EXPECT_EQ(code_of(r), kFailedPrecondition) << pos;
    EXPECT_FALSE(r.frame.has_proof()) << pos;
  }
  EXPECT_EQ(code_of(finalize(std::string(kBlob, '\0'))), kFailedPrecondition);
}
