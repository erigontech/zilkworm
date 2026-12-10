#include <gtest/gtest.h>

#include <chrono>
#include <fstream>
#include <future>
#include <unistd.h>
#include <map>

#include "fake_backend.hpp"
#include "rlp.hpp"
#include "stream_handler.hpp"

using namespace eez;
using prove::v1::ClientFrame;
using prove::v1::ServerFrame;

namespace {
std::string enc_len(size_t n, uint8_t base) {
  if (n < 56) return std::string(1, static_cast<char>(base + n));
  std::string be;
  for (size_t v = n; v; v >>= 8) be.insert(be.begin(), static_cast<char>(v & 0xff));
  return std::string(1, static_cast<char>(base + 55 + be.size())) + be;
}
std::string rlp_str(const std::string& s) {
  if (s.size() == 1 && static_cast<uint8_t>(s[0]) < 0x80) return s;
  return enc_len(s.size(), 0x80) + s;
}
std::string rlp_list(const std::string& payload) { return enc_len(payload.size(), 0xc0) + payload; }
std::string h2s(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }
std::string be(uint64_t n) {
  std::string s;
  for (; n; n >>= 8) s.insert(s.begin(), static_cast<char>(n & 0xff));
  return s;
}

struct Blk {
  uint64_t number;
  Hash hash, parent, root;
  std::string header, rlp;
};

Blk make_block(uint64_t number, const Hash& parent, uint8_t root_tag) {
  Blk b;
  b.number = number;
  b.parent = parent;
  b.root.fill(root_tag);
  std::string payload = rlp_str(h2s(parent)) + rlp_str(std::string(32, 'u')) + rlp_str(std::string(20, 'c')) +
                        rlp_str(h2s(b.root)) + rlp_str(std::string(32, 't')) + rlp_str(std::string(32, 'r')) +
                        rlp_str(std::string(256, 0)) + rlp_str("") + rlp_str(be(number)) + rlp_str(be(30000000)) +
                        rlp_str("") + rlp_str(be(1000 + number)) + rlp_str("") + rlp_str(std::string(32, 'm')) +
                        rlp_str(std::string(8, 0));
  b.header = rlp_list(payload);
  b.hash = keccak256(reinterpret_cast<const uint8_t*>(b.header.data()), b.header.size());
  b.rlp = rlp_list(b.header + rlp_list("") + rlp_list(""));
  return b;
}

// Chain with anchor number 10; block n has state root tag n.
struct Chain {
  Blk anchor;
  std::vector<Blk> blocks;
  explicit Chain(int count) {
    anchor = make_block(10, Hash{}, 10);
    const Blk* prev = &anchor;
    for (int i = 1; i <= count; ++i) {
      blocks.push_back(make_block(10 + i, prev->hash, static_cast<uint8_t>(10 + i)));
      prev = &blocks.back();
    }
  }
  const Blk& prev_of(size_t i) const { return i == 0 ? anchor : blocks[i - 1]; }
};

ClientFrame begin_frame(const Chain& c, uint64_t rid = 1, uint64_t rollup = 1) {
  ClientFrame f;
  f.set_request_id(rid);
  auto* b = f.mutable_begin();
  b->set_rollup_id(rollup);
  b->set_anchor_number(c.anchor.number);
  b->set_anchor_hash(h2s(c.anchor.hash));
  b->set_anchor_state_root(h2s(c.anchor.root));
  return f;
}

ClientFrame block_frame(const Chain& c, size_t i, const std::string& sid, uint64_t rid = 2) {
  ClientFrame f;
  f.set_session_id(sid);
  f.set_request_id(rid);
  f.set_epoch(1);
  auto* d = f.mutable_block()->mutable_data();
  const Blk& b = c.blocks[i];
  d->set_number(b.number);
  d->set_hash(h2s(b.hash));
  d->set_parent_hash(h2s(b.parent));
  d->set_rlp(b.rlp);
  d->mutable_witness()->add_state("node");
  d->mutable_witness()->add_headers(c.prev_of(i).header);
  return f;
}

ClientFrame fin_frame(const Chain& c, uint64_t from, uint64_t to, const std::string& sid, uint64_t rid = 50) {
  ClientFrame f;
  f.set_session_id(sid);
  f.set_request_id(rid);
  f.set_epoch(1);
  auto* fn = f.mutable_finalize();
  fn->set_from_block(from);
  fn->set_to_block(to);
  const bool known = to >= 11 && to - 10 <= c.blocks.size();
  fn->set_terminal_hash(known ? h2s(c.blocks[to - 11].hash) : std::string(32, 'u'));
  fn->mutable_settlement()->set_abi_calldata("calldata");
  return f;
}

int code_of(const Reply& r) { return r.frame.has_rejected() ? r.frame.rejected().code() : -1; }

struct Fixture : ::testing::Test {
  Chain chain{4};
  ServerConfig cfg;
  FakeBackend backend{[](const FinalizeInput& in) {
    FinalizeOutcome o;
    o.public_inputs_hash = std::string(32, 'p');
    o.proof = "proof";
    (void)in;
    return o;
  }};
  SessionStore store;
  std::unique_ptr<StreamHandler> h;
  std::string sid;

  void start() {
    h = std::make_unique<StreamHandler>(cfg, backend, store);
    Reply r = h->handle(begin_frame(chain));
    ASSERT_TRUE(r.frame.has_ready());
    ASSERT_EQ(r.frame.session_id().size(), 32u);
    ASSERT_NE(r.frame.epoch(), 0u);
    ASSERT_EQ(r.frame.ready().validated_through(), 10u);
    sid = r.frame.session_id();
  }
  void add(size_t i) {
    Reply r = h->handle(block_frame(chain, i, sid, 100 + i));
    ASSERT_TRUE(r.frame.has_validated()) << "block " << i << " code " << code_of(r);
    ASSERT_EQ(r.frame.validated().post_state_root(), h2s(chain.blocks[i].root));
  }
  void SetUp() override { start(); }
};
}  // namespace

TEST(Keccak, KnownVectors) {
  Hash e = keccak256(nullptr, 0);
  EXPECT_EQ(e[0], 0xc5);
  EXPECT_EQ(e[1], 0xd2);
  EXPECT_EQ(e[31], 0x70);
  std::string abc = "abc";
  Hash a = keccak256(reinterpret_cast<const uint8_t*>(abc.data()), 3);
  EXPECT_EQ(a[0], 0x4e);
  EXPECT_EQ(a[1], 0x03);
  std::string big(300, 'x');
  EXPECT_NE(keccak256(reinterpret_cast<const uint8_t*>(big.data()), big.size()), e);
}

TEST_F(Fixture, BeginRejections) {
  StreamHandler fresh(cfg, backend, store);
  EXPECT_EQ(code_of(fresh.handle(begin_frame(chain, 1, 0))), kUnimplemented);
  EXPECT_EQ(code_of(fresh.handle(begin_frame(chain, 1, 2))), kUnimplemented);
  ClientFrame f = begin_frame(chain);
  f.mutable_begin()->set_anchor_hash("short");
  EXPECT_EQ(code_of(fresh.handle(f)), kInvalidArgument);
  f = begin_frame(chain);
  f.mutable_begin()->set_anchor_number(UINT64_MAX);
  EXPECT_EQ(code_of(fresh.handle(f)), kInvalidArgument);
  f = begin_frame(chain);
  f.set_epoch(1);
  EXPECT_EQ(code_of(fresh.handle(f)), kInvalidArgument);
  EXPECT_TRUE(fresh.handle(begin_frame(chain)).frame.has_ready());
  EXPECT_EQ(code_of(h->handle(begin_frame(chain))), kInvalidArgument);  // second Begin on a bound stream
}

TEST_F(Fixture, SequentialBlocksAndFinalize) {
  for (size_t i = 0; i < 4; ++i) add(i);
  Reply r = h->handle(fin_frame(chain, 11, 14, sid));
  ASSERT_TRUE(r.frame.has_proof());
  EXPECT_TRUE(r.close_stream);
  EXPECT_EQ(r.frame.proof().public_inputs_hash().size(), 32u);
}

TEST_F(Fixture, ContinuityViolationsKeepPrefix) {
  add(0);
  // gap
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 2, sid))), kFailedPrecondition);
  // wrong parent
  ClientFrame f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->set_parent_hash(std::string(32, 'x'));
  Reply r = h->handle(f);
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_EQ(r.frame.rejected().validated_through(), 11u);
  // wrong hash
  f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->set_hash(std::string(32, 'x'));
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  // truncated and trailing RLP
  f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->mutable_rlp()->pop_back();
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->mutable_rlp()->push_back('\0');
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  // number at or below the anchor
  f = block_frame(chain, 0, sid);
  f.mutable_block()->mutable_data()->set_number(0);
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  // witness parent header from another state
  f = block_frame(chain, 1, sid);
  Blk other = make_block(11, chain.anchor.hash, 99);
  f.mutable_block()->mutable_data()->mutable_witness()->set_headers(0, other.header);
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  // empty witness is insufficient, a missing one is malformed
  f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->mutable_witness()->clear_headers();
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  f = block_frame(chain, 1, sid);
  f.mutable_block()->mutable_data()->clear_witness();
  EXPECT_EQ(code_of(h->handle(f)), kInvalidArgument);
  add(1);  // progress intact
}

TEST_F(Fixture, AnchorStateRootMismatchRejected) {
  ClientFrame b = begin_frame(chain);
  b.mutable_begin()->set_anchor_state_root(std::string(32, '\xff'));
  StreamHandler other(cfg, backend, store);
  Reply r = other.handle(b);
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(code_of(other.handle(block_frame(chain, 0, r.frame.session_id()))), kFailedPrecondition);
}

TEST_F(Fixture, DuplicateBlocks) {
  add(0);
  add(1);
  Reply r = h->handle(block_frame(chain, 0, sid));
  EXPECT_TRUE(r.frame.has_validated());
  ClientFrame f = block_frame(chain, 0, sid);
  f.mutable_block()->mutable_data()->mutable_rlp()->push_back('\0');
  r = h->handle(f);
  EXPECT_EQ(code_of(r), kInvalidArgument);
  EXPECT_EQ(r.frame.rejected().validated_through(), 12u);
}

TEST_F(Fixture, RefusedInputsDoNotChangeProgress) {
  add(0);
  ClientFrame none;  // frame with no operation
  none.set_session_id(sid);
  none.set_request_id(70);
  none.set_epoch(1);
  Reply r = h->handle(none);
  EXPECT_EQ(code_of(r), kUnimplemented);
  EXPECT_EQ(r.frame.rejected().validated_through(), 11u);
  EXPECT_FALSE(r.close_stream);
  for (int i = 1; i < 4; ++i) add(i);
  // blobs and posting context are refused, never dropped
  ClientFrame f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->mutable_settlement()->add_blobs(std::string(131072, 'b'));
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);  // carrier needs empty calldata
  f.mutable_finalize()->mutable_settlement()->clear_abi_calldata();
  EXPECT_EQ(code_of(h->handle(f)), kUnimplemented);
  f = fin_frame(chain, 11, 14, sid);
  auto* pc = f.mutable_finalize()->mutable_settlement()->mutable_posting_context();
  pc->set_target_timestamp(5);
  pc->set_parent_hash(std::string(32, 'q'));
  EXPECT_EQ(code_of(h->handle(f)), kUnimplemented);
  EXPECT_TRUE(h->handle(fin_frame(chain, 11, 14, sid)).frame.has_proof());
}

namespace {
ClientFrame resume_frame(const std::string& sid, uint64_t epoch = 0) {
  ClientFrame f;
  f.set_session_id(sid);
  f.set_epoch(epoch);
  f.set_request_id(90);
  f.mutable_resume();
  return f;
}
ClientFrame rewind_frame(const std::string& sid, uint64_t epoch, const std::string& anc) {
  ClientFrame f;
  f.set_session_id(sid);
  f.set_epoch(epoch);
  f.set_request_id(91);
  f.mutable_rewind()->set_ancestor_hash(anc);
  return f;
}
}  // namespace

TEST_F(Fixture, ResumeMalformedAndUnknown) {
  StreamHandler fresh(cfg, backend, store);
  EXPECT_EQ(code_of(fresh.handle(resume_frame(""))), kInvalidArgument);
  EXPECT_EQ(code_of(fresh.handle(resume_frame("short"))), kInvalidArgument);
  EXPECT_EQ(code_of(fresh.handle(resume_frame(sid, 1))), kInvalidArgument);
  Reply r = fresh.handle(resume_frame(std::string(32, 'z')));
  EXPECT_EQ(code_of(r), 5);
  EXPECT_TRUE(r.frame.session_id().empty());
  EXPECT_EQ(code_of(h->handle(resume_frame(sid, 1))), kInvalidArgument);  // on a bound stream
}

TEST_F(Fixture, ResumeFencesOldAttachmentAndKeepsProgress) {
  add(0);
  add(1);
  StreamHandler second(cfg, backend, store);
  Reply r = second.handle(resume_frame(sid));
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.session_id(), sid);
  EXPECT_EQ(r.frame.epoch(), 2u);
  EXPECT_EQ(r.frame.ready().validated_through(), 12u);
  // old stream is fenced with ABORTED, and cannot copy the new epoch
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 2, sid))), 10);
  EXPECT_EQ(code_of(h->handle(fin_frame(chain, 11, 12, sid))), 10);
  ClientFrame f = block_frame(chain, 2, sid);
  f.set_epoch(2);
  EXPECT_EQ(code_of(h->handle(f)), 7);
  // new attachment continues
  f = block_frame(chain, 2, sid);
  f.set_epoch(2);
  EXPECT_TRUE(second.handle(f).frame.has_validated());
}

TEST_F(Fixture, ResumeAfterDisconnectAndAfterProof) {
  for (size_t i = 0; i < 4; ++i) add(i);
  ASSERT_TRUE(h->handle(fin_frame(chain, 11, 13, sid)).frame.has_proof());
  h.reset();  // stream ends
  StreamHandler second(cfg, backend, store);
  Reply r = second.handle(resume_frame(sid));
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.ready().validated_through(), 14u);  // proved range and suffix retained
  ClientFrame f = fin_frame(chain, 11, 14, sid);
  f.set_epoch(2);
  EXPECT_TRUE(second.handle(f).frame.has_proof());
}

TEST_F(Fixture, RewindTruncatesAndAdvancesEpoch) {
  for (size_t i = 0; i < 4; ++i) add(i);
  EXPECT_EQ(code_of(h->handle(rewind_frame(sid, 1, ""))), kInvalidArgument);
  EXPECT_EQ(code_of(h->handle(rewind_frame(sid, 1, "short"))), kInvalidArgument);
  Reply r = h->handle(rewind_frame(sid, 1, std::string(32, 'x')));
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_EQ(r.frame.rejected().validated_through(), 14u);
  r = h->handle(rewind_frame(sid, 1, h2s(chain.blocks[3].hash)));  // tip still fences
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.epoch(), 2u);
  EXPECT_EQ(code_of(h->handle(rewind_frame(sid, 1, h2s(chain.blocks[0].hash)))), 7);  // old epoch
  r = h->handle(rewind_frame(sid, 2, h2s(chain.blocks[1].hash)));
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.ready().validated_through(), 12u);
  EXPECT_EQ(r.frame.epoch(), 3u);
  // removed suffix is not an ancestor and cannot finalize
  EXPECT_EQ(code_of(h->handle(rewind_frame(sid, 3, h2s(chain.blocks[3].hash)))), kFailedPrecondition);
  ClientFrame f = fin_frame(chain, 11, 14, sid);
  f.set_epoch(3);
  EXPECT_EQ(code_of(h->handle(f)), kFailedPrecondition);
  r = h->handle(rewind_frame(sid, 3, h2s(chain.anchor.hash)));  // to the anchor
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.ready().validated_through(), 10u);
  f = block_frame(chain, 0, sid);
  f.set_epoch(4);
  EXPECT_TRUE(h->handle(f).frame.has_validated());
}

TEST_F(Fixture, CancelRetiresSessionAndClosesStream) {
  add(0);
  ClientFrame f;
  f.set_session_id(sid);
  f.set_epoch(1);
  f.set_request_id(95);
  f.mutable_cancel();
  Reply r = h->handle(f);
  EXPECT_TRUE(r.frame.has_cancelled());
  EXPECT_TRUE(r.close_stream);
  EXPECT_EQ(r.frame.epoch(), 1u);
  StreamHandler other(cfg, backend, store);
  EXPECT_EQ(code_of(other.handle(resume_frame(sid))), 5);
}

TEST(SessionStoreRace, CancelAgainstBeginAtCapacity) {
  Chain chain{1};
  ServerConfig cfg;
  FakeBackend backend{[](const FinalizeInput&) { return FinalizeOutcome{}; }};
  SessionStore store(2);
  auto work = [&](bool cancel) {
    for (int i = 0; i < 2000; ++i) {
      StreamHandler h(cfg, backend, store);
      Reply r = h.handle(begin_frame(chain));
      if (!cancel || !r.frame.has_ready()) continue;
      ClientFrame f;
      f.set_session_id(r.frame.session_id());
      f.set_epoch(r.frame.epoch());
      f.mutable_cancel();
      h.handle(f);
    }
  };
  auto a = std::async(std::launch::async, work, true);
  auto b = std::async(std::launch::async, work, true);
  auto c = std::async(std::launch::async, work, false);
  for (auto* x : {&a, &b, &c}) ASSERT_EQ(x->wait_for(std::chrono::seconds(60)), std::future_status::ready) << "deadlock";
}

TEST_F(Fixture, CancelCannotTargetAnotherStream) {
  StreamHandler other(cfg, backend, store);
  ASSERT_TRUE(other.handle(begin_frame(chain)).frame.has_ready());
  ClientFrame f;
  f.set_session_id(sid);  // belongs to h's stream
  f.set_epoch(1);
  f.mutable_cancel();
  EXPECT_EQ(code_of(other.handle(f)), 7);
  EXPECT_TRUE(h->handle(block_frame(chain, 0, sid)).frame.has_validated());
}

TEST_F(Fixture, SubrangeFinalizePromotesAnchor) {
  for (size_t i = 0; i < 4; ++i) add(i);
  Reply r = h->handle(fin_frame(chain, 13, 14, sid));  // predecessor is block 12
  ASSERT_TRUE(r.frame.has_proof());
  h.reset();
  StreamHandler second(cfg, backend, store);
  r = second.handle(resume_frame(sid));
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.ready().validated_through(), 14u);
  // old anchor is gone from the prefix, the promoted anchor is rewindable
  EXPECT_EQ(code_of(second.handle(rewind_frame(sid, 2, h2s(chain.anchor.hash)))), kFailedPrecondition);
  EXPECT_EQ(code_of(second.handle(fin_frame(chain, 12, 14, sid))), 7);  // epoch 1 on a stream at epoch 2
  ClientFrame f = fin_frame(chain, 12, 14, sid);
  f.set_epoch(2);
  EXPECT_EQ(code_of(second.handle(f)), kOutOfRange);
  r = second.handle(rewind_frame(sid, 2, h2s(chain.blocks[1].hash)));
  ASSERT_TRUE(r.frame.has_ready());
  EXPECT_EQ(r.frame.ready().validated_through(), 12u);
}

TEST_F(Fixture, ProvedBlocksLeaveTheQuota) {
  cfg.max_request_blocks = 2;
  start();
  add(0);
  add(1);
  ASSERT_TRUE(h->handle(fin_frame(chain, 12, 12, sid)).frame.has_proof());
  Reply r = h->handle(block_frame(chain, 2, sid));
  EXPECT_TRUE(r.frame.has_validated());
}

TEST_F(Fixture, SessionCapacityEvictsOldestDetached) {
  SessionStore small(1);
  StreamHandler a(cfg, backend, small);
  std::string sa = a.handle(begin_frame(chain)).frame.session_id();
  StreamHandler b(cfg, backend, small);
  EXPECT_EQ(code_of(b.handle(begin_frame(chain))), kResourceExhausted);  // a is still attached
  {
    StreamHandler gone(cfg, backend, small);
    (void)gone;
  }
  a.~StreamHandler();
  new (&a) StreamHandler(cfg, backend, small);  // detached session becomes evictable
  StreamHandler c(cfg, backend, small);
  EXPECT_TRUE(c.handle(begin_frame(chain)).frame.has_ready());
  StreamHandler d(cfg, backend, small);
  EXPECT_EQ(code_of(d.handle(resume_frame(sa))), 5);
}

TEST_F(Fixture, FinalizeValidation) {
  for (size_t i = 0; i < 4; ++i) add(i);
  auto rc = [&](ClientFrame f) { return code_of(h->handle(f)); };
  EXPECT_EQ(rc(fin_frame(chain, 0, 14, sid)), kInvalidArgument);
  EXPECT_EQ(rc(fin_frame(chain, 14, 11, sid)), kInvalidArgument);
  EXPECT_EQ(rc(fin_frame(chain, 10, 14, sid)), kOutOfRange);
  EXPECT_EQ(rc(fin_frame(chain, 11, 15, sid)), kFailedPrecondition);
  ClientFrame f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->set_terminal_hash(h2s(chain.blocks[0].hash));
  EXPECT_EQ(rc(f), kFailedPrecondition);
  f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->set_terminal_hash("short");
  EXPECT_EQ(rc(f), kInvalidArgument);
  f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->clear_settlement();
  EXPECT_EQ(rc(f), kInvalidArgument);
  f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->mutable_settlement()->clear_abi_calldata();
  EXPECT_EQ(rc(f), kInvalidArgument);
  f = fin_frame(chain, 11, 14, sid);
  f.mutable_finalize()->mutable_settlement()->mutable_posting_context()->set_chain_id(1);
  EXPECT_EQ(rc(f), kInvalidArgument);
  EXPECT_TRUE(h->handle(fin_frame(chain, 11, 13, sid)).frame.has_proof());
}

TEST_F(Fixture, FailedFinalizeYieldsNoProofAndKeepsProgress) {
  FakeBackend failing{[](const FinalizeInput&) {
    FinalizeOutcome o;
    o.status = {kFailedPrecondition, "nope"};
    return o;
  }};
  StreamHandler hh(cfg, failing, store);
  std::string s = hh.handle(begin_frame(chain)).frame.session_id();
  for (size_t i = 0; i < 4; ++i) ASSERT_TRUE(hh.handle(block_frame(chain, i, s)).frame.has_validated());
  Reply r = hh.handle(fin_frame(chain, 11, 14, s));
  EXPECT_EQ(code_of(r), kFailedPrecondition);
  EXPECT_FALSE(r.close_stream);
  EXPECT_FALSE(r.frame.has_proof());
  EXPECT_EQ(r.frame.rejected().validated_through(), 14u);
  EXPECT_TRUE(hh.handle(block_frame(chain, 3, s)).frame.has_validated());
}

TEST_F(Fixture, EnvelopeBinding) {
  StreamHandler fresh(cfg, backend, store);
  ClientFrame f = block_frame(chain, 0, "");
  EXPECT_EQ(code_of(fresh.handle(f)), kInvalidArgument);
  f = block_frame(chain, 0, std::string(32, 'z'));
  Reply r = fresh.handle(f);
  EXPECT_EQ(code_of(r), 7);
  EXPECT_TRUE(r.frame.session_id().empty());
  EXPECT_EQ(r.frame.epoch(), 0u);
  EXPECT_EQ(code_of(fresh.handle(ClientFrame())), kUnimplemented);
  // bound stream
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 0, "short"))), kInvalidArgument);
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 0, std::string(32, 'z')))), 7);
  f = block_frame(chain, 0, sid);
  f.set_epoch(0);
  EXPECT_EQ(code_of(h->handle(f)), 7);
  ClientFrame none;
  none.set_session_id(sid);
  none.set_epoch(1);
  none.set_request_id(UINT64_MAX);
  r = h->handle(none);
  EXPECT_EQ(code_of(r), kUnimplemented);
  EXPECT_EQ(r.frame.request_id(), UINT64_MAX);
}

TEST_F(Fixture, QuotasChargeNewBlocksOnly) {
  cfg.max_request_blocks = 2;
  start();
  add(0);
  add(1);
  Reply r = h->handle(block_frame(chain, 2, sid));
  EXPECT_EQ(code_of(r), kResourceExhausted);
  EXPECT_EQ(r.frame.rejected().validated_through(), 12u);
  EXPECT_TRUE(h->handle(block_frame(chain, 0, sid)).frame.has_validated());  // duplicate is free

  cfg.max_request_blocks = 0;
  cfg.max_request_witness_items = 3;  // two items per test block
  start();
  add(0);
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 1, sid))), kResourceExhausted);

  cfg.max_request_witness_items = 0;
  cfg.max_request_bytes = block_frame(chain, 0, sid).block().data().ByteSizeLong();
  start();
  add(0);
  EXPECT_EQ(code_of(h->handle(block_frame(chain, 1, sid))), kResourceExhausted);
}

TEST_F(Fixture, OversizeProofIsNotSent) {
  cfg.max_reply_bytes = 100;
  FakeBackend big{[](const FinalizeInput&) {
    FinalizeOutcome o;
    o.public_inputs_hash = std::string(32, 'p');
    o.proof = std::string(200, 'x');
    return o;
  }};
  StreamHandler hh(cfg, big, store);
  std::string s = hh.handle(begin_frame(chain)).frame.session_id();
  ASSERT_TRUE(hh.handle(block_frame(chain, 0, s)).frame.has_validated());
  Reply r = hh.handle(fin_frame(chain, 11, 11, s));
  EXPECT_EQ(code_of(r), kInternal);
  EXPECT_FALSE(r.close_stream);
}

TEST(OracleTable, MalformedVersusMismatch) {
  std::string path = ::testing::TempDir() + "oracle_test.tsv";
  FILE* fp = fopen(path.c_str(), "w");
  fputs("11\t11\t", fp);
  for (int i = 0; i < 32; ++i) fputs("aa", fp);
  fputs("\t01020304\t", fp);
  for (int i = 0; i < 32; ++i) fputs("bb", fp);
  fputs("\n", fp);
  fclose(fp);
  OracleTable t;
  std::string err;
  ASSERT_TRUE(t.load(path, &err)) << err;
  prove::v1::SettlementInput s;
  FinalizeInput in;
  in.from_block = 11;
  in.to_block = 11;
  in.terminal_hash.fill(0xaa);
  in.settlement = &s;
  s.set_abi_calldata(std::string("\x01\x02\x03\x04", 4));
  EXPECT_EQ(t.answer(in).public_inputs_hash, std::string(32, '\xbb'));
  s.set_abi_calldata(std::string("\x01\x02\x03\x05", 4));
  EXPECT_EQ(t.answer(in).status.code, kFailedPrecondition);
  s.set_abi_calldata("xx");
  EXPECT_EQ(t.answer(in).status.code, kInvalidArgument);
}

TEST_F(Fixture, GateRefusesFinalizeWithNonRetryableCode) {
  const std::string stop = ::testing::TempDir() + "sm_gate_stop";
  ::unlink(stop.c_str());
  FinalizeGate gate("", stop, 300);
  cfg.gate = &gate;
  start();
  for (size_t i = 0; i < 4; ++i) add(i);
  std::ofstream(stop).put('x');
  EXPECT_EQ(code_of(h->handle(fin_frame(chain, 11, 14, sid))), kFailedPrecondition);
  ::unlink(stop.c_str());
  EXPECT_TRUE(h->handle(fin_frame(chain, 11, 14, sid)).frame.has_proof());
  EXPECT_TRUE(h->handle(fin_frame(chain, 11, 14, sid)).frame.has_proof());  // the other attester
  EXPECT_EQ(code_of(h->handle(fin_frame(chain, 11, 13, sid))), kFailedPrecondition);
}
