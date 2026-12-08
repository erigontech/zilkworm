#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <thread>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "proof_producer.hpp"
#include "real_backend.hpp"
#include "rlp.hpp"
#include "settlement.hpp"
#include "stream_handler.hpp"
#include "subprocess.hpp"

using namespace eez;
using prove::v1::ClientFrame;

static std::string lower_hex(const std::string& b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (unsigned char c : b) {
    s.push_back(d[c >> 4]);
    s.push_back(d[c & 15]);
  }
  return s;
}

TEST(EezFrame, VerifierFormAndOutput) {
  Hash h;
  for (size_t i = 0; i < 32; ++i) h[i] = static_cast<uint8_t>(0xa0 + i);
  const std::string form = eez_verifier_form(h);
  ASSERT_EQ(form.size(), 512u);
  EXPECT_EQ(form.substr(0, 8), std::string("\x31\x56\x5a\x45\0\0\0\0", 8));
  EXPECT_EQ(static_cast<uint8_t>(form[312]), 0xa0);
  EXPECT_EQ(static_cast<uint8_t>(form[8 * 46 + 3]), 0xbf);
  std::string out(256, '\0');
  for (size_t k = 0; k < 64; ++k) out.replace(4 * k, 4, form.substr(8 * k, 4));
  ASSERT_TRUE(eez_hash_from_output(out).has_value());
  EXPECT_EQ(*eez_hash_from_output(out), h);
  std::string gnosis = out;
  gnosis[0] = 0x31, gnosis[1] = 0x56, gnosis[2] = 0x4e, gnosis[3] = 0x47;
  EXPECT_FALSE(eez_hash_from_output(gnosis).has_value());
  out[200] = 1;
  EXPECT_FALSE(eez_hash_from_output(out).has_value());
  EXPECT_FALSE(eez_hash_from_output(std::string(32, '\x01')).has_value());
}

namespace {
const std::string kDir = EEZ_TESTDATA_DIR "/devnet-211-216";
const std::string kRegistry = "0x5fbdb2315678afecb367f032d93f642f64180aa3";

std::string slurp(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}
std::string trim(std::string s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
  return s;
}
std::string unhex(std::string h) {
  h = trim(h);
  if (h.rfind("0x", 0) == 0) h = h.substr(2);
  std::string o;
  for (size_t i = 0; i + 1 < h.size(); i += 2) o.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
  return o;
}
Hash hash_of(const std::string& h) {
  const std::string b = unhex(h);
  Hash out;
  std::copy(b.begin(), b.end(), out.begin());
  return out;
}
std::string str(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }

// Quoted hex strings of the array that follows "key" in a flat JSON object.
std::vector<std::string> json_list(const std::string& js, const std::string& key) {
  std::vector<std::string> out;
  size_t i = js.find("\"" + key + "\"");
  i = js.find('[', i);
  const size_t end = js.find(']', i);
  for (size_t q = js.find('"', i); q != std::string::npos && q < end; q = js.find('"', q + 1)) {
    const size_t e = js.find('"', q + 1);
    out.push_back(unhex(js.substr(q + 1, e - q - 1)));
    q = e;
  }
  return out;
}
std::string json_field(const std::string& js, const std::string& key) {
  size_t i = js.find("\"" + key + "\"");
  i = js.find('"', js.find(':', i));
  return js.substr(i + 1, js.find('"', i + 1) - i - 1);
}

const Hash kAttesterVkey = hash_of("0x00000000000000000000000070997970C51812dc3A010C7d01b50e0d17dc79C8");
}  // namespace

TEST(Settlement, DevnetWindowDigest) {
  const std::string oracle = slurp(kDir + "/oracle.json");
  const std::string calldata = unhex(slurp(kDir + "/postbatch.hex"));
  Settlement s;
  ASSERT_TRUE(decode_settlement(calldata, 1, &s).ok());
  EXPECT_EQ(str(s.anchor), unhex(json_field(oracle, "window_pre_block_hash")));
  EXPECT_EQ(str(s.terminal), unhex(json_field(oracle, "window_post_block_hash")));
  EXPECT_EQ(str(settlement_digest(s, kAttesterVkey)), unhex(json_field(oracle, "public_inputs_hash")));
  EXPECT_EQ(s.proof_system, calldata.substr(4 + 34 * 32 + 12, 20));
  EXPECT_NE(s.proof_system, std::string(20, '\0'));
}

TEST(Settlement, Rejections) {
  const std::string calldata = unhex(slurp(kDir + "/postbatch.hex"));
  Settlement s;
  EXPECT_EQ(decode_settlement(calldata, 2, &s).code, kFailedPrecondition);  // other rollup
  EXPECT_EQ(decode_settlement(calldata.substr(0, 100), 1, &s).code, kInvalidArgument);
  std::string t = calldata;
  t[0] ^= 1;
  EXPECT_EQ(decode_settlement(t, 1, &s).code, kFailedPrecondition);
  t = calldata;
  t[4 + 27 * 32 + 5] ^= 1;  // anchor no longer matches the rolling hash
  EXPECT_EQ(decode_settlement(t, 1, &s).code, kFailedPrecondition);
  t = calldata;
  t[4 + 43 * 32 + 3] ^= 1;  // callData byte: decodes, digest moves
  Settlement s2;
  ASSERT_TRUE(decode_settlement(t, 1, &s2).ok());
  Settlement s1;
  ASSERT_TRUE(decode_settlement(calldata, 1, &s1).ok());
  EXPECT_NE(settlement_digest(s1, kAttesterVkey), settlement_digest(s2, kAttesterVkey));
  t = calldata + "x";
  EXPECT_EQ(decode_settlement(t, 1, &s).code, kFailedPrecondition);
}

TEST(Settlement, EmptyProofsArrayIsAccepted) {
  const std::string calldata = unhex(slurp(kDir + "/postbatch.hex"));
  Settlement full, empty;
  ASSERT_TRUE(decode_settlement(calldata, 1, &full).ok());
  const size_t tail = calldata.size() - (3 * 32 + 96);  // proofs array: count, offset, length, 65-byte signature padded to 96
  std::string t = calldata.substr(0, tail) + std::string(32, '\0');
  ASSERT_TRUE(decode_settlement(t, 1, &empty).ok());
  EXPECT_EQ(full.shared, empty.shared);
  EXPECT_EQ(decode_settlement(t + "x", 1, &empty).code, kFailedPrecondition);
}

TEST(MockProducer, MatchesSolidityForm) {
  const Hash vk = keccak256(reinterpret_cast<const uint8_t*>("zilkworm-eez-guest"), 18);
  const Hash rc = keccak256(reinterpret_cast<const uint8_t*>("rootc"), 5);
  auto p = make_mock_producer(vk, rc)->produce({hash_of("0x99ab5c82dd445290f2d91fe5fed3694cc74a1f9d91e0c85406d658b30ae1df8c"), "", 0, 0});
  ASSERT_TRUE(p.status.ok());
  ASSERT_EQ(p.proof.size(), 768u);
  EXPECT_EQ(p.proof.substr(0, 18), "GNL3-MOCK-PROOF-V1");
  EXPECT_EQ(p.proof.substr(32, 32), unhex("0ac862d2856f245e4735b776b0f0838d341b6206db761ee4953ce3d6084d9f46"));
  EXPECT_EQ(p.proof.find_first_not_of('\0', 64), std::string::npos);
}

// Loopback HTTP stub: one reply per connection from handler(method and target).
class StubServer {
 public:
  explicit StubServer(std::function<std::pair<int, std::string>(const std::string&)> h) : handler_(std::move(h)) {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(fd_, 16);
    socklen_t n = sizeof a;
    ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &n);
    port_ = ntohs(a.sin_port);
    thread_ = std::thread([this] { loop(); });
  }
  ~StubServer() {
    stop_ = true;
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    thread_.join();
  }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }
  std::vector<std::string> seen;

 private:
  void loop() {
    while (!stop_) {
      const int c = ::accept(fd_, nullptr, nullptr);
      if (c < 0) return;
      std::string req;
      char buf[65536];
      for (ssize_t k; (k = ::recv(c, buf, sizeof buf, 0)) > 0;) {
        req.append(buf, static_cast<size_t>(k));
        const auto he = req.find("\r\n\r\n");
        if (he == std::string::npos) continue;
        const auto cl = req.find("Content-Length: ");
        const size_t len = cl == std::string::npos || cl > he ? 0 : std::stoull(req.substr(cl + 16));
        if (req.size() >= he + 4 + len) break;
      }
      const std::string line = req.substr(0, req.find("\r\n"));
      seen.push_back(line);
      const auto [status, body] = handler_(line);
      const std::string resp = "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Type: application/json\r\nContent-Length: " +
                               std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
      ::send(c, resp.data(), resp.size(), MSG_NOSIGNAL);
      ::close(c);
    }
  }
  std::function<std::pair<int, std::string>(const std::string&)> handler_;
  int fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

TEST(ZiskResidentProducer, PostsTheInputAndChecksTheResult) {
  const std::string dir = std::getenv("EEZ_TEST_WORK") ? std::string(std::getenv("EEZ_TEST_WORK")) : std::string(".");
  const std::string in = dir + "/resident-input.zin", elf = dir + "/resident-guest.elf";
  std::ofstream(in) << "input";
  std::ofstream(elf) << "guest";
  Hash h;
  for (size_t i = 0; i < 32; ++i) h[i] = static_cast<uint8_t>(i + 1);
  std::string pv = lower_hex(eez_verifier_form(h));
  const std::string job(64, 'c'), vk(64, '1');
  std::string proof(2 * kOnChainProofBytes, 'a'), state = "done";
  int post_status = 202;
  StubServer srv([&](const std::string& line) -> std::pair<int, std::string> {
    if (line.starts_with("POST /v1/program?elfSha256="))
      return {post_status, post_status == 202 ? R"({"jobId":")" + job + R"(","state":"queued"})" : R"({"error":"no"})"};
    if (line.starts_with("GET /v1/jobs/" + job + "?wait="))
      return {200, R"({"state":")" + state + R"(","error":"boom","gpu":0,"resident":true,"stageMs":{"queue":2,"prove":6600,"wrap":3600,"export":40}})"};
    if (line.starts_with("GET /v1/jobs/" + job + "/result"))
      return {200, R"({"programVk":"0x)" + vk + R"(","publicValues":"0x)" + pv + R"(","proofBytes":"0x)" + proof + R"("})"};
    return {404, R"({"error":"no route"})"};
  });
  ProofRequest req;
  req.digest = h;
  req.input_path = in;
  Hash want;
  want.fill(0x11);
  auto ok = make_zisk_resident_producer(srv.url(), elf, 30, want)->produce(req);
  ASSERT_TRUE(ok.status.ok()) << ok.status.message;
  EXPECT_EQ(ok.proof, std::string(kOnChainProofBytes, '\xaa'));
  EXPECT_NE(srv.seen.at(0).find("elfSha256=" + sha256_hex("guest")), std::string::npos) << srv.seen.at(0);
  std::ifstream ph(in + ".prove.proof.hex");
  std::string kept;
  ph >> kept;
  EXPECT_EQ(kept, proof);
  want[0] = 0x12;
  EXPECT_FALSE(make_zisk_resident_producer(srv.url(), elf, 30, want)->produce(req).status.ok());
  req.digest[0] ^= 1;
  EXPECT_FALSE(make_zisk_resident_producer(srv.url(), elf, 30)->produce(req).status.ok());
  req.digest[0] ^= 1;
  proof.pop_back();
  proof.pop_back();
  EXPECT_FALSE(make_zisk_resident_producer(srv.url(), elf, 30)->produce(req).status.ok());
  proof += "aa";
  state = "failed";
  auto failed = make_zisk_resident_producer(srv.url(), elf, 30)->produce(req);
  EXPECT_NE(failed.status.message.find("boom"), std::string::npos) << failed.status.message;
  state = "done";
  post_status = 400;
  EXPECT_FALSE(make_zisk_resident_producer(srv.url(), elf, 30)->produce(req).status.ok());
  EXPECT_EQ(make_zisk_resident_producer("http://10.0.0.1:1", elf), nullptr);
  EXPECT_EQ(make_zisk_resident_producer(srv.url(), dir + "/missing.elf"), nullptr);
}

namespace {
// 256-byte stream of the EEZ frame of h.
std::string eez_stream(const Hash& h) {
  const std::string form = eez_verifier_form(h);
  std::string out(256, '\0');
  for (size_t k = 0; k < 64; ++k) out.replace(4 * k, 4, form, 8 * k, 4);
  return out;
}
}  // namespace

TEST(UnframeZiskInput, StripsTheFrameOnly) {
  const std::string env = "EEZ1" + std::string(13, '\x07');
  std::string framed(8, '\0');
  framed[0] = static_cast<char>(env.size());
  framed += env + std::string(7, '\0');
  EXPECT_EQ(unframe_zisk_input(framed), env);
  EXPECT_EQ(unframe_zisk_input(env), env);
  framed.back() = 1;
  EXPECT_EQ(unframe_zisk_input(framed), framed);
}

TEST(AirbenderProducer, PostsTheEnvelopeAndChecksTheStatement) {
  const std::string dir = std::getenv("EEZ_TEST_WORK") ? std::string(std::getenv("EEZ_TEST_WORK")) : std::string(".");
  const std::string bin = dir + "/airbender-guest.bin";
  std::ofstream(bin) << "airbender";
  Hash h;
  for (size_t i = 0; i < 32; ++i) h[i] = static_cast<uint8_t>(0x40 + i);
  std::string pv = lower_hex(eez_stream(h));
  const std::string s = eez_stream(h);
  std::string input = lower_hex(str(keccak256(reinterpret_cast<const uint8_t*>(s.data()), s.size())));
  const std::string job(64, 'd'), key(64, '4');
  std::string proof(2 * 64726, 'b');
  std::string body_seen;
  StubServer srv([&](const std::string& line) -> std::pair<int, std::string> {
    if (line.starts_with("POST /v1/program?prover=airbender&elfSha256=")) return {202, R"({"jobId":")" + job + R"("})"};
    if (line.starts_with("GET /v1/jobs/" + job + "?wait="))
      return {200, R"({"state":"done","gpu":1,"resident":true,"stageMs":{"queue":5,"base":900,"l1Wrap":12000}})"};
    if (line.starts_with("GET /v1/jobs/" + job + "/result"))
      return {200, R"({"programVk":"0x)" + key + R"(","publicInput":"0x)" + input + R"(","publicValues":"0x)" + pv +
                       R"(","proofBytes":"0x)" + proof + R"("})"};
    return {404, R"({"error":"no route"})"};
  });
  ProofRequest req;
  req.digest = h;
  req.envelope = std::string(8, '\0') + "EEZ1abcd";
  req.envelope[0] = 8;
  Hash want;
  want.fill(0x44);
  auto ok = make_airbender_producer(srv.url(), bin, want, 30)->produce(req);
  ASSERT_TRUE(ok.status.ok()) << ok.status.message;
  EXPECT_EQ(ok.proof, std::string(64726, '\xbb'));
  EXPECT_NE(srv.seen.at(0).find("elfSha256=" + sha256_hex("airbender")), std::string::npos) << srv.seen.at(0);
  Hash other = want;
  other[31] ^= 1;
  EXPECT_FALSE(make_airbender_producer(srv.url(), bin, other, 30)->produce(req).status.ok());  // program key
  req.digest[0] ^= 1;
  EXPECT_FALSE(make_airbender_producer(srv.url(), bin, want, 30)->produce(req).status.ok());  // other batch
  req.digest[0] ^= 1;
  input[0] = input[0] == '0' ? '1' : '0';
  EXPECT_FALSE(make_airbender_producer(srv.url(), bin, want, 30)->produce(req).status.ok());  // public input
  input[0] = input[0] == '0' ? '1' : '0';
  proof.assign(2 * (kMaxSnarkProofBytes + 1), 'b');
  EXPECT_FALSE(make_airbender_producer(srv.url(), bin, want, 30)->produce(req).status.ok());  // over the composer cap
  EXPECT_EQ(make_airbender_producer(srv.url(), dir + "/missing.bin", want), nullptr);
}

namespace {
class CountingProducer final : public ProofProducer {
 public:
  explicit CountingProducer(std::string tag) : tag_(std::move(tag)) {}
  ProofResult produce(const ProofRequest& req) override {
    calls++;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    if (fail_next.exchange(false)) return {{kInternal, "boom"}, {}};
    return {{}, tag_ + str(req.digest)};
  }
  std::atomic<int> calls{0};
  std::atomic<bool> fail_next{false};

 private:
  std::string tag_;
};
}  // namespace

TEST(TwoOfTwoProducer, StartsBothAndRoutesByProofSystem) {
  auto z = std::make_shared<CountingProducer>("zisk:"), a = std::make_shared<CountingProducer>("ab:");
  const std::string zps(20, '\x11'), aps(20, '\x22');
  auto p = make_two_of_two_producer(z, zps, a, aps);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(make_two_of_two_producer(z, zps, a, zps), nullptr);
  ProofRequest rz, ra;
  rz.digest.fill(7);
  rz.proof_system = zps;
  ra = rz;
  ra.proof_system = aps;
  ProofResult got_a;
  std::thread t([&] { got_a = p->produce(ra); });
  const ProofResult got_z = p->produce(rz);
  t.join();
  EXPECT_EQ(got_z.proof, "zisk:" + str(rz.digest));
  EXPECT_EQ(got_a.proof, "ab:" + str(rz.digest));
  EXPECT_EQ(z->calls, 1);
  EXPECT_EQ(a->calls, 1);
  EXPECT_EQ(p->produce(ra).proof, got_a.proof);  // a repeat is served from the started job
  EXPECT_EQ(a->calls, 1);
  ProofRequest unknown = rz;
  unknown.proof_system = std::string(20, '\x33');
  EXPECT_EQ(p->produce(unknown).status.code, kFailedPrecondition);
  ProofRequest next = rz;
  next.digest.fill(8);
  a->fail_next = true;
  ProofRequest next_a = next;
  next_a.proof_system = aps;
  EXPECT_FALSE(p->produce(next_a).status.ok());
  EXPECT_TRUE(p->produce(next_a).status.ok());  // a retry after a failure proves again
  EXPECT_TRUE(p->produce(next).status.ok());
  EXPECT_EQ(z->calls, 2);
  EXPECT_EQ(a->calls, 3);
}

TEST(ProducerFlags, X) {
  EXPECT_FALSE(producer_flag_error("zisk-resident", true, true).empty());
  EXPECT_TRUE(producer_flag_error("mock", true, false).empty());
  EXPECT_TRUE(producer_flag_error("zisk-resident", false, true).empty());
  EXPECT_FALSE(producer_flag_error("zisk-resident", false, false).empty());
  EXPECT_FALSE(producer_flag_error("airbender", false, false, false).empty());
  EXPECT_TRUE(producer_flag_error("airbender", false, false, true).empty());
  EXPECT_FALSE(producer_flag_error("zisk-airbender", false, true, true, false).empty());
  EXPECT_TRUE(producer_flag_error("zisk-airbender", false, true, true, true).empty());
  EXPECT_FALSE(producer_flag_error("zisk-airbender", true, true, true, true).empty());
}

TEST(TamperProducer, CorruptsOnceWhileTheFileExists) {
  const std::string f = (std::getenv("EEZ_TEST_WORK") ? std::string(std::getenv("EEZ_TEST_WORK")) : std::string(".")) + "/tamper-test";
  auto p = make_tamper_producer(make_mock_producer(Hash{}, Hash{}), f);
  const ProofResult clean = p->produce({});
  std::ofstream(f) << "x";
  const ProofResult bad = p->produce({});
  const ProofResult after = p->produce({});
  ASSERT_EQ(clean.proof.size(), 768u);
  EXPECT_NE(clean.proof, bad.proof);
  EXPECT_EQ(clean.proof, after.proof);
}

// Needs the host tool, ziskemu and the EEZ ELF: EEZ_TEST_EEZ_INPUT, EEZ_TEST_ZISKEMU, EEZ_TEST_ELF.
class RealBackendWindow : public ::testing::Test {
 protected:
  void SetUp() override {
    const char* in = std::getenv("EEZ_TEST_EEZ_INPUT");
    const char* emu = std::getenv("EEZ_TEST_ZISKEMU");
    const char* elf = std::getenv("EEZ_TEST_ELF");
    if (!in || !emu || !elf) GTEST_SKIP() << "EEZ_TEST_EEZ_INPUT / EEZ_TEST_ZISKEMU / EEZ_TEST_ELF not set";
    cfg_.eez_input = in;
    cfg_.ziskemu = emu;
    cfg_.elf = elf;
    cfg_.work_dir = std::getenv("EEZ_TEST_WORK") ? std::getenv("EEZ_TEST_WORK") : ".";
    std::string cc = slurp(kDir + "/chain-config.json");  // the rules record needs the L2 block time
    cc.insert(cc.rfind('}'), ",\"l2BlockTimeSecs\":2");
    cfg_.chain_config = cfg_.work_dir + "/chain-config-test.json";
    std::ofstream(cfg_.chain_config) << cc;
    cfg_.l1_chain_id = 7331;
    cfg_.registry = kRegistry;
    cfg_.producer = std::shared_ptr<ProofProducer>(make_mock_producer(hash_of("0x" + std::string(62, '0') + "01"), Hash{}));
  }

  Reply run(const RealBackendConfig& cfg, const std::string& calldata) {
    RealBackend backend(cfg);
    ServerConfig sc;
    SessionStore store;
    StreamHandler h(sc, backend, store);
    const std::string w211 = slurp(kDir + "/witness-211.json");
    const std::string parent_header = json_list(w211, "headers").back();
    const auto parent = parse_header(parent_header);
    ClientFrame b;
    b.set_request_id(1);
    auto* begin = b.mutable_begin();
    begin->set_rollup_id(1);
    begin->set_anchor_number(210);
    begin->set_anchor_hash(str(parent->hash));
    begin->set_anchor_state_root(str(parent->state_root));
    Reply r = h.handle(b);
    EXPECT_TRUE(r.frame.has_ready());
    const std::string sid = r.frame.session_id();
    Hash terminal{};
    for (uint64_t n = 211; n <= 216; ++n) {
      const std::string raw = unhex(slurp(kDir + "/block-" + std::to_string(n) + ".rlp.hex"));
      const std::string w = slurp(kDir + "/witness-" + std::to_string(n) + ".json");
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
      for (const auto& x : json_list(w, "state")) ew->add_state(x);
      for (const auto& x : json_list(w, "codes")) ew->add_codes(x);
      for (const auto& x : json_list(w, "keys")) ew->add_keys(x);
      for (const auto& x : json_list(w, "headers")) ew->add_headers(x);
      Reply v = h.handle(f);
      EXPECT_TRUE(v.frame.has_validated()) << n;
      terminal = info->hash;
    }
    ClientFrame f;
    f.set_session_id(sid);
    f.set_request_id(99);
    f.set_epoch(r.frame.epoch());
    auto* fin = f.mutable_finalize();
    fin->set_from_block(211);
    fin->set_to_block(216);
    fin->set_terminal_hash(str(terminal));
    fin->mutable_settlement()->set_abi_calldata(calldata);
    return h.handle(f);
  }
  RealBackendConfig cfg_;
};

TEST_F(RealBackendWindow, RawAttesterVkeyGivesSignerDigest) {
  cfg_.raw_vkey = kAttesterVkey;
  Reply r = run(cfg_, unhex(slurp(kDir + "/postbatch.hex")));
  ASSERT_TRUE(r.frame.has_proof()) << (r.frame.has_rejected() ? r.frame.rejected().message() : "");
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), unhex(json_field(slurp(kDir + "/oracle.json"), "public_inputs_hash")));
  EXPECT_EQ(r.frame.proof().proof().size(), 768u);
}

TEST_F(RealBackendWindow, DerivedVkeyGivesGuestDigest) {
  Reply r = run(cfg_, unhex(slurp(kDir + "/postbatch.hex")));
  ASSERT_TRUE(r.frame.has_proof());
  RunResult v;
  ASSERT_TRUE(run_process({cfg_.eez_input, "--fixture", kDir, "--rollup-id", "1", "--l1-chain-id", "7331", "--registry", kRegistry,
                           "--chain-config", cfg_.chain_config, "--print-vkey"},
                          &v));
  const size_t at = v.output.find("vkey 0x");
  ASSERT_NE(at, std::string::npos);
  Settlement s;
  ASSERT_TRUE(decode_settlement(unhex(slurp(kDir + "/postbatch.hex")), 1, &s).ok());
  EXPECT_EQ(r.frame.proof().public_inputs_hash(), str(settlement_digest(s, hash_of(v.output.substr(at + 5, 66)))));
  EXPECT_NE(r.frame.proof().public_inputs_hash(), unhex(json_field(slurp(kDir + "/oracle.json"), "public_inputs_hash")));
}

TEST_F(RealBackendWindow, DifferentCallDataIsRefused) {
  std::string cd = unhex(slurp(kDir + "/postbatch.hex"));
  cd[4 + 43 * 32 + 20] ^= 1;  // a transaction byte of the posted DA
  Reply r = run(cfg_, cd);
  ASSERT_TRUE(r.frame.has_rejected());
  EXPECT_EQ(r.frame.rejected().code(), kFailedPrecondition);
}
