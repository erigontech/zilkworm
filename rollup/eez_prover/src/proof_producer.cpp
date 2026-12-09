#include "proof_producer.hpp"

#include <algorithm>
#include <chrono>
#include <deque>
#include <future>
#include <mutex>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#include "backend/remote_http.hpp"
#include "events.hpp"

namespace eez {
namespace {

struct Sha256 {
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  static uint32_t ror(uint32_t x, int n) { return x >> n | x << (32 - n); }
  void block(const uint8_t* p) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t t1 = hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
      const uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
};

Hash sha256(const std::string& m) {
  Sha256 s;
  std::string d = m;
  d.push_back(static_cast<char>(0x80));
  while (d.size() % 64 != 56) d.push_back('\0');
  const uint64_t bits = static_cast<uint64_t>(m.size()) * 8;
  for (int i = 7; i >= 0; --i) d.push_back(static_cast<char>(bits >> (8 * i)));
  for (size_t i = 0; i < d.size(); i += 64) s.block(reinterpret_cast<const uint8_t*>(d.data()) + i);
  Hash out;
  for (int i = 0; i < 8; ++i)
    for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<uint8_t>(s.h[i] >> (24 - 8 * j));
  return out;
}

// BN254 scalar field order, big endian.
constexpr uint8_t kR[32] = {0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
                            0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01};

void mod_r(Hash& x) {
  for (;;) {  // x < 2^256 < 6R, so at most 5 subtractions
    if (std::memcmp(x.data(), kR, 32) < 0) return;
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
      const int v = int(x[i]) - int(kR[i]) - borrow;
      x[i] = static_cast<uint8_t>(v & 0xff);
      borrow = v < 0 ? 1 : 0;
    }
  }
}

}  // namespace

std::string eez_verifier_form(const Hash& digest) {
  std::string pv(512, '\0');
  for (size_t i = 0; i < 4; ++i) pv[i] = static_cast<char>(kEezSchema >> (8 * i));
  for (size_t i = 0; i < 32; ++i) pv[8 * (kEezHashSlot + i / 4) + i % 4] = static_cast<char>(digest[i]);
  return pv;
}

std::optional<Hash> eez_hash_from_output(const std::string& out) {
  if (out.size() != 256) return std::nullopt;
  Hash h;
  std::memcpy(h.data(), out.data() + 4 * kEezHashSlot, 32);
  std::string want(256, '\0');
  for (size_t i = 0; i < 4; ++i) want[i] = static_cast<char>(kEezSchema >> (8 * i));
  std::memcpy(want.data() + 4 * kEezHashSlot, h.data(), 32);
  if (out != want) return std::nullopt;
  return h;
}

namespace {

class MockProducer final : public ProofProducer {
 public:
  MockProducer(const Hash& vk, const Hash& root_c) : vk_(vk), root_c_(root_c) {}
  ProofResult produce(const ProofRequest& req) override {
    const std::string pv = eez_verifier_form(req.digest);
    std::string in(reinterpret_cast<const char*>(vk_.data()), 32);
    in += pv;
    in.append(reinterpret_cast<const char*>(root_c_.data()), 32);
    Hash d = sha256(in);
    mod_r(d);
    ProofResult r;
    r.proof.assign(768, '\0');
    std::memcpy(r.proof.data(), "GNL3-MOCK-PROOF-V1", 18);
    std::memcpy(r.proof.data() + 32, d.data(), 32);
    return r;
  }

 private:
  Hash vk_, root_c_;
};

// Checks size, VK, and public values (the EEZ frame of the digest).
Status check_proof(const ProofRequest& req, const std::string& proof, const std::string& pv, const std::string& vk,
                   const std::optional<Hash>& want_vk) {
  if (proof.size() != kOnChainProofBytes)
    return {kInternal, "on-chain proof is " + std::to_string(proof.size()) + " bytes, want " + std::to_string(kOnChainProofBytes)};
  if (want_vk && (vk.size() != 32 || std::memcmp(vk.data(), want_vk->data(), 32) != 0))
    return {kInternal, "program VK from the prover differs from --program-vk"};
  if (pv != eez_verifier_form(req.digest)) return {kInternal, "proof public values differ from the emulator hash"};
  return {};
}

bool hex_to_bytes(const std::string& t, std::string* out) {
  auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
  const size_t i0 = t.rfind("0x", 0) == 0 ? 2 : 0;
  if ((t.size() - i0) % 2) return false;
  out->clear();
  for (size_t i = i0; i < t.size(); i += 2) {
    const int hi = nib(t[i]), lo = nib(t[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out->push_back(static_cast<char>(hi << 4 | lo));
  }
  return true;
}

std::string hex_of(const std::string& b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (unsigned char c : b) {
    s.push_back(d[c >> 4]);
    s.push_back(d[c & 15]);
  }
  return s;
}

// Flat lookups in the server's JSON replies; values carry no escapes.
std::string json_str(const std::string& body, const std::string& key, size_t from = 0) {
  const std::string k = "\"" + key + "\":";
  size_t p = body.find(k, from);
  if (p == std::string::npos) return "";
  p += k.size();
  while (p < body.size() && body[p] == ' ') ++p;
  if (p >= body.size() || body[p] != '"') return "";
  const size_t e = body.find('"', p + 1);
  return e == std::string::npos ? "" : body.substr(p + 1, e - p - 1);
}

std::optional<uint64_t> json_u64(const std::string& body, const std::string& key, size_t from = 0) {
  const std::string k = "\"" + key + "\":";
  size_t p = body.find(k, from);
  if (p == std::string::npos) return std::nullopt;
  p += k.size();
  while (p < body.size() && body[p] == ' ') ++p;
  if (p >= body.size() || body[p] < '0' || body[p] > '9') return std::nullopt;
  return std::strtoull(body.c_str() + p, nullptr, 10);
}

// One /v1/program job on the prove server: post, long-poll, read the result.
struct ProgramJob {
  Status status;
  std::string id, job, result;
  long long total_ms = 0, post_ms = 0;
};

ProgramJob run_program_job(const zilk::rollup::HttpUrl& url, const std::string& target, const std::string& body, unsigned timeout_s) {
  using namespace std::chrono;
  ProgramJob out;
  auto bad = [&](const std::string& m) {
    out.status = {kInternal, m};
    return out;
  };
  const auto t0 = steady_clock::now(), deadline = t0 + seconds(timeout_s);
  auto left = [&] { return duration_cast<milliseconds>(deadline - steady_clock::now()); };
  auto call = [&](std::string_view method, const std::string& tgt, std::string_view type, std::string_view data, milliseconds cap) {
    zilk::rollup::HttpLimits lim;
    lim.timeout = std::max(milliseconds(1000), std::min(cap, left()));
    lim.max_body = size_t{4} << 20;
    return zilk::rollup::http_request(url, method, tgt, type, data, lim);
  };
  std::string& id = out.id;
  while (id.empty()) {
    auto p = call("POST", target, "application/octet-stream", body, seconds(60));
    if (p && (p->status == 200 || p->status == 202)) id = json_str(p->body, "jobId");
    else if (p && p->status < 500) return bad("prover server refused the program job (" + std::to_string(p->status) + "): " + p->body);
    if (id.empty() && left() <= milliseconds(0)) return bad("prover server unreachable: " + (p ? p->body : p.error().message));
    if (id.empty()) std::this_thread::sleep_for(milliseconds(500));
  }
  const auto posted = steady_clock::now();
  for (;;) {
    if (left() <= milliseconds(0)) return bad("program job " + id + " not done after " + std::to_string(timeout_s) + " s");
    auto s = call("GET", "/v1/jobs/" + id + "?wait=20", "", "", seconds(30));
    if (!s || s->status >= 500) {
      std::this_thread::sleep_for(milliseconds(500));
      continue;
    }
    if (s->status != 200) return bad("program job " + id + " status " + std::to_string(s->status) + ": " + s->body);
    const std::string state = json_str(s->body, "state");
    if (state == "failed") return bad("program job " + id + " failed: " + json_str(s->body, "error"));
    if (state == "done") {
      out.job = s->body;
      break;
    }
  }
  auto res = call("GET", "/v1/jobs/" + id + "/result", "", "", seconds(30));
  if (!res || res->status != 200) return bad("cannot read the result of program job " + id);
  out.result = res->body;
  out.total_ms = duration_cast<milliseconds>(steady_clock::now() - t0).count();
  out.post_ms = duration_cast<milliseconds>(posted - t0).count();
  return out;
}

void log_job(const char* tag, const ProofRequest& req, const ProgramJob& j, size_t proof_bytes, std::initializer_list<const char*> stages) {
  const size_t sm = j.job.find("\"stageMs\":");
  std::cerr << "eez_prover prove " << req.from_block << ".." << req.to_block << " " << tag << "_ms=" << j.total_ms << " post_ms=" << j.post_ms
            << " proof_bytes=" << proof_bytes << " job=" << j.id.substr(0, 16);
  for (const char* k : stages)
    if (auto v = sm == std::string::npos ? std::nullopt : json_u64(j.job, k, sm)) std::cerr << " " << k << "_ms=" << *v;
  if (auto g = json_u64(j.job, "gpu")) std::cerr << " gpu=" << *g;
  std::cerr << " resident=" << (j.job.find("\"resident\":true") != std::string::npos ? 1 : 0) << "\n";
  std::string ev = "\"event\":\"proof\",\"leg\":\"" + std::string(std::string(tag) == "resident" ? "zisk" : tag) + "\",\"from\":" +
                   std::to_string(req.from_block) + ",\"to\":" + std::to_string(req.to_block) + ",\"p\":\"0x" +
                   hex_of(std::string(reinterpret_cast<const char*>(req.digest.data()), 32)) + "\",\"ms\":" + std::to_string(j.total_ms) +
                   ",\"postMs\":" + std::to_string(j.post_ms) + ",\"proofBytes\":" + std::to_string(proof_bytes) + ",\"job\":" +
                   json_quote(j.id.substr(0, 16));
  for (const char* k : stages)
    if (auto v = sm == std::string::npos ? std::nullopt : json_u64(j.job, k, sm)) ev += ",\"" + std::string(k) + "Ms\":" + std::to_string(*v);
  if (auto g = json_u64(j.job, "gpu")) ev += ",\"gpu\":" + std::to_string(*g);
  events_emit(ev);
}

// The request's input bytes: the in-memory envelope, else the file.
bool request_input(const ProofRequest& req, std::string* out) {
  if (!req.envelope.empty()) {
    *out = req.envelope;
    return true;
  }
  std::ifstream f(req.input_path, std::ios::binary);
  if (req.input_path.empty() || !f) return false;
  out->assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  return true;
}

class ZiskResidentProducer final : public ProofProducer {
 public:
  ZiskResidentProducer(zilk::rollup::HttpUrl url, std::string elf_sha, unsigned timeout_s, std::optional<Hash> vk)
      : url_(std::move(url)), elf_sha_(std::move(elf_sha)), timeout_s_(timeout_s), vk_(vk) {}
  ProofResult produce(const ProofRequest& req) override {
    ProofResult r;
    std::string body;
    if (!request_input(req, &body)) {
      r.status = {kInternal, "zisk-resident producer needs an input file"};
      return r;
    }
    ProgramJob j = run_program_job(url_, "/v1/program?elfSha256=" + elf_sha_, body, timeout_s_);
    if (!j.status.ok()) return {j.status, {}};
    std::string proof, pv, vk;
    if (!hex_to_bytes(json_str(j.result, "proofBytes"), &proof) || !hex_to_bytes(json_str(j.result, "publicValues"), &pv) ||
        !hex_to_bytes(json_str(j.result, "programVk"), &vk))
      return {{kInternal, "program job " + j.id + " result lacks proofBytes, publicValues or programVk"}, {}};
    if (r.status = check_proof(req, proof, pv, vk, vk_); !r.status.ok()) return r;
    // Keep the proof files for replay tools.
    if (!req.input_path.empty())
      for (const auto& [ext, v] : {std::pair{".proof.hex", &proof}, std::pair{".pv.hex", &pv}, std::pair{".vk.hex", &vk}})
        std::ofstream(req.input_path + ".prove" + ext) << hex_of(*v) << "\n";
    log_job("resident", req, j, proof.size(), {"queue", "gpuLock", "start", "prove", "wrap", "export"});
    r.proof = std::move(proof);
    return r;
  }

 private:
  zilk::rollup::HttpUrl url_;
  std::string elf_sha_;
  unsigned timeout_s_;
  std::optional<Hash> vk_;
};

class AirbenderProducer final : public ProofProducer {
 public:
  AirbenderProducer(zilk::rollup::HttpUrl url, std::string bin_sha, Hash key, unsigned timeout_s)
      : url_(std::move(url)), bin_sha_(std::move(bin_sha)), key_(key), timeout_s_(timeout_s) {}
  ProofResult produce(const ProofRequest& req) override {
    ProofResult r;
    auto bad = [&](const std::string& m) {
      r.status = {kInternal, m};
      return r;
    };
    std::string body;
    if (!request_input(req, &body)) return bad("airbender producer needs an input file");
    ProgramJob j = run_program_job(url_, "/v1/program?prover=airbender&elfSha256=" + bin_sha_, unframe_zisk_input(body), timeout_s_);
    if (!j.status.ok()) return {j.status, {}};
    std::string proof, pv, key, input;
    if (!hex_to_bytes(json_str(j.result, "proofBytes"), &proof) || !hex_to_bytes(json_str(j.result, "publicValues"), &pv) ||
        !hex_to_bytes(json_str(j.result, "programVk"), &key) || !hex_to_bytes(json_str(j.result, "publicInput"), &input))
      return bad("airbender job " + j.id + " result lacks proofBytes, publicValues, programVk or publicInput");
    if (proof.empty() || proof.size() > kMaxSnarkProofBytes)
      return bad("airbender proof is " + std::to_string(proof.size()) + " bytes, the composer takes 1.." + std::to_string(kMaxSnarkProofBytes));
    if (key.size() != 32 || std::memcmp(key.data(), key_.data(), 32) != 0) return bad("program key from the prover differs from --airbender-program-vk");
    const std::string form = eez_verifier_form(req.digest);
    std::string frame(256, '\0');
    for (size_t k = 0; k < 64; ++k) frame.replace(4 * k, 4, form, 8 * k, 4);
    if (pv != frame) return bad("airbender public values differ from the emulator hash");
    const Hash d = keccak256(reinterpret_cast<const uint8_t*>(frame.data()), frame.size());
    if (input.size() != 32 || std::memcmp(input.data(), d.data(), 32) != 0) return bad("airbender public input is not keccak256 of the public values");
    if (!req.input_path.empty()) std::ofstream(req.input_path + ".airbender.proof.hex") << hex_of(proof) << "\n";
    log_job("airbender", req, j, proof.size(), {"queue", "execute", "base", "recursion", "compression", "l1Wrap", "calldata"});
    r.proof = std::move(proof);
    return r;
  }

 private:
  zilk::rollup::HttpUrl url_;
  std::string bin_sha_;
  Hash key_;
  unsigned timeout_s_;
};

class TwoOfTwoProducer final : public ProofProducer {
 public:
  TwoOfTwoProducer(std::shared_ptr<ProofProducer> z, std::string zps, std::shared_ptr<ProofProducer> a, std::string aps)
      : sides_{Side{std::move(z), std::move(zps)}, Side{std::move(a), std::move(aps)}} {}
  ProofResult produce(const ProofRequest& req) override {
    size_t k = 0;
    while (k < 2 && sides_[k].ps != req.proof_system) ++k;
    if (k == 2) return {{kFailedPrecondition, "settlement names a proof system this server does not prove for"}, {}};
    ProofRequest copy = req;
    if (copy.envelope.empty()) request_input(req, &copy.envelope);
    auto launch = [&](size_t i) { return std::async(std::launch::async, [p = sides_[i].p, copy] { return p->produce(copy); }).share(); };
    std::shared_future<ProofResult> f;
    {
      std::lock_guard lk(mu_);
      auto it = std::find_if(pending_.begin(), pending_.end(), [&](const Pending& p) { return p.digest == req.digest; });
      if (it == pending_.end()) {
        pending_.push_back({req.digest, {launch(0), launch(1)}});
        while (pending_.size() > kKeep) pending_.pop_front();
        it = std::prev(pending_.end());
      } else if (it->f[k].wait_for(std::chrono::seconds(0)) == std::future_status::ready && !it->f[k].get().status.ok()) {
        it->f[k] = launch(k);  // a retry after a failure proves again
      }
      f = it->f[k];
    }
    return f.get();
  }

 private:
  static constexpr size_t kKeep = 8;
  struct Side {
    std::shared_ptr<ProofProducer> p;
    std::string ps;
  };
  struct Pending {
    Hash digest;
    std::shared_future<ProofResult> f[2];
  };
  Side sides_[2];
  std::mutex mu_;
  std::deque<Pending> pending_;
};

class TamperProducer final : public ProofProducer {
 public:
  TamperProducer(std::shared_ptr<ProofProducer> inner, std::string file) : inner_(std::move(inner)), file_(std::move(file)) {}
  ProofResult produce(const ProofRequest& req) override {
    ProofResult r = inner_->produce(req);
    std::error_code ec;
    if (r.status.ok() && r.proof.size() > 32 && std::filesystem::remove(file_, ec)) {
      r.proof[32] = static_cast<char>(r.proof[32] ^ 0x01);
      std::cerr << "eez_prover tampered proof for " << req.from_block << ".." << req.to_block << "\n";
    }
    return r;
  }

 private:
  std::shared_ptr<ProofProducer> inner_;
  std::string file_;
};

}  // namespace

std::string producer_flag_error(const std::string& producer, bool raw_vkey_set, bool program_vk_set, bool airbender_vk_set,
                                bool proof_systems_set) {
  const bool zisk = producer == "zisk-resident" || producer == "zisk-airbender";
  const bool ab = producer == "airbender" || producer == "zisk-airbender";
  if (zisk && !program_vk_set) return "--proof-producer " + producer + " needs --program-vk";
  if (ab && !airbender_vk_set) return "--proof-producer " + producer + " needs --airbender-program-vk";
  if (producer == "zisk-airbender" && !proof_systems_set)
    return "--proof-producer zisk-airbender needs --zisk-proof-system and --airbender-proof-system";
  if (raw_vkey_set && (zisk || ab))
    return "--raw-vkey cannot be combined with --proof-producer " + producer + ": the real proof binds the guest-derived vkey";
  return "";
}
std::unique_ptr<ProofProducer> make_tamper_producer(std::shared_ptr<ProofProducer> inner, const std::string& file) {
  return std::make_unique<TamperProducer>(std::move(inner), file);
}
std::unique_ptr<ProofProducer> make_mock_producer(const Hash& vk, const Hash& root_c) {
  return std::make_unique<MockProducer>(vk, root_c);
}
std::unique_ptr<ProofProducer> make_zisk_resident_producer(const std::string& prover_url, const std::string& elf,
                                                           unsigned timeout_s, std::optional<Hash> program_vk) {
  auto url = zilk::rollup::check_prover_url(prover_url, false);
  if (!url) return nullptr;
  std::ifstream f(elf, std::ios::binary);
  if (!f) return nullptr;
  const std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  return std::make_unique<ZiskResidentProducer>(*url, sha256_hex(bytes), timeout_s, program_vk);
}
std::unique_ptr<ProofProducer> make_airbender_producer(const std::string& prover_url, const std::string& guest_bin,
                                                       const Hash& program_key, unsigned timeout_s) {
  auto url = zilk::rollup::check_prover_url(prover_url, false);
  if (!url) return nullptr;
  std::ifstream f(guest_bin, std::ios::binary);
  if (!f) return nullptr;
  const std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  return std::make_unique<AirbenderProducer>(*url, sha256_hex(bytes), program_key, timeout_s);
}
std::unique_ptr<ProofProducer> make_two_of_two_producer(std::shared_ptr<ProofProducer> zisk, const std::string& zisk_ps,
                                                        std::shared_ptr<ProofProducer> airbender, const std::string& airbender_ps) {
  if (!zisk || !airbender || zisk_ps.size() != 20 || airbender_ps.size() != 20 || zisk_ps == airbender_ps) return nullptr;
  return std::make_unique<TwoOfTwoProducer>(std::move(zisk), zisk_ps, std::move(airbender), airbender_ps);
}
std::string unframe_zisk_input(const std::string& in) {
  if (in.size() < 8) return in;
  uint64_t n = 0;
  for (int i = 7; i >= 0; --i) n = n << 8 | static_cast<uint8_t>(in[i]);
  if (n > in.size() - 8 || in.size() - 8 - n >= 8) return in;
  if (in.find_first_not_of('\0', 8 + n) != std::string::npos) return in;
  return in.substr(8, n);
}
std::string sha256_hex(const std::string& bytes) {
  const Hash h = sha256(bytes);
  static const char* d = "0123456789abcdef";
  std::string s = "0x";
  for (uint8_t b : h) {
    s.push_back(d[b >> 4]);
    s.push_back(d[b & 15]);
  }
  return s;
}

}  // namespace eez
