#include "proof_producer.hpp"

#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>

#include "subprocess.hpp"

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

class MockProducer final : public ProofProducer {
 public:
  MockProducer(const Hash& vk, const Hash& root_c) : vk_(vk), root_c_(root_c) {}
  ProofResult produce(const ProofRequest& req) override {
    // ZilkwormProofSystem.publicValues: hash byte i at offset 8*(i/4) + i%4 of 512 bytes.
    std::string pv(512, '\0');
    for (size_t i = 0; i < 32; ++i) pv[8 * (i / 4) + i % 4] = static_cast<char>(req.digest[i]);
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

bool read_hex_file(const std::string& path, std::string* out) {
  std::ifstream f(path);
  if (!f) return false;
  std::string t((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  size_t i = t.rfind("0x", 0) == 0 ? 2 : 0;
  out->clear();
  auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
  for (; i + 1 < t.size() && nib(t[i]) >= 0; i += 2) {
    const int hi = nib(t[i]), lo = nib(t[i + 1]);
    if (lo < 0) return false;
    out->push_back(static_cast<char>(hi << 4 | lo));
  }
  return !out->empty();
}

class ZiskGpuProducer final : public ProofProducer {
 public:
  ZiskGpuProducer(std::string cmd, unsigned timeout_s, std::optional<Hash> vk)
      : cmd_(std::move(cmd)), timeout_s_(timeout_s), vk_(vk) {}
  ProofResult produce(const ProofRequest& req) override {
    ProofResult r;
    if (req.input_path.empty()) {
      r.status = {kInternal, "zisk-gpu producer needs an input file"};
      return r;
    }
    const std::string out = req.input_path + ".prove";
    const auto t0 = std::chrono::steady_clock::now();
    RunResult run;
    if (!run_process({"timeout", std::to_string(timeout_s_), cmd_, req.input_path, out}, &run)) {
      r.status = {kInternal, "cannot run the zisk prove command"};
      return r;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    if (run.exit_code == 124) {
      r.status = {kInternal, "zisk prove command timed out after " + std::to_string(timeout_s_) + " s"};
      return r;
    }
    if (run.exit_code != 0) {
      r.status = {kInternal, "zisk prove command failed (exit " + std::to_string(run.exit_code) + "): " + run.output.substr(run.output.size() > 400 ? run.output.size() - 400 : 0)};
      return r;
    }
    std::string proof, pv;
    if (!read_hex_file(out + ".proof.hex", &proof) || !read_hex_file(out + ".pv.hex", &pv)) {
      r.status = {kInternal, "zisk prove command wrote no proof or public values"};
      return r;
    }
    if (proof.size() != kOnChainProofBytes) {
      r.status = {kInternal, "on-chain proof is " + std::to_string(proof.size()) + " bytes, want " + std::to_string(kOnChainProofBytes)};
      return r;
    }
    if (vk_) {
      std::string vk;
      if (!read_hex_file(out + ".vk.hex", &vk) || vk.size() != 32 || std::memcmp(vk.data(), vk_->data(), 32) != 0) {
        r.status = {kInternal, "program VK from the prove command differs from --program-vk"};
        return r;
      }
    }
    bool ok = pv.size() == 512;
    for (size_t i = 0; ok && i < 512; ++i) {
      const size_t slot = i / 8, byte = i % 8;
      const uint8_t want = slot < 8 && byte < 4 ? req.digest[4 * slot + byte] : 0;
      ok = static_cast<uint8_t>(pv[i]) == want;
    }
    if (!ok) {
      r.status = {kInternal, "proof public values differ from the emulator hash"};
      return r;
    }
    std::ifstream tf(out + ".times");
    std::string times((std::istreambuf_iterator<char>(tf)), std::istreambuf_iterator<char>());
    for (char& c : times)
      if (c == '\n') c = ' ';
    std::cerr << "eez_prover prove " << req.from_block << ".." << req.to_block << " prove_cmd_ms=" << ms << " proof_bytes=" << proof.size()
              << " " << times << "\n";
    r.proof = std::move(proof);
    return r;
  }

 private:
  std::string cmd_;
  unsigned timeout_s_;
  std::optional<Hash> vk_;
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

std::string producer_flag_error(const std::string& producer, bool raw_vkey_set) {
  if (raw_vkey_set && producer == "zisk-gpu")
    return "--raw-vkey cannot be combined with --proof-producer zisk-gpu: the real proof binds the guest-derived vkey";
  return "";
}
std::unique_ptr<ProofProducer> make_tamper_producer(std::shared_ptr<ProofProducer> inner, const std::string& file) {
  return std::make_unique<TamperProducer>(std::move(inner), file);
}
std::unique_ptr<ProofProducer> make_mock_producer(const Hash& vk, const Hash& root_c) {
  return std::make_unique<MockProducer>(vk, root_c);
}
std::unique_ptr<ProofProducer> make_zisk_gpu_producer(const std::string& cmd, unsigned timeout_s, std::optional<Hash> program_vk) {
  return std::make_unique<ZiskGpuProducer>(cmd, timeout_s, program_vk);
}

}  // namespace eez
