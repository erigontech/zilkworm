#include "proof_producer.hpp"

#include <cstring>
#include <filesystem>
#include <iostream>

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

class ZiskGpuProducer final : public ProofProducer {
 public:
  explicit ZiskGpuProducer(std::string url) : url_(std::move(url)) {}
  ProofResult produce(const ProofRequest&) override {
    // Intended flow: POST /v1/leaf (MFBD chain of from..to), poll /v1/jobs/{id}, POST /v1/wrap, fetch /result calldata.
    ProofResult r;
    r.status = {kUnimplemented, "zisk-gpu producer is not wired (service " + url_ + ")"};
    return r;
  }

 private:
  std::string url_;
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

std::unique_ptr<ProofProducer> make_tamper_producer(std::shared_ptr<ProofProducer> inner, const std::string& file) {
  return std::make_unique<TamperProducer>(std::move(inner), file);
}
std::unique_ptr<ProofProducer> make_mock_producer(const Hash& vk, const Hash& root_c) {
  return std::make_unique<MockProducer>(vk, root_c);
}
std::unique_ptr<ProofProducer> make_zisk_gpu_producer(const std::string& url) {
  return std::make_unique<ZiskGpuProducer>(url);
}

}  // namespace eez
