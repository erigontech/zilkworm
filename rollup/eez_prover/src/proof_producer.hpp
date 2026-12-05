#pragma once
#include <memory>
#include <string>

#include "backend.hpp"

namespace eez {

struct ProofRequest {
  Hash digest;          // publicInputsHash the verifier will see
  std::string envelope;  // EEZ1 guest input, for producers that prove
  uint64_t from_block = 0, to_block = 0;
};

struct ProofResult {
  Status status;
  std::string proof;
};

class ProofProducer {
 public:
  virtual ~ProofProducer() = default;
  virtual ProofResult produce(const ProofRequest& req) = 0;
};

// 768-byte proof MockZiskVerifier accepts for ZilkwormProofSystem(programVK, rootC).
std::unique_ptr<ProofProducer> make_mock_producer(const Hash& program_vk, const Hash& root_c);

// Wraps `inner`: while `trigger_file` exists, the next proof is corrupted and the file removed (negative tests).
std::unique_ptr<ProofProducer> make_tamper_producer(std::shared_ptr<ProofProducer> inner, const std::string& trigger_file);

// Proving service client (rollup/prover_service, docs/rollup/proving_api.md); not wired yet, always UNIMPLEMENTED.
std::unique_ptr<ProofProducer> make_zisk_gpu_producer(const std::string& url);

}  // namespace eez
