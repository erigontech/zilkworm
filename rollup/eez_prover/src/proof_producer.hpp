#pragma once
#include <memory>
#include <string>

#include "backend.hpp"

namespace eez {

struct ProofRequest {
  Hash digest;          // publicInputsHash the verifier will see
  std::string envelope;  // EEZ1 guest input, for producers that prove
  uint64_t from_block = 0, to_block = 0;
  std::string input_path;  // the same input as a ZisK .zin file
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

// Runs `prove_cmd INPUT OUT` and reads OUT.proof.hex and OUT.pv.hex (on-chain proof, 512-byte public values).
// The public values must carry req.digest in slots 0..7 and zero elsewhere. OUT.times is logged if present.
std::unique_ptr<ProofProducer> make_zisk_gpu_producer(const std::string& prove_cmd);

}  // namespace eez
