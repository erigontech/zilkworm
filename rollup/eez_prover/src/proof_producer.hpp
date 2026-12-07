#pragma once
#include <memory>
#include <optional>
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

// Non-empty message when the startup flags contradict each other.
std::string producer_flag_error(const std::string& producer, bool raw_vkey_set, bool program_vk_set);

// sha256 as 0x-prefixed lowercase hex.
std::string sha256_hex(const std::string& bytes);

inline constexpr size_t kOnChainProofBytes = 6752;

// EEZ statement of the rollup guest program: schema in slot 0, the hash in slots 39..46, zero elsewhere.
inline constexpr uint32_t kEezSchema = 0x455A5631;
inline constexpr size_t kEezHashSlot = 39;

// The 512-byte verifier form of that frame (u32 slot k at bytes 8k..8k+3), as ZilkwormProofSystem.publicValues.
std::string eez_verifier_form(const Hash& digest);

// The hash from the guest's 256-byte public output, or nullopt unless it is an EEZ frame.
std::optional<Hash> eez_hash_from_output(const std::string& out);

// Runs `prove_cmd INPUT OUT` under `timeout timeout_s` and reads OUT.proof.hex (exactly kOnChainProofBytes),
// OUT.pv.hex (512-byte public values) and OUT.vk.hex (program VK). The public values must equal
// eez_verifier_form(req.digest); when program_vk is set the returned VK must equal it. OUT.times is logged if present.
std::unique_ptr<ProofProducer> make_zisk_gpu_producer(const std::string& prove_cmd, unsigned timeout_s = 120,
                                                      std::optional<Hash> program_vk = std::nullopt);

// Posts req.input_path to the prove server's /v1/program; elf's sha256 is sent as elfSha256.
std::unique_ptr<ProofProducer> make_zisk_resident_producer(const std::string& prover_url, const std::string& program,
                                                           const std::string& elf, unsigned timeout_s = 120,
                                                           std::optional<Hash> program_vk = std::nullopt);

}  // namespace eez
