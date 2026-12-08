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
  std::string proof_system;  // 20-byte address the settlement names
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
std::string producer_flag_error(const std::string& producer, bool raw_vkey_set, bool program_vk_set,
                                bool airbender_vk_set = false, bool proof_systems_set = false);

// sha256 as 0x-prefixed lowercase hex.
std::string sha256_hex(const std::string& bytes);

inline constexpr size_t kOnChainProofBytes = 6752;
// Composer's SNARK proof cap: a 64 KiB ServerFrame less 256 bytes.
inline constexpr size_t kMaxSnarkProofBytes = 64 * 1024 - 256;

// EEZ statement of the rollup guest program: schema in slot 0, the hash in slots 39..46, zero elsewhere.
inline constexpr uint32_t kEezSchema = 0x455A5631;
inline constexpr size_t kEezHashSlot = 39;

// The 512-byte verifier form of that frame (u32 slot k at bytes 8k..8k+3), as ZilkwormProofSystem.publicValues.
std::string eez_verifier_form(const Hash& digest);

// The hash from the guest's 256-byte public output, or nullopt unless it is an EEZ frame.
std::optional<Hash> eez_hash_from_output(const std::string& out);

// Posts req.input_path to the prove server's /v1/program; elf's sha256 is sent as elfSha256.
std::unique_ptr<ProofProducer> make_zisk_resident_producer(const std::string& prover_url, const std::string& elf,
                                                           unsigned timeout_s = 120,
                                                           std::optional<Hash> program_vk = std::nullopt);

// The EEZ1 or MFBD envelope inside a ZisK stdin frame (u64 LE length, bytes, zero pad); unframed input as is.
std::string unframe_zisk_input(const std::string& in);

// Posts the unframed envelope to /v1/program?prover=airbender; guest is the Airbender rollup guest program .bin.
// Checks the 256-byte public values, keccak256 of them as the public input, and the program key.
std::unique_ptr<ProofProducer> make_airbender_producer(const std::string& prover_url, const std::string& guest_bin,
                                                       const Hash& program_key, unsigned timeout_s = 180);

// Both proofs of a batch from one request: the first Finalize of a digest starts both producers in parallel,
// each request returns the proof of the proof system its settlement names.
std::unique_ptr<ProofProducer> make_two_of_two_producer(std::shared_ptr<ProofProducer> zisk, const std::string& zisk_ps,
                                                        std::shared_ptr<ProofProducer> airbender, const std::string& airbender_ps);

}  // namespace eez
