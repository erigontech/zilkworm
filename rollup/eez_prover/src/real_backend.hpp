#pragma once
#include <memory>
#include <optional>
#include <string>

#include "backend.hpp"
#include "proof_producer.hpp"

namespace eez {

struct RealBackendConfig {
  std::string eez_input;      // eez_input host tool (envelope builder)
  std::string ziskemu;        // ziskemu command
  std::string elf;            // EEZ guest ELF
  std::string chain_config;   // L2 chain-config.json (genesis config)
  std::string work_dir;       // scratch, one subdirectory per finalize
  uint64_t l1_chain_id = 0;
  std::string registry;       // 0x address the batch is posted to
  std::optional<Hash> raw_vkey;  // vkey word the verifier folds; unset: the guest-derived vkey
  bool keep_work = false;
  std::shared_ptr<ProofProducer> producer;
};

// Stores each block with its witness; Finalize runs the EEZ guest in ziskemu and checks it against the settlement.
class RealBackend final : public ProvingBackend {
 public:
  explicit RealBackend(RealBackendConfig cfg) : cfg_(std::move(cfg)) {}
  std::unique_ptr<SessionBackend> open_session(const SessionAnchor& anchor) override;
  bool settles_blobs_and_live() const override { return true; }

 private:
  RealBackendConfig cfg_;
};

}  // namespace eez
