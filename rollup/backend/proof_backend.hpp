// SPDX-License-Identifier: Apache-2.0
// Proof backend interface. Artifacts are opaque: no SNARK types cross it.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "public_values.hpp"
#include "result.hpp"

namespace zilk::rollup {

class ZiskResidentClient;
class AirbenderResident;

// --version lines by tool path, shared across a server's jobs.
struct VersionCache {
    std::mutex mu;
    std::map<std::string, std::string> lines;
};

enum class ArtifactKind { block, fold, wrapped };

std::string_view to_string(ArtifactKind);
std::optional<ArtifactKind> artifact_kind_from_string(std::string_view);

struct ProofArtifact {
    std::string backend;
    ArtifactKind kind = ArtifactKind::block;
    std::string wrapper_id;  // empty unless wrapped
    Stream publics{};
    Bytes32 program_vk{};
    Bytes32 root_c{};
    bool is_aggregate = false;
    std::filesystem::path blob;
    std::map<std::string, std::filesystem::path> sidecars;  // suffix -> file kept beside the blob
    std::string tool;
    std::optional<uint64_t> proof_bytes;
    std::optional<uint64_t> prove_ms;
    std::string remote_job;
    std::optional<int64_t> gpu;
    std::string hardware_id;
    std::map<std::string, uint64_t> remote_stage_ms;
    std::optional<bool> local_inspect;
    std::string prover;  // empty: the backend id
    std::optional<bool> resident;
    std::map<std::string, uint64_t> timing;  // stage timers, ms or bytes
    std::string block_hash;                  // airbender: the proven block's hash
    std::optional<bool> verified;            // airbender: checked against the vk by the prover
};

// True only for a known real proving tool, never mock or fake.
bool is_real_tool(std::string_view tool);

struct BlockInput {
    uint64_t block_number = 0;
    std::filesystem::path slots_file;  // M4: JSON array of 64 u32, or the 256-byte stream as hex
    std::filesystem::path elf;         // zisk: empty means BackendConfig::guest_elf
    std::filesystem::path input;       // zisk: framed guest input
    std::filesystem::path mfbd;        // airbender: raw MFBD witness
};

struct BackendConfig {
    uint64_t chain_id = kChiadoChainId;
    Bytes32 program_vk{};
    Bytes32 root_c{};  // rootCVadcopFinal
    Bytes32 recurser_vk{};
    std::filesystem::path work_dir;           // blobs and scratch
    std::filesystem::path witness_generator;  // circom C++ generator of AggregatePublics; empty: C++ fold rule only
    std::chrono::seconds generator_timeout{120};
    // zisk backend only
    std::filesystem::path zisk_cli;      // cargo-zisk
    std::filesystem::path zisk_dev_cli;  // cargo-zisk-dev
    std::filesystem::path zisk_host;     // z6m_prover_zisk
    std::filesystem::path guest_elf;
    std::optional<Bytes32> guest_elf_sha256;
    std::filesystem::path aggregation_toml;
    std::filesystem::path proving_key;
    std::filesystem::path proving_key_snark;
    bool gpu = false;
    std::chrono::seconds zisk_timeout{3600};
    std::string zisk_version;               // empty: keys.json zisk, else kZiskVersionDefault
    std::string zisk_hash;                  // keys.json hash; empty: blake3
    std::optional<Bytes32> pilfflonk_vk_sha256;  // keys.json pilfflonkVk
    std::filesystem::path zisk_resident;    // z6m_prover_zisk for the resident prover; empty: one-shot
    std::chrono::seconds zisk_resident_idle{30};
    std::shared_ptr<ZiskResidentClient> resident_client;  // shared across jobs; empty: the backend makes one
    std::shared_ptr<VersionCache> version_cache;
    // airbender only
    std::filesystem::path airbender_bin;    // z6m_prover_airbender
    std::filesystem::path airbender_guest;  // guest path without .bin/.text
    std::filesystem::path airbender_vk;
    std::vector<std::string> airbender_env;  // NAME=VALUE for the resident prover
    std::chrono::seconds airbender_idle{60};
    std::chrono::seconds airbender_timeout{900};
    std::shared_ptr<AirbenderResident> airbender_resident;  // the card's resident, set per job
    std::filesystem::path airbender_range_guest;  // rollup guest program prefix: range proofs (prove-range-dir)
    std::filesystem::path airbender_calldata;     // airbender_l1_calldata
    uint64_t airbender_range_max_blocks = 20;
    std::string prover = "zisk";            // remote: the server's prover
    std::function<bool()> stop;  // true ends the running command
    std::vector<std::string> env;  // NAME=VALUE added to every tool command
    std::function<void(const std::vector<std::string>& argv)> on_command;
    std::string prover_url;
    bool prover_url_allow_remote = false;
    std::chrono::milliseconds prover_poll{2000};
    std::chrono::seconds prover_retry{60};  // transport retries outside a job poll
    bool remote_no_local_inspect = false;
    size_t prover_max_json = size_t{1} << 20;
    size_t prover_max_proof = size_t{64} << 20;
    bool defer_fold_verify = false;  // remote: fold() leaves its fresh verify to the caller
};

// keys.json of rollup/scripts/zisk_keys.sh: keys, guest_elf_sha256, version, hash, pilfflonk VK.
Result<void> load_keys_json(const std::filesystem::path& file, BackendConfig& config);

// Backend flags of the driver CLI.
inline constexpr const char* kBackendValueFlags[] = {"--zisk-cli",     "--zisk-dev-cli",     "--zisk-host",
                                                     "--guest-elf",     "--aggregation-toml", "--proving-key",
                                                     "--proving-key-snark", "--zisk-timeout-s", "--keys-json",
                                                     "--program-vk",      "--root-c",           "--recurser-vk",
                                                     "--prover-url",   "--prover-poll-ms",   "--prover-max-proof-mib",
                                                     "--zisk-version", "--zisk-resident",    "--zisk-resident-idle-s", "--prover"};

// opt maps flag to value (boolean flags present when given); fills config, keys included.
Result<void> apply_backend_flags(const std::map<std::string, std::string>& opt, std::string_view backend,
                                 BackendConfig& config);

class ProofBackend {
public:
    virtual ~ProofBackend() = default;
    virtual std::string_view id() const = 0;
    // mock, fake, or the real tool version
    virtual std::string_view tool() const { return id(); }
    virtual std::string_view hardware_id() const { return {}; }
    virtual std::string hardware_json() const { return {}; }
    virtual Result<ProofArtifact> prove_block(const BlockInput&) = 0;
    virtual Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) = 0;
    virtual Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view wrapper_id) = 0;
    virtual Result<void> verify(const ProofArtifact&) = 0;
    // Upload ahead: starts the job early; a later prove_block of the same input reuses it.
    virtual Result<void> prepare_block(const BlockInput&) { return {}; }
    virtual bool prefetches() const { return false; }
    // Caller must verify() each fresh fold.
    virtual bool defers_fold_verify() const { return false; }
};

Result<std::unique_ptr<ProofBackend>> make_backend(std::string_view id, const BackendConfig& config);

struct SubmitCalldata {
    std::string backend;
    std::string wrapper_id;
    Stream public_values{};  // 256-byte stream; the contract builds the 512-byte form
    std::vector<Bytes32> proof;  // opaque words passed as bytes: 24 mock, 211 pilfflonk blake3, 69 poseidon1
    bool is_aggregate = false;
};

Result<SubmitCalldata> export_calldata(const ProofArtifact& wrapped);
std::string calldata_to_json(const SubmitCalldata&);
Result<SubmitCalldata> calldata_from_json(std::string_view text);
// Word counts a wrapper id may carry.
Result<void> check_proof_words(std::string_view wrapper_id, size_t words);

Result<RangePublics> artifact_range(const ProofArtifact&, uint64_t chain_id);

}  // namespace zilk::rollup
