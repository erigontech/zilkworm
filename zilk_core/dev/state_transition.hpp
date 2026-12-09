// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#ifdef Z6M_ROLLUP
// One rollup guest program: Gnosis ranges and EEZ batches.
#include <optional>
#include <zilk_core/dev/eez/eez_checkpoints.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>
#endif

using ::zilkworm::Account;
using ::zilkworm::DirectState;

namespace silkworm::cmd::state_transition {

//! EEST expectException matching (blockchain_test_runner.cpp's exception_map): does `got`
//! satisfy any pipe-separated alternative in `expectation`? Shared with the
//! engine-API runner (z6m_eest_engine), which matches the same expectations
//! against the validationError a payload answer names.
bool eest_exception_match(ValidationResult got, std::string_view expectation);

class StateTransition {
  private:
    std::span<uint8_t> envelope_;
    bool failed_{false};
    evmc::bytes32 pre_state_root_{};
    evmc::bytes32 parent_hash_{};
    uint64_t parent_number_{0};
    uint64_t block_number_{0};
    evmc::bytes32 post_state_root_{};
    evmc::bytes32 block_hash_{};
    uint64_t chain_id_{0};
    bool pre_root_set_{false};
#ifdef Z6M_ROLLUP
    uint64_t bundle_index_{0};
    evmc::bytes32 checked_prev_root_{};
    std::optional<ChainConfig> eez_config_{};
    std::optional<zilkworm::eez::Window> eez_window_{};
    uint64_t bundle_count_{0};
    bool eez_live_{false};
    std::optional<zilkworm::eez::TerminalRun> eez_terminal_{};
    std::vector<uint8_t> eez_terminal_bundle_{};
    evmc::bytes32 public_inputs_hash_{};
#endif
    // A statelessInputBytes run: the StatelessValidationResult it commits instead of the fields above.
    bool sib_{false};
    evmc::bytes32 new_payload_request_root_{};
    bool successful_validation_{false};
    uint16_t schema_id_{0};

  public:
    /// Sentinel values returned by the run entry points. Any other value is the gas_used.
    static constexpr uint64_t kRunFailure = UINT64_MAX;
    static constexpr uint64_t kRunSkipped = UINT64_MAX - 1;

    explicit StateTransition(std::span<uint8_t> envelope) noexcept;

    // Transition summary committed to the guest public values.
    struct Result {
        uint64_t gas_used{0};
        bool success{false};              // rollup zeroes the rest on failure
        evmc::bytes32 pre_state_root{};   // parent root the proof starts from (MPT validation anchor)
        evmc::bytes32 post_state_root{};  // state root of the last proven block
        evmc::bytes32 block_hash{};       // hash of the last proven block
        uint64_t chain_id{0};             // from the config the bundle names
        evmc::bytes32 parent_hash{};      // parent hash of the first block
        uint64_t parent_number{0};        // number of the hash-bound parent header
        uint64_t block_number{0};         // number of the last proven block
        // Set for a statelessInputBytes input, whose public values are the 43-byte SSZ
        // StatelessValidationResult {new_payload_request_root, successful_validation, chain_id,
        // schema_id}; all zero when the input could not be decoded.
        bool sib{false};
        evmc::bytes32 new_payload_request_root{};
        bool successful_validation{false};
        uint16_t schema_id{0};
#ifdef Z6M_ROLLUP
        bool eez{false};                     // EEZ1 input: the EEZ statement
        evmc::bytes32 public_inputs_hash{};  // EEZ publicInputsHash of the window's batch
#endif
    };

    Result run();

    bool failed() const noexcept { return failed_; }

    bool check_root(DirectState& state, BlockHeader& header, evmc_revision rev);

    bool check_root_new_block(DirectState& state, BlockHeader& header);

  private:
    uint64_t run_ejsn();
    uint64_t run_mfbd();
#ifdef Z6M_ROLLUP
    uint64_t run_eez();
#endif
    uint64_t run_sib();
    std::pair<uint64_t, bool> run_one_bundle(::zilkworm::FlatBundle& bundle);
};

#ifdef Z6M_ROLLUP
//! Most blocks one rollup input may chain.
inline constexpr uint64_t kRollupMaxBlocks = 64;

//! Allow-list: chiado, gnosis; else nullptr.
const ChainConfig* rollup_chain_config(std::string_view network) noexcept;
#endif

// Engine new-payload checks the block RLP cannot express: the claimed block hash and the versioned
// hashes against the block. The mismatch's name, or nullptr.
const char* engine_mismatch(const Block& block, const ::zilkworm::BlockEngineRecord& rec);

}  // namespace silkworm::cmd::state_transition
