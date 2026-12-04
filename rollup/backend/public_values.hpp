// SPDX-License-Identifier: Apache-2.0
// Public values v1: docs/rollup/public_inputs.md, vectors rollup/vectors/public_values_v1.json.
#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>

#include "hex.hpp"

namespace zilk::rollup {

inline constexpr uint32_t kSchemaV1 = 0x474E5631;
inline constexpr uint64_t kChiadoChainId = 10200;
inline constexpr uint64_t kGnosisChainId = 100;

constexpr uint64_t chain_id_from_name(std::string_view name) {
    if (name == "chiado") return kChiadoChainId;
    if (name == "gnosis") return kGnosisChainId;
    return 0;
}

constexpr const char* chain_name_from_id(uint64_t id) {
    if (id == kChiadoChainId) return "chiado";
    if (id == kGnosisChainId) return "gnosis";
    return nullptr;
}
inline constexpr size_t kStreamBytes = 256;
inline constexpr size_t kSlotCount = 64;
inline constexpr size_t kVerifierBytes = 512;

using Stream = std::array<uint8_t, kStreamBytes>;
using Slots = std::array<uint32_t, kSlotCount>;
using VerifierForm = std::array<uint8_t, kVerifierBytes>;

struct BlockRef {
    uint64_t number = 0;
    Bytes32 hash{};
    Bytes32 state_root{};
    bool operator==(const BlockRef&) const = default;
};

struct RangePublics {
    uint64_t chain_id = 0;
    BlockRef anchor;
    BlockRef terminal;
    bool operator==(const RangePublics&) const = default;
};

enum class DecodeError { length, schema, chain, padding, order };
enum class FoldError {
    schema_a, schema_b, chain_a, chain_b, padding_a, padding_b, order_a, order_b,
    number_link, hash_link, state_root_link
};
enum class SlotError { out_of_range };

std::string_view to_string(DecodeError);
std::string_view to_string(FoldError);
std::string_view to_string(SlotError);

Stream encode(const RangePublics&);
std::expected<RangePublics, DecodeError> decode(std::span<const uint8_t> stream, uint64_t expected_chain_id);

Slots to_slots(const Stream&);
Stream to_stream(const Slots&);
// Rejects any value that is not a u32: models out-of-range field elements.
std::expected<Slots, SlotError> from_slots(std::span<const uint64_t> values);

VerifierForm to_verifier_form(const Slots&);
VerifierForm to_verifier_form(const Stream&);

std::expected<Slots, FoldError> fold(const Slots& a, const Slots& b, uint64_t chain_id);

// sha256(programVK || verifier_form || rootC) as a big-endian integer mod r_BN254.
Bytes32 snark_digest(const Bytes32& program_vk, const VerifierForm& form, const Bytes32& root_c);

inline constexpr size_t kProofWords = 24;  // mock proof
inline constexpr size_t kPilfflonkBlake3Words = 211;
inline constexpr size_t kPilfflonkPoseidon1Words = 69;
using ProofWords = std::array<Bytes32, kProofWords>;
extern const Bytes32 kMockProofWord0;
ProofWords mock_proof_words(const Bytes32& digest);

}  // namespace zilk::rollup
