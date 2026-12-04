// SPDX-License-Identifier: Apache-2.0
#include "public_values.hpp"

#include <algorithm>
#include <cstring>

#include <evmone_precompiles/sha256.hpp>
#include <intx/intx.hpp>

namespace zilk::rollup {
namespace {

// vectors constants.bn254_r, from zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:31-32
constexpr const char* kBn254R = "21888242871839275222246405745257275088548364400416034343698204186575808495617";

constexpr size_t kChain = 1, kAnchorNumber = 3, kAnchorHash = 5, kAnchorRoot = 13;
constexpr size_t kTerminalNumber = 21, kTerminalHash = 23, kTerminalRoot = 31, kPaddingFirst = 39;

void put32(Stream& s, size_t slot, uint32_t v) {
    for (size_t i = 0; i < 4; ++i) s[4 * slot + i] = static_cast<uint8_t>(v >> (8 * i));
}

uint32_t get32(std::span<const uint8_t> s, size_t slot) {
    uint32_t v = 0;
    for (size_t i = 0; i < 4; ++i) v |= static_cast<uint32_t>(s[4 * slot + i]) << (8 * i);
    return v;
}

void put64(Stream& s, size_t slot, uint64_t v) {
    put32(s, slot, static_cast<uint32_t>(v));
    put32(s, slot + 1, static_cast<uint32_t>(v >> 32));
}

uint64_t get64(const Slots& s, size_t slot) { return s[slot] | static_cast<uint64_t>(s[slot + 1]) << 32; }

void put_bytes(Stream& s, size_t slot, const Bytes32& b) { std::copy(b.begin(), b.end(), s.begin() + 4 * slot); }

Bytes32 get_bytes(std::span<const uint8_t> s, size_t slot) {
    Bytes32 b;
    std::copy_n(s.begin() + static_cast<std::ptrdiff_t>(4 * slot), 32, b.begin());
    return b;
}

bool slot_range_equal(const Slots& a, size_t first_a, const Slots& b, size_t first_b, size_t n) {
    return std::equal(a.begin() + first_a, a.begin() + first_a + n, b.begin() + first_b);
}

bool padding_zero(const Slots& s) {
    return std::all_of(s.begin() + kPaddingFirst, s.end(), [](uint32_t v) { return v == 0; });
}

}  // namespace

std::string_view to_string(DecodeError e) {
    switch (e) {
        case DecodeError::length: return "length";
        case DecodeError::schema: return "schema";
        case DecodeError::chain: return "chain";
        case DecodeError::padding: return "padding";
        case DecodeError::order: return "order";
    }
    return "unknown";
}

std::string_view to_string(FoldError e) {
    switch (e) {
        case FoldError::schema_a: return "schema_a";
        case FoldError::schema_b: return "schema_b";
        case FoldError::chain_a: return "chain_a";
        case FoldError::chain_b: return "chain_b";
        case FoldError::padding_a: return "padding_a";
        case FoldError::padding_b: return "padding_b";
        case FoldError::order_a: return "order_a";
        case FoldError::order_b: return "order_b";
        case FoldError::number_link: return "number_link";
        case FoldError::hash_link: return "hash_link";
        case FoldError::state_root_link: return "state_root_link";
    }
    return "unknown";
}

std::string_view to_string(SlotError) { return "slot_range"; }

Stream encode(const RangePublics& p) {
    Stream s{};
    put32(s, 0, kSchemaV1);
    put64(s, kChain, p.chain_id);
    put64(s, kAnchorNumber, p.anchor.number);
    put_bytes(s, kAnchorHash, p.anchor.hash);
    put_bytes(s, kAnchorRoot, p.anchor.state_root);
    put64(s, kTerminalNumber, p.terminal.number);
    put_bytes(s, kTerminalHash, p.terminal.hash);
    put_bytes(s, kTerminalRoot, p.terminal.state_root);
    return s;
}

Slots to_slots(const Stream& s) {
    Slots out{};
    for (size_t k = 0; k < kSlotCount; ++k) out[k] = get32(s, k);
    return out;
}

Stream to_stream(const Slots& slots) {
    Stream s{};
    for (size_t k = 0; k < kSlotCount; ++k) put32(s, k, slots[k]);
    return s;
}

std::expected<Slots, SlotError> from_slots(std::span<const uint64_t> values) {
    Slots out{};
    if (values.size() != kSlotCount) return std::unexpected(SlotError::out_of_range);
    for (size_t k = 0; k < kSlotCount; ++k) {
        if (values[k] > UINT32_MAX) return std::unexpected(SlotError::out_of_range);
        out[k] = static_cast<uint32_t>(values[k]);
    }
    return out;
}

std::expected<RangePublics, DecodeError> decode(std::span<const uint8_t> stream, uint64_t expected_chain_id) {
    if (stream.size() != kStreamBytes) return std::unexpected(DecodeError::length);
    Stream s;
    std::copy(stream.begin(), stream.end(), s.begin());
    const Slots slots = to_slots(s);
    if (slots[0] != kSchemaV1) return std::unexpected(DecodeError::schema);
    if (get64(slots, kChain) != expected_chain_id) return std::unexpected(DecodeError::chain);
    if (!padding_zero(slots)) return std::unexpected(DecodeError::padding);
    RangePublics p;
    p.chain_id = get64(slots, kChain);
    p.anchor = {get64(slots, kAnchorNumber), get_bytes(s, kAnchorHash), get_bytes(s, kAnchorRoot)};
    p.terminal = {get64(slots, kTerminalNumber), get_bytes(s, kTerminalHash), get_bytes(s, kTerminalRoot)};
    if (p.anchor.number >= p.terminal.number) return std::unexpected(DecodeError::order);
    return p;
}

VerifierForm to_verifier_form(const Slots& slots) {
    VerifierForm f{};
    for (size_t k = 0; k < kSlotCount; ++k)
        for (size_t i = 0; i < 4; ++i) f[8 * k + i] = static_cast<uint8_t>(slots[k] >> (8 * i));
    return f;
}

VerifierForm to_verifier_form(const Stream& s) { return to_verifier_form(to_slots(s)); }

namespace {

std::expected<void, FoldError> check_side(const Slots& s, uint64_t chain_id, bool is_a) {
    auto pick = [is_a](FoldError a, FoldError b) { return is_a ? a : b; };
    if (s[0] != kSchemaV1) return std::unexpected(pick(FoldError::schema_a, FoldError::schema_b));
    if (get64(s, kChain) != chain_id) return std::unexpected(pick(FoldError::chain_a, FoldError::chain_b));
    if (!padding_zero(s)) return std::unexpected(pick(FoldError::padding_a, FoldError::padding_b));
    if (get64(s, kAnchorNumber) >= get64(s, kTerminalNumber))
        return std::unexpected(pick(FoldError::order_a, FoldError::order_b));
    return {};
}

}  // namespace

std::expected<Slots, FoldError> fold(const Slots& a, const Slots& b, uint64_t chain_id) {
    if (auto r = check_side(a, chain_id, true); !r) return std::unexpected(r.error());
    if (auto r = check_side(b, chain_id, false); !r) return std::unexpected(r.error());
    if (get64(a, kTerminalNumber) != get64(b, kAnchorNumber)) return std::unexpected(FoldError::number_link);
    if (!slot_range_equal(a, kTerminalHash, b, kAnchorHash, 8)) return std::unexpected(FoldError::hash_link);
    if (!slot_range_equal(a, kTerminalRoot, b, kAnchorRoot, 8)) return std::unexpected(FoldError::state_root_link);
    Slots out = a;
    std::copy(b.begin() + kTerminalNumber, b.begin() + kPaddingFirst, out.begin() + kTerminalNumber);
    return out;
}

Bytes32 snark_digest(const Bytes32& program_vk, const VerifierForm& form, const Bytes32& root_c) {
    std::array<uint8_t, 32 + kVerifierBytes + 32> in;
    std::copy(program_vk.begin(), program_vk.end(), in.begin());
    std::copy(form.begin(), form.end(), in.begin() + 32);
    std::copy(root_c.begin(), root_c.end(), in.begin() + 32 + kVerifierBytes);
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(in.data()),
                           in.size());
    static const intx::uint256 r = intx::from_string<intx::uint256>(kBn254R);
    intx::uint256 big = 0;
    for (uint8_t byte : h) big = (big << 8) | byte;
    const intx::uint256 v = big % r;
    Bytes32 out;
    for (size_t i = 0; i < 32; ++i) out[31 - i] = static_cast<uint8_t>(v[i / 8] >> (8 * (i % 8)));
    return out;
}

// vectors constants.mock_proof_word0: ASCII "GNL3-MOCK-PROOF-V1", left-aligned
const Bytes32 kMockProofWord0 = [] {
    Bytes32 w{};
    constexpr std::string_view tag = "GNL3-MOCK-PROOF-V1";
    std::memcpy(w.data(), tag.data(), tag.size());
    return w;
}();

ProofWords mock_proof_words(const Bytes32& digest) {
    ProofWords w{};
    w[0] = kMockProofWord0;
    w[1] = digest;
    return w;
}

}  // namespace zilk::rollup
