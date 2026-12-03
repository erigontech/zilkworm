// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>

namespace zilkworm {

inline constexpr uint32_t kInputMagicMFBD = 0x4442464Du;  // "MFBD"
inline constexpr uint32_t kInputMagicEJSN = 0x4E534A45u;  // "EJSN"
// A raw statelessInputBytes blob (EIP-8025): its 2-byte schema id, big-endian on the wire, so the first
// byte is 0x15. No other input magic may start with it.
inline constexpr uint16_t kInputMagicSIB = 0x1501u;

inline constexpr uint32_t kInputVersionMFBD = 1u;
inline constexpr uint32_t kInputVersionEJSN = 1u;

inline constexpr std::size_t kInputHeaderSizeMFBD = 16;
inline constexpr std::size_t kInputHeaderSizeEJSN = 8;

// Per-block flag bits (optional trailing bytes of the blocks section).
inline constexpr uint8_t kBlockFlagExpectInvalid = 0x01;
// An engine record follows the flag bytes for this block.
inline constexpr uint8_t kBlockFlagEngineRecord = 0x02;

// New-payload request data the block RLP does not carry.
struct BlockEngineRecord {
    evmc::bytes32 block_hash;                   // payload.block_hash
    std::span<const uint8_t> versioned_hashes;  // request versioned hashes, 32 bytes each
};

// blob must be declared before direct; direct holds spans into blob.
struct FlatBundle {
    std::span<uint8_t> blob;
    silkworm::Block genesis;
    std::vector<silkworm::ByteView> block_rlps;  // views into blob
    std::vector<silkworm::BlockHeader> ancestors;
#ifdef ZISK
    std::unique_ptr<uint8_t[]> prestate_heap_;  // writable prestate copy
#endif
    DirectState direct;
    std::string_view network;
    std::span<const uint8_t> block_flags;  // empty when absent
    std::vector<std::optional<BlockEngineRecord>> engine_records;  // per block; empty when absent
    std::vector<silkworm::ByteView> ancestor_rlps;  // raw ancestor header RLPs, views into blob
    bool ancestors_well_formed{true};  // every ancestor entry is one header RLP with no trailing bytes

    FlatBundle(const FlatBundle&) = delete;
    FlatBundle& operator=(const FlatBundle&) = delete;
    FlatBundle(FlatBundle&&) noexcept = default;

    FlatBundle(std::span<uint8_t> blob_in,
               silkworm::Block&& genesis_in,
               std::vector<silkworm::ByteView>&& block_rlps_in,
               std::vector<silkworm::BlockHeader>&& ancestors_in,
               size_t prestate_off, size_t prestate_size,
               size_t nodestore_off, size_t nodestore_size,
               size_t network_off, size_t network_size) noexcept;
};

#if defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32
// FlatBundle::direct precedes the buffers whose phase DirectState's size keeps (see DirectState::ancestors_pad_).
static_assert(sizeof(FlatBundle) % 16 == 0, "keep the rv32 guest's FlatBundle a multiple of 16 bytes, see DirectState::ancestors_pad_");
#endif

inline constexpr uint32_t kFlatBundleMagic   = 0x444E4246u;  // 'FBND'
inline constexpr uint32_t kFlatBundleVersion = 14u;
struct alignas(8) FlatBundleHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t genesis_rlp_off;       uint32_t genesis_rlp_size;
    uint32_t blocks_rlp_off;        uint32_t blocks_rlp_size;
    uint32_t ancestors_rlp_off;     uint32_t ancestors_rlp_size;
    uint32_t direct_state_off;      uint32_t direct_state_size;
    uint32_t node_store_off;        uint32_t node_store_size;
    uint32_t network_off;           uint32_t network_size;
};
static_assert(std::is_trivially_copyable_v<FlatBundleHeader>);
static_assert(sizeof(FlatBundleHeader) == 56);

std::optional<FlatBundle> load_flat_bundle(std::span<uint8_t> blob);

std::vector<uint8_t> build_flat_bundle(
    silkworm::ByteView genesis_rlp,
    std::span<const silkworm::ByteView> block_rlps,
    silkworm::ByteView ancestors_rlp,
    const std::vector<uint8_t>& direct_state_blob,
    const std::vector<uint8_t>& node_store_blob,
    std::string_view network,
    std::span<const uint8_t> block_flags = {},
    std::span<const std::optional<BlockEngineRecord>> engine_records = {});

#ifdef HOST_EXEC
// Host only: the guest loads bundles and never writes one, so none of this is compiled there.
//
// build_flat_bundle() fills a zero-initialised vector, which the node's assembler then copied into
// the MFBD envelope: the whole witness (~9 MB) written, zero-filled and copied twice over. These two
// build the same bytes in a buffer the caller has already sized, so the envelope is written once.

//! Size of the bundle build_flat_bundle() returns for the same arguments.
size_t flat_bundle_size(size_t genesis_size,
                        std::span<const silkworm::ByteView> block_rlps,
                        size_t ancestors_size,
                        size_t direct_state_size,
                        size_t node_store_size,
                        size_t network_size,
                        size_t block_flags_size = 0) noexcept;

//! Writes into `out` exactly the bytes build_flat_bundle() returns for the same arguments. `out` must
//! be flat_bundle_size() long (false and nothing written otherwise); what it held before does not
//! matter: every byte is written, the alignment gaps as zeros.
[[nodiscard]] bool write_flat_bundle(
    std::span<uint8_t> out,
    silkworm::ByteView genesis_rlp,
    std::span<const silkworm::ByteView> block_rlps,
    silkworm::ByteView ancestors_rlp,
    std::span<const uint8_t> direct_state_blob,
    std::span<const uint8_t> node_store_blob,
    std::string_view network,
    std::span<const uint8_t> block_flags = {}) noexcept;
#endif  // HOST_EXEC

}  // namespace zilkworm
