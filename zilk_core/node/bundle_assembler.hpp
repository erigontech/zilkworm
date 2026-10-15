// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Recorder -> MFBD. See docs/host-exec/impl/07-bundle-assembler.md.
//
// The algorithm is not new: json_witness_to_flat_bundle.cpp:250-412 already
// performs exactly this sequence. This is that sequence made callable.
//
// PLACEMENT NOTE. The impl doc puts this in core/types_zz/ so the CLI converter
// and the node share one implementation. It lives in node/ for now because
// adding a translation unit to silkworm_types_zz or silkworm_dev would add
// object code to the *guest* link, and the guest-ELF invariance check (unit 14
// §14.3) cannot run on this machine -- there is no RISC-V/SP1 toolchain here to
// prove the ELF is unchanged. Move it to core/types_zz and rewire the CLI
// converter (§7.5) on a machine where `make z6m_guest` runs, so the claim can be
// checked rather than asserted.

#pragma once

#include <string_view>
#include <vector>

#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/witness_recorder.hpp>

namespace zilkworm::host {

struct BundleInputs {
    std::vector<::zilkworm::DirectState::AccountInfo> accounts;  // present accounts only
    std::vector<std::pair<evmc::bytes32, Bytes>> codes;          // code_hash -> bytecode
    std::vector<std::pair<evmc::bytes32, Bytes>> nodes;          // node_hash -> RLP
    std::vector<BlockHeader> ancestors;                          // ascending; back() is the parent
    std::vector<Bytes> block_rlps;
    Bytes genesis_rlp;
    std::string network{"Mainnet"};
    std::vector<uint8_t> block_flags;
};

//! Wall time of the last assembly's phases on this thread, in milliseconds,
//! for the per-block log: code store, account resolution + pre-state blob,
//! node store, the rest (ancestors, bundle, envelope).
struct AssemblyTiming {
    uint32_t codes_ms{0}, blob_ms{0}, nodes_ms{0}, rest_ms{0};
};
const AssemblyTiming& last_assembly_timing() noexcept;

//! Build the MFBD envelope. Deterministic: the same logical inputs produce
//! byte-identical output regardless of the order they arrive in (§7.4).
Result<Bytes> assemble_mfbd(BundleInputs&& in);

//! Project a recorder into BundleInputs and assemble.
//!
//! Two things this does that the recorder deliberately does not:
//!   - omits accounts that were read but absent (§6.4) -- including them as
//!     zero-valued records would make check_root emit a leaf for a
//!     non-existent account and produce a wrong root;
//!   - drops zero-valued slots, which are proofs of absence with no pre-trie
//!     leaf, while keeping them during execution where unit 05 needs them.
Result<Bytes> assemble_from_recorder(WitnessRecorder&, ByteView block_rlp,
                                     ByteView genesis_rlp,
                                     const std::vector<BlockHeader>& ancestors,
                                     std::string_view network);

}  // namespace zilkworm::host
