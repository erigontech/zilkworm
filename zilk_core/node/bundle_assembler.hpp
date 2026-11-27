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

#include <functional>
#include <memory>
#include <optional>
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

//! Wall time of the last assembly's phases on this thread, in milliseconds, for the
//! per-block log. The code store, the pre-state (with the account resolution) and the node
//! store are built side by side -- the node store on the calling thread, the rest on a helper --
//! so these overlap: code store and pre-state blob are the helper's, `nodes_ms` is the node
//! store's (the nodes listed, ordered and hashed into the store), and `rest_ms` is what the
//! calling thread did after that: waited for the helper, if it was not done, and wrote the
//! envelope. When `rest_ms` is large, which of the two it is shows in the microsecond fields:
//! `nodes_us`, `chain_us` (everything the helper did), `wait_us` (the calling thread blocked on
//! the helper) and `tail_us` (the envelope).
struct AssemblyTiming {
    uint32_t codes_ms{0}, blob_ms{0}, nodes_ms{0}, rest_ms{0};
    uint32_t nodes_us{0}, chain_us{0}, wait_us{0}, tail_us{0};
};
const AssemblyTiming& last_assembly_timing() noexcept;

//! Below this many nodes the assembly runs on the calling thread alone: a helper thread starts
//! cold, which a small block has no node store to hide behind (a mainnet block has ~10k nodes).
inline constexpr size_t kHelperMinNodes = 2500;
//! Test-only override of kHelperMinNodes: 0 always uses the helper, SIZE_MAX never does.
void set_helper_min_nodes_for_test(size_t nodes) noexcept;

//! Build the MFBD envelope. Deterministic: the same logical inputs produce
//! byte-identical output regardless of the order they arrive in (§7.4).
Result<Bytes> assemble_mfbd(BundleInputs&& in);

//! What the code-identity check of the last failed assembly found: the key the
//! entry is filed under, the keccak of the bytes it carries, the length of the
//! bytes, and the addresses (of the pre-state accounts, if any) whose code hash
//! is that key. nullopt until a check has failed (the check runs on the
//! assembler's helper thread; the report crosses back under a mutex, and the
//! last mismatch is the one kept, the caller's own: helpers are joined before
//! the caller reads it).
struct CodeMismatchReport {
    evmc::bytes32 key{};
    evmc::bytes32 keccak_of_bytes{};
    uint32_t len{0};
    std::vector<evmc::address> addresses;
};
std::optional<CodeMismatchReport> last_code_mismatch() noexcept;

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
