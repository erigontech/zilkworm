// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Ports for the host-execution path. Defined in core/ and implemented in node/.
//
// docs/host-exec/impl/00-interfaces.md §0.7 says a core/ header may reference HostDb and
// WitnessRecorder "only as forward-declared pointers". A forward declaration is
// enough to *hold* a pointer but not to *call* through one, and direct_state.cpp
// must call. Abstract interfaces are the resolution that keeps the layering rule
// intact: core/ owns the port, node/ owns the adapter, and nothing under core/
// ever includes mdbx.
//
// The virtual call sits on the DB-miss path only -- behind it is an mdbx lookup,
// so the dispatch is free in relative terms. Nothing on the hot path (a blob
// hit, an overlay hit) goes near it.

#pragma once

#ifdef HOST_EXEC

#include <expected>
#include <memory>
#include <optional>
#include <utility>
#include <span>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/trie_zz/trie_fault.hpp>
#include <zilk_core/core/types_zz/account.hpp>

namespace zilkworm {

using ::silkworm::ByteView;

//! Read side: serves what the witness blob would have served.
struct HostBackend {
    virtual ~HostBackend() = default;

    //! Fills `out` with the account as of the parent block and returns true, or
    //! returns false if the account does not exist. Implementations must stamp
    //! out.acc_rlp_buf with the PRE-block leaf RLP (unit 03 §3.3, seam A).
    virtual bool get_account(const evmc::address&, Account& out) const noexcept = 0;

    //! Pre-block slot value; false when the slot is absent. An absent slot is
    //! still recorded by the caller: the read has to be provable.
    virtual bool get_storage(const evmc::address&, const evmc::bytes32& key,
                             evmc::bytes32& out) const noexcept = 0;

    //! Bytecode by hash. The returned view must stay valid for the block. `held`, when given, is the shared body the
    //! view points into if the backend holds one: the caller may keep that instead of copying the bytes (it is
    //! content-addressed and immutable, so the two are the same bytes). Left null when the view is the backend's own
    //! (an mdbx row) or the backend does not say.
    virtual ByteView get_code(const evmc::bytes32& code_hash,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept = 0;

    //! Trie node by hash. Every hit here is a pre-block node by construction --
    //! a node created during the block is folded into its parent and never
    //! unfolded from the store again (unit 04 §4.1).
    virtual std::optional<ByteView> get_node(const evmc::bytes32&) const noexcept = 0;

    //! Path-keyed node read (unit 17). Returns the row's stored hash with its
    //! RLP so the caller can check it against the reference it followed -- the
    //! hash is no longer the key, so it becomes the integrity check.
    //!
    //! Defaulted to "absent" rather than pure virtual: a backend with no
    //! path-keyed table is a legitimate configuration, and every caller already
    //! has to handle a miss.
    virtual std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& /*owner*/,
                std::span<const uint8_t> /*path*/) const noexcept {
        return std::nullopt;
    }

    //! get_node_at with the reason of a miss: absent (no row answered) or corrupt (a row is there and is not
    //! the node the reference named). Defaulted to the optional form so a backend with no way to tell keeps
    //! its misses absent.
    virtual std::expected<std::pair<evmc::bytes32, ByteView>, TrieFault>
    node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept {
        if (auto row = get_node_at(owner, path)) return *row;
        return std::unexpected(TrieFault::absent);
    }
};

//! Capture side. First-write-wins on every method: a second observation of the
//! same key during a block is a post-write value and must not overwrite the
//! pre-block one (unit 06 §6.2, seam B).
struct WitnessSink {
    virtual ~WitnessSink() = default;
    virtual void note_account(const evmc::address&, const Account& pre) noexcept = 0;
    virtual void note_absent_account(const evmc::address&) noexcept = 0;
    virtual void note_storage(const evmc::address&, const evmc::bytes32& key,
                              const evmc::bytes32& pre_value) noexcept = 0;
    virtual void note_code(const evmc::bytes32& code_hash, ByteView) noexcept = 0;
    virtual void note_node(const evmc::bytes32& hash, ByteView rlp) noexcept = 0;
    //! note_code for a body the caller holds shared (immutable, content-addressed): a sink that must keep the bytes
    //! may keep this instead of a copy. Same first-write-wins; the default copies, as note_code does.
    virtual void note_code_owned(const evmc::bytes32& code_hash, const std::shared_ptr<const Bytes>& code) noexcept {
        note_code(code_hash, ByteView{code->data(), code->size()});
    }
    //! note_storage for a run of slots of one account whose keys the caller already deduplicated (the state's own
    //! probed mark gates every slot note of the block). A sink that resolves the account's record per call may
    //! resolve it once in the begin and write the run with no second lookup; the pointer it keeps is used only
    //! until the next begin. The default has no shortcut.
    virtual void note_storage_run_begin(const evmc::address&) noexcept {}
    virtual void note_storage_run(const evmc::address& a, const evmc::bytes32& key,
                                  const evmc::bytes32& pre_value) noexcept {
        note_storage(a, key, pre_value);
    }
    //! note_node for bytes the caller has no use for any more: a sink that copies what it is given may keep these instead. The
    //! parallel folds' workers copy the nodes they read on their own threads and hand them over, so that the one thread that
    //! merges them does not copy each a second time. Same first-write-wins; the default copies, as note_node does.
    virtual void adopt_node(const evmc::bytes32& hash, Bytes&& rlp) noexcept { note_node(hash, ByteView{rlp.data(), rlp.size()}); }
};

}  // namespace zilkworm

#endif  // HOST_EXEC
