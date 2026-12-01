// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Post-block state-root computation, lifted out of StateTransition so the
// envelope runner (guest) and the witness-generator node (host) drive one
// implementation.
//
// This matters more than ordinary code hygiene. The completeness argument for
// a host-generated witness is: the host runs *the same function* over the same
// update set from the same previous root, so GridMPT unfolds the same set of
// trie nodes, so the nodes the host read from its DB are exactly the nodes the
// guest will need. A second implementation for the host path would leave every
// test passing while quietly producing witnesses that do not prove.
//
// See docs/host-exec/design-host-exec-node.md §5.2 and docs/host-exec/impl/05-root-checker.md.

#pragma once

#include <evmc/evmc.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/core/types/block.hpp>
#ifdef HOST_EXEC
#include <zilk_core/dev/parallel_folds.hpp>
#endif

namespace silkworm::cmd::state_transition {

using ::silkworm::BlockHeader;
using ::zilkworm::DirectState;

struct RootCheckResult {
    //! Computed root equals the header's state root.
    bool ok{false};

    //! The root this check derived. Meaningful even when !ok -- that is the
    //! value that disagreed.
    evmc::bytes32 computed_root{};

    //! Parent block's state root, the anchor the walk started from. The
    //! envelope runner commits the first one seen as the proof's pre-state
    //! root.
    evmc::bytes32 prev_root{};

    //! True once the walk reached the point where prev_root is read. False when
    //! the check bailed earlier (the created/existing hash clash), which is
    //! exactly when the caller must not anchor the proof on prev_root.
    bool prev_root_valid{false};

    //! Summed GridMPT::missing_count(): trie nodes referenced by hash that the
    //! node source could not supply. Non-zero means the *witness or database*
    //! is incomplete, which is a different failure from a block that is simply
    //! invalid -- the host path must not answer a consensus client INVALID on
    //! account of its own missing data.
    unsigned missing_nodes{0};
    //! Some fold met an absent row (missing_nodes also counts a malformed one); with both in one check absent wins: kTrieNodeMissing.
    bool absent_row{false};

#ifdef HOST_EXEC
    //! A walk failed with every node it asked for found: a value the store's flat state gave (a pre-value, a claim
    //! of absence) that its own trie does not bind, or an unmodified account's storage root that moved. On the host
    //! that is the store disagreeing with itself, never the block (the header's root was not compared): like
    //! missing_nodes, an internal fault, not INVALID.
    bool walk_failed{false};
    //! Summed GridMPT path-reconstruction cross-checks (unit 17 §17.5 stage 1).
    //! `mismatch`/`bad_walk` must be zero: they mean path_to() does not name the
    //! node being read, and every later stage keys the store off that path.
    uint64_t path_checks{0};
    //! Wall time of the storage-trie folds and of the account-trie fold.
    uint32_t storage_ms{0};
    uint32_t account_ms{0};
    //! The two spans above in microseconds.
    uint32_t storage_us{0};
    uint32_t account_us{0};
    uint32_t tail_us{0};  //!< end of the account fold to the return; the six spans below add up to it exactly
    uint32_t tail_pre_us{0}, tail_print_us{0}, tail_absent_us{0}, tail_rlp_us{0}, tail_journal_us{0}, tail_recovery_us{0};
    //! The walk itself was wrong. Must be zero -- unit 17 keys the store off it.
    uint64_t path_walk_bad{0};
    //! GridLine::consumed contradicted its own parent. A pre-existing fold
    //! bookkeeping drift, not a path fault; tracked so it cannot hide inside a
    //! single "path failures" number.
    uint64_t path_consumed_drift{0};
    //! What --parallel-folds did in this check; all zero when the storage folds ran
    //! one after another on the calling thread.
    FoldStats folds;
#endif
};

class RootChecker {
  public:
    explicit RootChecker(DirectState& state) noexcept : direct_state_{state} {}

#ifdef HOST_EXEC
    //! Collect the node write set of this check. Null means "not collecting",
    //! which is every read-only root check. Applies to the account trie and to
    //! every per-account storage trie -- both fold through fold_line.
    void set_node_sink(::zilkworm::NodeSink* s) noexcept { node_sink_ = s; }

    //! Keep the change journal after the check instead of clearing it.
    //!
    //! check() ends by clearing the journal, which is right for the guest: a
    //! multi-block bundle starts each block from a clean slate. The node,
    //! though, *is* the journal's consumer -- collect_write_set reads
    //! changed_addresses_journal() / changed_storage_journal() to build the
    //! rows to commit, and it has to run after the check because the
    //! authoritative storage roots do not exist until the check computes them.
    //! Without this the write set comes out empty and the block commits
    //! nothing, which shows up as "Pre value mismatch in existing leaf" one
    //! block later.
    void retain_journal(bool v) noexcept { retain_journal_ = v; }

    //! Post-block storage root per account, as used in that account's trie leaf.
    //!
    //! This is the ONLY correct source for the value the flat accounts table
    //! must store. DirectState::account_storage_root() rebuilds the trie from
    //! overflow_slots_, which on the host path holds only the slots the block
    //! touched -- so it silently drops untouched storage and returns a root for
    //! a trie that does not exist. Account::storage_root is not updated by
    //! execution at all. Both produce a wrong row that fails the NEXT block
    //! (seam D).
    const ::silkworm::FlatHashMap<evmc::address, evmc::bytes32>&
    computed_storage_roots() const noexcept { return storage_roots_; }

    //! Fold the storage tries of check() on other threads (parallel_folds.hpp). Null,
    //! the default, runs them one after another here, as before. Same root, same write
    //! set, same witness either way; `p` must outlive the check.
    void set_parallel_folds(const ParallelFolds* p) noexcept { parallel_ = p; }

    //! --root-writes-only: fold only the keys the block writes, and note no nodes.
    //!
    //! The walk leaves out every update that changes nothing -- a read-only
    //! account's leaf (a db-resident, unmodified account) and a read-only
    //! slot's (a slot the block read and did not write: not in the change
    //! journal) -- and the storage fold of an account with no written slot.
    //! Those updates exist to prove pre-values and to make the fold read the
    //! nodes the witness will carry; they replace nothing, so the root, and
    //! every row the fold puts (fold_line emits only for a modified line), are
    //! exactly what they were. What the witness needs of them -- the node
    //! reads and the checks they make -- runs after the reply instead, in a
    //! second check with the flag off (block_pipeline.cpp); a read-only
    //! pre-value the flat state got wrong is then caught there rather than
    //! before the reply. The DirectState's own note switch (note_nodes) must
    //! be off for the first check and on for the second.
    void set_writes_only(bool v) noexcept { writes_only_ = v; }

    //! No later check on this state, and nothing else reads its cached leaf RLP after this one: the stamp is skipped.
    void set_last_check(bool v) noexcept { last_check_ = v; }
#endif

    RootChecker(const RootChecker&) = delete;
    RootChecker& operator=(const RootChecker&) = delete;

    //! Full check: merge-walk the pre-state and created account sets, rebuild
    //! every touched storage trie, then fold the account trie from prev_root.
    RootCheckResult check(BlockHeader& header, evmc_revision rev);

    //! Incremental check used for every block after a bundle's first, where the
    //! whole account set is re-hashed with HashBuilder instead of folded.
    //! The host path never calls this (one block per DirectState).
    RootCheckResult check_incremental(BlockHeader& header);

  private:
    DirectState& direct_state_;
#ifdef HOST_EXEC
    ::zilkworm::NodeSink* node_sink_{nullptr};
    bool retain_journal_{false};
    ::silkworm::FlatHashMap<evmc::address, evmc::bytes32> storage_roots_;
    const ParallelFolds* parallel_{nullptr};
    bool writes_only_{false};
    bool last_check_{false};
#endif
};

}  // namespace silkworm::cmd::state_transition
