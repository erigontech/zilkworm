// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The storage-trie folds of one RootChecker::check(), run together on other threads.
//
// check() folds the storage trie of every modified account one after another and then
// folds the account trie, whose leaves carry the storage roots. The storage tries do
// not depend on one another, so with --parallel-folds check() defers each fold while
// its merge-walk runs, DeferredFolds folds them all on the node's thread pool, and the
// results are merged back in the order the walk met the accounts. The account trie is
// then folded by the calling thread exactly as before.
//
// A fold reads trie nodes and puts nodes; around that it touches three things that
// were written for one thread, and a worker has its own of each:
//   - the node source. GridMPT reads through DirectState::find_node_at, which counts
//     what it served, remembers hashes it could not find, notes every node it hands
//     out in the witness recorder, and asks a HostBackend that reads mdbx with the
//     calling thread's transaction (a transaction belongs to the thread that began
//     it). A worker folds against a DirectState of its own, empty and attached to a
//     backend of its own (its own read transaction) and to a log in place of the
//     recorder. The log is replayed into the real recorder in the walk's order.
//   - the sink. Each fold puts into a fork of the real sink (NodeSink::fork), joined
//     back in the walk's order, so the write set comes out as the serial pass's.
//   - the state's account and slot tables, which a fold only reads, and nothing
//     writes while the folds run: the calling thread waits for the workers.
// The rest -- keccak's memo, the RLP encoder's buffer -- is thread_local already.
//
// The result of a worker's fold is used only if the fold was clean: nothing failed and
// every node was found by its position, as its parent named it. Anything else (a
// stale position, a node the hash-keyed table had to answer, a missing one, an
// exception) throws the result away and runs the fold again on the calling thread
// against the real state, which is what the serial pass does: its diagnostics, its
// counters, and the recorder entries the pipeline's checks look at are the serial
// pass's own. So a block the parallel path cannot fold cleanly costs the serial time
// plus the wasted work, never a different answer. (That needs a fold that cannot read a
// node to come back as a failure: GridMPT's last loop used to run for ever when the node
// a collapse had to unfold was missing; see calc_root_from_updates.)
//
// Behind a flag (--parallel-folds N), off by default; check() does nothing different
// unless RootChecker::set_parallel_folds() was given a ParallelFolds.

#pragma once

#ifdef HOST_EXEC

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/hash_maps.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/core/types_zz/account.hpp>

namespace silkworm::cmd::state_transition {

//! Slot updates in a block below which its folds stay on the calling thread: waking the
//! pool and merging cost about 0.1 ms and below some size that is more than they save.
//! Measured with 8 workers on synthetic blocks shaped like mainnet's (the per-block log of
//! 2026-10-16: ~650 accounts, ~2,300 slots, ~10 k nodes read): break-even at ~30 updates,
//! 1.3x at 60-110, 1.7x at 570, 1.9x at 2,350 (check() 15.2 -> 8.0 ms), 2.1x at 4,200.
//! 128 leaves a margin; a mainnet block has thousands.
inline constexpr size_t kParallelFoldMinUpdates = 128;

//! Where the storage folds of a check() may run besides the calling thread. dev/ cannot
//! see node/ (tools/lint/check_layering.sh), so the pool and the database arrive as
//! callables.
struct ParallelFolds {
    //! Workers per check. 0 = off.
    unsigned threads{0};
    //! Fewer slot updates than this in the whole block and the folds run on the
    //! calling thread, through the same code.
    size_t min_updates{kParallelFoldMinUpdates};
    //! Runs fn(i) for every i < n on the pool's threads, not the caller's, and returns
    //! when all have returned: ThreadPool::parallel_for. fn does not throw.
    std::function<void(unsigned n, const std::function<void(unsigned)>& fn)> run;
    //! A node source for one worker. Called on that worker's thread and destroyed on it,
    //! because an mdbx read transaction belongs to the thread that began it. Null if one
    //! cannot be had: that worker then takes no fold. It reads as of the block's parent,
    //! as the calling thread's backend does.
    std::function<std::unique_ptr<::zilkworm::HostBackend>()> open_backend;
    //! The recorder the checked DirectState was attached to; DirectState keeps it private.
    ::zilkworm::WitnessSink* recorder{nullptr};
};

//! What the parallel folds did in one check, for the node's log and for tests.
struct FoldStats {
    uint32_t tasks{0};     //!< folds deferred: accounts with storage in the block
    uint32_t parallel{0};  //!< ...of which a worker's result was used
    uint32_t redo{0};      //!< ...a worker's result thrown away, the fold run again here
    uint32_t inlined{0};   //!< ...run here without a worker (a small block, or none reached it)
    uint32_t updates{0};   //!< slot updates in them, the cost the threshold is set against
    uint32_t workers{0};   //!< workers that took part
    uint64_t path_hits{0};  //!< nodes the used workers read by position: DirectState's own counter never sees them
    uint32_t run_us{0};    //!< the workers' wall time, or the folds' when they ran here
    uint32_t merge_us{0};  //!< the merge, including any fold that ran here
};

//! The folds of one check(), collected by its walk and run by finish().
class DeferredFolds {
  public:
    //! Null unless `cfg` asks for parallel folds and this state and sink can have them:
    //! the state must be host-backed (the workers read through a backend) and a sink,
    //! if there is one, must fork.
    static std::unique_ptr<DeferredFolds> make(::zilkworm::DirectState& state,
                                               ::zilkworm::NodeSink* sink,
                                               const ParallelFolds* cfg);
    ~DeferredFolds();
    DeferredFolds(const DeferredFolds&) = delete;
    DeferredFolds& operator=(const DeferredFolds&) = delete;

    //! A fold check() would have run here. `entry` is the index acc_updates will give the
    //! account's leaf, appended later in the same walk step.
    void add(const evmc::address& addr, const ::zilkworm::Account* pa, bool has_existing,
             bool acc_modified, size_t entry);

    //! The walk has appended the leaf of the account added last: whether it is a
    //! read-only proof, which carries no new leaf value.
    void leaf_done(bool readonly) noexcept;

    struct Totals {
        //! A fold run here (inline, or a worker's redone) failed its walk, or an unmodified
        //! account's walk left its root: the check rejects, as its serial walk does.
        bool failed{false};
        unsigned missing_nodes{0};
        uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0};
        FoldStats stats;
    };

    //! Folds everything added, then, in the order added: completes each account's leaf
    //! in `acc_updates`, publishes its root in `storage_roots`, and merges what its fold
    //! put into the sink and noted in the recorder.
    Totals finish(std::vector<::zilkworm::TrieNodeFlat>& acc_updates,
                  ::silkworm::FlatHashMap<evmc::address, evmc::bytes32>& storage_roots);

    struct Impl;  //!< parallel_folds.cpp's; named here so its helpers can take it

  private:
    explicit DeferredFolds(std::unique_ptr<Impl> m);
    std::unique_ptr<Impl> m_;
};

}  // namespace silkworm::cmd::state_transition

#endif  // HOST_EXEC
