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
//
// THE ACCOUNT TRIE (--parallel-account-fold, below the storage folds in this file). The fold
// that follows them -- the account trie, from the previous root, ~4 ms of the engine thread's
// time at the median -- is split over the root's children and folded on the same workers.
// run_account_fold() has the argument for why that gives the serial fold's root, rows and
// witness; in short, a fold of sorted updates is a walk down the trie in key order, the 16
// subtries under a branch root do not see each other, and what does see all of them -- the
// root -- is rebuilt by the merge from what each part left in it. It is used only where that
// holds without a condition: a root that is a branch, and a block that deletes no account.
// Anything else, or a part that fails, is folded serially as before. And before anything of
// the parts is applied the root they give is compared with the one the block names (check()
// passes the header's): a block whose root is not its own -- the only kind answered INVALID,
// and what a bug in the split would look like on a good one -- is folded serially, which then
// decides.

#pragma once

#ifdef HOST_EXEC

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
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

//! Account updates in a block (leaves of the account trie to fold, read-only proofs included) below which its
//! account fold stays on the calling thread. Measured with 8 workers on 8 efficiency cores over a trie of 400,000
//! accounts, the serial fold costs ~4.7 us an update (16 updates: 0.09 ms; 32: 0.18; 64: 0.37; 96: 0.51) and the split
//! (the pool awake) is already faster at 16 (0.07 ms) and 3x at 96 (0.18); with the pool's threads asleep and the caches
//! cold (a 100 ms pause before each fold, as the node has 12 s) it is 0.28 ms against 0.19 at 32 updates, 0.50 against 0.29
//! at 64 and 0.71 against 0.34 at 96. Break-even is below 32; 96 leaves a margin that a block this small has no use for. A
//! mainnet block has ~650.
inline constexpr size_t kParallelAccountFoldMinUpdates = 96;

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
    //! --root-writes-only: the fold that computes the root before the reply notes no
    //! nodes (the witness gets them from the second check, after the reply), so the
    //! workers need not copy what they read into their logs either. Off means: the
    //! logs stay empty, the merge replays nothing, and the DirectState's own note
    //! switch (DirectState::note_nodes) is what keeps the calling thread's reads out
    //! of the recorder. The write set still flows (the sink is untouched by this).
    bool notes{true};
    //! --parallel-account-fold, for this check: also fold the account trie on the workers (run_account_fold). The
    //! workers are the ones above: `threads` of them, `run`, `open_backend`.
    bool account_fold{false};
    //! Fewer account updates than this in the block and its account fold stays on the calling thread.
    size_t account_min_updates{kParallelAccountFoldMinUpdates};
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
    //! The account trie's fold (run_account_fold). `acct_parts` is the number of subtries of the root folded by
    //! workers, 0 when the fold ran on the calling thread, and then `acct_why` says why (AccountFoldWhy). The
    //! workers' node reads are in `path_hits` above, as the storage folds' are.
    uint32_t acct_parts{0};
    uint32_t acct_workers{0};   //!< workers that took part
    uint32_t acct_updates{0};   //!< account updates in the fold
    uint32_t acct_run_us{0};    //!< the workers' wall time
    uint32_t acct_merge_us{0};  //!< the merge: the sink, the recorder, the root
    uint8_t acct_why{0};        //!< AccountFoldWhy; 0 when the fold ran on workers or was not asked for
};

//! Why an account fold that was asked for ran on the calling thread (FoldStats::acct_why).
enum class AccountFoldWhy : uint8_t {
    kNone = 0,
    kSmall,      //!< fewer updates than ParallelFolds::account_min_updates
    kNoWorkers,  //!< no threads, no backend, no recorder, a state that is not host-backed, or a sink that cannot fork
    kRoot,       //!< the root is not a branch with two children and no value (a leaf, an extension, empty, a missing node)
    kDeletion,   //!< an account is deleted in the block: a branch can lose children, and then fold in a different shape
    kOrder,      //!< the updates are not sorted by key, or one is not a 64-nibble key
    kPart,       //!< a part failed or was not clean: its work is thrown away and the whole fold runs here
    kMismatch,   //!< the parts' root is not the one the block names: nothing of them is used, the serial fold decides
};

//! The folds of one check(), collected by its walk and run by finish().
class DeferredFolds {
  public:
    //! Null unless `cfg` asks for parallel folds and this state and sink can have them:
    //! the state must be host-backed (the workers read through a backend) and a sink,
    //! if there is one, must fork. `writes_only` -- the check's -- keeps the workers
    //! from copying the nodes they read into their logs (cfg.notes says the same thing
    //! of the account fold) and leaves read-only slot proofs out of each fold.
    static std::unique_ptr<DeferredFolds> make(::zilkworm::DirectState& state,
                                               ::zilkworm::NodeSink* sink,
                                               const ParallelFolds* cfg,
                                               bool writes_only = false);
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
        bool absent_row{false};  //!< a fold run here met an absent row (GridMPT::absent_row()); see RootCheckResult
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

//! What an account fold that ran on workers hands back, to be what GridMPT::calc_root_from_updates would have
//! returned and counted.
struct AccountFoldOut {
    evmc::bytes32 root{};
    unsigned missing_nodes{0};
    //! Always false today: a part is kept only when its trie counted nothing missing (clean), and a part that did is
    //! folded again, serially, by the caller's own trie. Carried so the sum below stays whole if that changes.
    bool absent_row{false};
    uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0};
};

//! The account trie's fold on the workers of `cfg`, if it can be, and with the serial fold's every effect:
//! the root, the rows and unlinks put into `sink` and their order, the nodes noted into the recorder, and the
//! path counters. `trie` is the account trie's GridMPT, built on `prev_root` and given no update yet (its
//! construction read the root, as the serial fold's does, and that is the only read the calling thread makes);
//! `updates` are sorted by key. `expected_root`, if not null, is the root the block names: the parts' root must be
//! it, or none of their work is used (AccountFoldWhy::kMismatch). Returns true when it did, with `out` and `stats`
//! filled in. Returns false when it did not, and then it has touched nothing -- not `sink`, not the recorder, not
//! `trie` -- so the caller folds serially as it always did; `stats.acct_why` says why.
//!
//! WHY THE SPLIT GIVES THE SERIAL FOLD'S RESULT.
//!  1. GridMPT folds sorted updates in one pass down the trie, a stack of lines from the root to the key it is
//!     at. The 16 children of a branch root are the 16 first nibbles of the keys, and the sorted updates are 16
//!     runs of them, in order. A line of the stack that is below the root belongs to the run of the update that
//!     opened it; nothing in a run reads or writes a line of another run (a seek folds the lines of the run it
//!     leaves, up to but not including the child of the root, which stays until the end; the stack indexes are
//!     only offsets of one another). So the lines, the nodes read, and the rows and unlinks a run produces
//!     are a function of that run, the root's slot for it, and the trie below that slot -- what a GridMPT started
//!     on the same root and given only that run does, and a part is exactly that.
//!  2. The order of the rows. Folding the lines of a run below its child of the root happens when the walk leaves
//!     the run (a part: before it ends); folding the child of the root, which writes its row and unlinks the ref it
//!     replaced, happens in the closing loop, last run first (a part: its own closing loop, the same row). So the
//!     serial order is: the runs' rows below the child, run after run; then the children of the root, last run
//!     first; then the root, written once by the closing encode (zilkworm's fold_line leaves the root to it).
//!     PartSink holds each part's rows of the children of the root apart, and the merge writes them in that order.
//!  3. The root. What the serial walk does with the root is to set the slot of each run's child to the ref that
//!     fold gave it, in the closing loop, and then to fold the root: nothing else changes it -- UNLESS a branch
//!     loses children, because then a fold takes a different shape (a branch with one child left becomes an
//!     extension and merges into its child, an empty one is deleted from its parent, and the order of the runs
//!     decides when each of these happens; the root itself can become a leaf or an extension, or the trie empty).
//!     That is why a block that deletes an account (a leaf update that carries the delete mark) is not split, and
//!     neither is a root that is not a branch of two children or more: with only inserts and changes no branch
//!     ever has fewer children than it began with, none of that can happen, in a subtrie or across them, and
//!     the root is the pre-state's with some slots replaced. The merge builds exactly that and encodes it with
//!     the encoder the fold uses.
//!  4. Bookkeeping that is per walk and so cannot be just added up is made to come out as one walk's: each part
//!     reads the root and folds it, which one walk does once. The merge takes the parts' reads of the root off the
//!     read count (the calling thread's own read, in building `trie`, stands for the walk's) and all but one of
//!     their folds of the root off the path checks (the merge's own fold of it, not counted, stands for that one);
//!     every other counter is a sum.
//! A part whose result is not clean (it failed, a node came by the hash table or from a stale position, a
//! thread could not read, an exception, a row where the shape above does not have one) throws all the parts
//! away: the serial fold then runs, and whatever it reads, says and counts is the serial pass's own.
//!  5. The check against the block's own root. The merged root is computed before anything is written anywhere,
//!     and compared with `expected_root`. A good block's matches; a block whose root is not its own (it is going to
//!     be answered INVALID) or a split that gave a wrong root for a good one does not, and then the parts are
//!     dropped like an unclean one's and the serial fold runs against the real state and sink. So the verdict on
//!     a block is never that of the split alone, and the pipeline needs no second run of the block for it.
//! `trie` reads its root here if it has not yet (zilkworm reads it lazily, at a walk's start): the split inspects
//! the root line (GridMPT::root_view()) before any walk.
bool run_account_fold(::zilkworm::DirectState& state, ::zilkworm::NodeSink* sink, const ParallelFolds& cfg,
                      ::zilkworm::GridMPT<true>& trie, const evmc::bytes32& prev_root,
                      const evmc::bytes32* expected_root, std::span<const ::zilkworm::TrieNodeFlat> updates,
                      FoldStats& stats, AccountFoldOut& out);

}  // namespace silkworm::cmd::state_transition

#endif  // HOST_EXEC
