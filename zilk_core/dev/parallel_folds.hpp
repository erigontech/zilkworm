// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The storage-trie folds of one RootChecker::check(), run together on other threads (--parallel-folds N, off by default).
//
// With the flag, check() defers each storage fold while its merge-walk runs, DeferredFolds folds them on the node's thread pool and the
// results merge back in walk order; the account trie is then folded by the calling thread. A worker has its own node source (a
// DirectState on its own backend and read transaction, with a log replayed into the real recorder in walk order), a forked sink
// (NodeSink::fork, joined in walk order) and shares only read-only state; thread_local covers keccak's memo and the RLP buffer.
//
// A worker's result is used only if clean (nothing failed, every node found by position as its parent named it). Anything else
// re-runs the fold on the calling thread against the real state, so the answer, diagnostics and counters are the serial pass's.
// A fold that cannot read a node must come back as a failure (see calc_root_from_updates).
//
// Early folds (--early-storage-fold): a fold made before the check from a copy of the slots (FoldSlots); docs/host-exec/early-fold.md.
//
// Account trie (--parallel-account-fold): the fold from the previous root is split over the root's children on the same workers
// and used only for a branch root and a block that deletes no account; the merged root is compared with the header's before
// anything is applied, else the serial fold decides. Argument: docs/host-exec/parallel-account-fold.md.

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
//! Measured with 8 workers on mainnet-shaped synthetic blocks (~650 accounts, ~2,300 slots, ~10 k nodes read):
//! break-even at ~30 updates, 1.9x at 2,350 (check() 15.2 -> 8.0 ms). 128 leaves a margin; a mainnet block has thousands.
inline constexpr size_t kParallelFoldMinUpdates = 128;

//! Account updates in a block (leaves of the account trie to fold, read-only proofs included) below which its
//! account fold stays on the calling thread. Measured with 8 workers on 8 efficiency cores over a trie of 400,000
//! accounts, the serial fold costs ~4.7 us an update (16 updates: 0.09 ms; 32: 0.18; 64: 0.37; 96: 0.51) and the split
//! (the pool awake) is already faster at 16 (0.07 ms) and 3x at 96 (0.18); with the pool's threads asleep and the caches
//! cold (a 100 ms pause before each fold, as the node has 12 s) it is 0.28 ms against 0.19 at 32 updates, 0.50 against 0.29
//! at 64 and 0.71 against 0.34 at 96. Break-even is below 32; 96 leaves a margin that a block this small has no use for. A
//! mainnet block has ~650.
inline constexpr size_t kParallelAccountFoldMinUpdates = 96;

//! The slots one account's storage fold reads, copied between two transactions so that another thread can fold them.
struct FoldSlots {
    //! `in_init`: the slot is in the block's pre-values; `in_cur`: a value was written to it.
    struct Row {
        evmc::bytes32 key{}, init{}, cur{};
        bool in_init{false}, in_cur{false};
    };
    evmc::address addr{};
    evmc::bytes32 storage_root{};  //!< the account record's, pre-block
    std::vector<Row> rows;         //!< the written keys (change journal) in no order
    //! False when no copy can stand in for the state: no record, deleted, witness slots, absent reads, no written slot.
    static bool capture(const ::zilkworm::DirectState& state, const evmc::address& addr, FoldSlots& out);
    //! --fold-parts: `in`'s rows by the first nibble of keccak(key), nibble order, `nibs[i]` parts[i]'s; nibbles whose rows
    //! make no update are left out (no run of the serial walk). False: < 2 parts.
    static bool split(const FoldSlots& in, std::vector<FoldSlots>& parts, std::vector<uint8_t>& nibs);
};

//! Written slots from which an early storage fold runs as parts (--fold-parts).
inline constexpr size_t kFoldPartsMinSlots = 64;

//! What an early fold hands the check in place of its own fold.
struct EarlyResult {
    evmc::bytes32 root{};
    uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0}, path_hits{0};
    std::unique_ptr<::zilkworm::NodeSink> sink;  //!< a sealed fork of the check's sink, null if it had none
    uint32_t run_us{0};                          //!< the fold's wall time on its thread
};

//! One part of an early storage fold: the rows of one first nibble, folded over the account's whole pre-block root.
struct PartResult {
    uint8_t nib{0};
    ::zilkworm::GridMPT<true>::RootView rv;      //!< the root after the part's fold
    std::unique_ptr<::zilkworm::NodeSink> sink;  //!< a sealed RunSink over a fork of the check's sink; null if none
    uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0}, path_hits{0};
    uint32_t run_us{0};
};

//! Clean parts (one per nibble with a row, nibble order) into the serial fold's result: root, sink rows and their order,
//! counters. False: use nothing, fold serially. `parent` only forks. Why it is the serial fold: docs/host-exec/early-fold.md.
bool combine_parts(const evmc::address& addr, std::span<PartResult> parts, ::zilkworm::NodeSink* parent,
                   EarlyResult& out) noexcept;

//! One thread's early folds, on a state of its own over `backend` (made and destroyed on that thread).
class EarlyFoldWorker {
  public:
    explicit EarlyFoldWorker(std::unique_ptr<::zilkworm::HostBackend> backend);
    //! Over a backend owned elsewhere and read on this thread only (the engine's, for the parts it runs).
    explicit EarlyFoldWorker(const ::zilkworm::HostBackend& backend);
    ~EarlyFoldWorker();
    EarlyFoldWorker(const EarlyFoldWorker&) = delete;
    EarlyFoldWorker& operator=(const EarlyFoldWorker&) = delete;
    //! True with `out` filled in if the fold was clean (as a worker's is); false: use nothing of it. `parent`: the check's sink.
    bool run(const FoldSlots& in, ::zilkworm::NodeSink* parent, EarlyResult& out) noexcept;
    //! One part: `in` holds only nibble `nib`'s rows; `last`: the highest nibble split. True with `out` filled in if clean.
    bool run_part(const FoldSlots& in, uint8_t nib, bool last, ::zilkworm::NodeSink* parent, PartResult& out) noexcept;

  private:
    struct Impl;
    std::unique_ptr<Impl> m_;
};

//! Where DeferredFolds::finish looks for folds made before the check; called on the checking thread.
class EarlyFoldSource {
  public:
    virtual ~EarlyFoldSource() = default;
    enum Claim : uint8_t { kNone = 0, kReady = 1, kRunning = 2 };
    //! kReady or kRunning (take() waits): a fold made from the account's final slots; kNone: fold it now.
    virtual Claim claim(const evmc::address& addr) noexcept = 0;
    //! The fold claim() named; null if it was unclean.
    virtual std::unique_ptr<EarlyResult> take(const evmc::address& addr) noexcept = 0;
};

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
    //! --log-detail: each part's worker times its fold with the AcctMeter; off, it reads no clock.
    bool acct_meter{false};
    //! --log-detail: each storage fold's worker times its fold with the StorMeter; off, it reads no clock.
    bool stor_meter{false};
    //! Fewer account updates than this in the block and its account fold stays on the calling thread.
    size_t account_min_updates{kParallelAccountFoldMinUpdates};
    //! --acct-fold-deletes: a block that deletes an account is split too; only with `notes` off.
    bool account_fold_deletes{false};
    //! Folds made before the check; used only with `notes` off (they note no nodes).
    EarlyFoldSource* early{nullptr};
    bool account_wrong_root{false};  //!< tests: the account fold, once it is used, names a wrong root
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
    uint32_t run_us{0};    //!< the workers' wall time; 0 for folds that ran here (they are in merge_us)
    uint32_t merge_us{0};  //!< the merge, including any fold that ran here
    uint32_t early{0};     //!< ...folds taken from EarlyFoldSource (not in `parallel`)
    uint32_t early_wait_us{0};  //!< the wait for early folds still running
    uint32_t claim_us{0};       //!< finish(): claiming the early folds, before the run
    uint32_t join_us{0};        //!< the merge's sink joins (inside merge_us)
    //! The account trie's fold (run_account_fold). `acct_parts` is the number of subtries of the root folded by
    //! workers, 0 when the fold ran on the calling thread, and then `acct_why` says why (AccountFoldWhy). The
    //! workers' node reads are in `path_hits` above, as the storage folds' are.
    uint32_t acct_parts{0};
    uint32_t acct_workers{0};   //!< workers that took part
    uint32_t acct_updates{0};   //!< account updates in the fold
    uint32_t acct_run_us{0};    //!< the workers' wall time
    uint32_t acct_merge_us{0};  //!< the merge: the sink, the recorder, the root
    uint8_t acct_why{0};        //!< AccountFoldWhy; 0 when the fold ran on workers or was not asked for
    uint32_t acct_dels{0};      //!< deletes in a split account fold (--acct-fold-deletes)
    //! The used storage folds' StorMeter counts (nanoseconds, reads): what the workers spent folding.
    ::zilkworm::StorMeter::Counts stor_meter{};
};

//! One root check's spans in microseconds: the VALID line's root_* members (docs/host-exec/valid-line.md).
struct RootUs {
    uint32_t pre{0}, check{0}, post{0};  //!< the pipeline's: before, in and after the check() call
    uint32_t storage{0}, acct{0};        //!< in check(): the storage walk, then the account fold
    uint32_t fold_run{0}, fold_merge{0}, acct_run{0}, acct_merge{0};  //!< FoldStats's, under the same names
    uint32_t fold_claim{0}, fold_wait{0}, fold_join{0};  //!< FoldStats's claim_us, early_wait_us, join_us
    //! The account fold's split (AcctMeter): node-hash time (each node's encoding and keccak) and node-read time, summed over the threads that
    //! folded (the workers' included), so with --parallel-account-fold the two can exceed the wall `acct`;
    //! the node reads they made, the ones that reached the store, the account paths folded, and the paths
    //! already folded during the pass (0: no early account fold exists).
    uint32_t acct_hash{0}, acct_walk{0}, acct_nodes{0}, acct_db_reads{0}, acct_paths{0}, acct_early{0};
    //! The storage folds' split (StorMeter), the same figures over the storage tries folded in the walk and in
    //! finish_folds: the storage tries folded after the pass, and the ones already folded during it (early folds).
    uint32_t stor_hash{0}, stor_walk{0}, stor_nodes{0}, stor_db_reads{0}, stor_accounts{0}, stor_early{0};
    //! The storage span's own cuts, adding up to `storage`: created-account hashes, set-up and wiped walks, the walk
    //! of the accounts (deferred adds and inline folds), finish_folds, the recovered accounts to the span's end.
    uint32_t s_hash{0}, s_prep{0}, s_walk{0}, s_fin{0}, s_post{0};
    uint32_t s_sort{0}, s_ncreated{0};  //!< s_hash's sort of the created-account hashes, and their count
    uint32_t tail{0};                    //!< end of the account fold to the return; the six below add up to it exactly
    uint32_t tail_pre{0}, tail_print{0}, tail_absent{0}, tail_rlp{0}, tail_journal{0}, tail_recovery{0};
};

//! Why an account fold that was asked for ran on the calling thread (FoldStats::acct_why).
enum class AccountFoldWhy : uint8_t {
    kNone = 0,
    kSmall,      //!< fewer updates than ParallelFolds::account_min_updates
    kNoWorkers,  //!< no threads, no backend, no recorder, a state that is not host-backed, or a sink that cannot fork
    kRoot,       //!< the root is not a branch with two children and no value (a leaf, an extension, empty, a missing node)
    kDeletion,   //!< an account is deleted in the block and --acct-fold-deletes is off (or notes are on)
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
        ::zilkworm::TrieFault fault{::zilkworm::TrieFault::none};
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
    unsigned missing_nodes{0};  //!< 0 today: a part with anything missing is not kept, it is folded again serially
    uint64_t path_checks{0}, path_walk_bad{0}, path_consumed_drift{0};
    //! The used parts' AcctMeter counts (nanoseconds, reads): what the workers spent folding.
    ::zilkworm::AcctMeter::Counts meter{};
};

//! The account trie's fold on the workers of `cfg`, if it can be, with the serial fold's every effect (root, rows and unlinks put into
//! `sink` and their order, recorder notes, path counters). `trie` is the account trie's GridMPT on `prev_root`, given no update yet;
//! `updates` are sorted by key. `expected_root`, if not null, is the root the block names: the parts' root must equal it or none of
//! their work is used (AccountFoldWhy::kMismatch). Returns true with `out` and `stats` filled in; false with nothing touched (not `sink`,
//! the recorder or `trie`), and the caller folds serially; `stats.acct_why` says why. An unclean part drops all parts.
//! `trie` reads its root here if it has not yet: the split inspects the root line (GridMPT::root_view()) before any walk.
//! Why the split gives the serial result (runs of the 16 first nibbles are independent; row order; the root; counters; the root
//! check): docs/host-exec/parallel-account-fold.md.
bool run_account_fold(::zilkworm::DirectState& state, ::zilkworm::NodeSink* sink, const ParallelFolds& cfg,
                      ::zilkworm::GridMPT<true>& trie, const evmc::bytes32& prev_root,
                      const evmc::bytes32* expected_root, std::span<const ::zilkworm::TrieNodeFlat> updates,
                      FoldStats& stats, AccountFoldOut& out);

}  // namespace silkworm::cmd::state_transition

#endif  // HOST_EXEC
