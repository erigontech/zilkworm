// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Writing the collapsed diff of every (b - every, b] boundary the head
// crosses, on a thread of its own, so that a store holds a trail of Z6SD
// files a peer at an earlier boundary can chain through. See
// docs/host-exec/impl/19-state-checkpoint-and-diff.md §19.3 (--save-diff).
//
// A boundary b is written once the head is `lag` blocks past it: the file is
// then canonical to the extent a `lag` deep reorg is not expected, no more.
// The diff is built from the undo journal (bal::write_diff), so `from` must
// still be inside retention when the worker gets to it; a range the journal
// does not cover (a gap left by a range apply, or a boundary pruned before the
// worker reached it) is skipped and said so.

#pragma once

#ifdef HOST_EXEC

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <thread>

#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct DiffSaverOptions {
    std::filesystem::path dir;
    uint64_t every{1000};
    uint64_t lag{96};
};

//! Writes the collapsed diff of (b - every, b] once head >= b + lag, on its
//! own thread. notify() is cheap and never touches the database; the worker
//! takes a read transaction of its own per file (one per thread, host_db.hpp).
class DiffSaver {
  public:
    DiffSaver(const HostDb&, DiffSaverOptions);
    ~DiffSaver();  // stop + join
    DiffSaver(const DiffSaver&) = delete;
    DiffSaver& operator=(const DiffSaver&) = delete;

    //! The head has moved: enqueue the boundaries it now covers. Called from
    //! BlockPipeline::Config::after_commit on the commit thread; a no-op
    //! after stop().
    void notify(uint64_t head);
    //! Stop the worker and join it. Idempotent.
    void stop();

    //! dir/diff-<from>-<to>.z6s (decimal, no padding).
    static std::filesystem::path file_name(const std::filesystem::path& dir, uint64_t from, uint64_t to);

    struct Stats {
        uint64_t written{0};  //!< files written (a stale file rewritten counts here too)
        uint64_t skipped{0};  //!< the journal has a gap over the range, or the file is already right
        uint64_t failed{0};   //!< any other error, including I/O
    };
    Stats stats() const;

  private:
    void run_();
    void write_one_(uint64_t to);

    const HostDb& db_;
    const DiffSaverOptions opt_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<uint64_t> queue_;  //!< boundaries (their `to`) waiting for the worker
    uint64_t last_enqueued_{0};   //!< the newest boundary ever enqueued; 0 = none yet
    bool stop_{false};
    Stats stats_{};
    std::thread worker_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
