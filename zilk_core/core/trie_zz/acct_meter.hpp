// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --log-detail: a fold's split into node-hash time and node-read time, per thread.
//! AcctMeter: the account fold (RootChecker and its part workers); StorMeter: the storage folds (the walk's inline folds
//! and the deferred workers'). While no scope is open a site costs one bool read and no clock read.

#pragma once
#include <chrono>
#include <cstdint>

namespace zilkworm {

#ifdef HOST_EXEC

//! One meter per tag: the account fold's and the storage folds' thread-local state stay apart.
template <class Tag>
struct TrieMeter {
    static inline thread_local bool on{false};
    static inline thread_local uint64_t hash_ns{0}, walk_ns{0};
    static inline thread_local uint64_t nodes{0}, db_reads{0};

    static uint64_t now_ns() noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    struct Counts {
        uint64_t hash_ns{0}, walk_ns{0};
        uint64_t nodes{0}, db_reads{0};

        Counts& operator+=(const Counts& o) noexcept {
            hash_ns += o.hash_ns;
            walk_ns += o.walk_ns;
            nodes += o.nodes;
            db_reads += o.db_reads;
            return *this;
        }
    };

    //! The fold's span on this thread: on from construction (when asked for) to stop() or the destructor.
    //! Not nested: one scope per thread at a time.
    struct Scope {
        explicit Scope(bool enable) noexcept : prev_(on) {
            if (enable) {
                on = true;
                hash_ns = walk_ns = nodes = db_reads = 0;
            }
        }
        ~Scope() noexcept { on = prev_; }
        Counts stop() noexcept {
            Counts c{};
            if (on) c = Counts{hash_ns, walk_ns, nodes, db_reads};
            on = prev_;
            return c;
        }
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;

      private:
        bool prev_;
    };

    //! A node's hash: its encoding and the keccak of it.
    struct Hash {
        uint64_t t0{0};
        bool armed{false};
        Hash() noexcept : armed(on) {
            if (armed) t0 = now_ns();
        }
        void stop() noexcept {  // an early close, or the destructor
            if (armed) {
                hash_ns += now_ns() - t0;
                armed = false;
            }
        }
        ~Hash() noexcept { stop(); }
        Hash(const Hash&) = delete;
        Hash& operator=(const Hash&) = delete;
    };

    //! One node read: the position lookup, the cache, the store.
    struct Walk {
        uint64_t t0{0};
        Walk() noexcept {
            if (on) {
                t0 = now_ns();
                ++nodes;
            }
        }
        ~Walk() noexcept {
            if (on) walk_ns += now_ns() - t0;
        }
        Walk(const Walk&) = delete;
        Walk& operator=(const Walk&) = delete;
    };

    //! A node read's RLP unfold: the bytes into a grid line. Part of the walk, not a read of its own.
    struct Unfold {
        uint64_t t0{0};
        Unfold() noexcept {
            if (on) t0 = now_ns();
        }
        ~Unfold() noexcept {
            if (on) walk_ns += now_ns() - t0;
        }
        Unfold(const Unfold&) = delete;
        Unfold& operator=(const Unfold&) = delete;
    };

    //! One node read that missed the prefetch cache (or ran without one) and reached the store.
    static void db_read() noexcept {
        if (on) ++db_reads;
    }
};

struct AcctMeterTag;
struct StorMeterTag;
using AcctMeter = TrieMeter<AcctMeterTag>;
using StorMeter = TrieMeter<StorMeterTag>;

#endif  // HOST_EXEC
}  // namespace zilkworm
