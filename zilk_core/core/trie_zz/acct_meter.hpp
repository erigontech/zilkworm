// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --log-detail: the account fold's split into keccak time and node-read time, per thread.
//! RootChecker holds a Scope over its account fold (and every fold worker over its part);
//! while no scope is open a site costs one bool read and no clock read.

#pragma once
#include <chrono>
#include <cstdint>

namespace zilkworm {

#ifdef HOST_EXEC

struct AcctMeter {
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

    //! One keccak of the fold's work.
    struct Hash {
        uint64_t t0{0};
        Hash() noexcept {
            if (on) t0 = now_ns();
        }
        ~Hash() noexcept {
            if (on) hash_ns += now_ns() - t0;
        }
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

    //! One node read that missed the prefetch cache (or ran without one) and reached the store.
    static void db_read() noexcept {
        if (on) ++db_reads;
    }
};

#endif  // HOST_EXEC
}  // namespace zilkworm
