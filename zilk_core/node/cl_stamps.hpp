// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The CL-side legs of one Engine API request (the VALID line's "cl_us"; glossary:
// docs/host-exec/valid-line.md). The HTTP server stamps them on the worker thread that
// serves the connection, the Engine API reads them while it builds the line and
// publishes its own reply's end for the next line.

#pragma once

#ifdef HOST_EXEC

#include <chrono>
#include <cstdint>

namespace zilkworm::host {

struct ClStamps {
    using clock = std::chrono::steady_clock;
    clock::time_point first_byte{}, body_done{}, jwt_done{}, reply_done{};
    //! The last VALID reply written on this thread: result ready -> fully written, and
    //! the block whose line asked for it (0 when that reply was not one).
    uint32_t prev_reply_us{0};
    uint64_t prev_reply_block{0};
    uint64_t block{0};  //!< the line sets its block so the server can attribute the reply
    //! --engine-pin-first-byte: the request's arm (0/1; 2 = not drawn), 1 when the worker is pinned to the
    //! engine's CPU for this request (the pipeline then takes no pin of its own), and the pin's cost.
    uint8_t pin_draw{2};
    uint8_t pin_on{0};
    uint32_t pin_us{0};
};

//! serve() keeps one connection on one worker for its life, so a request's stamps
//! are this thread's.
inline thread_local ClStamps cl_stamps;

inline uint32_t cl_us_between(ClStamps::clock::time_point a, ClStamps::clock::time_point b) {
    return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
