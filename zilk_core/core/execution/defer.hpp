// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Work the engine thread hands to another thread beside its own next stretch,
// and joins before the block's answer. The node implements it over a
// persistent helper thread (BlockPipeline); core code only sees the
// interface, and only on the host path.

#pragma once

#ifdef HOST_EXEC

#include <functional>

namespace silkworm {

//! Where an engine thread that must not block sends one job. The caller keeps
//! working and calls wait() before it reads anything the jobs wrote. post()
//! runs `fn` off the calling thread, or on it if no thread can be had; fn
//! must not throw. wait() joins everything posted since the last wait (or the
//! start) and is idempotent.
class DeferredJobs {
  public:
    virtual ~DeferredJobs() = default;
    virtual void post(std::function<void()> fn) = 0;
    virtual void wait() noexcept = 0;
};

}  // namespace silkworm

#endif  // HOST_EXEC
