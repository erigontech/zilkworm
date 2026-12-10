// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Z6M_RACE_COVER: the race meter's placeholder-coverage arm (rig test hook, never the live path).

#pragma once

#ifdef HOST_EXEC

#include <cstdlib>

namespace zilkworm::host {

//! On when the env asks; read once. With it and --log-detail (a measurement mode, never a timed live node):
//! the serial backend logs its mdbx keys by transaction, the workers log the cold keys of each capture's run,
//! and after the serial pass each transaction that read >= 100 cold keys runs again as a placeholder scout,
//! its key set compared with the real run's.
inline bool race_cover_on() noexcept {
    static const bool on = [] {
        const char* v = std::getenv("Z6M_RACE_COVER");
        return v != nullptr && v[0] == '1';
    }();
    return on;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
