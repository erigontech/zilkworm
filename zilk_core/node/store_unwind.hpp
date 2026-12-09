// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_import --unwind-to and --absent-build as functions: the CLI and the tests run the same code.

#pragma once

#include <cstdint>

#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! Rolls `db` back to `target` in committed slices of `slice` blocks; <db>.absent follows
//! (AbsenceFilter::open_for_unwind, retagged at `target`). 0 = done; 1 = refused or failed (printed).
int unwind_store(HostDb& db, uint64_t target, uint64_t slice);
//! <db>.absent complete at the head: load it, resume a partial one, or scan. 0 = done.
int build_absent(HostDb& db);

}  // namespace zilkworm::host
