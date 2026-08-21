// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Disk-backed sort of fixed-width records. See docs/host-exec/impl/09 §9.4.
//
// Needed because a state dump arrives in plain-key order (address, slot) but a
// trie is built in keccak order, and ~1.3 B storage records do not fit in RAM.
// Flat tables are written straight from the dump, which is already in their key
// order; only the trie build needs this.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <functional>
#include <vector>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

//! Records are `key ‖ payload`, key first so ordering is a memcmp of a prefix
//! and no comparator has to be supplied or kept in sync with the layout.
class ExternalSorter {
  public:
    ExternalSorter(std::filesystem::path tmp_dir, size_t record_len, size_t key_len,
                   size_t buffer_bytes);
    ~ExternalSorter();

    ExternalSorter(const ExternalSorter&) = delete;
    ExternalSorter& operator=(const ExternalSorter&) = delete;

    Result<void> add(const uint8_t* record);

    //! Merge every run and hand records back in ascending key order. Equal keys
    //! keep no defined order relative to one another; the callers here either
    //! cannot produce duplicates (a trie key is unique) or do not care.
    Result<void> merge(const std::function<void(const uint8_t*)>& cb);

    size_t records() const noexcept { return total_; }
    size_t runs() const noexcept { return run_paths_.size(); }

  private:
    Result<void> spill();

    std::filesystem::path tmp_dir_;
    size_t rec_len_;
    size_t key_len_;
    size_t max_records_;
    std::vector<uint8_t> buf_;
    size_t in_buf_{0};
    size_t total_{0};
    std::vector<std::filesystem::path> run_paths_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
