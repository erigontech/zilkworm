// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --witness-dump-dir: each witness as <dir>/<block>.mfbd, indexed by hash.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class WitnessDump {
  public:
    WitnessDump(std::filesystem::path dir, size_t keep);
    ~WitnessDump();
    WitnessDump(const WitnessDump&) = delete;
    WitnessDump& operator=(const WitnessDump&) = delete;

    //! Microseconds the write took; nullopt on failure (logged).
    std::optional<uint32_t> write(uint64_t number, ByteView mfbd, uint64_t asm_us);

    //! Already written, or tried and failed.
    bool seen(uint64_t number, const evmc::bytes32& hash) const;

    //! Removes the file if it holds `hash`.
    void drop(uint64_t number, const evmc::bytes32& hash);

    size_t files() const;

  private:
    void index_line(const std::string& line);

    const std::filesystem::path dir_;
    const size_t keep_;
    mutable std::mutex mu_;
    std::map<uint64_t, evmc::bytes32> files_;  //!< zero hash: found at startup
    uint64_t last_number_{UINT64_MAX};
    evmc::bytes32 last_hash_{};
    int index_fd_{-1};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
