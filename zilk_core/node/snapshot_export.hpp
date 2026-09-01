// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Writing a state dump out of a HostDb. See docs/host-exec/impl/09 §9.2.
//
// The counterpart to snapshot_import, in the same format, so a database can be
// round-tripped: export, import, and the state roots must agree. That round trip
// is a far stronger test of both halves than either has on its own, and it is
// what a companion mode -- advance a database, then use it as the next import's
// source -- is built on.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct ExportOptions {
    //! Writes <prefix>.acct, .stor, .code, .hdrs and .meta.json.
    std::filesystem::path out_prefix;
    //! Headers to emit ending at the head: the BLOCKHASH window plus the anchor.
    uint32_t header_window{257};
};

struct ExportReport {
    uint64_t chain_id{0};
    uint64_t block_number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};

    uint64_t accounts{0};
    uint64_t slots{0};
    uint64_t codes{0};
    uint64_t code_bytes{0};
    uint64_t headers{0};

    //! Accounts whose code_hash is non-empty but whose bytecode this database
    //! does not hold. Non-zero means the dump would be incomplete, so the export
    //! refuses rather than writing one.
    uint64_t code_missing{0};
};

//! Write the database's state at its head as a dump.
//!
//! No trie nodes are written, exactly as with an Erigon dump: the receiver
//! rebuilds them and checks the result against state_root, which is what makes
//! the artefact verifiable rather than trusted.
Result<ExportReport> export_dump(const HostDb&, const ExportOptions&);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
