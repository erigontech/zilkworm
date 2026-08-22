// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cold-start import of an Erigon full-state dump. See docs/host-exec/impl/09.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct DumpPaths {
    std::filesystem::path acct;  //!< addr[20] nonce[8 LE] balance[32 BE] code_hash[32]
    std::filesystem::path stor;  //!< addr[20] slot[32] value[32 BE]
    std::filesystem::path code;  //!< addr[20] len[4 LE] bytecode
    std::filesystem::path hdrs;  //!< num[8 LE] len[4 LE] header RLP
    std::filesystem::path meta;  //!< JSON sidecar
};

struct ImportOptions {
    DumpPaths dump;
    std::filesystem::path tmp_dir;
    //! Per sorter. FOUR sorters are live simultaneously during the build
    //! (hashed storage, hashed accounts, storage roots, flat accounts), so peak
    //! resident is roughly four times this, not twice.
    size_t sort_buffer_bytes{1ull << 30};
    //! Rows per write transaction. A mainnet import writes billions of rows and
    //! one transaction would exhaust the dirty-page limit.
    size_t txn_batch_rows{2'000'000};
};

struct ImportReport {
    uint64_t block_number{0};
    //! Resolved from the dump's chain *name* through the node's own known-chain
    //! table, rather than taken as a number from the file: an import that lands
    //! state under the wrong chain id is a silently wrong node.
    uint64_t chain_id{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 expected_root{};
    evmc::bytes32 computed_root{};

    uint64_t accounts{0};
    uint64_t slots{0};
    uint64_t codes{0};
    uint64_t code_bytes{0};
    uint64_t node_rows{0};
    uint64_t headers{0};

    //! Accounts whose code_hash is non-empty but whose bytecode the dump did not
    //! supply. Non-zero means the dump is incomplete, not that the state is.
    uint64_t code_missing{0};
    //! Storage rows skipped as zero. Erigon should not emit these; counted so a
    //! producer change shows up rather than silently altering the root.
    uint64_t zero_slots{0};

    bool root_ok{false};
};

//! Encode the account trie leaf for one dump record.
//!
//! `rec` is a dump `.acct` record: addr[20] nonce[8 LE] balance[32 BE]
//! code_hash[32]. `out` must hold at least kAccRlpBufSize bytes; the encoded
//! length is returned.
//!
//! Exposed because this is where the dump's byte order meets the node's: the
//! balance arrives big-endian and Account::balance holds the native
//! representation of an intx::uint256, so a straight copy silently reverses it.
//! A test that builds its expectation with this same function cannot see that,
//! which is why the test for it uses an independently computed leaf.
uint8_t dump_account_leaf(const uint8_t* rec, const evmc::bytes32& storage_root, uint8_t* out);

//! Rebuild flat state and the whole trie from a dump, then check the computed
//! state root against the one the dump claims. Never trusts the dump: the root
//! is the only thing that makes the import verifiable, which is why no trie
//! nodes are transferred at all.
Result<ImportReport> import_dump(HostDb&, const ImportOptions&);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
