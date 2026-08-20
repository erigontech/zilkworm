// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapter: HostDb -> the HostBackend port that DirectState reads through.
// The port lives in core/ (state_zz/host_backend.hpp); this is its only
// production implementation.

#pragma once

#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! Binds a HostDb and one read transaction for the duration of a block.
//!
//! The transaction is the block's MVCC snapshot: every read is as of the parent
//! block, which is what makes the recorded values pre-block values (unit 06
//! I-11) and therefore what makes the witness and the undo journal correct.
class DbHostBackend final : public ::zilkworm::HostBackend {
  public:
    DbHostBackend(const HostDb& db, const HostDb::Txn& txn) noexcept : db_{db}, txn_{txn} {}

    bool get_account(const evmc::address& addr, ::zilkworm::Account& out) const noexcept override {
        const auto row = db_.get_account(txn_, addr);
        if (!row) return false;
        out = row->to_pod(addr);  // stamps the pre-block leaf RLP (seam A)
        return true;
    }

    bool get_storage(const evmc::address& addr, const evmc::bytes32& key,
                     evmc::bytes32& out) const noexcept override {
        const auto v = db_.get_storage(txn_, addr, key);
        if (!v) {
            out = evmc::bytes32{};
            return false;
        }
        out = *v;
        return true;
    }

    ByteView get_code(const evmc::bytes32& code_hash) const noexcept override {
        const auto c = db_.get_code(txn_, code_hash);
        return c ? *c : ByteView{};
    }

    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        return db_.get_node(txn_, h);
    }

    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        return db_.get_node_at(txn_, owner, path);
    }

  private:
    const HostDb& db_;
    const HostDb::Txn& txn_;
};

}  // namespace zilkworm::host
