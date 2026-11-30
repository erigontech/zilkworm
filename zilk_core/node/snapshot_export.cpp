// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "snapshot_export.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <cstdio>
#include <cstring>
#include <string>

#include <nlohmann/json.hpp>

#include <zilk_core/node/db_trace.hpp>  // --db-trace role 14
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {

    //! Buffered writer. One fwrite per record would be dominated by call
    //! overhead at 400 M accounts.
    class Out {
      public:
        explicit Out(const std::filesystem::path& p) {
            f_ = std::fopen(p.c_str(), "wb");
            buf_.reserve(kFlush * 2);
        }
        ~Out() {
            flush();
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return f_ != nullptr && !failed_; }
        void put(const uint8_t* p, size_t n) {
            buf_.insert(buf_.end(), p, p + n);
            if (buf_.size() >= kFlush) flush();
        }
        bool flush() {
            if (f_ == nullptr || buf_.empty()) return !failed_;
            if (std::fwrite(buf_.data(), 1, buf_.size(), f_) != buf_.size()) failed_ = true;
            buf_.clear();
            return !failed_;
        }
        bool sync() {
            if (!flush()) return false;
            return f_ != nullptr && std::fflush(f_) == 0;
        }

      private:
        static constexpr size_t kFlush = 1u << 20;
        std::FILE* f_{nullptr};
        std::vector<uint8_t> buf_;
        bool failed_{false};
    };

    void put_u64_le(uint64_t v, uint8_t* o) {
        for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    void put_u32_le(uint32_t v, uint8_t* o) {
        for (int i = 0; i < 4; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    }

}  // namespace

Result<ExportReport> export_dump(const HostDb& db, const ExportOptions& opt) {
    ExportReport rep{};
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};  // --db-trace role 14: RPC, diff, export

    auto txn = db.begin_read();
    if (!txn) return std::unexpected(txn.error());

    // One read transaction for the whole export. That is what makes the dump a
    // consistent snapshot rather than a torn one -- the same property the Erigon
    // side had to be fixed to provide (§9.7).
    const Meta m = db.get_meta(*txn);
    if (m.head == 0) return std::unexpected(Error::kBadSnapshot);
    rep.chain_id = m.chain_id;
    rep.block_number = m.head;
    rep.block_hash = m.head_hash;
    rep.state_root = m.state_root;

    const std::string prefix = opt.out_prefix.string();
    Out acct{prefix + ".acct"}, stor{prefix + ".stor"}, code{prefix + ".code"},
        hdrs{prefix + ".hdrs"};
    if (!acct.ok() || !stor.ok() || !code.ok() || !hdrs.ok()) {
        return std::unexpected(Error::kDbIo);
    }

    // Headers first, and the anchor is mandatory: a dump that cannot say which
    // block its state belongs to is useless however much state follows.
    {
        const uint64_t from =
            m.head + 1 > opt.header_window ? m.head + 1 - opt.header_window : 0;
        uint8_t h[12];
        bool saw_anchor = false;
        for (uint64_t n = from; n <= m.head; ++n) {
            auto rlp = db.get_header_rlp(*txn, n);
            if (!rlp || rlp->empty()) continue;  // pruned; only the anchor is required
            put_u64_le(n, h);
            put_u32_le(static_cast<uint32_t>(rlp->size()), h + 8);
            hdrs.put(h, sizeof h);
            hdrs.put(rlp->data(), rlp->size());
            ++rep.headers;
            if (n == m.head) saw_anchor = true;
        }
        if (!saw_anchor) return std::unexpected(Error::kBadSnapshot);
    }

    // Accounts, and their code alongside. The dump keys code by address while
    // this database keys it by keccak(code), so a shared implementation is
    // written once per address here and deduplicated again on import -- which is
    // the format's own trade, not something introduced by this direction.
    {
        uint8_t rec[92];
        uint8_t chdr[24];
        bool failed = false;
        auto r = db.for_each_account(*txn, [&](const evmc::address& a, const AccountRow& row) {
            std::memset(rec, 0, sizeof rec);
            std::memcpy(rec, a.bytes, 20);
            put_u64_le(row.nonce, rec + 20);
            // be::store wants a sized array reference, and the balance must go
            // out big-endian: the dump's convention, converted back on import.
            intx::be::store(*reinterpret_cast<uint8_t(*)[32]>(rec + 28), row.balance);
            std::memcpy(rec + 60, row.code_hash.bytes, 32);
            acct.put(rec, sizeof rec);
            ++rep.accounts;

            if (row.code_hash != silkworm::kEmptyHash && !evmc::is_zero(row.code_hash)) {
                const auto c = db.get_code(*txn, row.code_hash);
                if (!c) {
                    ++rep.code_missing;
                } else {
                    std::memcpy(chdr, a.bytes, 20);
                    put_u32_le(static_cast<uint32_t>(c->size()), chdr + 20);
                    code.put(chdr, sizeof chdr);
                    code.put(c->data(), c->size());
                    ++rep.codes;
                    rep.code_bytes += c->size();
                }
            }
            return true;
        });
        if (!r) return std::unexpected(r.error());
        if (failed) return std::unexpected(Error::kDbIo);
    }

    // A dump missing bytecode an account commits to cannot rebuild that
    // account's leaf, so refuse rather than emit one that fails on import.
    if (rep.code_missing != 0) return std::unexpected(Error::kBadSnapshot);

    {
        uint8_t rec[84];
        auto r = db.for_each_storage(
            *txn, [&](const evmc::address& a, const evmc::bytes32& slot,
                      const evmc::bytes32& value) {
                std::memcpy(rec, a.bytes, 20);
                std::memcpy(rec + 20, slot.bytes, 32);
                std::memcpy(rec + 52, value.bytes, 32);
                stor.put(rec, sizeof rec);
                ++rep.slots;
                return true;
            });
        if (!r) return std::unexpected(r.error());
    }

    if (!acct.sync() || !stor.sync() || !code.sync() || !hdrs.sync()) {
        return std::unexpected(Error::kDbIo);
    }

    // The sidecar names the chain rather than its id, because that is what the
    // importer resolves through its own known-chain table (§9 chain handling).
    std::string chain_name;
    for (const auto& [name, id] : ::silkworm::kKnownChainNameToId) {
        if (id == rep.chain_id) chain_name = std::string{name};
    }
    if (chain_name.empty()) return std::unexpected(Error::kBadSnapshot);

    nlohmann::json j;
    j["producer"] = "z6m export_dump";
    j["chain"] = chain_name;
    j["block_number"] = rep.block_number;
    j["block_hash"] = "0x" + silkworm::to_hex(ByteView{rep.block_hash.bytes, 32});
    j["state_root"] = "0x" + silkworm::to_hex(ByteView{rep.state_root.bytes, 32});
    j["accounts"] = rep.accounts;
    j["slots"] = rep.slots;
    j["codes"] = rep.codes;
    j["headers"] = rep.headers;
    j["code_bytes"] = rep.code_bytes;

    const auto text = j.dump(2) + "\n";
    std::FILE* mf = std::fopen((prefix + ".meta.json").c_str(), "wb");
    if (mf == nullptr) return std::unexpected(Error::kDbIo);
    const bool wrote = std::fwrite(text.data(), 1, text.size(), mf) == text.size();
    if (std::fclose(mf) != 0 || !wrote) return std::unexpected(Error::kDbIo);

    return rep;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
