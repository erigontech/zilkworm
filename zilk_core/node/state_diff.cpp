// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "state_diff.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdio>
#include <thread>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/keccak_memo.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/db_trace.hpp>  // --db-trace role 14
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using namespace ::zilkworm::host::prefetch;

namespace {

    // Same fixed-width records as a base snapshot, plus a presence byte, because
    // a diff has to be able to say "gone" where a snapshot only ever says "here".
    //   .dacct  addr[20] present[1] nonce[8 LE] balance[32 BE] code_hash[32]
    //   .dstor  addr[20] slot[32] value[32 BE]        (zero value = deleted)
    //   .dcode  addr[20] len[4 LE] bytecode
    //   .dhdrs  num[8 LE] len[4 LE] header RLP
    constexpr size_t kDAcct = 20 + 1 + 8 + 32 + 32;
    constexpr size_t kDStor = 20 + 32 + 32;

    struct AddrLess {
        bool operator()(const evmc::address& a, const evmc::address& b) const {
            return std::memcmp(a.bytes, b.bytes, 20) < 0;
        }
    };
    struct Bytes32Less {
        bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const {
            return std::memcmp(a.bytes, b.bytes, 32) < 0;
        }
    };
    struct SlotKeyLess {
        bool operator()(const std::pair<evmc::address, evmc::bytes32>& a,
                        const std::pair<evmc::address, evmc::bytes32>& b) const {
            const int c = std::memcmp(a.first.bytes, b.first.bytes, 20);
            if (c != 0) return c < 0;
            return std::memcmp(a.second.bytes, b.second.bytes, 32) < 0;
        }
    };

    class Out {
      public:
        explicit Out(const std::string& p) { f_ = std::fopen(p.c_str(), "wb"); }
        ~Out() {
            flush();
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return f_ != nullptr && !failed_; }
        void put(const uint8_t* p, size_t n) {
            buf_.insert(buf_.end(), p, p + n);
            if (buf_.size() >= (1u << 20)) flush();
        }
        bool flush() {
            if (f_ == nullptr || buf_.empty()) return !failed_;
            if (std::fwrite(buf_.data(), 1, buf_.size(), f_) != buf_.size()) failed_ = true;
            buf_.clear();
            return !failed_;
        }

      private:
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

Result<DiffReport> export_diff(const HostDb& db, uint64_t from, uint64_t to,
                               const std::filesystem::path& out_prefix) {
    DiffReport rep{};
    if (to <= from) return std::unexpected(Error::kBadPayload);
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};

    auto txn = db.begin_read();
    if (!txn) return std::unexpected(txn.error());
    const Meta m = db.get_meta(*txn);
    if (to > m.head) return std::unexpected(Error::kNotFound);

    rep.chain_id = m.chain_id;
    rep.from_block = from;
    rep.to_block = to;

    // Collect the touched key set from the undo journal. The values there are
    // the OLD ones and are not what we want; only the keys matter, because the
    // database already holds the new values and a range's net effect is exactly
    // "every key it touched, as it stands now".
    std::set<evmc::address, AddrLess> touched_accounts;
    std::set<std::pair<evmc::address, evmc::bytes32>, SlotKeyLess> touched_slots;
    for (uint64_t n = from + 1; n <= to; ++n) {
        auto u = db.get_undo(*txn, n);
        if (!u) return std::unexpected(Error::kNotFound);  // outside retention
        for (const auto& [addr, row] : u->accounts) touched_accounts.insert(addr);
        for (const auto& [addr, slot, value] : u->storage) {
            touched_accounts.insert(addr);
            touched_slots.emplace(addr, slot);
        }
    }

    const std::string p = out_prefix.string();
    Out da{p + ".dacct"}, ds{p + ".dstor"}, dc{p + ".dcode"}, dh{p + ".dhdrs"};
    if (!da.ok() || !ds.ok() || !dc.ok() || !dh.ok()) return std::unexpected(Error::kDbIo);

    // Anchors: the base root the receiver must already be at, and the root it
    // must reach. Without both, a diff cannot be checked against anything.
    if (auto hr = db.get_header_rlp(*txn, from)) {
        BlockHeader h;
        ByteView v{*hr};
        if (silkworm::rlp::decode(v, h)) rep.from_state_root = h.state_root;
    }
    if (auto hr = db.get_header_rlp(*txn, to)) {
        BlockHeader h;
        ByteView v{*hr};
        if (silkworm::rlp::decode(v, h)) rep.to_state_root = h.state_root;
    }
    if (evmc::is_zero(rep.from_state_root) || evmc::is_zero(rep.to_state_root)) {
        return std::unexpected(Error::kNotFound);
    }

    {
        uint8_t hdr[12];
        for (uint64_t n = from + 1; n <= to; ++n) {
            auto rlp = db.get_header_rlp(*txn, n);
            if (!rlp || rlp->empty()) continue;
            put_u64_le(n, hdr);
            put_u32_le(static_cast<uint32_t>(rlp->size()), hdr + 8);
            dh.put(hdr, sizeof hdr);
            dh.put(rlp->data(), rlp->size());
            ++rep.headers;
        }
    }

    {
        uint8_t rec[kDAcct];
        uint8_t chdr[24];
        for (const auto& addr : touched_accounts) {
            std::memset(rec, 0, sizeof rec);
            std::memcpy(rec, addr.bytes, 20);
            const auto row = db.get_account(*txn, addr);
            if (!row) {
                rec[20] = 0;  // deleted by this range
                da.put(rec, sizeof rec);
                ++rep.accounts_gone;
                continue;
            }
            rec[20] = 1;
            put_u64_le(row->nonce, rec + 21);
            intx::be::store(*reinterpret_cast<uint8_t(*)[32]>(rec + 29), row->balance);
            std::memcpy(rec + 61, row->code_hash.bytes, 32);
            da.put(rec, sizeof rec);
            ++rep.accounts;

            if (row->code_hash != silkworm::kEmptyHash && !evmc::is_zero(row->code_hash)) {
                if (auto c = db.get_code(*txn, row->code_hash)) {
                    std::memcpy(chdr, addr.bytes, 20);
                    put_u32_le(static_cast<uint32_t>(c->size()), chdr + 20);
                    dc.put(chdr, sizeof chdr);
                    dc.put(c->data(), c->size());
                    ++rep.codes;
                    rep.code_bytes += c->size();
                }
            }
        }
    }

    {
        uint8_t rec[kDStor];
        for (const auto& [addr, slot] : touched_slots) {
            std::memset(rec, 0, sizeof rec);
            std::memcpy(rec, addr.bytes, 20);
            std::memcpy(rec + 20, slot.bytes, 32);
            const auto v = db.get_storage(*txn, addr, slot);
            if (v) {
                std::memcpy(rec + 52, v->bytes, 32);
                ++rep.slots;
            } else {
                ++rep.slots_gone;  // left as zero: a zero value IS the deletion
            }
            ds.put(rec, sizeof rec);
        }
    }

    if (!da.flush() || !ds.flush() || !dc.flush() || !dh.flush()) {
        return std::unexpected(Error::kDbIo);
    }

    std::string chain_name;
    for (const auto& [name, id] : ::silkworm::kKnownChainNameToId) {
        if (id == rep.chain_id) chain_name = std::string{name};
    }
    if (chain_name.empty()) return std::unexpected(Error::kBadSnapshot);

    nlohmann::json j;
    j["producer"] = "z6m export_diff";
    j["chain"] = chain_name;
    j["from_block"] = rep.from_block;
    j["to_block"] = rep.to_block;
    j["from_state_root"] = "0x" + silkworm::to_hex(ByteView{rep.from_state_root.bytes, 32});
    j["to_state_root"] = "0x" + silkworm::to_hex(ByteView{rep.to_state_root.bytes, 32});
    j["accounts"] = rep.accounts;
    j["accounts_deleted"] = rep.accounts_gone;
    j["slots"] = rep.slots;
    j["slots_deleted"] = rep.slots_gone;
    j["codes"] = rep.codes;
    j["headers"] = rep.headers;

    const auto text = j.dump(2) + "\n";
    std::FILE* mf = std::fopen((p + ".dmeta.json").c_str(), "wb");
    if (mf == nullptr) return std::unexpected(Error::kDbIo);
    const bool wrote = std::fwrite(text.data(), 1, text.size(), mf) == text.size();
    if (std::fclose(mf) != 0 || !wrote) return std::unexpected(Error::kDbIo);
    return rep;
}

namespace {

    uint64_t get_u64_le(const uint8_t* i) {
        uint64_t v = 0;
        for (int k = 7; k >= 0; --k) v = (v << 8) | i[static_cast<size_t>(k)];
        return v;
    }
    uint32_t get_u32_le(const uint8_t* i) {
        uint32_t v = 0;
        for (int k = 3; k >= 0; --k) v = (v << 8) | i[static_cast<size_t>(k)];
        return v;
    }

    class In {
      public:
        explicit In(const std::string& p) { f_ = std::fopen(p.c_str(), "rb"); }
        ~In() {
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return f_ != nullptr; }
        bool read(uint8_t* p, size_t n) { return std::fread(p, 1, n, f_) == n; }
        std::FILE* raw() { return f_; }

      private:
        std::FILE* f_{nullptr};
    };

    //! The .dacct/.dstor/.dcode/.dhdrs/.dmeta.json files of a prefix, as a DiffSet.
    Result<bal::DiffSet> read_prefix_diff(const std::filesystem::path& in_prefix) {
        bal::DiffSet ds;
        const std::string p = in_prefix.string();

        {
            std::FILE* mf = std::fopen((p + ".dmeta.json").c_str(), "rb");
            if (mf == nullptr) return std::unexpected(Error::kBadSnapshot);
            std::string text;
            char chunk[4096];
            size_t n;
            while ((n = std::fread(chunk, 1, sizeof chunk, mf)) > 0) text.append(chunk, n);
            std::fclose(mf);
            try {
                const auto doc = nlohmann::json::parse(text);
                ds.from_block = doc.value("from_block", 0ull);
                ds.to_block = doc.value("to_block", 0ull);
                const auto fr = silkworm::from_hex(doc.value("from_state_root", ""));
                const auto tr = silkworm::from_hex(doc.value("to_state_root", ""));
                if (!fr || fr->size() != 32 || !tr || tr->size() != 32) {
                    return std::unexpected(Error::kBadSnapshot);
                }
                std::memcpy(ds.from_state_root.bytes, fr->data(), 32);
                std::memcpy(ds.to_state_root.bytes, tr->data(), 32);
                const auto name = doc.value("chain", std::string{});
                const auto* id = ::silkworm::kKnownChainNameToId.find(name);
                if (id == nullptr) return std::unexpected(Error::kBadSnapshot);
                ds.chain_id = *id;
            } catch (...) {
                return std::unexpected(Error::kBadSnapshot);
            }
        }
        {
            In f{p + ".dacct"};
            if (!f.ok()) return std::unexpected(Error::kBadSnapshot);
            uint8_t rec[kDAcct];
            while (f.read(rec, sizeof rec)) {
                evmc::address a{};
                std::memcpy(a.bytes, rec, 20);
                if (rec[20] == 0) {
                    ds.accounts.insert_or_assign(a, std::nullopt);
                } else {
                    AccountRow row{};
                    row.nonce = get_u64_le(rec + 21);
                    row.balance = intx::be::load<intx::uint256>(
                        *reinterpret_cast<const uint8_t(*)[32]>(rec + 29));
                    std::memcpy(row.code_hash.bytes, rec + 61, 32);
                    ds.accounts.insert_or_assign(a, row);
                }
            }
        }
        {
            In f{p + ".dstor"};
            if (!f.ok()) return std::unexpected(Error::kBadSnapshot);
            uint8_t rec[kDStor];
            while (f.read(rec, sizeof rec)) {
                evmc::address a{};
                evmc::bytes32 slot{}, value{};
                std::memcpy(a.bytes, rec, 20);
                std::memcpy(slot.bytes, rec + 20, 32);
                std::memcpy(value.bytes, rec + 52, 32);
                ds.slots.insert_or_assign(std::pair{a, slot}, value);
            }
        }
        {
            In f{p + ".dcode"};
            if (!f.ok()) return std::unexpected(Error::kBadSnapshot);
            uint8_t hdr[24];
            while (f.read(hdr, sizeof hdr)) {
                const uint32_t len = get_u32_le(hdr + 20);
                Bytes code(len, 0);
                if (len != 0 && !f.read(code.data(), len)) return std::unexpected(Error::kBadSnapshot);
                const auto h = std::bit_cast<evmc::bytes32>(
                    ::silkworm::keccak256(ByteView{code.data(), code.size()}));
                ds.codes.insert_or_assign(h, std::move(code));
            }
        }
        {
            In f{p + ".dhdrs"};
            if (!f.ok()) return std::unexpected(Error::kBadSnapshot);
            uint8_t hdr[12];
            while (f.read(hdr, sizeof hdr)) {
                const uint64_t num = get_u64_le(hdr);
                const uint32_t len = get_u32_le(hdr + 8);
                Bytes rlp(len, 0);
                if (!f.read(rlp.data(), len)) return std::unexpected(Error::kBadSnapshot);
                ds.headers.emplace_back(num, std::move(rlp));
            }
        }
        return ds;
    }

}  // namespace

Result<DiffReport> apply_diff(HostDb& db, const std::filesystem::path& in_prefix,
                              unsigned warm_threads) {
    auto ds = read_prefix_diff(in_prefix);
    if (!ds) return std::unexpected(ds.error());
    return apply_diff_set(db, *ds, warm_threads);
}

Result<DiffReport> apply_diff_set(HostDb& db, const bal::DiffSet& ds, unsigned warm_threads) {
    // Phase timings go to the log: a range apply on mainnet runs for minutes,
    // and which phase is slow is the whole question when tuning the range.
    const auto t_start = std::chrono::steady_clock::now();
    auto phase = [&](const char* name, uint64_t n) {
        const auto s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start);
        char buf[160];
        std::snprintf(buf, sizeof buf, "{\"apply_diff\":\"%s\",\"n\":%llu,\"s\":%.1f}",
                      name, static_cast<unsigned long long>(n), s.count());
        sys_println(buf);
    };
    DiffReport rep{};
    rep.chain_id = ds.chain_id;
    rep.from_block = ds.from_block;
    rep.to_block = ds.to_block;
    rep.from_state_root = ds.from_state_root;
    rep.to_state_root = ds.to_state_root;

    // The database must be exactly at the diff's base. Applying a diff to any
    // other state produces a state that never existed on any chain, and it would
    // not be caught until a root check much later -- if at all.
    {
        auto rtxn = db.begin_read();
        if (!rtxn) return std::unexpected(rtxn.error());
        const Meta m = db.get_meta(*rtxn);
        if (m.chain_id != rep.chain_id) return std::unexpected(Error::kBadSnapshot);
        if (m.head != rep.from_block) return std::unexpected(Error::kBadPayload);
        // The base's hash, not just its number: a store at block N of another
        // chain (a fork, a different network's block N) has the number and
        // can even share the root check's failure mode late. The Z6SD reader
        // fills this from the first header's parent_hash; the prefix form
        // carries no chain and leaves it unset.
        if (ds.from_block_hash && m.head_hash != *ds.from_block_hash) {
            sys_println(std::string{"{\"apply_diff\":\"base hash mismatch\",\"block\":"} +
                        std::to_string(rep.from_block) + ",\"store\":\"0x" +
                        silkworm::to_hex(ByteView{m.head_hash.bytes, 32}) + "\",\"diff\":\"0x" +
                        silkworm::to_hex(ByteView{ds.from_block_hash->bytes, 32}) + "\"}");
            return std::unexpected(Error::kBadPayload);
        }
        if (m.state_root != rep.from_state_root) return std::unexpected(Error::kRootMismatch);
    }

    // The diff is in memory before anything is touched. It is small by
    // construction -- only what a few thousand blocks changed -- and the fold
    // below needs the values as they are BEFORE the flat writes land, which is
    // impossible once they have.
    struct Before {
        bool existed{false};
        AccountRow row{};
        evmc::bytes32 storage_root{};
    };
    std::map<evmc::address, Before, AddrLess> touched;
    std::map<evmc::address, std::map<evmc::bytes32, std::pair<evmc::bytes32, evmc::bytes32>,
                                     Bytes32Less>,
             AddrLess>
        slot_changes;
    // Positional vectors for the warm loop below; the maps keep key order.
    const std::vector<std::pair<evmc::address, std::optional<AccountRow>>> new_accounts(
        ds.accounts.begin(), ds.accounts.end());
    std::vector<std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>> new_slots;
    new_slots.reserve(ds.slots.size());
    for (const auto& [key, value] : ds.slots) new_slots.emplace_back(key.first, key.second, value);
    const auto& new_codes = ds.codes;
    const auto& new_headers = ds.headers;

    auto txn = db.begin_write();
    if (!txn) return std::unexpected(txn.error());

    // Prefetch, in parallel, everything the serial code below will read: the
    // flat rows the capture reads and the trie paths the fold walks. On a
    // 956 GB database both are one random read per key or per position, and
    // the walker in the write transaction issues them one at a time -- the
    // measured cost was ~150 us per trie position with the drive mostly idle.
    // The read set is known up front, mdbx read transactions are concurrent,
    // and the drive has queue depth, so N readers touch it first and the
    // write transaction then finds it in the page cache. No effect on the
    // result; a position the walk cannot follow is simply not warmed.
    if (warm_threads == 0) {
        warm_threads = std::clamp(std::thread::hardware_concurrency(), 2u, 16u);
    }
    if (warm_threads > 1) {
        // Flat rows first: the capture below reads every one of them, in the
        // write transaction, serially. ~1 M rows of pages fit the cache.
        std::atomic<size_t> next_row{0};
        constexpr size_t kChunk = 64;
        std::vector<std::thread> readers;
        for (unsigned t = 0; t < warm_threads; ++t) {
            readers.emplace_back([&] {
                const dbtrace::RoleScope reader_role{dbtrace::kRoleRpc};
                auto rt = db.begin_read();
                if (!rt) return;
                for (;;) {
                    const size_t i0 = next_row.fetch_add(kChunk);
                    if (i0 >= new_slots.size() + new_accounts.size()) break;
                    for (size_t i = i0; i < i0 + kChunk; ++i) {
                        if (i < new_accounts.size()) {
                            (void)db.get_account(*rt, new_accounts[i].first);
                        } else if (i - new_accounts.size() < new_slots.size()) {
                            const auto& e = new_slots[i - new_accounts.size()];
                            (void)db.get_storage(*rt, std::get<0>(e), std::get<1>(e));
                        }
                    }
                }
            });
        }
        for (auto& r : readers) r.join();
        phase("warmed_rows", new_accounts.size() + new_slots.size());
    }

    // Snapshot the prior values of every key the diff touches.
    auto capture = [&](const evmc::address& addr) {
        if (touched.count(addr)) return;
        Before b{};
        if (auto cur = db.get_account(*txn, addr)) {
            b.existed = true;
            b.row = *cur;
            b.storage_root = cur->storage_root;
        } else {
            b.storage_root = silkworm::kEmptyRoot;
        }
        touched.emplace(addr, b);
    };
    for (const auto& [addr, row] : new_accounts) capture(addr);
    for (const auto& [addr, slot, value] : new_slots) {
        capture(addr);
        const auto old = db.get_storage(*txn, addr, slot);
        slot_changes[addr][slot] = {old ? *old : evmc::bytes32{}, value};
    }
    phase("captured", touched.size());

    // ---- apply the flat state ---------------------------------------------
    for (const auto& [h, code] : new_codes) {
        if (auto r = db.put_code(*txn, h, ByteView{code.data(), code.size()}); !r) {
            return std::unexpected(r.error());
        }
        ++rep.codes;
        rep.code_bytes += code.size();
    }
    // Account and storage rows are NOT written yet. The fold below reads the
    // trie as it stood before the range, and a leaf row stored as a stub
    // (leaf_stub.hpp) rebuilds its RLP from the flat row at read time -- so the
    // flat rows have to stay the old ones until the fold is done. The final
    // rows are collected here and land after it, before the node writes.
    std::map<evmc::address, std::optional<AccountRow>, AddrLess> final_rows;
    for (const auto& [addr, row] : new_accounts) final_rows.insert_or_assign(addr, row);
    for (const auto& [num, rlp] : new_headers) {
        BlockHeader bh;
        ByteView v{rlp.data(), rlp.size()};
        if (!silkworm::rlp::decode(v, bh, silkworm::rlp::Leftover::kProhibit)) {
            return std::unexpected(Error::kBadSnapshot);
        }
        if (auto r = db.put_header(*txn, num, ByteView{rlp.data(), rlp.size()}); !r) {
            return std::unexpected(r.error());
        }
        if (auto r = db.put_canonical(*txn, num, bh.hash()); !r) return std::unexpected(r.error());
        // The hash index covers the unwind window; a range longer than that
        // only needs its tail indexed, and commit_block sweeps it from there.
        if (num + db.options().retention > rep.to_block) {
            if (auto r = db.put_hash2num(*txn, bh.hash(), num); !r) {
                return std::unexpected(r.error());
            }
        }
        ++rep.headers;
    }
    phase("codes_headers", rep.codes + rep.headers);

    // ---- recompute the root, rather than believing the diff ---------------
    //
    // A diff carries state, not the commitment to it. Writing the claimed root
    // into meta without folding would make every later block build on a trie
    // nobody checked -- the same "trusted rather than verified" shape the base
    // snapshot format exists to avoid.
    //
    // The fold is incremental: only the touched keys move, so each storage trie
    // is folded from its own previous root and the account trie from the base
    // root. That is what makes applying a diff cheap where a full rebuild is not.
    {
        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState direct{std::span<uint8_t>{blob.data(), blob.size()}};
        if (!direct.sanitize()) return std::unexpected(Error::kDbCorrupt);
        DbHostBackend backend{db, *txn};
        WitnessRecorder unused_rec;
        direct.attach_host(backend, unused_rec);

        CollectingNodeSink sink;
        ::zilkworm::GridMPT<true> storage_trie{direct, silkworm::kEmptyRoot};
        storage_trie.set_node_sink(&sink);
        storage_trie.set_trie_label("storage");

        // Both folds here read the database, never a witness: a failure is a
        // store fault. Which store fault matters to the caller -- a node ref that
        // pointed at no row at all is kTrieNodeMissing (the crash-inconsistent
        // store's answer, and retryable once the row lands), while a row that is
        // there and does not decode is corruption (kDbCorrupt). missing_count()
        // cannot tell those apart: it counts both, so a malformed row would be
        // reported as a missing node. absent_row() is the positive signal for the
        // first kind only.
        auto fold_error = [](const ::zilkworm::GridMPT<true>& trie) noexcept {
            return trie.absent_row() ? Error::kTrieNodeMissing : Error::kDbCorrupt;
        };

        std::vector<::zilkworm::TrieNodeFlat> acc_updates;
        std::vector<Bytes> leaf_keep;  // ext_initial views must outlive the fold
        acc_updates.reserve(touched.size());
        leaf_keep.reserve(touched.size());

        // Storage-trie paths, in exactly the order the loop below folds them,
        // warmed a window ahead of it. Account-trie paths are warmed in one go
        // just before the account fold (they are few enough to stay cached).
        // The keys are hashed batched (4-way AVX2 where the CPU has it),
        // memoized: addresses, then all slot keys flattened in the same order.
        std::vector<PathJob> sjobs;
        std::vector<size_t> sjob_start;  // first job of each touched account
        std::vector<PathJob> ajobs;
        sjob_start.reserve(touched.size());
        ajobs.reserve(touched.size());
        {
            std::vector<const uint8_t*> akeys, skeys;
            std::vector<size_t> asizes, ssizes;
            akeys.reserve(touched.size());
            asizes.reserve(touched.size());
            for (const auto& [addr, before] : touched) {
                akeys.push_back(addr.bytes);
                asizes.push_back(20);
                if (auto sit = slot_changes.find(addr); sit != slot_changes.end()) {
                    for (const auto& [slot, oldnew] : sit->second) {
                        if (oldnew.first == oldnew.second) continue;
                        skeys.push_back(slot.bytes);
                        ssizes.push_back(32);
                    }
                }
            }
            std::vector<ethash::hash256> ahash(akeys.size()), shash(skeys.size());
            zilkworm::keccak256_memo_batch(akeys.data(), asizes.data(), ahash.data(), akeys.size());
            zilkworm::keccak256_memo_batch(skeys.data(), ssizes.data(), shash.data(), skeys.size());
            size_t ai = 0, si = 0;
            for (const auto& [addr, before] : touched) {
                const auto owner = std::bit_cast<evmc::bytes32>(ahash[ai++].bytes);
                sjob_start.push_back(sjobs.size());
                ajobs.emplace_back(evmc::bytes32{}, owner);
                if (auto sit = slot_changes.find(addr); sit != slot_changes.end()) {
                    for (const auto& [slot, oldnew] : sit->second) {
                        if (oldnew.first == oldnew.second) continue;
                        sjobs.emplace_back(owner, std::bit_cast<evmc::bytes32>(shash[si++].bytes));
                    }
                }
            }
        }
        std::unique_ptr<PathPrefetcher> spf;
        if (warm_threads > 1 && !sjobs.empty()) {
            spf = std::make_unique<PathPrefetcher>(db, std::move(sjobs), warm_threads,
                                                   /*window=*/200000, &read_path);
        }
        size_t account_ordinal = 0;

        for (const auto& [addr, before] : touched) {
            if (spf) spf->advance(sjob_start[account_ordinal]);
            ++account_ordinal;
            // Storage first: the account leaf commits to its root.
            evmc::bytes32 new_sroot = before.storage_root;
            auto sit = slot_changes.find(addr);
            if (sit != slot_changes.end() && !sit->second.empty()) {
                std::vector<::zilkworm::TrieNodeFlat> supd;
                supd.reserve(sit->second.size());
                for (const auto& [slot, oldnew] : sit->second) {
                    // A slot the range touched but left exactly as it found it
                    // is not an update, and feeding it to the fold is actively
                    // wrong when both ends are absent: GridMPT reads an empty
                    // `current` as a read-only check only where all 64 nibbles
                    // match an existing leaf, and on divergence inserts a leaf
                    // holding that empty value -- reshaping the trie around a
                    // key that was never in it. (Same conclusion root_checker
                    // reached for absent slot reads.) A range is the place this
                    // shows up: a contract created and destroyed inside it, or
                    // a slot set and cleared, is invisible at both endpoints and
                    // still lands in the touched set the undo journal reports.
                    if (oldnew.first == oldnew.second) continue;
                    auto& node = supd.emplace_back(
                        std::bit_cast<evmc::bytes32>(::silkworm::keccak256(
                            ByteView{slot.bytes, 32})));
                    if (!evmc::is_zero(oldnew.first)) {
                        Bytes iv;
                        silkworm::rlp::encode(
                            iv, silkworm::zeroless_view(ByteView{oldnew.first.bytes, 32}));
                        node.self_initial_len = static_cast<uint8_t>(iv.size());
                        std::memcpy(node.buf, iv.data(), iv.size());
                    }
                    Bytes cv;
                    if (!evmc::is_zero(oldnew.second)) {
                        silkworm::rlp::encode(
                            cv, silkworm::zeroless_view(ByteView{oldnew.second.bytes, 32}));
                    } else {
                        cv.push_back(0x80);  // 0x80 current value signals deletion
                    }
                    node.current_off = 40;
                    node.current_len = static_cast<uint8_t>(cv.size());
                    std::memcpy(node.buf + 40, cv.data(), cv.size());
                }
                if (!supd.empty()) {
                    std::sort(supd.begin(), supd.end());
                    // set_owner MUST precede reset(): reset() reads the root
                    // node, so an owner set afterwards resolves it in the
                    // previous account's namespace.
                    storage_trie.set_owner(std::bit_cast<evmc::bytes32>(
                        ::silkworm::keccak256(ByteView{addr.bytes, 20})));
                    storage_trie.reset(before.storage_root);
                    new_sroot = storage_trie.calc_root_from_updates({supd.data(), supd.size()});
                    if (storage_trie.failed()) return std::unexpected(fold_error(storage_trie));
                    if (evmc::is_zero(new_sroot)) new_sroot = silkworm::kEmptyRoot;
                }
            }

            // The row as the range leaves it: the diff's final row, or the
            // unchanged one when only storage moved.
            std::optional<AccountRow> now;
            if (auto fit = final_rows.find(addr); fit != final_rows.end()) {
                now = fit->second;
            } else if (before.existed) {
                now = before.row;
            }
            // A zero code_hash is the DiffSet's "kept" sentinel (bal.hpp): the
            // range did not change the code, so the row keeps what is here.
            if (now && evmc::is_zero(now->code_hash)) {
                now->code_hash = before.existed ? before.row.code_hash : silkworm::kEmptyHash;
            }
            // Absent before, absent after: the same non-leaf deletion hazard as
            // a slot, one level up. An account created and self-destructed
            // inside the range is exactly this.
            if (!before.existed && !now) continue;
            auto& node = acc_updates.emplace_back(std::bit_cast<evmc::bytes32>(
                ::silkworm::keccak256(ByteView{addr.bytes, 20})));
            if (before.existed) {
                auto pod = before.row.to_pod(addr);
                leaf_keep.emplace_back(pod.rlp(before.storage_root));
                node.ext_initial = ByteView{leaf_keep.back().data(), leaf_keep.back().size()};
            }
            if (now) {
                auto pod = now->to_pod(addr);
                const uint8_t n = pod.rlp_into(node.buf, new_sroot);
                node.current_off = 0;
                node.current_len = n;
                // Keep the flat row's storage_root honest with the trie we just
                // built, or the NEXT block folds from a root that is not there.
                AccountRow updated = *now;
                updated.storage_root = new_sroot;
                final_rows.insert_or_assign(addr, updated);
            } else {
                node.buf[0] = 0x80;  // deletion
                node.current_off = 0;
                node.current_len = 1;
            }
        }
        size_t warmed_positions = 0;
        if (spf) {
            spf->finish();
            warmed_positions += spf->positions();
            spf.reset();
        }
        if (warm_threads > 1) {
            PathPrefetcher apf{db, std::move(ajobs), warm_threads, ajobs.size() + 1, &read_path};
            apf.finish();
            warmed_positions += apf.positions();
        }
        phase("warmed_paths", warmed_positions);

        std::sort(acc_updates.begin(), acc_updates.end());
        ::zilkworm::GridMPT<true> acc_trie{direct, rep.from_state_root};
        acc_trie.set_node_sink(&sink);
        acc_trie.set_trie_label("account");
        const auto computed = acc_trie.calc_root_from_updates(
            {acc_updates.data(), acc_updates.size()});
        if (acc_trie.failed()) return std::unexpected(fold_error(acc_trie));
        if (computed != rep.to_state_root) {
            sys_println(std::string{"{\"apply_diff\":\"root mismatch\",\"computed\":\""} +
                        silkworm::to_hex(ByteView{computed.bytes, 32}) + "\",\"expected\":\"" +
                        silkworm::to_hex(ByteView{rep.to_state_root.bytes, 32}) + "\"}");
            return std::unexpected(Error::kRootMismatch);
        }

        phase("folded", sink.puts().size());

        // ---- the flat rows, now that nothing reads the old trie any more ----
        for (const auto& [addr, row] : final_rows) {
            if (row) {
                if (auto r = db.put_account(*txn, addr, *row); !r) return std::unexpected(r.error());
                ++rep.accounts;
            } else {
                if (auto r = db.del_account(*txn, addr); !r) return std::unexpected(r.error());
                ++rep.accounts_gone;
            }
        }
        for (const auto& entry : new_slots) {
            const auto& addr = std::get<0>(entry);
            const auto& slot = std::get<1>(entry);
            const auto& value = std::get<2>(entry);
            // put_storage treats zero as an erase, so deletions need no separate
            // encoding.
            if (auto r = db.put_storage(*txn, addr, slot, value); !r) return std::unexpected(r.error());
            if (evmc::is_zero(value)) ++rep.slots_gone; else ++rep.slots;
        }
        phase("flat", rep.accounts + rep.accounts_gone + rep.slots + rep.slots_gone);

        // Preimages for the leaf rows: every touched account, every changed
        // slot, and whatever stub a moved leaf is leaving behind.
        PreimageMap pre;
        if (db.options().stub_account_leaves) {
            for (const auto& [addr, before] : touched) pre.add_account(addr);
        }
        if (db.options().stub_storage_leaves) {
            for (const auto& [addr, changes] : slot_changes) {
                if (changes.empty()) continue;
                if (auto r = db.put_owner(*txn, addr); !r) return std::unexpected(r.error());
                const auto owner = std::bit_cast<evmc::bytes32>(
                    ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                for (const auto& [slot, oldnew] : changes) pre.add_slot(owner, slot);
            }
        }

        // Written in key order, for the same reason commit_block does it: mdbx
        // is copy-on-write, and a range's node set is millions of positions
        // scattered over an 840 GB tree. Sorted, neighbouring positions share
        // their rewritten ancestor pages; in emission order each pays alone.
        // stable_sort because the sink dedups by hash, not position, and the
        // last emission for a position is the one that counts.
        std::vector<const BlockWriteSet::NodePut*> order;
        order.reserve(sink.puts().size());
        for (const auto& np : sink.puts()) order.push_back(&np);
        if (auto sr = db.sort_node_puts(*txn, order); !sr) return std::unexpected(sr.error());
        // The write phase is read-bound too: each put reads the leaf page it
        // dirties, and the pages the fold's prefetch pulled in are long gone by
        // now (measured: 431 s for 2.69 M sorted positions). Same remedy, in
        // write order, a window ahead of the writer.
        db.harvest_displaced(*txn, order, pre);
        std::unique_ptr<PositionPrefetcher> wpf;
        if (warm_threads > 1 && !order.empty()) {
            wpf = std::make_unique<PositionPrefetcher>(db, order, warm_threads,
                                                       /*window=*/200000, &read_position);
        }
        size_t written = 0;
        for (const auto* np : order) {
            if (wpf && (written & 4095) == 0) wpf->advance(written);
            ++written;
            const ByteView r{np->rlp.data(), np->rlp.size()};
            if (auto x = db.put_node_at(*txn, np->owner,
                                        std::span<const uint8_t>{np->path.data(), np->path_len},
                                        np->hash, r, pre);
                !x) {
                return std::unexpected(x.error());
            }
            // Honour the database's own setting. A node running with the
            // hash-keyed write off must not grow one back through a diff.
            if (db.options().write_hash_nodes) {
                if (auto x = db.put_node(*txn, np->hash, r); !x) return std::unexpected(x.error());
            }
            ++rep.nodes;
        }
        wpf.reset();
        phase("nodes_written", rep.nodes);
    }

    Meta m = db.get_meta(*txn);
    m.head = rep.to_block;
    if (auto h = db.get_canonical(*txn, rep.to_block)) m.head_hash = *h;
    m.state_root = rep.to_state_root;
    if (auto r = db.put_meta(*txn, m); !r) return std::unexpected(r.error());
    if (auto r = txn->commit(); !r) return std::unexpected(r.error());
    phase("committed", rep.to_block);
    return rep;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
