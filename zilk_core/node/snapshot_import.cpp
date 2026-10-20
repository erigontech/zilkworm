// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "snapshot_import.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/trie_builder.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {

    constexpr size_t kAcctRec = 20 + 8 + 32 + 32;  // dump record
    constexpr size_t kStorRec = 20 + 32 + 32;

    // Sorted-account record: keccak(addr) then everything needed to emit the
    // leaf and, later, the flat row.
    constexpr size_t kAcctSortKey = 32;
    constexpr size_t kAcctSortRec = 32 + 20 + 8 + 32 + 32;  // 124

    // Sorted-slot record. Deliberately carries no preimages: the flat storage
    // table is written straight from the dump, which is already in its key
    // order, so addr and slot never enter the sort.
    constexpr size_t kStorSortKey = 64;
    constexpr size_t kStorSortRec = 32 + 32 + 32;  // 96

    // Flat-account record, keyed by address so the table loads with APPEND.
    constexpr size_t kFlatKey = 20;
    constexpr size_t kFlatRec = 20 + 8 + 32 + 32 + 32;  // 124

    evmc::bytes32 keccak_of(ByteView v) {
        return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v));
    }

    //! Buffered reader over fixed-width records.
    class RecordReader {
      public:
        RecordReader(const std::filesystem::path& p, size_t rec_len, size_t batch = 8192)
            : rec_{rec_len} {
            f_ = std::fopen(p.c_str(), "rb");
            buf_.resize(rec_len * batch);
        }
        ~RecordReader() {
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return f_ != nullptr; }
        const uint8_t* next() {
            if (cursor_ >= have_) {
                if (eof_) return nullptr;
                const size_t want = buf_.size() / rec_;
                const size_t got = std::fread(buf_.data(), rec_, want, f_);
                if (got < want) eof_ = true;
                have_ = got;
                cursor_ = 0;
                if (got == 0) return nullptr;
            }
            return buf_.data() + (cursor_++) * rec_;
        }

      private:
        std::FILE* f_{nullptr};
        size_t rec_;
        std::vector<uint8_t> buf_;
        size_t have_{0}, cursor_{0};
        bool eof_{false};
    };

    //! Holds one write transaction and rotates it every `batch` rows, so an
    //! arbitrarily large import runs in bounded dirty pages.
    class BatchTxn {
      public:
        BatchTxn(HostDb& db, size_t batch) : db_{db}, batch_{batch} {}

        Result<HostDb::Txn*> get() {
            if (!txn_) {
                auto t = db_.begin_write();
                if (!t) return std::unexpected(t.error());
                txn_.emplace(std::move(*t));
                n_ = 0;
            }
            return &*txn_;
        }
        Result<void> tick() {
            if (++n_ < batch_) return {};
            return commit();
        }
        Result<void> commit() {
            if (!txn_) return {};
            auto r = txn_->commit();
            txn_.reset();
            n_ = 0;
            if (!r) return std::unexpected(r.error());
            return {};
        }

      private:
        HostDb& db_;
        size_t batch_;
        std::optional<HostDb::Txn> txn_;
        size_t n_{0};
    };

    void put_u64_le(uint64_t v, uint8_t* out) {
        for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    uint64_t get_u64_le(const uint8_t* in) {
        uint64_t v = 0;
        for (int i = 7; i >= 0; --i) v = (v << 8) | in[static_cast<size_t>(i)];
        return v;
    }

    //! RLP of a storage slot value: the zeroless big-endian integer.
    void slot_value_rlp(const uint8_t* val32, Bytes& out) {
        out.clear();
        ::silkworm::rlp::encode(out, ::silkworm::zeroless_view(ByteView{val32, 32}));
    }

}  // namespace

uint8_t dump_account_leaf(const uint8_t* rec, const evmc::bytes32& storage_root, uint8_t* out) {
    Account a{};
    std::memcpy(a.addr, rec, 20);
    a.nonce = get_u64_le(rec + 20);
    // The dump carries the balance big-endian; Account::balance holds the NATIVE
    // representation of an intx::uint256, which encode_account_into memcpy's
    // straight into one. Copying the dump's bytes in directly byte-reverses
    // every nonzero balance, and so every leaf that has one.
    const auto bal = intx::be::load<intx::uint256>(
        *reinterpret_cast<const uint8_t(*)[32]>(rec + 28));
    std::memcpy(a.balance, &bal, 32);
    std::memcpy(a.code_hash, rec + 60, 32);
    return a.rlp_into(out, storage_root);
}

Result<ImportReport> import_dump(HostDb& db, const ImportOptions& opt) {
    ImportReport rep{};

    // Up front, not lazily. ExternalSorter creates its own subdirectory only
    // when it spills, so on a small dump nothing creates tmp_dir and the
    // storage-root spill below fails on a directory that was never made.
    {
        std::error_code ec;
        std::filesystem::create_directories(opt.tmp_dir, ec);
        if (ec) return std::unexpected(Error::kDbIo);
    }

    // ---- meta -------------------------------------------------------------
    {
        std::FILE* mf = std::fopen(opt.dump.meta.c_str(), "rb");
        if (mf == nullptr) return std::unexpected(Error::kBadSnapshot);
        std::string text;
        char chunk[4096];
        size_t n;
        while ((n = std::fread(chunk, 1, sizeof chunk, mf)) > 0) text.append(chunk, n);
        std::fclose(mf);
        try {
            const auto doc = nlohmann::json::parse(text);
            rep.block_number = doc.value("block_number", 0ull);
            const auto bh = silkworm::from_hex(doc.value("block_hash", ""));
            const auto sr = silkworm::from_hex(doc.value("state_root", ""));
            if (!bh || bh->size() != 32 || !sr || sr->size() != 32) {
                return std::unexpected(Error::kBadSnapshot);
            }
            std::memcpy(rep.block_hash.bytes, bh->data(), 32);
            std::memcpy(rep.expected_root.bytes, sr->data(), 32);

            // Resolve the chain by name through the node's own table. Trusting a
            // numeric id from the file would let a dump place state under a
            // chain this build has no config for, which shows up much later as
            // wrong fork rules rather than as a bad import.
            const auto name = doc.value("chain", std::string{});
            const auto* id = ::silkworm::kKnownChainNameToId.find(name);
            if (id == nullptr) return std::unexpected(Error::kBadSnapshot);
            if (::silkworm::kKnownChainConfigs.find(*id) == nullptr) {
                return std::unexpected(Error::kBadSnapshot);
            }
            rep.chain_id = *id;
        } catch (...) {
            return std::unexpected(Error::kBadSnapshot);
        }
    }
    if (rep.block_number == 0) return std::unexpected(Error::kBadSnapshot);

    // ---- headers ----------------------------------------------------------
    // First, and the anchor is checked before any state is written: a store that
    // cannot say which block its state belongs to is useless, and finding that
    // out after hours of import is the expensive way to find out.
    {
        std::FILE* hf = std::fopen(opt.dump.hdrs.c_str(), "rb");
        if (hf == nullptr) return std::unexpected(Error::kBadSnapshot);
        BatchTxn bt{db, opt.txn_batch_rows};
        uint8_t hdr[12];
        Bytes rlp;
        bool bad = false, saw_anchor = false;
        while (std::fread(hdr, 1, sizeof hdr, hf) == sizeof hdr) {
            uint64_t num = get_u64_le(hdr);
            uint32_t len = 0;
            for (int i = 3; i >= 0; --i) len = (len << 8) | hdr[8 + static_cast<size_t>(i)];
            rlp.resize(len);
            if (len == 0 || std::fread(rlp.data(), 1, len, hf) != len) {
                bad = true;
                break;
            }
            BlockHeader bh;
            ByteView v{rlp.data(), rlp.size()};
            if (!silkworm::rlp::decode(v, bh, silkworm::rlp::Leftover::kProhibit)) {
                bad = true;
                break;
            }
            if (bh.number != num) {  // the index must agree with the payload
                bad = true;
                break;
            }
            auto t = bt.get();
            if (!t) { bad = true; break; }
            const auto h = bh.hash();
            if (!db.put_header(**t, num, ByteView{rlp.data(), rlp.size()}) ||
                !db.put_canonical(**t, num, h)) {
                bad = true;
                break;
            }
            ++rep.headers;
            if (num == rep.block_number) {
                saw_anchor = true;
                // The dump's own two claims about the anchor must agree, or one
                // of them is wrong and we cannot tell which.
                if (h != rep.block_hash || bh.state_root != rep.expected_root) bad = true;
            }
            if (!bt.tick()) { bad = true; break; }
        }
        std::fclose(hf);
        if (bad || !saw_anchor) return std::unexpected(Error::kBadSnapshot);
        if (auto r = bt.commit(); !r) return std::unexpected(r.error());
        sys_println("{\"import\":\"headers done\",\"n\":" + std::to_string(rep.headers) + "}");
    }

    // ---- code -------------------------------------------------------------
    // Keyed by keccak(code), so the dump's one-entry-per-address repetition
    // collapses here rather than being carried into the store.
    {
        std::FILE* cf = std::fopen(opt.dump.code.c_str(), "rb");
        if (cf == nullptr) return std::unexpected(Error::kBadSnapshot);
        BatchTxn bt{db, opt.txn_batch_rows};
        uint8_t hdr[24];
        Bytes code;
        bool bad = false;
        while (std::fread(hdr, 1, sizeof hdr, cf) == sizeof hdr) {
            uint32_t len = 0;
            for (int i = 3; i >= 0; --i) len = (len << 8) | hdr[20 + static_cast<size_t>(i)];
            code.resize(len);
            if (len != 0 && std::fread(code.data(), 1, len, cf) != len) {
                bad = true;
                break;
            }
            auto t = bt.get();
            if (!t) { bad = true; break; }
            const auto h = keccak_of(ByteView{code.data(), code.size()});
            if (!db.put_code(**t, h, ByteView{code.data(), code.size()})) { bad = true; break; }
            ++rep.codes;
            rep.code_bytes += len;
            if (!bt.tick()) { bad = true; break; }
        }
        std::fclose(cf);
        if (bad) return std::unexpected(Error::kDbIo);
        if (auto r = bt.commit(); !r) return std::unexpected(r.error());
        sys_println("{\"import\":\"code done\",\"n\":" + std::to_string(rep.codes) + "}");
    }

    // ---- storage: flat rows and the hashed sort, in one pass --------------
    // Storage stubs need the slot preimage at the leaf write, so the hashed
    // record grows by the slot (32 B per slot of sort space) only when they
    // are on; the accounts index (keccak(addr) -> addr) is written alongside.
    const bool stub_stor = db.options().stub_storage_leaves;
    const size_t stor_sort_rec = stub_stor ? kStorSortRec + 32 : kStorSortRec;
    ExternalSorter stor_sort{opt.tmp_dir / "stor", stor_sort_rec, kStorSortKey,
                             opt.sort_buffer_bytes};
    {
        RecordReader rr{opt.dump.stor, kStorRec};
        if (!rr.ok()) return std::unexpected(Error::kBadSnapshot);
        BatchTxn bt{db, opt.txn_batch_rows};

        // keccak(addr) is reused across a run of slots for the same account.
        evmc::address cur_addr{};
        evmc::bytes32 cur_addr_hash{};
        bool have_addr = false;

        uint8_t rec[kStorSortRec + 32];
        while (const uint8_t* r = rr.next()) {
            evmc::address addr{};
            std::memcpy(addr.bytes, r, 20);
            evmc::bytes32 slot{}, value{};
            std::memcpy(slot.bytes, r + 20, 32);
            std::memcpy(value.bytes, r + 52, 32);

            if (evmc::is_zero(value)) {
                ++rep.zero_slots;
                continue;
            }
            auto t = bt.get();
            if (!t) return std::unexpected(Error::kDbIo);
            if (!have_addr || std::memcmp(addr.bytes, cur_addr.bytes, 20) != 0) {
                cur_addr = addr;
                cur_addr_hash = keccak_of(ByteView{addr.bytes, 20});
                have_addr = true;
                if (stub_stor && !db.put_owner(**t, addr)) return std::unexpected(Error::kDbIo);
            }

            if (!db.put_storage(**t, addr, slot, value)) return std::unexpected(Error::kDbIo);
            if (auto x = bt.tick(); !x) return std::unexpected(x.error());

            const auto slot_hash = keccak_of(ByteView{slot.bytes, 32});
            std::memcpy(rec, cur_addr_hash.bytes, 32);
            std::memcpy(rec + 32, slot_hash.bytes, 32);
            std::memcpy(rec + 64, value.bytes, 32);
            if (stub_stor) std::memcpy(rec + 96, slot.bytes, 32);
            if (auto x = stor_sort.add(rec); !x) return std::unexpected(x.error());
            ++rep.slots;
        }
        if (auto r = bt.commit(); !r) return std::unexpected(r.error());
        sys_println("{\"import\":\"storage done\",\"n\":" + std::to_string(rep.slots) +
                    ",\"runs\":" + std::to_string(stor_sort.runs()) + "}");
    }

    // ---- accounts: feed the hashed sort ----------------------------------
    ExternalSorter acct_sort{opt.tmp_dir / "acct", kAcctSortRec, kAcctSortKey,
                             opt.sort_buffer_bytes};
    {
        RecordReader rr{opt.dump.acct, kAcctRec};
        if (!rr.ok()) return std::unexpected(Error::kBadSnapshot);
        uint8_t rec[kAcctSortRec];
        while (const uint8_t* r = rr.next()) {
            const auto h = keccak_of(ByteView{r, 20});
            std::memcpy(rec, h.bytes, 32);
            std::memcpy(rec + 32, r, kAcctRec);  // addr, nonce, balance, code_hash
            if (auto x = acct_sort.add(rec); !x) return std::unexpected(x.error());
            ++rep.accounts;
        }
        sys_println("{\"import\":\"accounts hashed\",\"n\":" + std::to_string(rep.accounts) +
                    ",\"runs\":" + std::to_string(acct_sort.runs()) + "}");
    }

    // ---- the build -------------------------------------------------------
    // One pass, both sorted streams in lockstep on keccak(addr): sorting storage
    // by the account hash first makes each account's slots contiguous and
    // adjacent to that account's own leaf, so no account is ever revisited.
    ExternalSorter flat_sort{opt.tmp_dir / "flat", kFlatRec, kFlatKey, opt.sort_buffer_bytes};
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        bool failed = false;
        // Preimages of the leaves about to be emitted. HashBuilder emits a leaf
        // when the next key diverges from it, so an account sits here for one
        // step and the map stays a few entries deep; a storage trie's slots are
        // all added before its leaves can emit and cleared after.
        PreimageMap pre;
        auto writer = [&](const evmc::bytes32& owner, std::span<const uint8_t> path,
                          const evmc::bytes32& hash, ByteView rlp) {
            auto t = bt.get();
            if (!t) return false;
            if (!db.put_node_at(**t, owner, path, hash, rlp, pre)) return false;
            if (evmc::is_zero(owner)) {
                LeafView leaf{};
                evmc::bytes32 key{};
                if (parse_leaf(rlp, leaf) && leaf_full_key(path, leaf, key)) pre.erase_account(key);
            }
            if (!bt.tick()) return false;
            return true;
        };

        BulkTrieBuilder acct_trie{writer, evmc::bytes32{}};
        BulkTrieBuilder stor_trie{writer, evmc::bytes32{}};

        // The storage stream is pulled from inside the account walk, so it has
        // to be materialised as a pull-style cursor. ExternalSorter::merge is
        // push-style, so buffer one account's slots at a time: a single
        // account's storage is bounded in practice and the largest known
        // contracts are still far short of memory.
        struct PendingSlot {
            evmc::bytes32 hash, value, slot;  // slot: preimage, only with storage stubs
        };
        std::vector<PendingSlot> pending;
        evmc::bytes32 pending_owner{};
        bool pending_valid = false;

        // Collect the whole hashed-storage stream grouped by account, calling
        // back once per account.
        auto for_each_account_storage =
            [&](const std::function<void(const evmc::bytes32& owner,
                                         const std::vector<PendingSlot>&)>& on_acct) {
                auto r = stor_sort.merge([&](const uint8_t* rec) {
                    evmc::bytes32 ah{}, sh{}, val{}, slot{};
                    std::memcpy(ah.bytes, rec, 32);
                    std::memcpy(sh.bytes, rec + 32, 32);
                    std::memcpy(val.bytes, rec + 64, 32);
                    if (stub_stor) std::memcpy(slot.bytes, rec + 96, 32);
                    if (!pending_valid || ah != pending_owner) {
                        if (pending_valid) on_acct(pending_owner, pending);
                        pending.clear();
                        pending_owner = ah;
                        pending_valid = true;
                    }
                    pending.push_back(PendingSlot{sh, val, slot});
                });
                if (pending_valid) on_acct(pending_owner, pending);
                return r;
            };

        // Storage roots, keyed by account hash. 412 M x 64 B would not fit, so
        // instead of holding them, spill and merge: the account stream and the
        // storage stream are both in keccak(addr) order, so a single merge is
        // enough and nothing needs to be held.
        ExternalSorter sroot_sort{opt.tmp_dir / "sroot", 32 + 32, 32, opt.sort_buffer_bytes};
        {
            Bytes vbuf;
            auto r = for_each_account_storage([&](const evmc::bytes32& owner,
                                                 const std::vector<PendingSlot>& kv) {
                if (failed) return;
                stor_trie.reset(owner);
                for (const auto& ps : kv) {
                    if (stub_stor) pre.add_slot_hashed(owner, ps.hash, ps.slot);
                    slot_value_rlp(ps.value.bytes, vbuf);
                    stor_trie.add_leaf(ps.hash, ByteView{vbuf.data(), vbuf.size()});
                }
                auto root = stor_trie.finish();
                pre.clear();
                if (!root) {
                    failed = true;
                    return;
                }
                uint8_t out[64];
                std::memcpy(out, owner.bytes, 32);
                std::memcpy(out + 32, root->bytes, 32);
                if (!sroot_sort.add(out)) failed = true;
            });
            if (!r || failed) return std::unexpected(Error::kDbIo);
        }
        sys_println("{\"import\":\"storage tries done\",\"rows\":" +
                    std::to_string(stor_trie.rows_written()) + "}");

        // Merge storage roots into the account stream. Both are keccak(addr)
        // ordered, so this is a linear two-cursor merge -- but merge() is
        // push-style on both sides, so drain the (much smaller) root stream
        // into memory keyed by hash... which is exactly what does not fit.
        // Instead: write roots to a file and read it with a pull cursor.
        const auto sroot_path = opt.tmp_dir / "sroot_merged.bin";
        {
            std::FILE* f = std::fopen(sroot_path.c_str(), "wb");
            if (f == nullptr) return std::unexpected(Error::kDbIo);
            bool bad = false;
            auto r = sroot_sort.merge([&](const uint8_t* rec) {
                if (!bad && std::fwrite(rec, 1, 64, f) != 64) bad = true;
            });
            if (std::fclose(f) != 0) bad = true;
            if (!r || bad) return std::unexpected(Error::kDbIo);
        }

        RecordReader sroots{sroot_path, 64};
        if (!sroots.ok()) return std::unexpected(Error::kDbIo);
        const uint8_t* sr = sroots.next();

        Bytes leaf;
        leaf.resize(kAccRlpBufSize);
        auto r = acct_sort.merge([&](const uint8_t* rec) {
            if (failed) return;
            const uint8_t* h = rec;
            const uint8_t* addr = rec + 32;
            const uint64_t nonce = get_u64_le(rec + 52);
            const uint8_t* bal = rec + 60;
            const uint8_t* chash = rec + 92;

            // Advance the storage-root cursor to this account, if it has one.
            evmc::bytes32 sroot = ::silkworm::kEmptyRoot;
            while (sr != nullptr && std::memcmp(sr, h, 32) < 0) sr = sroots.next();
            if (sr != nullptr && std::memcmp(sr, h, 32) == 0) {
                std::memcpy(sroot.bytes, sr + 32, 32);
                sr = sroots.next();
            }

            const uint8_t n = dump_account_leaf(addr, sroot, leaf.data());

            evmc::bytes32 hk{};
            std::memcpy(hk.bytes, h, 32);
            if (db.options().stub_account_leaves) {
                evmc::address a{};
                std::memcpy(a.bytes, addr, 20);
                pre.add_account_hashed(hk, a);
            }
            acct_trie.add_leaf(hk, ByteView{leaf.data(), n});

            uint8_t flat[kFlatRec];
            std::memcpy(flat, addr, 20);
            put_u64_le(nonce, flat + 20);
            std::memcpy(flat + 28, bal, 32);
            std::memcpy(flat + 60, chash, 32);
            std::memcpy(flat + 92, sroot.bytes, 32);
            if (!flat_sort.add(flat)) failed = true;
        });
        if (!r || failed) return std::unexpected(Error::kDbIo);

        auto root = acct_trie.finish();
        if (!root) return std::unexpected(root.error());
        rep.computed_root = *root;
        rep.node_rows = acct_trie.rows_written() + stor_trie.rows_written();
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
        std::error_code ec;
        std::filesystem::remove(sroot_path, ec);
    }

    rep.root_ok = rep.computed_root == rep.expected_root;
    sys_println(std::string{"{\"import\":\"trie done\",\"root_ok\":"} +
                (rep.root_ok ? "true" : "false") + ",\"computed\":\"" +
                silkworm::to_hex(ByteView{rep.computed_root.bytes, 32}) + "\",\"expected\":\"" +
                silkworm::to_hex(ByteView{rep.expected_root.bytes, 32}) + "\"}");

    // Refuse before writing any flat account row or head pointer: a store whose
    // trie does not match its claimed root must not be reachable as a node's
    // state, and a partially-written one is worse than none.
    if (!rep.root_ok) return rep;

    // ---- flat accounts, in address order ---------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        bool bad = false;
        auto r = flat_sort.merge([&](const uint8_t* rec) {
            if (bad) return;
            evmc::address addr{};
            std::memcpy(addr.bytes, rec, 20);
            AccountRow row{};
            row.nonce = get_u64_le(rec + 20);
            // Same conversion as the leaf above, for the same reason.
            row.balance = intx::be::load<intx::uint256>(
                *reinterpret_cast<const uint8_t(*)[32]>(rec + 28));
            std::memcpy(row.code_hash.bytes, rec + 60, 32);
            std::memcpy(row.storage_root.bytes, rec + 92, 32);
            auto t = bt.get();
            if (!t) { bad = true; return; }
            if (!db.put_account(**t, addr, row)) { bad = true; return; }
            if (!bt.tick()) bad = true;
        });
        if (!r || bad) return std::unexpected(Error::kDbIo);
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
    }

    // ---- head ------------------------------------------------------------
    {
        auto txn = db.begin_write();
        if (!txn) return std::unexpected(txn.error());
        Meta m = db.get_meta(*txn);
        m.head = rep.block_number;
        m.head_hash = rep.block_hash;
        m.state_root = rep.computed_root;
        m.chain_id = rep.chain_id;
        if (auto x = db.put_meta(*txn, m); !x) return std::unexpected(x.error());
        if (auto x = txn->commit(); !x) return std::unexpected(x.error());
    }
    return rep;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
