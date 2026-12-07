// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "host_db.hpp"

#include <zilk_core/print.hpp>

#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <zilk_core/node/db_trace.hpp>
#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/page_track.hpp>
#include <zilk_core/node/slot_track.hpp>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <type_traits>

#include <zilk_core/core/common/util.hpp>

namespace zilkworm::host {

namespace {

    // 2: trie leaf rows may be stubs (leaf_stub.hpp). A binary that does not
    // know stubs would read one as malformed RLP far from the cause, so open()
    // refuses a schema newer than it knows.
    constexpr uint32_t kSchemaVersion = 3;

    inline MDBX_val val(const void* p, size_t n) noexcept {
        return MDBX_val{const_cast<void*>(p), n};
    }
    inline MDBX_val val(ByteView v) noexcept { return val(v.data(), v.size()); }
    inline ByteView view(const MDBX_val& v) noexcept {
        return ByteView{static_cast<const uint8_t*>(v.iov_base), v.iov_len};
    }

    // ethash_hash256 has no operator==; compare the bytes.
    inline bool keccak_is(ByteView data, const evmc::bytes32& expect) noexcept {
        const auto h = silkworm::keccak256(data);
        return std::memcmp(h.bytes, expect.bytes, 32) == 0;
    }

    //! mdbx's own log line, routed to ours. Set up once per process at the
    //! first open, at error level: the first fatal event is what explains a
    //! later MDBX_PANIC, and without this it was invisible.
    void mdbx_log_hook(MDBX_log_level_t level, const char* function, int line, const char* fmt,
                       va_list args) noexcept {
        char msg[512];
        std::vsnprintf(msg, sizeof msg, fmt, args);
        for (char* p = msg; *p; ++p) if (*p == '\n' || *p == '"') *p = ' ';
        std::fprintf(stderr, "{\"mdbx\":{\"level\":%d,\"where\":\"%s:%d\",\"msg\":\"%s\"}}\n",
                     static_cast<int>(level), function ? function : "?", line, msg);
        std::fflush(stderr);
    }

    inline Error map_err(int rc) noexcept {
        if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) {
            std::fprintf(stderr, "{\"mdbx_error\":{\"rc\":%d,\"msg\":\"%s\"}}\n", rc,
                         mdbx_strerror(rc));
            std::fflush(stderr);
        }
        switch (rc) {
            case MDBX_MAP_FULL:
            case MDBX_TXN_FULL:
                return Error::kMapFull;
            case MDBX_NOTFOUND:
                return Error::kNotFound;
            case MDBX_CORRUPTED:
            case MDBX_PANIC:
                return Error::kDbCorrupt;
            default:
                return Error::kDbIo;
        }
    }

    // [refcount:u32][rlp]. Built by append rather than a computed-bound memcpy:
    // the latter makes GCC reason about a 4 + size() overflow it cannot rule out.
    inline Bytes make_node_datum(uint32_t refs, ByteView rlp) {
        Bytes out;
        out.reserve(4 + rlp.size());
        const auto* rp = reinterpret_cast<const uint8_t*>(&refs);
        out.append(rp, rp + 4);
        out.append(rlp.data(), rlp.size());
        return out;
    }

    // Big-endian so lexicographic key order matches numeric order even without
    // MDBX_INTEGERKEY, which keeps cursor scans and range deletes simple.
    inline void put_be64(uint64_t v, uint8_t out[8]) noexcept {
        for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(v >> ((7 - i) * 8));
    }
    inline uint64_t get_be64(const uint8_t in[8]) noexcept {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | in[i];
        return v;
    }

    // ---- UndoRecord serialization ------------------------------------------
    // [u32 n_acc]{ addr[20], u8 present, [u8 len, row...] }
    // [u32 n_slot]{ addr[20], slot[32], u8 len, value... }
    void encode_undo(const UndoRecord& u, Bytes& out) {
        auto push32 = [&](uint32_t v) {
            uint8_t b[4]{static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                         static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
            out.append(b, b + 4);
        };
        push32(static_cast<uint32_t>(u.accounts.size()));
        for (const auto& [addr, row] : u.accounts) {
            out.append(addr.bytes, addr.bytes + 20);
            if (row) {
                out.push_back(1);
                uint8_t buf[kAccountRowMaxEncoded];
                const size_t n = encode(*row, buf);
                out.push_back(static_cast<uint8_t>(n));
                out.append(buf, buf + n);
            } else {
                out.push_back(0);
            }
        }
        push32(static_cast<uint32_t>(u.storage.size()));
        for (const auto& [addr, slot, value] : u.storage) {
            out.append(addr.bytes, addr.bytes + 20);
            out.append(slot.bytes, slot.bytes + 32);
            const ByteView t = trim_left(ByteView{value.bytes, 32});
            out.push_back(static_cast<uint8_t>(t.size()));
            out.append(t.data(), t.data() + t.size());
        }
        push32(static_cast<uint32_t>(u.nodes.size()));
        for (const auto& nu : u.nodes) {
            out.append(nu.owner.bytes, nu.owner.bytes + 32);
            out.push_back(nu.path_len);
            out.append(nu.path.data(), nu.path.data() + nu.path_len);
            out.push_back(nu.present ? 1 : 0);
            if (nu.present) {
                push32(static_cast<uint32_t>(nu.raw.size()));
                out.append(nu.raw.begin(), nu.raw.end());
            }
        }
    }

    Result<UndoRecord> decode_undo(ByteView v) {
        UndoRecord u{};
        auto need = [&](size_t n) { return v.size() >= n; };
        auto take = [&](size_t n) {
            ByteView r = v.substr(0, n);
            v = v.substr(n);
            return r;
        };
        auto pop32 = [&]() -> uint32_t {
            const ByteView b = take(4);
            return (uint32_t{b[0]} << 24) | (uint32_t{b[1]} << 16) | (uint32_t{b[2]} << 8) | b[3];
        };
        if (!need(4)) return std::unexpected(Error::kDbCorrupt);
        uint32_t n = pop32();
        for (uint32_t i = 0; i < n; ++i) {
            if (!need(21)) return std::unexpected(Error::kDbCorrupt);
            evmc::address a{};
            std::memcpy(a.bytes, take(20).data(), 20);
            const bool present = take(1)[0] != 0;
            if (present) {
                if (!need(1)) return std::unexpected(Error::kDbCorrupt);
                const size_t len = take(1)[0];
                if (!need(len)) return std::unexpected(Error::kDbCorrupt);
                auto row = decode_account_row(take(len));
                if (!row) return std::unexpected(row.error());
                u.accounts.emplace_back(a, *row);
            } else {
                u.accounts.emplace_back(a, std::nullopt);
            }
        }
        if (!need(4)) return std::unexpected(Error::kDbCorrupt);
        n = pop32();
        for (uint32_t i = 0; i < n; ++i) {
            if (!need(53)) return std::unexpected(Error::kDbCorrupt);
            evmc::address a{};
            evmc::bytes32 s{};
            std::memcpy(a.bytes, take(20).data(), 20);
            std::memcpy(s.bytes, take(32).data(), 32);
            const size_t len = take(1)[0];
            if (len > 32 || !need(len)) return std::unexpected(Error::kDbCorrupt);
            u.storage.emplace_back(a, s, pad_left32(take(len)));
        }
        // Node undo is optional: records written before it existed simply end
        // here, and an unwind over them restores flat state only -- which is
        // what those blocks were committed with.
        u.has_node_journal = need(4);
        if (u.has_node_journal) {
            n = pop32();
            for (uint32_t i = 0; i < n; ++i) {
                if (!need(34)) return std::unexpected(Error::kDbCorrupt);
                UndoRecord::NodeUndo nu{};
                std::memcpy(nu.owner.bytes, take(32).data(), 32);
                nu.path_len = take(1)[0];
                if (nu.path_len > 64 || !need(nu.path_len + 1u)) {
                    return std::unexpected(Error::kDbCorrupt);
                }
                std::memcpy(nu.path.data(), take(nu.path_len).data(), nu.path_len);
                nu.present = take(1)[0] != 0;
                if (nu.present) {
                    if (!need(4)) return std::unexpected(Error::kDbCorrupt);
                    const uint32_t len = pop32();
                    if (len < kRowHash || !need(len)) return std::unexpected(Error::kDbCorrupt);
                    const ByteView r = take(len);
                    nu.raw.assign(r.begin(), r.end());
                }
                u.nodes.push_back(std::move(nu));
            }
        }
        return u;
    }

}  // namespace

thread_local HostDb::ReadSite HostDb::t_site_ = HostDb::kSiteOther;

uint64_t HostDb::node_key8(const evmc::bytes32& h) noexcept {
    uint64_t k;
    std::memcpy(&k, h.bytes, 8);
    return k;  // byte-identical to zilkworm::hash_key8
}

// ---- Txn -------------------------------------------------------------------

HostDb::Txn::~Txn() { abort(); }

HostDb::Txn::Txn(Txn&& o) noexcept
    : txn_{o.txn_},
      read_only_{o.read_only_},
      overlay_{o.overlay_},
      storage_cursor_{o.storage_cursor_},
      db_{o.db_},
      pending_owners_{std::move(o.pending_owners_)},
      pending_owner_index_{std::move(o.pending_owner_index_)},
      pending_extent_{std::move(o.pending_extent_)},
      pending_extent_index_{std::move(o.pending_extent_index_)},
      // The report is cleared, not carried: the object now holds the SOURCE's
      // transaction, whose commit has made no sync of its own yet. The
      // assignment below says why this matters (a stale syncs_ would read
      // like a steady point this object never made).
      syncs_{0},
      sync_us_{0},
      arena_{std::move(o.arena_)},
      arena_cap_{o.arena_cap_},
      arena_used_{o.arena_used_},
      arena_used_total_{o.arena_used_total_} {
    o.txn_ = nullptr;
    o.overlay_ = nullptr;
    o.storage_cursor_ = nullptr;
    o.arena_cap_ = o.arena_used_ = o.arena_used_total_ = 0;
}

HostDb::Txn& HostDb::Txn::operator=(Txn&& o) noexcept {
    if (this != &o) {
        abort();
        txn_ = o.txn_;
        read_only_ = o.read_only_;
        overlay_ = o.overlay_;
        db_ = o.db_;
        pending_owners_ = std::move(o.pending_owners_);
        pending_owner_index_ = std::move(o.pending_owner_index_);
        pending_extent_ = std::move(o.pending_extent_);
        pending_extent_index_ = std::move(o.pending_extent_index_);
        // Same as the move constructor: the report is cleared, not kept.
        // Without this a variable reused by move assignment would carry its
        // previous commit's syncs_ into a transaction that has not synced --
        // which is the stale count the mid-run gate used to read (F11) and
        // the VALID line's commit_syncs would have printed.
        syncs_ = 0;
        sync_us_ = 0;
        arena_ = std::move(o.arena_);
        arena_cap_ = o.arena_cap_;
        arena_used_ = o.arena_used_;
        arena_used_total_ = o.arena_used_total_;
        storage_cursor_ = o.storage_cursor_;
        o.txn_ = nullptr;
        o.overlay_ = nullptr;
        o.storage_cursor_ = nullptr;
        o.arena_cap_ = o.arena_used_ = o.arena_used_total_ = 0;
    }
    return *this;
}

uint8_t* HostDb::Txn::scratch(size_t n) const {
    // Bump allocation in 64 KB chunks: a block's reads synthesize a few
    // thousand leaves of ~110 bytes, so this is a handful of chunks per block,
    // freed with the transaction.
    constexpr size_t kChunk = 64 * 1024;
    if (arena_.empty() || arena_used_ + n > arena_cap_) {
        arena_cap_ = std::max(kChunk, n);
        arena_.emplace_back(new uint8_t[arena_cap_]);
        arena_used_ = 0;
    }
    uint8_t* p = arena_.back().get() + arena_used_;
    arena_used_ += n;
    arena_used_total_ += n;
    return p;
}

void HostDb::Txn::reset_scratch() const noexcept {
    arena_.clear();
    arena_cap_ = arena_used_ = arena_used_total_ = 0;
}

void HostDb::Txn::abort() noexcept {
    if (txn_ != nullptr) {
        mdbx_txn_abort(txn_);
        txn_ = nullptr;
    }
    if (storage_cursor_ != nullptr) {
        mdbx_cursor_close(storage_cursor_);  // legal after the transaction's end (mdbx.h)
        storage_cursor_ = nullptr;
    }
    clear_pending_owners_();
    pending_extent_.clear();
    pending_extent_index_.clear();
}

//! One failed steady sync, reported: the stdout line the node log has always
//! had ({"mdbx_sync_failed"...}), and -- every failure, not only the first --
//! the same event on stderr for the operator, naming where it happened, the
//! streak and the region WAL's size -- the file that grows one batch per block
//! while no checkpoint can run.
static void sync_failed_report(int rc, uint64_t us, uint32_t fails, uint64_t wal_bytes,
                               const char* where) {
    sys_println(std::string{"{\"mdbx_sync_failed\":{\"rc\":"} + std::to_string(rc) +
                            ",\"us\":" + std::to_string(us) + "}}");
    std::fprintf(stderr,
                 "{\"mdbx_sync_failed\":{\"where\":\"%s\",\"rc\":%d,\"us\":%llu,\"fails\":%u,"
                 "\"wal_bytes\":%llu}}\n",
                 where, rc, static_cast<unsigned long long>(us), static_cast<unsigned>(fails),
                 static_cast<unsigned long long>(wal_bytes));
    std::fflush(stderr);
}

Result<void> HostDb::Txn::commit() {
    // The report is per commit() call: nothing from an earlier commit or move survives.
    syncs_ = 0;
    sync_us_ = 0;
    if (txn_ == nullptr) return std::unexpected(Error::kDbIo);
    // A failed steady sync is final (kSyncFailRefuseAfter): Linux can report success for a retried fdatasync after a
    // writeback error, so a later "good" sync proves nothing. Refuse write commits until restart; reads stay answerable.
    if (db_ != nullptr &&
        db_->sync_fails_.load(std::memory_order_relaxed) >= HostDb::kSyncFailRefuseAfter) {
        abort();
        return std::unexpected(Error::kDbIo);
    }
    // Region batch first, under its log, tagged with the sequence this commit
    // carries in meta: a crash between the two leaves either a tag the store
    // never reached (recovery undoes the batch) or one it did (redo). A commit
    // that fails after the batch landed takes the batch back.
    uint64_t seq = 0;
    if (!pending_extent_.empty()) {
        if (db_ == nullptr || db_->region_ == nullptr) {
            abort();
            return std::unexpected(Error::kDbIo);
        }
        seq = db_->extent_seq_.load(std::memory_order_relaxed) + 1;
        uint8_t be[8];
        put_be64(seq, be);
        MDBX_val mk = val("extent_seq", 10), mv = val(be, 8);
        if (const int prc = mdbx_put(txn_, db_->meta_, &mk, &mv, MDBX_UPSERT); prc != MDBX_SUCCESS) {
            abort();
            return std::unexpected(map_err(prc));
        }
        if (auto x = db_->region_->apply(pending_extent_, seq); !x) {
            abort();
            return x;
        }
    }
    const int rc = mdbx_txn_commit(txn_);
    txn_ = nullptr;
    if (storage_cursor_ != nullptr) {
        mdbx_cursor_close(storage_cursor_);
        storage_cursor_ = nullptr;
    }
    if (rc != MDBX_SUCCESS) {
        clear_pending_owners_();
        if (seq != 0) (void)db_->region_->undo_last();
        pending_extent_.clear();
        pending_extent_index_.clear();
        return std::unexpected(map_err(rc));
    }
    // The ids this transaction allocated are in the table now; publish them.
    if (db_ != nullptr) {
        for (const auto& [h, e] : pending_owners_) db_->owner_cache_.put(h, e);
    }
    clear_pending_owners_();
    if (db_ == nullptr) return {};
    if (seq != 0) {
        db_->extent_seq_.store(seq, std::memory_order_relaxed);
        pending_extent_.clear();
        pending_extent_index_.clear();
    }
    const bool checkpoint_due =
        seq != 0 && ++db_->extent_applies_ >= db_->opts_.extent_checkpoint_every;
    // Crash order: the region's checkpoint truncates its log, so what it kept must be durable in mdbx FIRST. This
    // commit's meta names extent_seq == seq; a steady point here puts mdbx's durable tag past the batch the region is
    // about to fix in place (MDBX_SAFE_NOSYNC commits are weak: without it a power loss could reopen mdbx at a tag
    // older than the checkpoint, and the region would hold batches it can no longer undo).
    // The same sync is the periodic steady point (Options::sync_every): every N committed blocks, on the committing
    // thread, for EVERY write commit (a batched flush chunk counts its blocks, up to kBatchChunkBlocks).
    const bool sync_due = checkpoint_due ||
        (db_->opts_.sync_every != 0 &&
         db_->blocks_since_sync_.load(std::memory_order_relaxed) >= db_->opts_.sync_every);
    // The checkpoint gate is this commit's own sync result.
    bool synced = false;
    if (sync_due) {
        const auto t_sync = std::chrono::steady_clock::now();
        // force=true: under MDBX_SAFE_NOSYNC mdbx would otherwise sync
        // only at its own thresholds; the steady point must be now.
        const int src = db_->env_sync_();
        sync_us_ = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                             std::chrono::steady_clock::now() - t_sync)
                                             .count());
        if (src == MDBX_SUCCESS || src == MDBX_RESULT_TRUE) {
            ++syncs_;
            synced = true;
            // Committing paths never overlap (a batch flush drains before per-block commits resume; unwind and
            // apply_diff go through sync() first; mdbx has one writer): no bump can be lost, so a plain store(0) is exact.
            db_->blocks_since_sync_.store(0, std::memory_order_relaxed);
        } else {
            // The commit itself landed (weakly durable), so the caller keeps its success; the sync is never retried
            // and the checkpoint below must not truncate the region's log past a steady point that never happened.
            const uint32_t fails = db_->sync_fails_.fetch_add(1, std::memory_order_relaxed) + 1;
            const uint64_t wal = db_->region_ == nullptr ? 0 : db_->region_->stats().wal_bytes;
            sync_failed_report(src, sync_us_, fails, wal, "commit");
            if (fails == 1) db_->write_sync_marker_(src);
            if (fails == HostDb::kSyncFailRefuseAfter) {
                // Say so once, so the refused commits' kDbIo is told apart from a plain store error.
                std::fprintf(stderr,
                             "{\"sync_refusal\":{\"fails\":%u,\"wal_bytes\":%llu,\"marker\":\"%s\",\"note\":\"refusing "
                             "write commits; restart, verify the store (state-root check), delete the marker\"}}\n",
                             static_cast<unsigned>(fails), static_cast<unsigned long long>(wal),
                             db_->sync_marker_.c_str());
                std::fflush(stderr);
            }
        }
    }
    if (checkpoint_due && synced) {
        db_->extent_applies_ = 0;
        if (auto x = db_->region_->checkpoint(); !x) return x;
    }
    return {};
}

// ---- open / close ----------------------------------------------------------

const char* HostDb::unsupported_option(StoreLayout l, const Options& o) noexcept {
    const LayoutCaps c = caps_of(l);
    if (!c.extent && !o.extent_dir.empty()) return "--extent-dir";
    if (!c.stubs && o.stub_storage_leaves) return "--stub-storage-leaves";
    if (!c.stubs && o.verify_stub_reads) return "--verify-stub-reads";
    return nullptr;  // --no-hash-nodes on a layout without the table is a no-op, not a refusal
}

void HostDb::write_sync_marker_(int rc) noexcept {
    if (sync_marker_.empty()) return;
    // The marker is the restart's refusal: a failed write here must be said, or the next open finds no marker.
    const auto report = [](const std::filesystem::path& marker, const char* where) {
        std::fprintf(stderr, "{\"sync_marker_write_failed\":{\"marker\":\"%s\",\"where\":\"%s\",\"errno\":%d}}\n",
                     marker.c_str(), where, errno);
        std::fflush(stderr);
    };
    MDBX_envinfo info{};
    uint64_t txnid = 0;
    if (env_ != nullptr && mdbx_env_info_ex(env_, nullptr, &info, sizeof(info)) == MDBX_SUCCESS) txnid = info.mi_recent_txnid;
    char buf[256];
    const int n = std::snprintf(buf, sizeof buf, "{\"time\":%lld,\"rc\":%d,\"txnid\":%llu,\"extent_seq\":%llu}\n",
                                static_cast<long long>(std::time(nullptr)), rc, static_cast<unsigned long long>(txnid),
                                static_cast<unsigned long long>(extent_seq_.load(std::memory_order_relaxed)));
    const int fd = ::open(sync_marker_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        report(sync_marker_, "open");
        return;
    }
    if (n > 0 && ::write(fd, buf, static_cast<size_t>(n)) != static_cast<ssize_t>(n)) report(sync_marker_, "write");
    if (::fsync(fd) != 0) report(sync_marker_, "fsync");
    ::close(fd);
    const int dfd = ::open(sync_marker_.parent_path().c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        if (::fsync(dfd) != 0) report(sync_marker_, "dirfsync");
        ::close(dfd);
    }
}

std::filesystem::path HostDb::absent_filter_path() const {
    return path_.string() + AbsenceFilter::kFileSuffix();
}

Result<std::unique_ptr<HostDb>> HostDb::open(const std::filesystem::path& path,
                                             const Options& opts) {
    if (const char* bad = unsupported_option(opts.schema, opts)) {
        sys_println(std::string{"{\"db\":\"option_unsupported\",\"schema\":"} +
                    std::to_string(static_cast<unsigned>(opts.schema)) + ",\"option\":\"" + bad + "\"}");
        return std::unexpected(Error::kDbCorrupt);
    }
    const auto marker = sync_marker_of(path);
    if (!opts.read_only && !opts.never_commit) {
        std::error_code mec;
        if (std::filesystem::exists(marker, mec)) {
            sys_println("{\"db\":\"sync_failed_marker\",\"marker\":\"" + marker.string() +
                        "\",\"note\":\"a steady sync failed earlier: verify the store (state-root check), then delete the marker\"}");
            return std::unexpected(Error::kDbCorrupt);
        }
        // The bare pre-per-file name is not honoured; name it so the operator knows why it is inert.
        std::error_code bec;
        const std::filesystem::path bare = path.parent_path() / "SYNC_FAILED";
        if (std::filesystem::exists(bare, bec)) {
            sys_println("{\"db\":\"sync_failed_marker_old\",\"marker\":\"" + bare.string() +
                        "\",\"note\":\"bare SYNC_FAILED is the retired name; the per-file marker " + marker.string() +
                        " is the one that blocks\"}");
        }
        // A marker we cannot stat may be one we cannot see: refuse rather than open over an unknown sync loss.
        if (mec && mec != std::errc::no_such_file_or_directory) {
            sys_println("{\"db\":\"sync_marker_stat_failed\",\"marker\":\"" + marker.string() +
                        "\",\"errno\":" + std::to_string(mec.value()) +
                        ",\"note\":\"cannot stat the marker: refusing the writable open\"}");
            return std::unexpected(Error::kDbCorrupt);
        }
    }
    auto db = std::unique_ptr<HostDb>(new HostDb());
    db->opts_ = opts;
    db->sync_marker_ = marker;
    db->never_commit_.store(opts.never_commit, std::memory_order_release);
    db->path_ = path;

    int rc = mdbx_env_create(&db->env_);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    // Named sub-DBs need the limit set BEFORE open, and MDBX_CREATE is only
    // legal on a named DBI -- passing it for the unnamed main DBI crashes.
    if (opts.page_size != 0) {
        // Must precede open: mdbx fixes the page size when the file is created.
        rc = mdbx_env_set_geometry(db->env_, -1, -1, static_cast<intptr_t>(opts.map_size), -1, -1,
                                   static_cast<intptr_t>(opts.page_size));
        if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    }
    static const bool log_hooked = [] {
        mdbx_setup_debug(MDBX_LOG_ERROR, MDBX_DBG_DONTCHANGE, &mdbx_log_hook);
        return true;
    }();
    (void)log_hooked;
    rc = mdbx_env_set_option(db->env_, MDBX_opt_max_db, 16);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    rc = mdbx_env_set_option(db->env_, MDBX_opt_max_readers, opts.max_readers);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    if (opts.rp_augment_limit != 0 && !opts.read_only) {
        rc = mdbx_env_set_option(db->env_, MDBX_opt_rp_augment_limit, opts.rp_augment_limit);
        if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    }
    if (opts.dirty_pages_limit != 0 && !opts.read_only) {
        rc = mdbx_env_set_option(db->env_, MDBX_opt_txn_dp_limit, opts.dirty_pages_limit);
        if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    }

    rc = mdbx_env_set_geometry(db->env_,
                               /*size_lower*/ -1,
                               /*size_now*/ -1,
                               /*size_upper*/ static_cast<intptr_t>(opts.map_size),
                               /*growth_step*/ -1,
                               /*shrink_threshold*/ -1,
                               /*pagesize*/ -1);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    unsigned flags = MDBX_NOSUBDIR;
    if (opts.read_only) {
        flags |= MDBX_RDONLY;
    } else {
        // A crash costs re-execution of at most sync_every blocks, which the
        // canonical head and the undo journal make recoverable.
        flags |= MDBX_SAFE_NOSYNC;
        if (opts.lifo_reclaim) flags |= MDBX_LIFORECLAIM;
        if (opts.mdbx_writemap) flags |= MDBX_WRITEMAP;
    }
    if (opts.mdbx_nordahead) flags |= MDBX_NORDAHEAD;
    if (opts.exclusive) flags |= MDBX_EXCLUSIVE;
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (opts.recovery_meta >= 0) {
        // Its own flags (MDBX_EXCLUSIVE | MDBX_RDONLY), so only a read can ask.
        if (!opts.read_only || opts.recovery_meta > 2) return std::unexpected(map_err(MDBX_EINVAL));
        rc = mdbx_env_open_for_recovery(db->env_, path.string().c_str(), static_cast<unsigned>(opts.recovery_meta),
                                        /*writeable=*/false);
    } else {
        rc = mdbx_env_open(db->env_, path.string().c_str(), static_cast<MDBX_env_flags_t>(flags), 0664);
    }
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    if (auto r = db->open_dbis(); !r) return std::unexpected(r.error());
    if (db->extent_k_ != 0) {
        ExtentRegion::Options eo{};
        eo.prefix_nibbles = db->extent_k_;
        // No-commit mode reads a split store without ever writing it: the
        // region opens read-only too, so its close checkpoint has nothing to
        // do (and cannot run).
        eo.read_only = opts.read_only || opts.never_commit;
        eo.prefault = opts.extent_prefault;
        eo.map_random = opts.extent_map_random;
        eo.committed_tag = db->extent_seq_.load(std::memory_order_relaxed);
        // A weak head kept after a same-boot crash must be steady before recovery redoes past it and checkpoints.
        if (!eo.read_only) {
            const int src = db->env_sync_();
            if (src != MDBX_SUCCESS && src != MDBX_RESULT_TRUE) {
                db->sync_fails_.store(1, std::memory_order_relaxed);  // the destructor must not retry it
                db->write_sync_marker_(src);
                sys_println("{\"db\":\"open_sync_failed\",\"rc\":" + std::to_string(src) + "}");
                return std::unexpected(map_err(src));
            }
        }
        auto reg = ExtentRegion::open(opts.extent_dir, "account", eo);
        if (!reg) {
            sys_println("{\"db\":\"extent_region_open_failed\",\"dir\":\"" + opts.extent_dir.string() + "\"}");
            return std::unexpected(reg.error());
        }
        db->region_ = std::move(*reg);
    }
    return db;
}

HostDb::~HostDb() {
    // The close checkpoint truncates the region's WAL, so mdbx must be steady through the newest commit first. After
    // any failed sync nothing here syncs or checkpoints again: the WAL stays for recovery at the next open.
    bool durable = sync_fails_.load(std::memory_order_relaxed) == 0 && !test_unclean_close_;
    if (region_ != nullptr && !opts_.read_only && !never_commit() && env_ != nullptr && !test_unclean_close_) {
        if (durable) {
            const auto t_sync = std::chrono::steady_clock::now();
            const int src = env_sync_();
            if (src == MDBX_SUCCESS || src == MDBX_RESULT_TRUE) {
                (void)region_->checkpoint();
            } else {
                durable = false;
                write_sync_marker_(src);
                const auto us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                          std::chrono::steady_clock::now() - t_sync)
                                                          .count());
                sync_failed_report(src, us, 1, region_->stats().wal_bytes, "close");
            }
        } else {
            std::fprintf(stderr, "{\"close_sync_skipped\":{\"wal_bytes\":%llu}}\n",
                         static_cast<unsigned long long>(region_->stats().wal_bytes));
            std::fflush(stderr);
        }
    }
    region_.reset();
    if (env_ != nullptr) {
        // A read-only or never-commit close wrote nothing (mdbx refuses a read-only env's sync), so its env close sync marks nothing.
        if (durable && !opts_.read_only && !never_commit()) {
            const auto t_sync = std::chrono::steady_clock::now();
            const int src = env_sync_();
            if (src != MDBX_SUCCESS && src != MDBX_RESULT_TRUE) {
                durable = false;  // the close must not sync again: the WAL/steady state stays as it is
                const auto us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                          std::chrono::steady_clock::now() - t_sync)
                                                          .count());
                const uint32_t fails = sync_fails_.fetch_add(1, std::memory_order_relaxed) + 1;
                write_sync_marker_(src);
                sync_failed_report(src, us, fails, 0, "close");
            }
        }
        mdbx_env_close_ex(env_, /*dont_sync=*/!durable);
        env_ = nullptr;
    }
}

int HostDb::env_sync_() {
    // One env sync at the one place the steady points are made, so the test
    // hook (set_test_fail_syncs) sees every one of them: each charge fails
    // one sync the way a device refusing flushes would, without touching the
    // disk. Zero charges left, this is the real thing.
    if (test_sync_fails_ != 0) {
        --test_sync_fails_;
        return MDBX_EIO;
    }
    // force=true: under MDBX_SAFE_NOSYNC mdbx would otherwise sync only at
    // its own thresholds; the steady point must be now.
    return mdbx_env_sync_ex(env_, /*force=*/true, /*nonblock=*/false);
}

Result<void> HostDb::open_dbis() {
    MDBX_txn* t = nullptr;
    const unsigned tflags = opts_.read_only ? MDBX_TXN_RDONLY : MDBX_TXN_READWRITE;
    int rc = mdbx_txn_begin(env_, nullptr, static_cast<MDBX_txn_flags_t>(tflags), &t);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    const unsigned cf = opts_.read_only ? MDBX_DB_DEFAULTS : MDBX_CREATE;
    auto dbi = [&](const char* name, unsigned extra, MDBX_dbi& out) {
        return mdbx_dbi_open(t, name, static_cast<MDBX_db_flags_t>(cf | extra), &out);
    };

    // Tables a converted store may lack (z6m_dbcopy --to-schema 3 drops the
    // history and the dormant hash table): a read-only open cannot create
    // them and treats them as empty (dbi 0, guarded at every read).
    auto dbi_opt = [&](const char* name, unsigned extra, MDBX_dbi& out) -> int {
        const int r = dbi(name, extra, out);
        if (r == MDBX_NOTFOUND && opts_.read_only) {
            out = 0;
            return MDBX_SUCCESS;
        }
        return r;
    };
    rc = dbi("accounts", MDBX_DB_DEFAULTS, accounts_);
    // DUPSORT: the 20-byte address is stored once per account rather than once
    // per slot. Duplicates sort by the datum, whose 32-byte prefix is the slot
    // key, so a cursor over one address walks its storage in slot order.
    if (rc == MDBX_SUCCESS) rc = dbi("storage", MDBX_DUPSORT, storage_);
    if (rc == MDBX_SUCCESS) rc = dbi("code", MDBX_DB_DEFAULTS, code_);
    if (rc == MDBX_SUCCESS) rc = dbi_opt("nodes", MDBX_DUPSORT, nodes_);
    // Not DUPSORT: a trie position holds exactly one node, which is the whole
    // point -- writes overwrite instead of accumulating (unit 17 §17.7).
    if (rc == MDBX_SUCCESS) rc = dbi("nodes_p", MDBX_DB_DEFAULTS, nodes_p_);
    // The owner index (schema 3): ids for the node keys and addresses for the
    // storage stubs. A read-only open of a store that never wrote a storage
    // trie has no such tables and cannot create them; every lookup then
    // answers "absent", which is the truth.
    if (rc == MDBX_SUCCESS) {
        rc = dbi("owners", MDBX_DB_DEFAULTS, owners_);
        if (rc == MDBX_NOTFOUND && opts_.read_only) {
            owners_ = 0;
            rc = MDBX_SUCCESS;
        }
    }
    if (rc == MDBX_SUCCESS) {
        rc = dbi("owners_rev", MDBX_DB_DEFAULTS, owners_rev_);
        if (rc == MDBX_NOTFOUND && opts_.read_only) {
            owners_rev_ = 0;
            rc = MDBX_SUCCESS;
        }
    }
    if (rc == MDBX_SUCCESS) rc = dbi("headers", MDBX_DB_DEFAULTS, headers_);
    if (rc == MDBX_SUCCESS) rc = dbi("bodies", MDBX_DB_DEFAULTS, bodies_);
    if (rc == MDBX_SUCCESS) rc = dbi("canonical", MDBX_DB_DEFAULTS, canonical_);
    if (rc == MDBX_SUCCESS) rc = dbi("hash2num", MDBX_DB_DEFAULTS, hash2num_);
    if (rc == MDBX_SUCCESS) rc = dbi_opt("undo", MDBX_DB_DEFAULTS, undo_);
    if (rc == MDBX_SUCCESS) rc = dbi_opt("witness", MDBX_DB_DEFAULTS, witness_);
    if (rc == MDBX_SUCCESS) rc = dbi_opt("bal", MDBX_DB_DEFAULTS, bal_);
    if (rc == MDBX_SUCCESS) rc = dbi_opt("gc", MDBX_DUPSORT, gc_);
    if (rc == MDBX_SUCCESS) rc = dbi("meta", MDBX_DB_DEFAULTS, meta_);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(t);
        return std::unexpected(map_err(rc));
    }
    // Schema gate. A database written by a newer binary may hold rows this one
    // cannot read; refusing here names the cause. A writable open of an older
    // database that may now receive stubs stamps the version it is about to be.
    {
        uint32_t schema = 0;
        MDBX_val k = val("schema_version", 14), v{};
        if (mdbx_get(t, meta_, &k, &v) == MDBX_SUCCESS && v.iov_len == 4) {
            const auto* b = static_cast<const uint8_t*>(v.iov_base);
            schema = (uint32_t{b[0]} << 24) | (uint32_t{b[1]} << 16) | (uint32_t{b[2]} << 8) | b[3];
        }
        if (schema > kSchemaVersion) {
            sys_println("{\"db\":\"schema_too_new\",\"found\":" + std::to_string(schema) +
                        ",\"known\":" + std::to_string(kSchemaVersion) + "}");
            mdbx_txn_abort(t);
            return std::unexpected(Error::kDbCorrupt);
        }
        // A store is in use once it has a head. An older schema there keys
        // its rows differently (schema 2: 32-byte owners, 32-byte hashes), and
        // no in-place stamp can fix keys: it has to be rewritten.
        bool has_head = false;
        {
            MDBX_val hk = val("head", 4), hv{};
            has_head = mdbx_get(t, meta_, &hk, &hv) == MDBX_SUCCESS;
        }
        if (schema < kSchemaVersion && (schema != 0 || has_head)) {
            sys_println("{\"db\":\"schema_old\",\"found\":" + std::to_string(schema) +
                        ",\"known\":" + std::to_string(kSchemaVersion) +
                        ",\"fix\":\"z6m_dbcopy --to-schema 3\"}");
            mdbx_txn_abort(t);
            return std::unexpected(Error::kDbCorrupt);
        }
        if (!opts_.read_only && schema == 0) {
            const uint8_t b[4]{0, 0, 0, static_cast<uint8_t>(kSchemaVersion)};
            MDBX_val nv = val(b, 4);
            if (int rc2 = mdbx_put(t, meta_, &k, &nv, MDBX_UPSERT); rc2 != MDBX_SUCCESS) {
                mdbx_txn_abort(t);
                return std::unexpected(map_err(rc2));
            }
        }
        {
            MDBX_val nk = val("next_owner_id", 13), nv{};
            if (mdbx_get(t, meta_, &nk, &nv) == MDBX_SUCCESS && nv.iov_len == 8) {
                next_owner_id_.store(get_be64(static_cast<const uint8_t*>(nv.iov_base)),
                                     std::memory_order_relaxed);
            }
        }
        // Extent region: the meta says whether the account trie is split, and
        // at what depth. A fresh store takes the option; a store in use must
        // be opened the way it was written.
        {
            uint8_t stored_k = 0;
            MDBX_val ek = val("extent_k", 8), ev{};
            if (mdbx_get(t, meta_, &ek, &ev) == MDBX_SUCCESS && ev.iov_len == 1) {
                stored_k = *static_cast<const uint8_t*>(ev.iov_base);
            }
            MDBX_val sk = val("extent_seq", 10), sv2{};
            if (mdbx_get(t, meta_, &sk, &sv2) == MDBX_SUCCESS && sv2.iov_len == 8) {
                extent_seq_.store(get_be64(static_cast<const uint8_t*>(sv2.iov_base)), std::memory_order_relaxed);
            }
            if (stored_k == 0 && !opts_.extent_dir.empty() && !has_head && !opts_.read_only) {
                stored_k = opts_.extent_k;
                MDBX_val nv = val(&stored_k, 1);
                if (int rc2 = mdbx_put(t, meta_, &ek, &nv, MDBX_UPSERT); rc2 != MDBX_SUCCESS) {
                    mdbx_txn_abort(t);
                    return std::unexpected(map_err(rc2));
                }
            }
            if ((stored_k != 0) != !opts_.extent_dir.empty()) {
                sys_println("{\"db\":\"extent_mismatch\",\"stored_k\":" + std::to_string(stored_k) +
                            ",\"extent_dir\":\"" + opts_.extent_dir.string() + "\"}");
                mdbx_txn_abort(t);
                return std::unexpected(Error::kDbCorrupt);
            }
            extent_k_ = stored_k;
        }
    }
    // Backfill the hash index for the recent window on a database that predates
    // it. It self-maintains from commit_block onward, but a database imported
    // before this table existed would otherwise not recognise a reorg target
    // until `retention` fresh blocks had gone by. Only when writable and empty.
    bool hash2num_empty = true;
    if (!opts_.read_only) {
        MDBX_cursor* hc = nullptr;
        if (mdbx_cursor_open(t, hash2num_, &hc) == MDBX_SUCCESS) {
            MDBX_val hk{}, hv{};
            hash2num_empty = mdbx_cursor_get(hc, &hk, &hv, MDBX_FIRST) != MDBX_SUCCESS;
            mdbx_cursor_close(hc);
        }
    }
    if (!opts_.read_only && hash2num_empty) {
        // The window is the operator's, and a claim far above any journal a
        // store can hold is still legal as a ceiling (--unwind-to is told it).
        // The backfill walks the canonical table one row per window block, so
        // it is capped: past this many entries the index refills itself as
        // blocks land, and no undo journal reaches this deep (a record is
        // ~3.5 MB; 65536 of them would not fit a store).
        constexpr uint64_t kBackfillMax = 65536;
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t, canonical_, &c) == MDBX_SUCCESS) {
            MDBX_val k{}, v{};
            if (mdbx_cursor_get(c, &k, &v, MDBX_LAST) == MDBX_SUCCESS && k.iov_len == 8) {
                const uint64_t head = get_be64(static_cast<const uint8_t*>(k.iov_base));
                const uint64_t floor = head > opts_.retention ? head - opts_.retention : 0;
                uint64_t backfilled = 0;
                int rc2 = MDBX_SUCCESS;
                do {
                    if (k.iov_len != 8 || v.iov_len != 32) break;
                    const uint64_t n = get_be64(static_cast<const uint8_t*>(k.iov_base));
                    if (n < floor || backfilled >= kBackfillMax) break;
                    ++backfilled;
                    uint8_t nb[8];
                    put_be64(n, nb);
                    MDBX_val hk = v, nv = val(nb, 8);
                    mdbx_put(t, hash2num_, &hk, &nv, MDBX_UPSERT);
                    rc2 = mdbx_cursor_get(c, &k, &v, MDBX_PREV);
                } while (rc2 == MDBX_SUCCESS);
            }
            mdbx_cursor_close(c);
        }
    }

    rc = mdbx_txn_commit(t);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<HostDb::Txn> HostDb::begin_read() const {
    Txn t;
    const int rc = mdbx_txn_begin(env_, nullptr, MDBX_TXN_RDONLY, &t.txn_);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    t.read_only_ = true;
    return t;
}

Result<HostDb::Txn> HostDb::begin_read_overlay() const {
    Txn t;
    const int rc = mdbx_txn_begin(env_, nullptr, MDBX_TXN_RDONLY, &t.txn_);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    t.read_only_ = true;
    // The pipeline's own reader: it takes whatever overlay is live now (null
    // when none is) and holds it for the transaction's whole life. Nothing
    // per read after this.
    t.overlay_ = overlay_.load(std::memory_order_acquire);
    return t;
}

Result<HostDb::Txn> HostDb::begin_write() {
    if (never_commit()) {
        // The no-commit mode's hard guard (Options::never_commit /
        // set_never_commit): every write path in the process comes through
        // here -- block commits, unwinds, diff applies -- and this is the one
        // place that can say no.
        return std::unexpected(Error::kDbNoWrite);
    }
    Txn t;
    const int rc = mdbx_txn_begin(env_, nullptr, MDBX_TXN_READWRITE, &t.txn_);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    t.read_only_ = false;
    t.db_ = this;
    return t;
}

// ---- reads -----------------------------------------------------------------

//! The overlay the transaction captured at begin, or null. A transaction that
//! never opted in -- a write transaction, a diff or unwind read, an RPC
//! reader -- holds none and its reads are mdbx's alone, whatever the batch is
//! doing. host_db.hpp explains who opts in. Internal to this file: no caller
//! outside the getters has business asking.
namespace {
const HostDb::Overlay* overlay_of(const HostDb::Txn& t) noexcept { return t.overlay(); }

//! Event flag bit3: a write transaction.
uint8_t dbtrace_txn_flag(const HostDb::Txn& t) noexcept {
    return t.read_only() ? 0 : dbtrace::kFlagWriteTxn;
}
}  // namespace

std::optional<AccountRow> HostDb::get_account(const Txn& t, const evmc::address& a) const {
    if (const auto* o = overlay_of(t)) {
        AccountRow held{};
        switch (o->account(a, held)) {
            case Overlay::Hit::kPresent: return held;
            case Overlay::Hit::kAbsent: return std::nullopt;
            case Overlay::Hit::kNone: break;
        }
    }
    // --absent-filter: "absent" skips the mdbx read; verify falls through and
    // counts a row found there as a false negative.
    const AbsenceFilter* af = absent_.get();
    const bool filter_absent = af != nullptr && !af->probe_account(a);
    if (filter_absent && af->mode() == AbsenceFilter::Mode::kOn) {
        af->sample_absent(AbsenceFilter::Kind::kAccount, a, evmc::bytes32{});
        return std::nullopt;
    }
    MDBX_val k = val(a.bytes, 20), v{};
    dbtrace::Probe tr{dbtrace::kClsAccount};
    const int rc = mdbx_get(t.raw(), accounts_, &k, &v);
    if (tr.armed()) tr.record(a.bytes, 20, nullptr, 0,
              (rc == MDBX_SUCCESS ? dbtrace::kFlagFound : 0) | dbtrace_txn_flag(t),
              rc == MDBX_SUCCESS ? v.iov_len : 0);
    if (filter_absent && rc == MDBX_SUCCESS)
        af->note_false_negative("account", a, evmc::bytes32{});  // the row's absence was a lie
    if (rc != MDBX_SUCCESS) return std::nullopt;
    auto row = decode_account_row(view(v));
    if (!row) return std::nullopt;
    return *row;
}

std::optional<evmc::bytes32> HostDb::get_storage(const Txn& t, const evmc::address& a,
                                                 const evmc::bytes32& slot, bool touch) const {
    if (const auto* o = overlay_of(t)) {
        evmc::bytes32 held{};
        switch (o->storage(a, slot, held)) {
            case Overlay::Hit::kPresent: return held;
            case Overlay::Hit::kAbsent: return std::nullopt;
            case Overlay::Hit::kNone: break;
        }
    }
    // --absent-filter, as get_account: "absent" skips the read, verify checks it.
    const AbsenceFilter* af = absent_.get();
    const bool filter_absent = af != nullptr && !af->probe_slot(a, slot);
    if (filter_absent && af->mode() == AbsenceFilter::Mode::kOn) {
        af->sample_absent(AbsenceFilter::Kind::kSlot, a, slot);
        return std::nullopt;
    }
    MDBX_cursor*& c = t.storage_cursor_;
    if (c == nullptr && mdbx_cursor_open(t.raw(), storage_, &c) != MDBX_SUCCESS) {
        c = nullptr;
        return std::nullopt;
    }
    MDBX_val k = val(a.bytes, 20);
    uint8_t probe[32];
    std::memcpy(probe, slot.bytes, 32);
    MDBX_val d = val(probe, 32);
    // MDBX_GET_BOTH_RANGE positions at the first datum >= probe within the key.
    std::optional<evmc::bytes32> out;
    dbtrace::Probe tr{dbtrace::kClsStorage};
    const int rc = mdbx_cursor_get(c, &k, &d, MDBX_GET_BOTH_RANGE);
    const ByteView dv = rc == MDBX_SUCCESS ? view(d) : ByteView{};
    const bool hit = dv.size() >= 32 && std::memcmp(dv.data(), slot.bytes, 32) == 0;
    if (filter_absent && hit) af->note_false_negative("slot", a, slot);
    if (touch) {
        if (hit) page_touch(d.iov_base);  // --hot-warm: the warmed leaf page execution used
        slot_touch(a, slot);  // a miss too: the seek landed on a leaf that must stay
        if (!hit && dv.size() >= 32) slot_touch(a, dv.data());  // the row the seek landed on
    }
    if (tr.armed()) tr.record(a.bytes, 20, slot.bytes, 32, (hit ? dbtrace::kFlagFound : 0) | dbtrace_txn_flag(t),
              hit ? dv.size() : 0);
    if (hit) out = pad_left32(dv.substr(32));
    return out;
}

std::vector<std::pair<evmc::bytes32, evmc::bytes32>>
HostDb::storage_of(const Txn& t, const evmc::address& a) const {
    std::vector<std::pair<evmc::bytes32, evmc::bytes32>> out;
    (void)for_each_slot_of(t, a, [&](const evmc::bytes32& slot, const evmc::bytes32& value) {
        out.emplace_back(slot, value);
    });
    return out;
}

Result<void> HostDb::for_each_slot_of(const Txn& t, const evmc::address& a, const SlotVisitor& visit) const {
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), storage_, &c) != MDBX_SUCCESS) return std::unexpected(Error::kDbIo);
    MDBX_val k = val(a.bytes, 20), d{};
    int rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_KEY);
    while (rc == MDBX_SUCCESS) {
        const ByteView dv = view(d);
        if (dv.size() >= 32) {
            evmc::bytes32 slot{};
            std::memcpy(slot.bytes, dv.data(), 32);
            visit(slot, pad_left32(dv.substr(32)));
        }
        rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_DUP);
    }
    mdbx_cursor_close(c);
    if (rc != MDBX_NOTFOUND) return std::unexpected(Error::kDbIo);
    return {};
}

//! --code-readahead: one MADV_WILLNEED over the value's page-aligned range, so the pages past the
//! first are read in parallel instead of faulting one 4 KiB hop at a time (the map is MADV_RANDOM).
//! A value inside one page costs the arm's load and nothing else.
void HostDb::advise_code_pages_(ByteView v) const noexcept {
    if (v.empty() || !code_ra_.load(std::memory_order_relaxed)) return;
    constexpr uintptr_t kPg = PageTrack::kPage;
    const uintptr_t a = reinterpret_cast<uintptr_t>(v.data());
    const uintptr_t first = a & ~(kPg - 1);
    const uintptr_t last = (a + v.size() + kPg - 1) & ~(kPg - 1);
    if (last - first <= kPg) return;
    if (code_ra_madvise_hook_for_test != nullptr) {
        code_ra_madvise_hook_for_test(reinterpret_cast<void*>(first), last - first);
    } else {
        (void)::madvise(reinterpret_cast<void*>(first), last - first, MADV_WILLNEED);
    }
    code_ra_n_.fetch_add(1, std::memory_order_relaxed);
    code_ra_pages_.fetch_add((last - first) / kPg, std::memory_order_relaxed);
}

std::optional<ByteView> HostDb::get_code(const Txn& t, const evmc::bytes32& h) const {
    if (const auto* o = overlay_of(t)) {
        if (auto held = o->code(h)) {
            // A copy in the transaction's scratch, with the same lifetime
            // promise the mmap view has.
            uint8_t* p = t.scratch(held->size());
            std::memcpy(p, held->data(), held->size());
            return ByteView{p, held->size()};
        }
    }
    // --absent-filter, as get_account.
    const AbsenceFilter* af = absent_.get();
    const bool filter_absent = af != nullptr && !af->probe_code(h);
    if (filter_absent && af->mode() == AbsenceFilter::Mode::kOn) {
        af->sample_absent(AbsenceFilter::Kind::kCode, evmc::address{}, h);
        return std::nullopt;
    }
    MDBX_val k = val(h.bytes, 32), v{};
    dbtrace::Probe tr{dbtrace::kClsCode};
    const int rc = mdbx_get(t.raw(), code_, &k, &v);
    if (tr.armed()) tr.record(h.bytes, 32, nullptr, 0, (rc == MDBX_SUCCESS ? dbtrace::kFlagFound : 0) | dbtrace_txn_flag(t),
              rc == MDBX_SUCCESS ? v.iov_len : 0);
    if (rc != MDBX_SUCCESS) return std::nullopt;
    if (filter_absent) af->note_false_negative("code", evmc::address{}, h);
    const ByteView bv = view(v);
    advise_code_pages_(bv);
    return bv;
}

std::optional<ByteView> HostDb::get_node(const Txn& t, const evmc::bytes32& h) const {
    if (const auto* o = overlay_of(t)) {
        if (auto held = o->node(h)) {
            uint8_t* p = t.scratch(held->size());
            std::memcpy(p, held->data(), held->size());
            return ByteView{p, held->size()};
        }
    }
    if (nodes_ == 0) return std::nullopt;
    const uint64_t k8 = node_key8(h);
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), nodes_, &c) != MDBX_SUCCESS) return std::nullopt;
    MDBX_val k = val(&k8, sizeof k8), d{};
    std::optional<ByteView> out;
    int rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_KEY);
    if (rc == MDBX_SUCCESS) {
        size_t n = 0;
        mdbx_cursor_count(c, &n);
        if (n == 1) {
            // Singleton: no rehash. The node store is our own durable state,
            // not an untrusted witness -- a wrong node surfaces immediately as
            // a root mismatch. Verification belongs in sanitize(), where the
            // data is untrusted (unit 02 §2.2).
            const ByteView dv = view(d);
            if (dv.size() >= 4) out = dv.substr(4);
        } else {
            // Fingerprint collision: ~12% likely to exist somewhere in a
            // mainnet-sized store, so this branch is cold but reachable.
            while (rc == MDBX_SUCCESS) {
                const ByteView dv = view(d);
                if (dv.size() >= 4) {
                    const ByteView rlp = dv.substr(4);
                    if (keccak_is(rlp, h)) {
                        out = rlp;
                        break;
                    }
                }
                rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_DUP);
            }
        }
    }
    mdbx_cursor_close(c);
    return out;
}

std::optional<Bytes> HostDb::get_header_rlp(const Txn& t, uint64_t n) const {
    uint8_t kb[8];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), headers_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    const ByteView vv = view(v);
    return Bytes{vv.data(), vv.size()};
}

std::optional<evmc::bytes32> HostDb::get_canonical(const Txn& t, uint64_t n) const {
    uint8_t kb[8];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), canonical_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    if (v.iov_len != 32) return std::nullopt;
    evmc::bytes32 h{};
    std::memcpy(h.bytes, v.iov_base, 32);
    return h;
}

std::optional<uint64_t> HostDb::block_number_by_hash(const Txn& t,
                                                     const evmc::bytes32& hash) const {
    if (const auto* o = overlay_of(t)) {
        if (auto n = o->number_by_hash(hash)) return *n;
    }
    MDBX_val k = val(hash.bytes, 32), v{};
    if (mdbx_get(t.raw(), hash2num_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    if (v.iov_len != 8) return std::nullopt;
    return get_be64(static_cast<const uint8_t*>(v.iov_base));
}

Result<void> HostDb::clear_hash_index_for_test(Txn& t) {
    if (mdbx_drop(t.raw(), hash2num_, /*del=*/false) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    return {};
}

std::optional<Bytes> HostDb::get_witness(const Txn& t, uint64_t n) const {
    if (witness_ == 0) return std::nullopt;
    uint8_t kb[8];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), witness_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    const ByteView vv = view(v);
    return Bytes{vv.data(), vv.size()};
}

Meta HostDb::get_meta(const Txn& t) const {
    Meta m{};
    auto get = [&](const char* name, void* dst, size_t n) {
        MDBX_val k = val(name, std::strlen(name)), v{};
        if (mdbx_get(t.raw(), meta_, &k, &v) == MDBX_SUCCESS && v.iov_len == n) {
            std::memcpy(dst, v.iov_base, n);
            return true;
        }
        return false;
    };
    uint8_t be[8];
    if (get("head", be, 8)) m.head = get_be64(be);
    if (get("chain_id", be, 8)) m.chain_id = get_be64(be);
    get("head_hash", m.head_hash.bytes, 32);
    get("state_root", m.state_root.bytes, 32);
    get("safe_hash", m.safe_hash.bytes, 32);
    get("finalized_hash", m.finalized_hash.bytes, 32);
    uint8_t sv[4];
    if (get("schema_version", sv, 4)) {
        m.schema_version = (uint32_t{sv[0]} << 24) | (uint32_t{sv[1]} << 16) |
                           (uint32_t{sv[2]} << 8) | sv[3];
    }
    if (get("next_owner_id", be, 8)) m.next_owner_id = get_be64(be);
    if (get("extent_seq", be, 8)) m.extent_seq = get_be64(be);
    get("extent_k", &m.extent_k, 1);
    return m;
}

// ---- writes ----------------------------------------------------------------

Result<void> HostDb::put_account(Txn& t, const evmc::address& a, const AccountRow& row) {
    uint8_t buf[kAccountRowMaxEncoded];
    const size_t n = encode(row, buf);
    MDBX_val k = val(a.bytes, 20), v = val(buf, n);
    const int rc = mdbx_put(t.raw(), accounts_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::del_account(Txn& t, const evmc::address& a) {
    MDBX_val k = val(a.bytes, 20);
    const int rc = mdbx_del(t.raw(), accounts_, &k, nullptr);
    if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) return std::unexpected(map_err(rc));
    // The account's storage goes with it.
    const int rc2 = mdbx_del(t.raw(), storage_, &k, nullptr);
    if (rc2 != MDBX_SUCCESS && rc2 != MDBX_NOTFOUND) return std::unexpected(map_err(rc2));
    return {};
}

Result<void> HostDb::put_storage(Txn& t, const evmc::address& a, const evmc::bytes32& slot,
                                 const evmc::bytes32& value) {
    slot_touch(a, slot);  // --hot-warm: a written slot is a used one
    // Remove any existing datum for this slot first: DUPSORT items are keyed by
    // their bytes, so an update is a delete plus an insert.
    {
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(t.raw(), storage_, &c) == MDBX_SUCCESS) {
            MDBX_val k = val(a.bytes, 20);
            uint8_t probe[32];
            std::memcpy(probe, slot.bytes, 32);
            MDBX_val d = val(probe, 32);
            if (mdbx_cursor_get(c, &k, &d, MDBX_GET_BOTH_RANGE) == MDBX_SUCCESS) {
                const ByteView dv = view(d);
                if (dv.size() >= 32 && std::memcmp(dv.data(), slot.bytes, 32) == 0) {
                    mdbx_cursor_del(c, MDBX_CURRENT);
                }
            }
            mdbx_cursor_close(c);
        }
    }
    const ByteView trimmed = trim_left(ByteView{value.bytes, 32});
    if (trimmed.empty()) return {};  // zero is an erase, never a row of zeros

    uint8_t datum[64];
    std::memcpy(datum, slot.bytes, 32);
    std::memcpy(datum + 32, trimmed.data(), trimmed.size());
    MDBX_val k = val(a.bytes, 20), d = val(datum, 32 + trimmed.size());
    const int rc = mdbx_put(t.raw(), storage_, &k, &d, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::put_code(Txn& t, const evmc::bytes32& h, ByteView code) {
    MDBX_val k = val(h.bytes, 32), v = val(code);
    const int rc = mdbx_put(t.raw(), code_, &k, &v, MDBX_NOOVERWRITE);
    if (rc == MDBX_KEYEXIST) return {};  // content-addressed: identical by construction
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::put_node(Txn& t, const evmc::bytes32& h, ByteView rlp) {
    return node_link(t, h, rlp);
}

Result<void> HostDb::put_node_payload_(Txn& t, const evmc::bytes32& owner,
                                       std::span<const uint8_t> path, const evmc::bytes32& h,
                                       ByteView payload) {
    const auto id = owner_id_for_write_(t, owner, nullptr);
    if (!id) return std::unexpected(id.error());
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(*id, path, kb);

    // fp(8) || payload. The hash is no longer the key, so its fingerprint rides
    // along as the integrity check the reader compares against the reference
    // it followed (node_key.hpp). The payload is the node's RLP, or a stub that
    // names where the RLP can be rebuilt from (leaf_stub.hpp).
    uint8_t stackbuf[kRowHash + 64];
    Bytes heap;
    uint8_t* buf = stackbuf;
    if (kRowHash + payload.size() > sizeof stackbuf) {
        heap.resize(kRowHash + payload.size());
        buf = heap.data();
    }
    std::memcpy(buf, h.bytes, kRowHash);
    std::memcpy(buf + kRowHash, payload.data(), payload.size());
    if (extent_covers(owner, path)) return extent_put_(t, path, ByteView{buf, kRowHash + payload.size()});

    MDBX_val k = val(kb, klen), v = val(buf, kRowHash + payload.size());
    const int rc = mdbx_put(t.raw(), nodes_p_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::put_node_at(Txn& t, const evmc::bytes32& owner,
                                std::span<const uint8_t> path, const evmc::bytes32& h,
                                ByteView rlp) {
    return put_node_payload_(t, owner, path, h, rlp);
}

Result<void> HostDb::put_node_at(Txn& t, const evmc::bytes32& owner,
                                std::span<const uint8_t> path, const evmc::bytes32& h,
                                ByteView rlp, const PreimageMap& pre) {
    const bool is_account_trie = evmc::is_zero(owner);
    const bool want = is_account_trie ? opts_.stub_account_leaves : opts_.stub_storage_leaves;
    if (!want) return put_node_payload_(t, owner, path, h, rlp);

    LeafView leaf{};
    evmc::bytes32 key{};
    if (!parse_leaf(rlp, leaf) || !leaf_full_key(path, leaf, key)) {
        return put_node_payload_(t, owner, path, h, rlp);
    }

    uint8_t stub[1 + 32];
    size_t stub_len = 0;
    auto lookup = [&](const PreimageMap& m) {
        if (is_account_trie) {
            if (const auto* a = m.account(key)) {
                stub[0] = kStubAccount;
                std::memcpy(stub + 1, a->bytes, 20);
                stub_len = 21;
            }
        } else if (const auto* sl = m.slot(owner, key)) {
            stub[0] = kStubStorage;
            std::memcpy(stub + 1, sl->bytes, 32);
            stub_len = 33;
        }
        return stub_len != 0;
    };

    if (!lookup(pre)) {
        // A leaf a deletion lifted: its previous row sits one nibble deeper,
        // at a child position of this one, and if that was a stub it names
        // the preimage. Sixteen point reads on the page this write is about
        // to dirty anyway; only taken when the write set has no answer.
        if (path.size() < 64) {
            PreimageMap local;
            uint8_t child[64];
            std::memcpy(child, path.data(), path.size());
            for (uint8_t nib = 0; nib < 16 && stub_len == 0; ++nib) {
                child[path.size()] = nib;
                if (auto raw = get_node_row_raw(t, owner, {child, path.size() + 1});
                    raw && raw->size() > kRowHash && is_stub_payload(raw->substr(kRowHash))) {
                    local.harvest(owner, raw->substr(kRowHash));
                    if (lookup(local)) ++st_probed_;
                }
            }
        }
    }
    if (stub_len == 0) {
        ++st_full_;
        return put_node_payload_(t, owner, path, h, rlp);
    }
    ++st_stubbed_;
    return put_node_payload_(t, owner, path, h, ByteView{stub, stub_len});
}

void HostDb::harvest_displaced(const Txn& t,
                               const std::vector<const BlockWriteSet::NodePut*>& sorted,
                               PreimageMap& pre) const {
    struct Pos {
        const evmc::bytes32* owner;
        const uint8_t* path;
        size_t len;
    };
    // The batch is in stored-key order (sort_node_puts): owner id, then path.
    // Every owner in it has an id by now; one that somehow has none sorts
    // first, which cannot match any row and so harvests nothing.
    evmc::bytes32 memo_owner{};
    uint64_t memo_id = 0;
    bool memo_ok = false;
    auto id_of = [&](const evmc::bytes32& o) -> uint64_t {
        if (evmc::is_zero(o)) return kAccountTrieId;
        if (memo_ok && o == memo_owner) return memo_id;
        memo_owner = o;
        memo_ok = true;
        memo_id = owner_id(t, o).value_or(0);
        return memo_id;
    };
    auto key_less = [&](const Pos& a, const Pos& b) {
        uint8_t ka[kNodeKeyMax], kb[kNodeKeyMax];
        const size_t la = encode_node_key(id_of(*a.owner), {a.path, a.len}, ka);
        const size_t lb = encode_node_key(id_of(*b.owner), {b.path, b.len}, kb);
        const int c = std::memcmp(ka, kb, std::min(la, lb));
        return c != 0 ? c < 0 : la < lb;
    };
    auto in_batch = [&](const Pos& q) {
        return std::binary_search(sorted.begin(), sorted.end(), q,
                                  [&](const auto& x, const auto& y) {
                                      if constexpr (std::is_same_v<std::decay_t<decltype(x)>, Pos>) {
                                          return key_less(x, Pos{&y->owner, y->path.data(), y->path_len});
                                      } else {
                                          return key_less(Pos{&x->owner, x->path.data(), x->path_len}, y);
                                      }
                                  });
    };
    for (const auto* np : sorted) {
        const bool acct = evmc::is_zero(np->owner);
        if (acct ? !opts_.stub_account_leaves : !opts_.stub_storage_leaves) continue;
        LeafView leaf{};
        evmc::bytes32 key{};
        const std::span<const uint8_t> path{np->path.data(), np->path_len};
        if (!parse_leaf(ByteView{np->rlp.data(), np->rlp.size()}, leaf) ||
            !leaf_full_key(path, leaf, key)) {
            continue;
        }
        if (acct ? pre.account(key) != nullptr : pre.slot(np->owner, key) != nullptr) continue;
        for (size_t d = np->path_len; d-- > 0;) {
            const Pos q{&np->owner, np->path.data(), d};
            if (!in_batch(q)) continue;
            auto raw = get_node_row_raw(t, np->owner, {np->path.data(), d});
            if (!raw || !is_stub_payload(raw->substr(kRowHash))) continue;
            pre.harvest(np->owner, raw->substr(kRowHash));
            if (acct ? pre.account(key) != nullptr : pre.slot(np->owner, key) != nullptr) break;
        }
    }
}

// ---- NodeCursor --------------------------------------------------------------

HostDb::NodeCursor::~NodeCursor() {
    if (c_ != nullptr) mdbx_cursor_close(c_);
}

HostDb::NodeCursor::NodeCursor(NodeCursor&& o) noexcept
    : c_{o.c_}, db_{o.db_}, t_{o.t_}, valid_{o.valid_}, owner_id_{o.owner_id_}, memo_id_{o.memo_id_},
      memo_ok_{o.memo_ok_}, owner_{o.owner_}, path_{o.path_}, path_len_{o.path_len_}, raw_{o.raw_} {
    o.c_ = nullptr;
    o.valid_ = false;
}

HostDb::NodeCursor& HostDb::NodeCursor::operator=(NodeCursor&& o) noexcept {
    if (this != &o) {
        if (c_ != nullptr) mdbx_cursor_close(c_);
        c_ = o.c_;
        db_ = o.db_;
        t_ = o.t_;
        valid_ = o.valid_;
        owner_id_ = o.owner_id_;
        memo_id_ = o.memo_id_;
        memo_ok_ = o.memo_ok_;
        owner_ = o.owner_;
        path_ = o.path_;
        path_len_ = o.path_len_;
        raw_ = o.raw_;
        o.c_ = nullptr;
        o.valid_ = false;
    }
    return *this;
}

bool HostDb::NodeCursor::load_() {
    MDBX_val k{}, v{};
    if (mdbx_cursor_get(c_, &k, &v, MDBX_GET_CURRENT) != MDBX_SUCCESS) return valid_ = false;
    const auto* kb = static_cast<const uint8_t*>(k.iov_base);
    if (k.iov_len < kOwnerIdLen + 1 || v.iov_len < kRowHash) return valid_ = false;
    owner_id_ = get_owner_id(kb);
    if (owner_id_ == kAccountTrieId) {
        owner_ = evmc::bytes32{};
    } else if (!memo_ok_ || memo_id_ != owner_id_) {
        // Rows are grouped by owner, so the reverse lookup runs once per trie.
        memo_id_ = owner_id_;
        memo_ok_ = true;
        if (auto o = db_->owner_by_id(*t_, owner_id_)) {
            owner_ = o->hashed;
        } else {
            owner_ = evmc::bytes32{};  // an id without an index row: unresolvable
        }
    }
    const size_t len = kb[k.iov_len - 1];
    const size_t packed = k.iov_len - kOwnerIdLen - 1;
    if (len > 64 || (len + 1) / 2 != packed) return valid_ = false;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = kb[kOwnerIdLen + i / 2];
        path_[i] = (i & 1) ? (b & 0x0F) : (b >> 4);
    }
    path_len_ = len;
    raw_ = view(v);
    return valid_ = true;
}

bool HostDb::NodeCursor::seek(const evmc::bytes32& owner, std::span<const uint8_t> path) {
    const auto id = db_->owner_id(*t_, owner);
    if (!id) return valid_ = false;  // no id: no rows, and no place in id order to seek to
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(*id, path, kb);
    MDBX_val k = val(kb, klen), v{};
    if (mdbx_cursor_get(c_, &k, &v, MDBX_SET_RANGE) != MDBX_SUCCESS) return valid_ = false;
    return load_();
}

bool HostDb::NodeCursor::first() {
    MDBX_val k{}, v{};
    if (mdbx_cursor_get(c_, &k, &v, MDBX_FIRST) != MDBX_SUCCESS) return valid_ = false;
    return load_();
}

bool HostDb::NodeCursor::next() {
    MDBX_val k{}, v{};
    if (mdbx_cursor_get(c_, &k, &v, MDBX_NEXT) != MDBX_SUCCESS) return valid_ = false;
    return load_();
}

Result<void> HostDb::NodeCursor::replace_payload(const evmc::bytes32& hash, ByteView payload) {
    if (!valid_) return std::unexpected(Error::kNotFound);
    Bytes row;
    row.reserve(kRowHash + payload.size());
    row.append(hash.bytes, hash.bytes + kRowHash);
    row.append(payload.begin(), payload.end());
    MDBX_val k{}, v = val(ByteView{row});
    // MDBX_CURRENT replaces the data of the row the cursor is on; the key
    // argument is ignored for a plain (non-DUPSORT) table but must be given.
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(owner_id_, {path_.data(), path_len_}, kb);
    k = val(kb, klen);
    const int rc = mdbx_cursor_put(c_, &k, &v, MDBX_CURRENT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    if (!load_()) return std::unexpected(Error::kDbIo);
    return {};
}

Result<HostDb::NodeCursor> HostDb::node_cursor(const Txn& t) const {
    NodeCursor c;
    c.db_ = this;
    c.t_ = &t;
    const int rc = mdbx_cursor_open(t.raw(), nodes_p_, &c.c_);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return c;
}

Result<void> HostDb::put_node_row_raw(Txn& t, const evmc::bytes32& owner,
                                     std::span<const uint8_t> path, ByteView raw) {
    if (raw.size() < kRowHash) return std::unexpected(Error::kBadPayload);
    if (extent_covers(owner, path)) return extent_put_(t, path, raw);
    const auto id = owner_id_for_write_(t, owner, nullptr);
    if (!id) return std::unexpected(id.error());
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(*id, path, kb);
    MDBX_val k = val(kb, klen), v = val(raw);
    const int rc = mdbx_put(t.raw(), nodes_p_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

// ---- extent region -------------------------------------------------------------

Result<void> HostDb::extent_put_(Txn& t, std::span<const uint8_t> path, ByteView row) {
    if (t.read_only()) return std::unexpected(Error::kDbIo);
    t.db_ = this;
    std::string key{reinterpret_cast<const char*>(path.data()), path.size()};
    auto it = t.pending_extent_index_.find(key);
    if (it != t.pending_extent_index_.end()) {
        t.pending_extent_[it->second].row.assign(row.begin(), row.end());
        return {};
    }
    ExtentRegion::Put p{};
    p.path_len = static_cast<uint8_t>(path.size());
    std::memcpy(p.path.data(), path.data(), path.size());
    p.row.assign(row.begin(), row.end());
    t.pending_extent_index_.emplace(std::move(key), t.pending_extent_.size());
    t.pending_extent_.push_back(std::move(p));
    return {};
}

std::optional<ByteView> HostDb::extent_get_(const Txn& t, std::span<const uint8_t> path, bool* from_pending) const {
    if (!t.read_only() && !t.pending_extent_index_.empty()) {
        const std::string key{reinterpret_cast<const char*>(path.data()), path.size()};
        auto it = t.pending_extent_index_.find(key);
        if (it != t.pending_extent_index_.end()) {
            if (from_pending != nullptr) *from_pending = true;
            const Bytes& row = t.pending_extent_[it->second].row;
            if (row.empty()) return std::nullopt;  // deleted in this transaction
            uint8_t* out = t.scratch(row.size());
            std::memcpy(out, row.data(), row.size());
            return ByteView{out, row.size()};
        }
    }
    // Copied out under the extent's generation, into the transaction's arena,
    // so the view has the lifetime every other node view has.
    uint8_t buf[2048];
    const auto n = region_->get_copy(path, buf, sizeof buf);
    if (!n) return std::nullopt;
    uint8_t* out = t.scratch(*n);
    std::memcpy(out, buf, *n);
    return ByteView{out, *n};
}

// ---- owner index -------------------------------------------------------------
// owners:     keccak(address)(32) -> id(6) ‖ [address(20)]
// owners_rev: id(6)               -> keccak(address)(32) ‖ [address(20)]
// The address part is present once any write named the address (put_owner,
// ensure_owner); a trie written through put_node_at alone, which only knows
// the keccak, gets an id without it and cannot hold storage stubs until it is.

std::optional<HostDb::OwnerEntry> HostDb::OwnerCache::get(const evmc::bytes32& h) {
    Shard& s = shard(h);
    std::lock_guard<std::mutex> g{s.m};
    auto it = s.map.find(h);
    if (it == s.map.end()) return std::nullopt;
    return it->second;
}

void HostDb::OwnerCache::put(const evmc::bytes32& h, const OwnerEntry& e) {
    Shard& s = shard(h);
    std::lock_guard<std::mutex> g{s.m};
    if (s.map.size() >= kShardCap) s.map.clear();
    s.map[h] = e;
}

std::optional<HostDb::OwnerEntry> HostDb::owner_entry_table_(const Txn& t,
                                                            const evmc::bytes32& h) const {
    if (owners_ == 0) return std::nullopt;
    MDBX_val k = val(h.bytes, 32), v{};
    dbtrace::Probe tr{dbtrace::kClsOwner};
    const int rc = mdbx_get(t.raw(), owners_, &k, &v);
    if (tr.armed()) tr.record(h.bytes, 32, nullptr, 0, (rc == MDBX_SUCCESS ? dbtrace::kFlagFound : 0) | dbtrace_txn_flag(t),
              rc == MDBX_SUCCESS ? v.iov_len : 0);
    if (rc != MDBX_SUCCESS) return std::nullopt;
    if (v.iov_len != kOwnerIdLen && v.iov_len != kOwnerIdLen + 20) return std::nullopt;
    OwnerEntry e{};
    e.id = get_owner_id(static_cast<const uint8_t*>(v.iov_base));
    if (v.iov_len == kOwnerIdLen + 20) {
        e.has_addr = true;
        std::memcpy(e.addr.bytes, static_cast<const uint8_t*>(v.iov_base) + kOwnerIdLen, 20);
    }
    return e;
}

std::optional<HostDb::OwnerEntry> HostDb::owner_entry_(const Txn& t, const evmc::bytes32& h) const {
    if (const OwnerEntry* pe = t.pending_owner_(h)) return *pe;
    if (auto c = owner_cache_.get(h)) return c;
    auto e = owner_entry_table_(t, h);
    if (e) owner_cache_.put(h, *e);
    return e;
}

Result<void> HostDb::write_owner_rows_(Txn& t, const evmc::bytes32& h, const OwnerEntry& e) {
    uint8_t fwd[kOwnerIdLen + 20];
    put_owner_id(e.id, fwd);
    size_t fl = kOwnerIdLen;
    if (e.has_addr) {
        std::memcpy(fwd + kOwnerIdLen, e.addr.bytes, 20);
        fl += 20;
    }
    MDBX_val k = val(h.bytes, 32), v = val(fwd, fl);
    int rc = mdbx_put(t.raw(), owners_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    uint8_t rk[kOwnerIdLen], rv[32 + 20];
    put_owner_id(e.id, rk);
    std::memcpy(rv, h.bytes, 32);
    size_t rl = 32;
    if (e.has_addr) {
        std::memcpy(rv + 32, e.addr.bytes, 20);
        rl += 20;
    }
    MDBX_val k2 = val(rk, kOwnerIdLen), v2 = val(rv, rl);
    rc = mdbx_put(t.raw(), owners_rev_, &k2, &v2, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<uint64_t> HostDb::owner_id_for_write_(Txn& t, const evmc::bytes32& h,
                                             const evmc::address* addr) {
    if (evmc::is_zero(h)) return kAccountTrieId;
    if (t.read_only()) return std::unexpected(Error::kDbIo);
    // Already pending in this transaction?
    if (OwnerEntry* pe = t.pending_owner_(h)) {
        if (addr != nullptr && !pe->has_addr) {
            pe->has_addr = true;
            pe->addr = *addr;
            if (auto r = write_owner_rows_(t, h, *pe); !r) return std::unexpected(r.error());
        }
        return pe->id;
    }
    auto e = owner_cache_.get(h);
    if (!e) e = owner_entry_table_(t, h);
    if (e) {
        if (addr != nullptr && !e->has_addr) {
            e->has_addr = true;
            e->addr = *addr;
            if (auto r = write_owner_rows_(t, h, *e); !r) return std::unexpected(r.error());
            t.add_pending_owner_(h, *e);  // the cache learns the address at commit
        } else {
            owner_cache_.put(h, *e);
        }
        return e->id;
    }
    // Allocate. The counter is bumped in memory first (never reused within
    // the process, so an aborted transaction leaves a harmless gap) and the
    // table's copy is written in this transaction; a restart reloads it.
    const uint64_t id = next_owner_id_.fetch_add(1, std::memory_order_relaxed);
    if (id > kOwnerIdMax) return std::unexpected(Error::kDbFull);
    OwnerEntry ne{};
    ne.id = id;
    if (addr != nullptr) {
        ne.has_addr = true;
        ne.addr = *addr;
    }
    if (auto r = write_owner_rows_(t, h, ne); !r) return std::unexpected(r.error());
    uint8_t be[8];
    put_be64(id + 1, be);
    MDBX_val mk = val("next_owner_id", 13), mv = val(be, 8);
    if (const int rc = mdbx_put(t.raw(), meta_, &mk, &mv, MDBX_UPSERT); rc != MDBX_SUCCESS) {
        return std::unexpected(map_err(rc));
    }
    t.add_pending_owner_(h, ne);
    return id;
}

Result<void> HostDb::put_owner(Txn& t, const evmc::address& a) {
    const auto h = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
    auto r = owner_id_for_write_(t, h, &a);
    if (!r) return std::unexpected(r.error());
    return {};
}

Result<uint64_t> HostDb::ensure_owner(Txn& t, const evmc::address& a) {
    const auto h = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
    return owner_id_for_write_(t, h, &a);
}

std::optional<evmc::address> HostDb::get_owner(const Txn& t, const evmc::bytes32& h) const {
    auto e = owner_entry_(t, h);
    if (!e || !e->has_addr) return std::nullopt;
    return e->addr;
}

std::optional<uint64_t> HostDb::owner_id(const Txn& t, const evmc::bytes32& h) const {
    if (evmc::is_zero(h)) return kAccountTrieId;
    auto e = owner_entry_(t, h);
    if (!e) return std::nullopt;
    return e->id;
}

std::optional<HostDb::OwnerById> HostDb::owner_by_id(const Txn& t, uint64_t id) const {
    if (id == kAccountTrieId) return OwnerById{};
    if (owners_rev_ == 0) return std::nullopt;
    uint8_t rk[kOwnerIdLen];
    put_owner_id(id, rk);
    MDBX_val k = val(rk, kOwnerIdLen), v{};
    if (mdbx_get(t.raw(), owners_rev_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    if (v.iov_len != 32 && v.iov_len != 52) return std::nullopt;
    OwnerById o{};
    std::memcpy(o.hashed.bytes, v.iov_base, 32);
    if (v.iov_len == 52) {
        o.has_addr = true;
        std::memcpy(o.addr.bytes, static_cast<const uint8_t*>(v.iov_base) + 32, 20);
    }
    return o;
}

Result<void> HostDb::sort_node_puts(Txn& t, std::vector<const BlockWriteSet::NodePut*>& order) {
    // Ids first, so the comparator never allocates.
    evmc::bytes32 memo_owner{};
    uint64_t memo_id = 0;
    bool memo_ok = false;
    for (const auto* np : order) {
        if (evmc::is_zero(np->owner) || (memo_ok && np->owner == memo_owner)) continue;
        auto id = owner_id_for_write_(t, np->owner, nullptr);
        if (!id) return std::unexpected(id.error());
        memo_owner = np->owner;
        memo_id = *id;
        memo_ok = true;
    }
    memo_ok = false;
    auto id_of = [&](const evmc::bytes32& o) -> uint64_t {
        if (evmc::is_zero(o)) return kAccountTrieId;
        if (memo_ok && o == memo_owner) return memo_id;
        memo_owner = o;
        memo_ok = true;
        memo_id = owner_id(t, o).value_or(0);
        return memo_id;
    };
    std::stable_sort(order.begin(), order.end(),
                     [&](const BlockWriteSet::NodePut* a, const BlockWriteSet::NodePut* b) {
                         uint8_t ka[kNodeKeyMax], kb2[kNodeKeyMax];
                         const size_t la = encode_node_key(
                             id_of(a->owner), std::span<const uint8_t>{a->path.data(), a->path_len}, ka);
                         const size_t lb = encode_node_key(
                             id_of(b->owner), std::span<const uint8_t>{b->path.data(), b->path_len}, kb2);
                         const int c = std::memcmp(ka, kb2, std::min(la, lb));
                         return c != 0 ? c < 0 : la < lb;
                     });
    return {};
}

HostDb::StubStats HostDb::stub_stats() const noexcept {
    StubStats s{};
    s.leaves_stubbed = st_stubbed_.load(std::memory_order_relaxed);
    s.leaves_full_no_preimage = st_full_.load(std::memory_order_relaxed);
    s.leaves_probed = st_probed_.load(std::memory_order_relaxed);
    s.stub_reads = st_reads_.load(std::memory_order_relaxed);
    s.stub_unresolved = st_unresolved_.load(std::memory_order_relaxed);
    s.stub_hash_bad = st_hash_bad_.load(std::memory_order_relaxed);
    for (int i = 0; i < 4; ++i) s.faults_by_site[i] = st_site_faults_[i].load(std::memory_order_relaxed);
    return s;
}

Result<void> HostDb::del_node_at(Txn& t, const evmc::bytes32& owner,
                                std::span<const uint8_t> path) {
    if (extent_covers(owner, path)) return extent_put_(t, path, ByteView{});
    const auto id = owner_id(t, owner);
    if (!id) return {};  // no id, no rows
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(*id, path, kb);
    MDBX_val k = val(kb, klen);
    const int rc = mdbx_del(t.raw(), nodes_p_, &k, nullptr);
    if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) return std::unexpected(map_err(rc));
    return {};
}

std::optional<ByteView> HostDb::get_node_row_raw(const Txn& t, const evmc::bytes32& owner,
                                                 std::span<const uint8_t> path) const {
    if (extent_covers(owner, path)) {
        // cls 5; a row staged by this transaction is answered from its pending set and is not a store read.
        dbtrace::Probe tr{dbtrace::kClsNodeExtent};
        bool from_pending = false;
        auto hit = extent_get_(t, path, &from_pending);
        if (from_pending) tr.cancel();
        if (tr.armed()) tr.record_node(owner, path.data(), path.size(), dbtrace_txn_flag(t),
                       hit ? hit->data() : nullptr, hit ? hit->size() : 0);
        return hit;
    }
    const auto id = owner_id(t, owner);
    if (!id) return std::nullopt;
    uint8_t kb[kNodeKeyMax];
    const size_t klen = encode_node_key(*id, path, kb);
    MDBX_val k = val(kb, klen), d{};
    dbtrace::Probe tr{dbtrace::kClsNodeTable};
    const int rc = mdbx_get(t.raw(), nodes_p_, &k, &d);
    if (tr.armed()) tr.record_node(owner, path.data(), path.size(),
                   (rc == MDBX_SUCCESS ? dbtrace::kFlagFound : 0) | dbtrace_txn_flag(t),
                   rc == MDBX_SUCCESS ? view(d).data() : nullptr, rc == MDBX_SUCCESS ? view(d).size() : 0);
    if (rc != MDBX_SUCCESS) return std::nullopt;
    const ByteView dv = view(d);
    if (dv.size() < kRowHash) return std::nullopt;
    return dv;
}

namespace {
    // The counters say how many; the first few say which. A prefetch reading ahead of a block may legitimately miss, so
    // this names the row and the site and decides nothing.
    void log_stub_fault(const char* what, std::atomic<uint32_t>& logged, const evmc::bytes32& owner,
                        std::span<const uint8_t> path, ByteView payload, unsigned site) {
        static constexpr uint32_t kMaxLogged = 32;
        if (logged.fetch_add(1, std::memory_order_relaxed) >= kMaxLogged) return;
        static constexpr char kNib[] = "0123456789abcdef";
        std::string p;
        for (uint8_t n : path) p.push_back(kNib[n & 0x0f]);
        sys_println(std::string{"{\"stub_fault\":\""} + what + "\",\"owner\":\"0x" +
                    ::silkworm::to_hex(ByteView{owner.bytes, 32}) + "\",\"path\":\"" + p + "\",\"site\":" +
                    std::to_string(site) + ",\"payload\":\"0x" + ::silkworm::to_hex(payload) + "\"}");
    }
    std::atomic<uint32_t> g_unresolved_logged{0}, g_hash_bad_logged{0};
}  // namespace

std::optional<ByteView> HostDb::synthesize_(const Txn& t, const evmc::bytes32& owner,
                                            std::span<const uint8_t> path, const evmc::bytes32& h,
                                            ByteView payload) const {
    // Reads made only to rebuild a stub leaf.
    const dbtrace::DerivedScope derived;
    uint8_t* out = nullptr;
    size_t n = 0;
    if (payload[0] == kStubAccount && payload.size() == 21 && evmc::is_zero(owner)) {
        evmc::address a{};
        std::memcpy(a.bytes, payload.data() + 1, 20);
        const auto row = get_account(t, a);
        if (!row) {
            ++st_unresolved_;
            ++st_site_faults_[t_site_];
            log_stub_fault("unresolved", g_unresolved_logged, owner, path, payload, static_cast<unsigned>(t_site_));
            return std::nullopt;
        }
        const auto hashed = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
        out = t.scratch(kLeafRlpMax);
        n = synth_account_leaf(hashed, path.size(), *row, out);
    } else if (payload[0] == kStubStorage && payload.size() == 33 && !evmc::is_zero(owner)) {
        evmc::bytes32 slot{};
        std::memcpy(slot.bytes, payload.data() + 1, 32);
        const auto addr = get_owner(t, owner);
        if (!addr) {
            ++st_unresolved_;
            ++st_site_faults_[t_site_];
            log_stub_fault("unresolved", g_unresolved_logged, owner, path, payload, static_cast<unsigned>(t_site_));
            return std::nullopt;
        }
        const auto value = get_storage(t, *addr, slot);
        if (!value) {
            ++st_unresolved_;
            ++st_site_faults_[t_site_];
            log_stub_fault("unresolved", g_unresolved_logged, owner, path, payload, static_cast<unsigned>(t_site_));
            return std::nullopt;
        }
        const auto hashed = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{slot.bytes, 32}));
        out = t.scratch(kLeafRlpMax);
        n = synth_storage_leaf(hashed, path.size(), *value, out);
    } else {
        ++st_unresolved_;
        return std::nullopt;
    }
    ++st_reads_;
    if (opts_.verify_stub_reads) {
        const auto got = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{out, n}));
        if (!node_hash_matches(h, got)) {
            ++st_hash_bad_;
            ++st_site_faults_[t_site_];
            log_stub_fault("hash_bad", g_hash_bad_logged, owner, path, payload, static_cast<unsigned>(t_site_));
            return std::nullopt;
        }
    }
    return ByteView{out, n};
}

std::optional<std::pair<evmc::bytes32, ByteView>>
HostDb::get_node_at(const Txn& t, const evmc::bytes32& owner,
                    std::span<const uint8_t> path) const {
    if (const auto* o = overlay_of(t)) {
        const auto hit = o->node_at(owner, path);
        if (hit.rlp != nullptr) {
            uint8_t* p = t.scratch(hit.rlp->size());
            std::memcpy(p, hit.rlp->data(), hit.rlp->size());
            return std::make_pair(hit.hash, ByteView{p, hit.rlp->size()});
        }
    }
    const auto raw = get_node_row_raw(t, owner, path);
    if (!raw) return std::nullopt;
    evmc::bytes32 h{};
    std::memcpy(h.bytes, raw->data(), kRowHash);
    const ByteView payload = raw->substr(kRowHash);
    if (!is_stub_payload(payload)) return std::make_pair(h, payload);
    auto rlp = synthesize_(t, owner, path, h, payload);
    if (!rlp) return std::nullopt;
    return std::make_pair(h, *rlp);
}

std::expected<std::pair<evmc::bytes32, ByteView>, TrieFault>
HostDb::node_at(const Txn& t, const evmc::bytes32& owner, std::span<const uint8_t> path) const {
    if (auto row = get_node_at(t, owner, path)) return *row;
    if (get_node_row_raw(t, owner, path)) return std::unexpected(TrieFault::corrupt);
    return std::unexpected(TrieFault::absent);
}

Result<void> HostDb::put_header(Txn& t, uint64_t n, ByteView rlp) {
    uint8_t kb[8];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v = val(rlp);
    const int rc = mdbx_put(t.raw(), headers_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

std::optional<Bytes> HostDb::get_body_rlp(const Txn& t, const evmc::bytes32& h) const {
    if (const auto* o = overlay_of(t)) {
        if (auto held = o->body(h)) return *held;
    }
    MDBX_val k = val(h.bytes, 32), v{};
    if (mdbx_get(t.raw(), bodies_, &k, &v) != MDBX_SUCCESS) return std::nullopt;
    const ByteView dv = view(v);
    return Bytes{dv.begin(), dv.end()};
}

Result<void> HostDb::put_canonical(Txn& t, uint64_t n, const evmc::bytes32& h) {
    uint8_t kb[8];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v = val(h.bytes, 32);
    const int rc = mdbx_put(t.raw(), canonical_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::put_hash2num(Txn& t, const evmc::bytes32& h, uint64_t n) {
    uint8_t nb[8];
    put_be64(n, nb);
    MDBX_val k = val(h.bytes, 32), v = val(nb, 8);
    const int rc = mdbx_put(t.raw(), hash2num_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::put_meta(Txn& t, const Meta& m) {
    auto put = [&](const char* name, const void* p, size_t n) {
        MDBX_val k = val(name, std::strlen(name)), v = val(p, n);
        return mdbx_put(t.raw(), meta_, &k, &v, MDBX_UPSERT);
    };
    uint8_t be[8];
    put_be64(m.head, be);
    int rc = put("head", be, 8);
    if (rc == MDBX_SUCCESS) {
        put_be64(m.chain_id, be);
        rc = put("chain_id", be, 8);
    }
    if (rc == MDBX_SUCCESS) rc = put("head_hash", m.head_hash.bytes, 32);
    if (rc == MDBX_SUCCESS) rc = put("state_root", m.state_root.bytes, 32);
    if (rc == MDBX_SUCCESS) rc = put("safe_hash", m.safe_hash.bytes, 32);
    if (rc == MDBX_SUCCESS) rc = put("finalized_hash", m.finalized_hash.bytes, 32);
    if (rc == MDBX_SUCCESS) {
        const uint32_t sv = m.schema_version != 0 ? m.schema_version : kSchemaVersion;
        const uint8_t b[4]{static_cast<uint8_t>(sv >> 24), static_cast<uint8_t>(sv >> 16),
                           static_cast<uint8_t>(sv >> 8), static_cast<uint8_t>(sv)};
        rc = put("schema_version", b, 4);
    }
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

// ---- node store refcounting ------------------------------------------------

namespace {
    // Locate the exact node (full-hash match) among the duplicates of its
    // truncated key, leaving the cursor positioned on it.
    int find_exact_node(MDBX_cursor* c, const evmc::bytes32& h, uint64_t& k8, MDBX_val& d) {
        k8 = HostDb::node_key8(h);
        MDBX_val k = val(&k8, sizeof k8);
        int rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_KEY);
        while (rc == MDBX_SUCCESS) {
            const ByteView dv = view(d);
            if (dv.size() >= 4 && keccak_is(dv.substr(4), h)) {
                return MDBX_SUCCESS;
            }
            rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT_DUP);
        }
        return MDBX_NOTFOUND;
    }
}  // namespace

Result<void> HostDb::node_link(Txn& t, const evmc::bytes32& h, ByteView rlp) {
    MDBX_cursor* c = nullptr;
    int rc = mdbx_cursor_open(t.raw(), nodes_, &c);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    uint64_t k8 = 0;
    MDBX_val d{};
    uint32_t refs = 0;
    if (find_exact_node(c, h, k8, d) == MDBX_SUCCESS) {
        const ByteView dv = view(d);
        std::memcpy(&refs, dv.data(), 4);
        mdbx_cursor_del(c, MDBX_CURRENT);  // DUPSORT items are keyed by bytes
    }
    mdbx_cursor_close(c);

    ++refs;
    const Bytes datum = make_node_datum(refs, rlp);
    k8 = node_key8(h);
    MDBX_val k = val(&k8, sizeof k8), v = val(ByteView{datum});
    rc = mdbx_put(t.raw(), nodes_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::node_unlink(Txn& t, uint64_t block_num, const evmc::bytes32& h) {
    MDBX_cursor* c = nullptr;
    int rc = mdbx_cursor_open(t.raw(), nodes_, &c);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    uint64_t k8 = 0;
    MDBX_val d{};
    // A miss is normal: the overwritten child may be embedded, or predate the
    // last compaction. Not an error.
    if (find_exact_node(c, h, k8, d) != MDBX_SUCCESS) {
        mdbx_cursor_close(c);
        return {};
    }
    const ByteView dv = view(d);
    if (dv.size() < 4) [[unlikely]] {  // find_exact_node guarantees this, but say so
        mdbx_cursor_close(c);
        return std::unexpected(Error::kDbCorrupt);
    }
    uint32_t refs = 0;
    std::memcpy(&refs, dv.data(), 4);
    const ByteView rlp_view = dv.substr(4);
    Bytes rlp{rlp_view.data(), rlp_view.size()};
    mdbx_cursor_del(c, MDBX_CURRENT);
    mdbx_cursor_close(c);

    if (refs > 0) --refs;
    const Bytes datum = make_node_datum(refs, ByteView{rlp});
    MDBX_val k = val(&k8, sizeof k8), v = val(ByteView{datum});
    rc = mdbx_put(t.raw(), nodes_, &k, &v, MDBX_UPSERT);
    if (rc != MDBX_SUCCESS) return std::unexpected(map_err(rc));

    if (refs == 0) {
        // Deferred: nothing inside the retention window is deleted, so unwind
        // stays free and in-window witnesses stay servable.
        uint8_t bk[8];
        put_be64(block_num, bk);
        MDBX_val gk = val(bk, 8), gv = val(h.bytes, 32);
        rc = mdbx_put(t.raw(), gc_, &gk, &gv, MDBX_UPSERT);
        if (rc != MDBX_SUCCESS && rc != MDBX_KEYEXIST) return std::unexpected(map_err(rc));
    }
    return {};
}

Result<uint32_t> HostDb::node_refcount(const Txn& t, const evmc::bytes32& h) const {
    if (nodes_ == 0) return 0u;
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), nodes_, &c) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    uint64_t k8 = 0;
    MDBX_val d{};
    uint32_t refs = 0;
    const int rc = find_exact_node(c, h, k8, d);
    if (rc == MDBX_SUCCESS) std::memcpy(&refs, view(d).data(), 4);
    mdbx_cursor_close(c);
    if (rc != MDBX_SUCCESS) return std::unexpected(Error::kNotFound);
    return refs;
}

namespace {
    size_t count_rows(MDBX_txn* t, MDBX_dbi dbi) {
        MDBX_stat st{};
        if (mdbx_dbi_stat(t, dbi, &st, sizeof st) != MDBX_SUCCESS) return 0;
        return static_cast<size_t>(st.ms_entries);
    }
}  // namespace

Result<void> HostDb::for_each_account(const Txn& t, const AccountVisitor& fn) const {
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), accounts_, &c) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    MDBX_val k{}, v{};
    int rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST);
    while (rc == MDBX_SUCCESS) {
        const ByteView kv = view(k);
        if (kv.size() == 20) {
            evmc::address a{};
            std::memcpy(a.bytes, kv.data(), 20);
            auto row = decode_account_row(view(v));
            if (!row) {
                mdbx_cursor_close(c);
                return std::unexpected(row.error());
            }
            if (!fn(a, *row)) break;
        }
        rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
    }
    mdbx_cursor_close(c);
    if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) return std::unexpected(map_err(rc));
    return {};
}

Result<void> HostDb::for_each_code_hash(const Txn& t, const std::function<void(const evmc::bytes32&)>& fn) const {
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), code_, &c) != MDBX_SUCCESS) return std::unexpected(Error::kDbIo);
    MDBX_val k{}, d{};
    int rc = mdbx_cursor_get(c, &k, &d, MDBX_FIRST);
    while (rc == MDBX_SUCCESS) {
        const ByteView kv = view(k);
        if (kv.size() == 32) {
            evmc::bytes32 h{};
            std::memcpy(h.bytes, kv.data(), 32);
            fn(h);
        }
        rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT);
    }
    mdbx_cursor_close(c);
    if (rc != MDBX_NOTFOUND) return std::unexpected(Error::kDbIo);
    return {};
}

Result<void> HostDb::for_each_storage(const Txn& t, const StorageVisitor& fn) const {
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), storage_, &c) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    MDBX_val k{}, d{};
    // MDBX_NEXT walks duplicates before advancing the key, which is exactly
    // (address, slot) order.
    int rc = mdbx_cursor_get(c, &k, &d, MDBX_FIRST);
    while (rc == MDBX_SUCCESS) {
        const ByteView kv = view(k);
        const ByteView dv = view(d);
        // datum is slot[32] followed by the value with leading zeros trimmed.
        if (kv.size() == 20 && dv.size() >= 32) {
            evmc::address a{};
            std::memcpy(a.bytes, kv.data(), 20);
            evmc::bytes32 slot{}, value{};
            std::memcpy(slot.bytes, dv.data(), 32);
            const size_t vlen = dv.size() - 32;
            if (vlen > 32) {
                mdbx_cursor_close(c);
                return std::unexpected(Error::kDbCorrupt);
            }
            std::memcpy(value.bytes + (32 - vlen), dv.data() + 32, vlen);
            if (!fn(a, slot, value)) break;
        }
        rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT);
    }
    mdbx_cursor_close(c);
    if (rc != MDBX_SUCCESS && rc != MDBX_NOTFOUND) return std::unexpected(map_err(rc));
    return {};
}

size_t HostDb::node_row_count(const Txn& t) const { return nodes_ == 0 ? 0 : count_rows(t.raw(), nodes_); }

std::vector<std::pair<std::string, HostDb::TableStat>> HostDb::table_stats(const Txn& t) const {
    const std::pair<const char*, MDBX_dbi> tables[] = {
        {"accounts", accounts_}, {"storage", storage_},     {"code", code_},
        {"nodes", nodes_},       {"nodes_p", nodes_p_},     {"owners", owners_},
        {"owners_rev", owners_rev_},
        {"headers", headers_},
        {"canonical", canonical_}, {"hash2num", hash2num_}, {"undo", undo_}, {"bodies", bodies_},
        {"witness", witness_},   {"bal", bal_},             {"gc", gc_},               {"meta", meta_},
    };
    std::vector<std::pair<std::string, TableStat>> out;
    for (const auto& [name, dbi] : tables) {
        if (dbi == 0) continue;  // absent in a read-only open of a converted store
        MDBX_stat st{};
        if (mdbx_dbi_stat(t.raw(), dbi, &st, sizeof st) != MDBX_SUCCESS) continue;
        TableStat ts{};
        ts.entries = static_cast<size_t>(st.ms_entries);
        ts.pages = static_cast<size_t>(st.ms_branch_pages + st.ms_leaf_pages +
                                       st.ms_overflow_pages);
        ts.bytes = ts.pages * static_cast<size_t>(st.ms_psize);
        out.emplace_back(name, ts);
    }
    return out;
}
size_t HostDb::gc_candidate_count(const Txn& t) const { return gc_ == 0 ? 0 : count_rows(t.raw(), gc_); }

Result<size_t> HostDb::sweep(Txn& t, uint64_t horizon, size_t budget) {
    size_t deleted = 0;
    MDBX_cursor* gc = nullptr;
    if (mdbx_cursor_open(t.raw(), gc_, &gc) != MDBX_SUCCESS) {
        return std::unexpected(Error::kDbIo);
    }
    MDBX_val gk{}, gv{};
    int rc = mdbx_cursor_get(gc, &gk, &gv, MDBX_FIRST);
    std::vector<uint64_t> done_blocks;
    while (rc == MDBX_SUCCESS && deleted < budget) {
        if (gk.iov_len != 8) break;
        const uint64_t b = get_be64(static_cast<const uint8_t*>(gk.iov_base));
        if (b > horizon) break;  // keys are big-endian, so ordered by block
        if (gv.iov_len == 32) {
            evmc::bytes32 h{};
            std::memcpy(h.bytes, gv.iov_base, 32);
            // The candidate list is a hint; the refcount now is the decision.
            // A hash unlinked at block b can be re-linked at b+3 -- two
            // accounts with identical storage subtries genuinely share nodes.
            if (auto refs = node_refcount(t, h); refs && *refs == 0) {
                MDBX_cursor* nc = nullptr;
                if (mdbx_cursor_open(t.raw(), nodes_, &nc) == MDBX_SUCCESS) {
                    uint64_t k8 = 0;
                    MDBX_val d{};
                    if (find_exact_node(nc, h, k8, d) == MDBX_SUCCESS) {
                        mdbx_cursor_del(nc, MDBX_CURRENT);
                        ++deleted;
                    }
                    mdbx_cursor_close(nc);
                }
            }
        }
        done_blocks.push_back(b);
        rc = mdbx_cursor_get(gc, &gk, &gv, MDBX_NEXT);
    }
    mdbx_cursor_close(gc);

    std::sort(done_blocks.begin(), done_blocks.end());
    done_blocks.erase(std::unique(done_blocks.begin(), done_blocks.end()), done_blocks.end());
    for (uint64_t b : done_blocks) {
        uint8_t kb[8];
        put_be64(b, kb);
        MDBX_val k = val(kb, 8);
        mdbx_del(t.raw(), gc_, &k, nullptr);
    }
    return deleted;
}

// ---- commit / unwind -------------------------------------------------------

Result<void> HostDb::commit_block(Txn& t, const BlockWriteSet& s) {
    dbtrace::record_writeset(s);  // off: one branch
    // --absent-filter: the rows this block makes visible are in the filter
    // before anything is written (a reader's snapshot only shows them at the
    // commit, which the inserts precede). Present rows only; a zero slot is an
    // erase (put_storage). Covers the batched catch-up flush, which commits
    // through here.
    if (absent_) {
        for (const auto& [addr, row] : s.accounts) {
            if (row) absent_->insert_account(addr);
        }
        for (const auto& [addr, slot, value] : s.storage) {
            if (!evmc::is_zero(value)) absent_->insert_slot(addr, slot);
        }
        for (const auto& [h, code] : s.code) absent_->insert_code(h);
    }
    // Superseded trie rows, collected as they are overwritten below and written
    // into this block's undo record.
    std::vector<UndoRecord::NodeUndo> undo_nodes;
    undo_nodes.reserve(s.nodes_put.size());
    const Meta before = get_meta(t);
    // I-3. The pipeline unwinds first if the head moved backwards; refusing
    // here beats papering over a gap.
    if (before.head != 0 || before.head_hash != evmc::bytes32{}) {
        if (s.number != before.head + 1) return std::unexpected(Error::kBadPayload);
    }
    // One block toward the next steady point (Options::sync_every, the sync
    // in Txn::commit). Past the refusal above: a block that counts and then
    // fails to land only makes the next sync one block early, which is safe.
    blocks_since_sync_.fetch_add(1, std::memory_order_relaxed);

    for (const auto& [addr, row] : s.accounts) {
        if (row) {
            if (auto r = put_account(t, addr, *row); !r) return r;
        } else {
            if (auto r = del_account(t, addr); !r) return r;
        }
    }
    for (const auto& [addr, slot, value] : s.storage) {
        if (auto r = put_storage(t, addr, slot, value); !r) return r;
    }
    for (const auto& [h, code] : s.code) {
        if (auto r = put_code(t, h, code); !r) return r;
    }

    // What this block knows the preimages of: every account and slot it wrote.
    // Leaves at those keys are stored as stubs; everything else the write set
    // moved (a leaf pushed down by a new neighbour, say) is looked up from the
    // row it displaces in the journaling pass below.
    PreimageMap pre;
    if (opts_.stub_account_leaves) {
        for (const auto& [addr, row] : s.accounts) pre.add_account(addr);
    }
    if (opts_.stub_storage_leaves) {
        evmc::address last{};
        evmc::bytes32 last_owner{};
        bool have = false;
        for (const auto& [addr, slot, value] : s.storage) {
            if (!have || addr != last) {
                last = addr;
                last_owner = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{addr.bytes, 20}));
                have = true;
                if (auto r = put_owner(t, addr); !r) return r;
            }
            pre.add_slot(last_owner, slot);
        }
    }
    // Puts before unlinks: a block that rewrites a node to the same value would
    // otherwise decrement it to zero and schedule a live node for deletion.
    // Written in key order, not emission order. mdbx is copy-on-write: every
    // modified page rewrites its whole ancestor chain, so scattered writes pay
    // that cost per node while sorted ones amortise it across a shared path.
    // A block's nodes arrive grouped by account, which is random in key order.
    {
        std::vector<const BlockWriteSet::NodePut*> order;
        order.reserve(s.nodes_put.size());
        for (const auto& np : s.nodes_put) order.push_back(&np);
        // stable_sort, not sort. The sink dedups by hash, not by position, so a
        // block can write the same position more than once -- a restructure can
        // land a different node where one already went -- and the LAST emission
        // is the final value. An unstable sort picks an arbitrary winner among
        // equal keys, which silently writes the wrong node and shows up later as
        // a missing node partway down a storage trie.
        if (auto r = sort_node_puts(t, order); !r) return r;

        // Pass one: journal what every position holds, as stored. The read is
        // nearly free -- it faults in the very page the write below dirties --
        // and it is RAW on purpose: the flat tables above are already the new
        // block's, so a synthesized old leaf would be built from them and the
        // journal would restore a node the previous block never had. A stub
        // being overwritten also names a preimage this block may need for the
        // same leaf at its new position, and with `len` last in the key that
        // new position can sort before this one, hence a pass of its own.
        const dbtrace::RawScope journal_raw;
        for (const auto* np : order) {
            const std::span<const uint8_t> path{np->path.data(), np->path_len};
            UndoRecord::NodeUndo nu{};
            nu.owner = np->owner;
            nu.path_len = np->path_len;
            nu.path = np->path;
            if (auto old = get_node_row_raw(t, np->owner, path)) {
                nu.present = true;
                nu.raw.assign(old->begin(), old->end());
                const ByteView payload = old->substr(kRowHash);
                if (is_stub_payload(payload)) pre.harvest(np->owner, payload);
            }
            undo_nodes.push_back(std::move(nu));
        }

        for (const auto* np : order) {
            const std::span<const uint8_t> path{np->path.data(), np->path_len};
            const ByteView rlp{np->rlp.data(), np->rlp.size()};

            if (auto r = put_node_at(t, np->owner, path, np->hash, rlp, pre); !r) return r;

            // Optional since §17.12 resolved the gap this table was masking
            // (the sink deduped by hash, so two positions sharing a node got
            // one row). With the write on, the table is a content-addressed
            // fallback for reads the path store gets wrong; with it off, such
            // a read fails, which is the point. The measured cost of keeping
            // it is 3x the write volume per block.
            if (opts_.write_hash_nodes) {
                if (auto r = node_link(t, np->hash, rlp); !r) return r;
            }
        }
    }
    if (opts_.write_hash_nodes) {
        for (const auto& h : s.nodes_unlink) {
            if (auto r = node_unlink(t, s.number, h); !r) return r;
        }
    }

    Bytes hdr;
    silkworm::rlp::encode(hdr, s.header);
    if (auto r = put_header(t, s.number, hdr); !r) return r;
    if (auto r = put_canonical(t, s.number, s.block_hash); !r) return r;
    {
        uint8_t nb[8];
        put_be64(s.number, nb);
        MDBX_val hk = val(s.block_hash.bytes, 32), nv = val(nb, 8);
        if (int rc = mdbx_put(t.raw(), hash2num_, &hk, &nv, MDBX_UPSERT); rc != MDBX_SUCCESS) {
            return std::unexpected(map_err(rc));
        }
    }

    {
        Bytes u;
        // The write set is const, so the node undos join it here rather than
        // being pushed back into the caller's record.
        UndoRecord full = s.undo;
        full.nodes = std::move(undo_nodes);
        encode_undo(full, u);
        if (auto r = put_undo_chunked(t, s.number, ByteView{u}); !r) return r;
    }
    if (!s.witness.empty()) {
        uint8_t kb[8];
        put_be64(s.number, kb);
        MDBX_val k = val(kb, 8), v = val(ByteView{s.witness});
        if (int rc = mdbx_put(t.raw(), witness_, &k, &v, MDBX_UPSERT); rc != MDBX_SUCCESS) {
            return std::unexpected(map_err(rc));
        }
    }
    if (!s.body_rlp.empty()) {
        MDBX_val k = val(s.block_hash.bytes, 32), v = val(ByteView{s.body_rlp});
        if (int rc = mdbx_put(t.raw(), bodies_, &k, &v, MDBX_UPSERT); rc != MDBX_SUCCESS) {
            return std::unexpected(map_err(rc));
        }
    }
    if (!s.bal.empty()) {
        if (auto r = put_bal(t, s.number, ByteView{s.bal}); !r) return r;
    }

    // Prune the retention windows. headers stay: BLOCKHASH reaches back 256 and
    // the witness ancestors need them.
    if (s.number > opts_.retention) {
        const uint64_t drop = s.number - opts_.retention;
        uint8_t kb[8];
        put_be64(drop, kb);
        MDBX_val k = val(kb, 8);
        // hash2num tracks the undo window, not the header window: an entry is
        // only useful while the block can still be unwound to, and the undo
        // record for `drop` is being deleted right here. Its hash comes from the
        // canonical row, which outlives it.
        if (auto h = get_canonical(t, drop)) {
            MDBX_val hk = val(h->bytes, 32);
            mdbx_del(t.raw(), hash2num_, &hk, nullptr);
            mdbx_del(t.raw(), bodies_, &hk, nullptr);
        }
        del_undo(t, drop);
        mdbx_del(t.raw(), witness_, &k, nullptr);
        del_bal(t, drop);  // the same window as the journal: a list is served while its block can be unwound
    }

    Meta m = before;
    m.head = s.number;
    m.head_hash = s.block_hash;
    m.state_root = s.state_root;
    if (m.schema_version == 0) m.schema_version = kSchemaVersion;
    return put_meta(t, m);  // written last: a torn read sees the old head
}

namespace {
constexpr size_t kUndoChunk = 32 * 1024;
void undo_chunk_key(uint64_t n, uint16_t i, uint8_t out[10]) {
    put_be64(n, out);
    out[8] = static_cast<uint8_t>(i >> 8);
    out[9] = static_cast<uint8_t>(i & 0xFF);
}
}  // namespace

Result<void> HostDb::put_undo_chunked(Txn& t, uint64_t n, ByteView encoded) {
    uint16_t i = 0;
    for (size_t off = 0; off < encoded.size() || (off == 0 && encoded.empty()); off += kUndoChunk, ++i) {
        uint8_t kb[10];
        undo_chunk_key(n, i, kb);
        const size_t len = std::min(kUndoChunk, encoded.size() - off);
        MDBX_val k = val(kb, 10), v = val(encoded.substr(off, len));
        if (int rc = mdbx_put(t.raw(), undo_, &k, &v, MDBX_UPSERT); rc != MDBX_SUCCESS) {
            return std::unexpected(map_err(rc));
        }
        if (encoded.empty()) break;
    }
    return {};
}

std::optional<Bytes> HostDb::get_undo_raw(const Txn& t, uint64_t n) const {
    if (undo_ == 0) return std::nullopt;
    uint8_t kb[10];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), undo_, &k, &v) == MDBX_SUCCESS) {  // legacy single value
        const ByteView dv = view(v);
        return Bytes{dv.begin(), dv.end()};
    }
    Bytes out;
    for (uint16_t i = 0;; ++i) {
        undo_chunk_key(n, i, kb);
        MDBX_val ck = val(kb, 10), cv{};
        if (mdbx_get(t.raw(), undo_, &ck, &cv) != MDBX_SUCCESS) break;
        const ByteView dv = view(cv);
        out.append(dv.begin(), dv.end());
        if (dv.size() < kUndoChunk) break;
    }
    if (out.empty()) return std::nullopt;
    return out;
}

void HostDb::del_undo(Txn& t, uint64_t n) {
    uint8_t kb[10];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8);
    mdbx_del(t.raw(), undo_, &k, nullptr);  // legacy
    for (uint16_t i = 0;; ++i) {
        undo_chunk_key(n, i, kb);
        MDBX_val ck = val(kb, 10);
        if (mdbx_del(t.raw(), undo_, &ck, nullptr) != MDBX_SUCCESS) break;
    }
}

bool HostDb::has_undo(const Txn& t, uint64_t n) const {
    if (undo_ == 0) return false;
    uint8_t kb[10];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), undo_, &k, &v) == MDBX_SUCCESS) return true;  // legacy single value
    undo_chunk_key(n, 0, kb);
    MDBX_val ck = val(kb, 10);
    return mdbx_get(t.raw(), undo_, &ck, &v) == MDBX_SUCCESS;
}

// The same chunking for the block access lists (host_db.hpp).

Result<void> HostDb::put_bal(Txn& t, uint64_t n, ByteView row) {
    if (bal_ == 0) return std::unexpected(Error::kDbIo);  // a read-only open of an older store
    del_bal(t, n);  // a shorter row must not leave the old one's tail chunks behind
    for (size_t off = 0, i = 0; off < row.size(); off += kUndoChunk, ++i) {
        uint8_t kb[10];
        undo_chunk_key(n, static_cast<uint16_t>(i), kb);
        const size_t len = std::min(kUndoChunk, row.size() - off);
        MDBX_val k = val(kb, 10), v = val(row.substr(off, len));
        if (int rc = mdbx_put(t.raw(), bal_, &k, &v, MDBX_UPSERT); rc != MDBX_SUCCESS) {
            return std::unexpected(map_err(rc));
        }
    }
    return {};
}

std::optional<Bytes> HostDb::get_bal(const Txn& t, uint64_t n) const {
    if (bal_ == 0) return std::nullopt;
    uint8_t kb[10];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8), v{};
    if (mdbx_get(t.raw(), bal_, &k, &v) == MDBX_SUCCESS) {  // the first rows: one value
        const ByteView dv = view(v);
        return Bytes{dv.begin(), dv.end()};
    }
    Bytes out;
    bool any = false;
    for (uint16_t i = 0;; ++i) {
        undo_chunk_key(n, i, kb);
        MDBX_val ck = val(kb, 10), cv{};
        if (mdbx_get(t.raw(), bal_, &ck, &cv) != MDBX_SUCCESS) break;
        const ByteView dv = view(cv);
        out.append(dv.begin(), dv.end());
        any = true;
        if (dv.size() < kUndoChunk) break;
    }
    if (!any) return std::nullopt;
    return out;
}

void HostDb::del_bal(Txn& t, uint64_t n) {
    if (bal_ == 0) return;
    uint8_t kb[10];
    put_be64(n, kb);
    MDBX_val k = val(kb, 8);
    mdbx_del(t.raw(), bal_, &k, nullptr);  // the first rows: one value
    for (uint16_t i = 0;; ++i) {
        undo_chunk_key(n, i, kb);
        MDBX_val ck = val(kb, 10);
        if (mdbx_del(t.raw(), bal_, &ck, nullptr) != MDBX_SUCCESS) break;
    }
}

Result<UndoRecord> HostDb::get_undo(const Txn& t, uint64_t block) const {
    auto raw = get_undo_raw(t, block);
    if (!raw) return std::unexpected(Error::kNotFound);
    return decode_undo(ByteView{*raw});
}

Result<uint64_t> HostDb::unwind_to(Txn& t, uint64_t target, std::vector<UndoRecord>* records) {
    Meta m = get_meta(t);
    if (target > m.head) return std::unexpected(Error::kBadPayload);
    if (m.head - target > opts_.retention) return std::unexpected(Error::kNotFound);
    const uint64_t old_head = m.head;

    for (uint64_t n = m.head; n > target; --n) {
        uint8_t kb[8];
        put_be64(n, kb);
        MDBX_val k = val(kb, 8);
        auto raw = get_undo_raw(t, n);
        if (!raw) return std::unexpected(Error::kNotFound);
        auto u = decode_undo(ByteView{*raw});
        if (!u) return std::unexpected(u.error());
        // Refuse rather than half-undo. A record from before node journaling can
        // restore flat state but not the trie rows this block overwrote, which
        // would leave the database matching neither branch -- and would surface
        // much later, as a missing node, far from the cause.
        if (!u->has_node_journal) return std::unexpected(Error::kNotFound);

        // The keys this block changed, for the caches' targeted unwind. Head
        // first: a key named by two records ends on the older block's value,
        // which is what the database is left holding. No memory for the
        // collection: the unwind goes on, and the caller's fallback drops the
        // caches whole.
        if (records != nullptr) {
            try {
                records->push_back(*u);
            } catch (...) {
            }
        }

        for (const auto& [addr, row] : u->accounts) {
            if (row) {
                // --absent-filter: a re-created row is in the filter before the
                // write (it may predate the filter: deleted before the scan ran).
                if (absent_) absent_->insert_account(addr);
                if (auto r = put_account(t, addr, *row); !r) return std::unexpected(r.error());
            } else {
                if (auto r = del_account(t, addr); !r) return std::unexpected(r.error());
            }
        }
        for (const auto& [addr, slot, value] : u->storage) {
            if (absent_ && !evmc::is_zero(value)) absent_->insert_slot(addr, slot);
            if (auto r = put_storage(t, addr, slot, value); !r) return std::unexpected(r.error());
        }

        // Trie rows are restored, not left alone. A path-keyed row was
        // overwritten in place when this block was committed, so the node the
        // previous root refers to no longer exists unless it is put back.
        // Applied in reverse so a position written more than once in a block
        // ends on its oldest value.
        for (auto it = u->nodes.rbegin(); it != u->nodes.rend(); ++it) {
            const std::span<const uint8_t> path{it->path.data(), it->path_len};
            if (it->present) {
                // The journal holds the row's payload as stored (RLP or stub),
                // so it goes back verbatim; interpreting it here would need the
                // flat rows of the block being unwound, which are gone.
                if (auto r = put_node_row_raw(t, it->owner, path, ByteView{it->raw}); !r) return std::unexpected(r.error());
            } else if (auto r = del_node_at(t, it->owner, path); !r) {
                return std::unexpected(r.error());
            }
        }

        // Drop the hash index before the canonical row it is derived from: this
        // block is leaving the canonical chain, so a later newPayload must not
        // recognise its hash as a reorg target.
        if (auto h = get_canonical(t, n)) {
            MDBX_val hk = val(h->bytes, 32);
            mdbx_del(t.raw(), hash2num_, &hk, nullptr);
            mdbx_del(t.raw(), bodies_, &hk, nullptr);
        }
        del_undo(t, n);
        mdbx_del(t.raw(), witness_, &k, nullptr);
        del_bal(t, n);  // the list of a block that is no longer canonical must not be served for its number
        mdbx_del(t.raw(), headers_, &k, nullptr);
        mdbx_del(t.raw(), canonical_, &k, nullptr);
        // The hash-keyed `nodes` table is deliberately untouched -- see the
        // header comment.
    }

    m.head = target;
    if (auto h = get_canonical(t, target)) m.head_hash = *h;
    if (auto hr = get_header_rlp(t, target)) {
        silkworm::BlockHeader hh;
        ByteView vv{*hr};
        if (silkworm::rlp::decode(vv, hh)) m.state_root = hh.state_root;
    }
    if (auto r = put_meta(t, m); !r) return std::unexpected(r.error());
    // Check the result rather than trusting the loop above. The undo records
    // are the only thing that can put the trie back, and a record that cannot
    // is refused above -- but this is the assertion that the refusal actually
    // covered every case. Failing here aborts the transaction, which leaves the
    // database on the branch it was already on instead of on neither.
    if (auto r = verify_head_root(t); !r) return std::unexpected(r.error());
    return old_head;
}

Result<void> HostDb::verify_head_root(const Txn& t) const {
    const Meta m = get_meta(t);
    if (m.head == 0 || evmc::is_zero(m.state_root)) return {};
    auto row = get_node_at(t, evmc::bytes32{}, {});
    if (!row) return {};  // inlined root; nothing to compare against
    // One node: hash it in full rather than trusting the 8-byte fingerprint.
    const auto got = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(row->second));
    if (got != m.state_root) return std::unexpected(Error::kRootMismatch);
    return {};
}

}  // namespace zilkworm::host
