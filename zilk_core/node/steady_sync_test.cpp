// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The durability contract and the sync order, as tests:
//
//   after a power loss the store opens consistent at a head at most N = 64
//   blocks behind the last block replied VALID, and catches up from the
//   consensus client. After a process crash it loses nothing that was
//   committed.
//
// The tests read libmdbx 0.12's meta pages straight out of the file the way
// dbexp/meta.py does (the txn id is the u64 at meta+8, the signature the u64
// at meta+168; sig > 1 marks a steady page), and open a copy of a live store
// at a chosen meta page through HostDb::Options::recovery_meta -- the same
// read `mdbx_chk -<n>` makes, which cannot roll the file back.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <span>
#include <string>
#include <vector>

#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_steady_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

evmc::bytes32 kec(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

//! One meta page as the file holds it: the txn id and the signature class
//! (0 none, 1 weak, > 1 steady) -- dbexp/meta.py's parse.
struct MetaPage {
    uint32_t page{0};
    uint64_t txnid{0};
    uint64_t sig{0};
};

std::vector<MetaPage> read_meta_pages(const std::filesystem::path& file) {
    std::ifstream f(file, std::ios::binary);
    REQUIRE(f.good());
    constexpr size_t kPageSize = 4096;  // Options::page_size 0 keeps mdbx's default
    std::array<char, 3 * kPageSize> buf{};
    f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const auto le64 = [&](size_t off) {
        uint64_t v;
        std::memcpy(&v, buf.data() + off, 8);
        return v;
    };
    std::vector<MetaPage> pages;
    for (uint32_t p = 0; p < 3; ++p) {
        const size_t m = p * kPageSize + 20;
        pages.push_back({p, le64(m + 8), le64(m + 168)});
    }
    return pages;
}

//! The meta page with the newest txn id (any class), and the newest steady one.
MetaPage newest_page(const std::vector<MetaPage>& pages, bool steady_only) {
    MetaPage best{};
    for (const auto& p : pages) {
        if (steady_only && p.sig <= 1) continue;
        if (p.txnid >= best.txnid) best = p;
    }
    return best;
}

//! A snapshot of a live store: the data file bytes as they are right now,
//! copied while the writer holds it open -- what a crash would leave on the
//! drive, up to whatever had reached the OS.
std::filesystem::path snapshot(const std::filesystem::path& file, const Temp& tmp, const char* tag) {
    const auto copy = tmp.dir / (std::string{"snap_"} + tag);
    std::error_code ec;
    std::filesystem::remove(copy, ec);
    std::filesystem::copy_file(file, copy, std::filesystem::copy_options::none, ec);
    REQUIRE(!ec);
    return copy;
}

//! Opens a snapshot at one meta page (the mdbx_chk read) and returns the
//! Meta it carries -- the head, the extent tag and the root as that page
//! names them, with the file untouched. The store must be opened the way
//! it was written: a region store wants its extent dir here too.
Meta meta_at(const std::filesystem::path& copy, uint32_t page,
             const std::filesystem::path& extent_dir = {}) {
    HostDb::Options ro{};
    ro.read_only = true;
    ro.extent_dir = extent_dir;
    ro.recovery_meta = static_cast<int>(page);
    auto db = HostDb::open(copy, ro);
    REQUIRE(db.has_value());
    auto t = (*db)->begin_read();
    REQUIRE(t.has_value());
    const Meta m = (*db)->get_meta(*t);
    t->abort();
    return m;
}

//! Grows the store's file in one bulk commit, so the block phase below runs
//! inside space the file already has: mdbx makes a steady point of its own
//! when a commit would have to grow the file (F9), and that would hand the
//! test a recent durable head without the change under test.
void pregrow(HostDb& db) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    for (int i = 0; i < 6000; ++i) {
        Bytes code(4096, static_cast<unsigned char>(i & 0xFF));
        code[1] = static_cast<unsigned char>(i >> 8);
        REQUIRE(db.put_code(*w, kec(code), ByteView{code}).has_value());
    }
    REQUIRE(w->commit().has_value());
}

silkworm::BlockHeader header_of(uint64_t number, const evmc::bytes32& state_root, const evmc::bytes32& parent) {
    silkworm::BlockHeader h{};
    h.number = number;
    h.parent_hash = parent;
    h.state_root = state_root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000 + number;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    return h;
}

//! A unique trie payload per block; its hash is the state root the block
//! declares, so verify_head_root has something to check at any head.
Bytes root_payload(uint64_t n) {
    Bytes payload(64, static_cast<unsigned char>(0));
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(n >> ((i % 8) * 8));
    payload[0] = static_cast<uint8_t>(n);  // never a zero payload
    return payload;
}

//! One committed block whose only state is a trie node row -- at the root
//! position (owner {}, empty path) unless `path` (nibbles) says otherwise,
//! which sends the row into the extent region when the store has one and
//! the path reaches its depth. The row is written the way a real block's
//! row is: put_node_at with the payload's hash. Returns the block hash, the
//! next block's parent.
Result<evmc::bytes32> commit_block_at(HostDb& db, uint64_t n, const evmc::bytes32& parent,
                                      std::span<const uint8_t> path) {
    const Bytes payload = root_payload(n);
    const auto root = kec(payload);
    BlockWriteSet ws{};
    ws.number = n;
    ws.header = header_of(n, root, parent);
    ws.block_hash = ws.header.hash();
    ws.state_root = root;
    auto w = db.begin_write();
    if (!w) return std::unexpected(w.error());
    if (auto r = db.put_node_at(*w, evmc::bytes32{}, path, root, ByteView{payload}); !r)
        return std::unexpected(r.error());
    if (auto r = db.commit_block(*w, ws); !r) return std::unexpected(r.error());
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    return ws.block_hash;
}

std::span<const uint8_t> path_of(uint64_t n, size_t len) {
    static thread_local std::vector<uint8_t> buf;
    buf.assign(len, 0);
    for (size_t i = 0; i < len; ++i) buf[len - 1 - i] = static_cast<uint8_t>((n >> (i * 4)) & 0xF);
    return buf;
}

TEST_CASE("a steady point every 64 committed blocks: the durable head stays within N", "[node][steady]") {
    Temp tmp{"a"};
    const auto file = tmp.dir / "state.mdbx";
    const uint32_t N = 64;
    const uint64_t kBlocks = 100;  // not a multiple: the last sync must be behind the head
    {
        auto db = HostDb::open(file);
        REQUIRE(db.has_value());
        pregrow(**db);
        evmc::bytes32 parent{};
        // Blocks 1..N, then look at the store the way a crash would leave
        // it: the snapshot freezes the pages, so the steady page of the
        // snapshot is safe to open however much the live store goes on to
        // reuse them (only the NEWEST steady page of a live store's copy
        // is safe, which is why the next snapshot waits for block 100).
        for (uint64_t n = 1; n <= N; ++n) {
            auto r = commit_block_at(**db, n, parent, {});
            REQUIRE(r.has_value());
            parent = *r;
        }
        const auto copy64 = snapshot(file, tmp, "at64");
        const auto steady64 = newest_page(read_meta_pages(copy64), true);
        REQUIRE(steady64.txnid != 0);  // the sync's stamp is there
        const Meta m64 = meta_at(copy64, steady64.page);
        std::printf("steady at %llu: txnid %llu head %llu\n", static_cast<unsigned long long>(N),
                    static_cast<unsigned long long>(steady64.txnid),
                    static_cast<unsigned long long>(m64.head));
        CHECK(m64.head == N);
        // Blocks N+1..100 are weak by design; the newest steady page may
        // only move when a commit would have to grow the file (F9). Either
        // way the contract holds: the durable head is at most N behind.
        for (uint64_t n = N + 1; n <= kBlocks; ++n) {
            auto r = commit_block_at(**db, n, parent, {});
            REQUIRE(r.has_value());
            parent = *r;
        }
        const auto copy100 = snapshot(file, tmp, "at100");
        const auto pages100 = read_meta_pages(copy100);
        const auto weak100 = newest_page(pages100, false);
        const auto steady100 = newest_page(pages100, true);
        CHECK(weak100.txnid > steady100.txnid);  // the last commits are weak by design
        const Meta m100 = meta_at(copy100, steady100.page);
        std::printf("steady at %llu: txnid %llu head %llu\n", static_cast<unsigned long long>(kBlocks),
                    static_cast<unsigned long long>(steady100.txnid),
                    static_cast<unsigned long long>(m100.head));
        CHECK(m100.head >= N);  // mine, or a fresher growth point; a no-sync store has neither
        CHECK((m100.head + N >= kBlocks));
    }
}

TEST_CASE("the transaction that makes a steady point reports it", "[node][steady]") {
    Temp tmp{"t"};
    const auto file = tmp.dir / "state.mdbx";
    auto db = HostDb::open(file);
    REQUIRE(db.has_value());
    evmc::bytes32 parent{};
    for (uint64_t n = 1; n <= 65; ++n) {
        const Bytes payload = root_payload(n);
        const auto root = kec(payload);
        BlockWriteSet ws{};
        ws.number = n;
        ws.header = header_of(n, root, parent);
        ws.block_hash = ws.header.hash();
        ws.state_root = root;
        parent = ws.block_hash;
        auto w = (*db)->begin_write();
        REQUIRE(w.has_value());
        REQUIRE((*db)->put_node_at(*w, evmc::bytes32{}, {}, root, ByteView{payload}).has_value());
        REQUIRE((*db)->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        if (n == 64) {
            CHECK(w->syncs() == 1);   // the Nth block's commit made the steady point
            CHECK(w->sync_us() > 0);  // and reports what it took
        } else {
            CHECK(w->syncs() == 0);   // no other commit synced
        }
    }
}

TEST_CASE("the region's checkpoint never truncates past the last steady point (F11)", "[node][steady][extent]") {
    Temp tmp{"b"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent_dir = tmp.dir / "extent";
    HostDb::Options o{};
    o.extent_dir = extent_dir;  // extent_k 5: 5-nibble paths land in the region
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_region() != nullptr);
        evmc::bytes32 parent{};
        for (uint64_t n = 1; n <= 64; ++n) {
            auto r = commit_block_at(**db, n, parent, path_of(n, 5));
            REQUIRE(r.has_value());
            parent = *r;
        }
        // Block 64 is the 64th region batch: checkpoint_due. The commit ran
        // its durability sync first (one steady point covering both jobs).
        const auto copy = snapshot(file, tmp, "after_cp");
        const auto pages = read_meta_pages(copy);
        const auto newest = newest_page(pages, false);
        const auto steady = newest_page(pages, true);
        CHECK(newest.txnid == steady.txnid);  // the checkpoint commit IS steady
        const Meta steady_meta = meta_at(copy, steady.page, extent_dir);
        // The durable meta names the tag the region just fixed in place:
        // recovery's committed_tag covers everything the region kept, so a
        // loss after the checkpoint can neither lose nor strand a batch.
        CHECK(steady_meta.extent_seq == 64);
        // The checkpoint truncated the region's log -- and it may, because
        // the tag above is durable in mdbx.
        struct stat ws{};
        REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
        CHECK(ws.st_size == 0);
    }
}

TEST_CASE("a failed close sync leaves the region WAL for recovery (F11 at close)", "[node][steady][extent]") {
    Temp tmp{"closegate"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent_dir = tmp.dir / "extent";
    HostDb::Options o{};
    o.extent_dir = extent_dir;
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_region() != nullptr);
        evmc::bytes32 parent{};
        for (uint64_t n = 1; n <= 64; ++n) {
            auto r = commit_block_at(**db, n, parent, path_of(n, 5));
            REQUIRE(r.has_value());
            parent = *r;
        }
        // Block 64 was the 64th region batch: its commit synced and the
        // mid-run checkpoint truncated the WAL. The 65th batch re-arms a
        // checkpoint the close would owe: the WAL holds it, no steady point
        // does.
        auto r = commit_block_at(**db, 65, parent, path_of(65, 5));
        REQUIRE(r.has_value());
        struct stat ws{};
        REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
        REQUIRE(ws.st_size > 0);
        // The close sync fails the way a device refusing flushes would (the test hook).
        (*db)->set_test_fail_syncs(1);
    }
    // The close checkpoint is gated on its sync: with the flush refused the
    // WAL survived the close, and recovery has the batch to undo. Before the
    // gate the close checkpoint truncated it while mdbx's steady point stayed
    // behind -- F11 verbatim, at the one site the change claimed to have
    // closed.
    struct stat ws{};
    REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
    CHECK(ws.st_size > 0);
    // And the left-behind WAL is recoverable: the next open undoes every
    // record above the tag the reopened (steady) meta names, and the store
    // verifies at that head.
    std::filesystem::remove(file.string() + ".SYNC_FAILED");  // the operator verified the store
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        auto t = (*db)->begin_read();
        REQUIRE(t.has_value());
        CHECK((*db)->verify_head_root(*t).has_value());
        t->abort();
    }
}

TEST_CASE("the F11 gate alone carries the contract: sync_every 0 and 128", "[node][steady][extent]") {
    // With the defaults the counter sync and the checkpoint fire on the same
    // commit (sync_every == extent_checkpoint_every == 64), so a broken gate
    // would hide behind the coincidence. These arms separate them: 0 (the
    // bench's own base arm) leaves the checkpoint's durability sync as the
    // only mid-run sync there is; 128 arms the counter branch and never lets
    // it fire, because the checkpoint's sync resets the counter at 64. Either
    // way the checkpoint must never get ahead of the steady point.
    for (const uint32_t sync_every : {uint32_t{0}, uint32_t{128}}) {
        Temp tmp{"gate"};
        const auto file = tmp.dir / "state.mdbx";
        const auto extent_dir = tmp.dir / "extent";
        HostDb::Options o{};
        o.extent_dir = extent_dir;
        o.sync_every = sync_every;
        {
            auto db = HostDb::open(file, o);
            REQUIRE(db.has_value());
            REQUIRE((*db)->extent_region() != nullptr);
            evmc::bytes32 parent{};
            for (uint64_t n = 1; n <= 64; ++n) {
                auto r = commit_block_at(**db, n, parent, path_of(n, 5));
                REQUIRE(r.has_value());
                parent = *r;
            }
            // Block 64 is the 64th region batch: checkpoint_due, and the F11
            // sync is what makes its commit steady. Nothing else did: with
            // sync_every 0 no other sync fires mid-run, and with 128 the
            // counter never reaches it.
            const auto copy = snapshot(file, tmp, "after_cp");
            const auto pages = read_meta_pages(copy);
            const auto newest = newest_page(pages, false);
            const auto steady = newest_page(pages, true);
            std::printf("sync_every %u: newest txnid %llu, steady txnid %llu\n",
                        static_cast<unsigned>(sync_every), static_cast<unsigned long long>(newest.txnid),
                        static_cast<unsigned long long>(steady.txnid));
            CHECK(newest.txnid == steady.txnid);  // the checkpoint commit IS steady
            const Meta steady_meta = meta_at(copy, steady.page, extent_dir);
            CHECK(steady_meta.extent_seq == 64);
            struct stat ws{};
            REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
            CHECK(ws.st_size == 0);
        }
    }
}

TEST_CASE("the checkpoint gate reads this commit's sync, not the Txn object's history", "[node][steady][extent]") {
    // The gate's meaning is "a steady point was made by THIS commit". A Txn
    // variable that committed once and then takes its next transaction by
    // move assignment keeps the first commit's syncs_ unless the move
    // operations clear them: a gate reading syncs_ != 0 would then checkpoint
    // past a sync that never happened (F11, through a reuse no current caller
    // makes -- which is exactly why the gate must not depend on it).
    Temp tmp{"movegate"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent_dir = tmp.dir / "extent";
    HostDb::Options o{};
    o.extent_dir = extent_dir;
    o.extent_checkpoint_every = 1;  // every region batch is checkpoint-due
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_region() != nullptr);
        // Block 1 through a Txn variable: checkpoint-due, the sync runs and
        // succeeds, the checkpoint truncates the WAL -- the object's report
        // says one sync.
        const Bytes payload1 = root_payload(1);
        const auto root1 = kec(payload1);
        BlockWriteSet ws1{};
        ws1.number = 1;
        ws1.header = header_of(1, root1, {});
        ws1.block_hash = ws1.header.hash();
        ws1.state_root = root1;
        auto w1 = (*db)->begin_write();
        REQUIRE(w1.has_value());
        HostDb::Txn w{std::move(*w1)};
        REQUIRE((*db)->put_node_at(w, evmc::bytes32{}, path_of(1, 5), root1, ByteView{payload1}).has_value());
        REQUIRE((*db)->commit_block(w, ws1).has_value());
        REQUIRE(w.commit().has_value());
        CHECK(w.syncs() == 1);
        struct stat clean{};
        REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &clean) == 0);
        CHECK(clean.st_size == 0);  // block 1's checkpoint ran (its sync held)
        // Block 2 takes the SAME variable by move assignment. Its sync fails (the hook), while the batch itself
        // lands weakly durable. The commit still succeeds: a failed sync keeps the caller's success.
        const Bytes payload2 = root_payload(2);
        const auto root2 = kec(payload2);
        BlockWriteSet ws2{};
        ws2.number = 2;
        ws2.header = header_of(2, root2, ws1.block_hash);
        ws2.block_hash = ws2.header.hash();
        ws2.state_root = root2;
        auto w2 = (*db)->begin_write();
        REQUIRE(w2.has_value());
        w = std::move(*w2);  // the reuse under test: the destination keeps its history
        // The move operations clear the report: the object now holds a new
        // transaction, and its report must not carry block 1's sync.
        CHECK(w.syncs() == 0);
        CHECK(w.sync_us() == 0);
        (*db)->set_test_fail_syncs(1);
        REQUIRE((*db)->put_node_at(w, evmc::bytes32{}, path_of(2, 5), root2, ByteView{payload2}).has_value());
        REQUIRE((*db)->commit_block(w, ws2).has_value());
        REQUIRE(w.commit().has_value());
        CHECK(w.sync_fails() == 1);
    }
    // The gate is this commit's own sync: with it failed, the checkpoint must
    // NOT have run, and the WAL batch survives the close for recovery. Under a
    // gate reading the object's syncs_ (1, from block 1) the checkpoint
    // truncated the log while mdbx's steady point stayed at batch 1 -- F11
    // verbatim, through a move-assignment reuse.
    struct stat ws{};
    REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
    CHECK(ws.st_size > 0);
    // The close skipped every sync (one had failed); the reopen's own sync makes block 2's weak head steady,
    // and recovery redoes the WAL batch against it: the store comes back whole at block 2.
    std::filesystem::remove(file.string() + ".SYNC_FAILED");  // the operator verified the store
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        auto t = (*db)->begin_read();
        REQUIRE(t.has_value());
        CHECK((*db)->get_meta(*t).head == 2);
        CHECK((*db)->verify_head_root(*t).has_value());
        t->abort();
    }
}

TEST_CASE("a failed steady sync refuses further write commits and the close keeps the WAL", "[node][steady][extent]") {
    Temp tmp{"refuse"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent_dir = tmp.dir / "extent";
    HostDb::Options o{};
    o.extent_dir = extent_dir;
    const auto wal_stat = [&] {
        struct stat ws{};
        REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
        return static_cast<uint64_t>(ws.st_size);
    };
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_region() != nullptr);
        (*db)->set_test_fail_syncs(1);  // the 64th batch's steady sync fails
        evmc::bytes32 parent{};
        for (uint64_t n = 1; n <= 64; ++n) {
            auto w = (*db)->begin_write();
            REQUIRE(w.has_value());
            const Bytes payload = root_payload(n);
            const auto root = kec(payload);
            BlockWriteSet ws{};
            ws.number = n;
            ws.header = header_of(n, root, parent);
            ws.block_hash = ws.header.hash();
            ws.state_root = root;
            parent = ws.block_hash;
            REQUIRE((*db)->put_node_at(*w, evmc::bytes32{}, path_of(n, 5), root, ByteView{payload}).has_value());
            REQUIRE((*db)->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());  // the commit landed weakly; the caller keeps its success
            CHECK(w->sync_fails() == (n == 64 ? 1u : 0u));
            if (n == 64) CHECK(w->syncs() == 0);
        }
        const uint64_t wal_at_failure = wal_stat();
        CHECK(wal_at_failure > 0);  // no checkpoint ran past the failed sync
        // The very first failure refuses the next write commit (kDbIo), without a retried sync.
        for (int i = 0; i < 2; ++i) {
            auto w = (*db)->begin_write();
            REQUIRE(w.has_value());
            auto r = w->commit();
            REQUIRE(!r.has_value());
            CHECK(r.error() == Error::kDbIo);
        }
        CHECK(wal_stat() == wal_at_failure);
        // Reads stay answerable.
        auto t = (*db)->begin_read();
        REQUIRE(t.has_value());
        CHECK((*db)->get_meta(*t).head == 64);
        t->abort();
        // The device "recovers": a retried sync would now succeed (fsyncgate), yet the close must neither sync
        // nor checkpoint.
        (*db)->set_test_fail_syncs(0);
    }
    CHECK(wal_stat() > 0);
    // The WAL is recoverable: the reopen redoes the 64 batches against the weak head it keeps, and verifies.
    CHECK(std::filesystem::exists(file.string() + ".SYNC_FAILED"));  // the failed commit sync wrote it
    std::filesystem::remove(file.string() + ".SYNC_FAILED");  // the operator verified the store
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        auto t = (*db)->begin_read();
        REQUIRE(t.has_value());
        CHECK((*db)->get_meta(*t).head == 64);
        CHECK((*db)->verify_head_root(*t).has_value());
        t->abort();
    }
}

TEST_CASE("a writable open makes the weak head kept after a same-boot crash steady before the region recovers", "[node][steady][extent]") {
    Temp tmp{"reopensync"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent_dir = tmp.dir / "extent";
    HostDb::Options o{};
    o.extent_dir = extent_dir;
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_region() != nullptr);
        pregrow(**db);  // no growth-point steady commit below
        evmc::bytes32 parent{};
        // Steady point + checkpoint at batch 64; the commits after it stay weak (WAL non-empty).
        for (uint64_t n = 1; n <= 74; ++n) {
            auto r = commit_block_at(**db, n, parent, path_of(n, 5));
            REQUIRE(r.has_value());
            parent = *r;
        }
        (*db)->set_test_unclean_close(true);  // kill -9: no close sync, no checkpoint
    }
    {
        const auto pages = read_meta_pages(file);
        REQUIRE(newest_page(pages, false).txnid > newest_page(pages, true).txnid);  // weak head on disk
        REQUIRE(meta_at(file, newest_page(pages, true).page, extent_dir).extent_seq < 74);  // the steady meta lags the WAL
    }
    auto db = HostDb::open(file, o);
    REQUIRE(db.has_value());
    auto t = (*db)->begin_read();
    REQUIRE(t.has_value());
    const Meta live = (*db)->get_meta(*t);
    CHECK(live.extent_seq == 74);  // the region's committed tag: the weak head's
    CHECK((*db)->verify_head_root(*t).has_value());
    t->abort();
    // Recovery has redone and checkpointed batches 65..74: the durable meta must name them.
    struct stat ws{};
    REQUIRE(::stat((extent_dir / "account.wal").string().c_str(), &ws) == 0);
    CHECK(ws.st_size == 0);
    const auto copy = snapshot(file, tmp, "after_open");
    const auto steady = newest_page(read_meta_pages(copy), true);
    CHECK(meta_at(copy, steady.page, extent_dir).extent_seq == live.extent_seq);
}

TEST_CASE("a failed steady sync leaves SYNC_FAILED, which refuses writable opens until it is deleted", "[node][steady][extent]") {
    Temp tmp{"marker"};
    const auto file = tmp.dir / "state.mdbx";
    const auto marker = std::filesystem::path{file.string() + ".SYNC_FAILED"};
    HostDb::Options o{};
    o.extent_dir = tmp.dir / "extent";
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        CHECK(!std::filesystem::exists(marker));
        evmc::bytes32 parent{};
        for (uint64_t n = 1; n <= 64; ++n) {
            auto r = commit_block_at(**db, n, parent, path_of(n, 5));
            REQUIRE(r.has_value());
            parent = *r;
        }
        CHECK(!std::filesystem::exists(marker));  // block 64's sync held: the head is steady
        // The close sync fails (the one failed sync that leaves a steady head on
        // disk, so the read-only open below can run): the marker is written.
        (*db)->set_test_fail_syncs(1);
    }
    REQUIRE(std::filesystem::exists(marker));
    CHECK(std::filesystem::file_size(marker) > 0);
    {
        auto db = HostDb::open(file, o);
        REQUIRE(!db.has_value());
        CHECK(db.error() == Error::kDbCorrupt);
    }
    // Read-only and no-commit opens ignore it.
    {
        HostDb::Options ro = o;
        ro.read_only = true;
        auto db = HostDb::open(file, ro);
        REQUIRE(db.has_value());
        auto t = (*db)->begin_read();
        REQUIRE(t.has_value());
        CHECK((*db)->get_meta(*t).head == 64);
        t->abort();
    }
    {
        HostDb::Options nc = o;
        nc.never_commit = true;
        CHECK(HostDb::open(file, nc).has_value());
    }
    std::filesystem::remove(marker);
    auto db = HostDb::open(file, o);
    REQUIRE(db.has_value());
    auto t = (*db)->begin_read();
    REQUIRE(t.has_value());
    CHECK((*db)->get_meta(*t).head == 64);
    CHECK((*db)->verify_head_root(*t).has_value());
    t->abort();
}

TEST_CASE("a failed env close sync leaves SYNC_FAILED too", "[node][steady][extent]") {
    Temp tmp{"markerclose"};
    const auto file = tmp.dir / "state.mdbx";
    const auto marker = std::filesystem::path{file.string() + ".SYNC_FAILED"};
    HostDb::Options o{};  // no extent region: the close's env sync is the one sync a close makes
    {
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE(commit_block_at(**db, 1, {}, {}).has_value());  // weak head; the close's env sync is its steady point
        (*db)->set_test_fail_syncs(1);
    }
    CHECK(std::filesystem::exists(marker));
    auto db = HostDb::open(file, o);
    REQUIRE(!db.has_value());
    CHECK(db.error() == Error::kDbCorrupt);
}

TEST_CASE("one store's SYNC_FAILED marker does not block another store in the same directory", "[node][steady][extent]") {
    Temp tmp{"markertwo"};
    const auto file_a = tmp.dir / "a.mdbx";
    const auto file_b = tmp.dir / "b.mdbx";
    HostDb::Options o{};  // no extent region: the close's env sync is the one sync a close makes
    {
        auto db = HostDb::open(file_a, o);
        REQUIRE(db.has_value());
        REQUIRE(commit_block_at(**db, 1, {}, {}).has_value());
        (*db)->set_test_fail_syncs(1);  // the close sync fails: A's marker is written
    }
    REQUIRE(std::filesystem::exists(file_a.string() + ".SYNC_FAILED"));
    { std::ofstream{tmp.dir / "SYNC_FAILED"} << "stale"; }  // the old bare-name marker: not honoured
    auto db = HostDb::open(file_b, o);
    REQUIRE(db.has_value());
    REQUIRE(commit_block_at(**db, 1, {}, {}).has_value());
}

TEST_CASE("a Txn's sync report is per commit() call", "[node][steady][extent]") {
    Temp tmp{"report"};
    HostDb::Options o{};
    o.extent_dir = tmp.dir / "extent";
    o.extent_checkpoint_every = 1;  // every region batch syncs
    auto db = HostDb::open(tmp.dir / "state.mdbx", o);
    REQUIRE(db.has_value());
    const Bytes payload = root_payload(1);
    const auto root = kec(payload);
    BlockWriteSet ws{};
    ws.number = 1;
    ws.header = header_of(1, root, {});
    ws.block_hash = ws.header.hash();
    ws.state_root = root;
    auto w = (*db)->begin_write();
    REQUIRE(w.has_value());
    REQUIRE((*db)->put_node_at(*w, evmc::bytes32{}, path_of(1, 5), root, ByteView{payload}).has_value());
    REQUIRE((*db)->commit_block(*w, ws).has_value());
    REQUIRE(w->commit().has_value());
    CHECK(w->syncs() == 1);
    CHECK(!w->commit().has_value());  // no transaction left: the second call reports nothing
    CHECK(w->syncs() == 0);
    CHECK(w->sync_us() == 0);
}

//! The child of the kill -9 test: opens the store, pre-grows the file (an
//! mdbx auto-steady at a growth point would hand the test a fresh durable
//! head without the change under test) and commits blocks forever at a
//! steady pace, so the parent can kill it mid-run. Never exits on its own;
//! _exit because a forked child must not run the caller's atexit.
[[noreturn]] void commit_forever(const std::filesystem::path& file, int pace_us) {
    auto db = HostDb::open(file);
    if (!db.has_value()) ::_exit(3);
    pregrow(**db);
    evmc::bytes32 parent{};
    for (uint64_t n = 1;; ++n) {
        auto r = commit_block_at(**db, n, parent, {});
        if (!r.has_value()) ::_exit(4);
        parent = *r;
        ::usleep(static_cast<useconds_t>(pace_us));
    }
}

TEST_CASE("kill -9 over a 200-block run: the reopened store is consistent, at most N behind", "[node][steady][crash]") {
    Temp tmp{"c"};
    const auto file = tmp.dir / "state.mdbx";
    const uint32_t N = 64;
    std::mt19937_64 rng{0x5EED};
    for (int round = 0; round < 3; ++round) {
        std::error_code ec;
        std::filesystem::remove(file, ec);
        std::filesystem::remove(std::filesystem::path(file.string() + "-lck"), ec);

        const pid_t child = ::fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            commit_forever(file, /*pace_us=*/2000);
        }
        // Kill at a random point of the run: past the first sync (N blocks,
        // 2 ms apart) so the steady point exists and the gap is measurable.
        const int kill_ms = 150 + static_cast<int>(rng() % 250);
        ::usleep(static_cast<useconds_t>(kill_ms) * 1000);
        const int krc = ::kill(child, SIGKILL);
        CHECK((krc == 0 || errno == ESRCH));  // ESRCH: it died first -- the checks below still stand
        int status = 0;
        ::waitpid(child, &status, 0);

        // What the crashed process had committed (the weak head), then what
        // it gets to keep (the newest steady page): the contract says the
        // second is at most N blocks behind the first.
        const auto copy = snapshot(file, tmp, "dead");
        const auto pages = read_meta_pages(copy);
        const auto weak = newest_page(pages, false);
        const auto steady = newest_page(pages, true);
        if (weak.txnid == 0) continue;  // the kill landed before the first commit: nothing held
        const Meta weak_meta = meta_at(copy, weak.page);
        if (steady.txnid == 0) {
            // No steady point at all: everything the process committed is
            // gone. Legal only while it never reached N blocks.
            CHECK(weak_meta.head < N);
            continue;
        }
        if (weak_meta.head < N) continue;  // owed nothing: the steady page may predate the tables
        const Meta steady_meta = meta_at(copy, steady.page);
        CHECK((steady_meta.head + N >= weak_meta.head));
        // The reopened store is consistent at that head: the root row
        // matches the header (verify_head_root hashes the row in full).
        {
            HostDb::Options ro{};
            ro.read_only = true;
            ro.recovery_meta = static_cast<int>(steady.page);
            auto db = HostDb::open(copy, ro);
            REQUIRE(db.has_value());
            auto t = (*db)->begin_read();
            REQUIRE(t.has_value());
            CHECK((*db)->verify_head_root(*t).has_value());
            t->abort();
        }
    }
}

}  // namespace

#endif  // HOST_EXEC