// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for HostDb (impl unit 01 §1.8) and the node-store refcount GC
// (impl unit 02 §2.7).

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <random>
#include <thread>
#include <unistd.h>
#include <string>
#include <vector>

#include <zilk_core/core/common_zz/mphf_map.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;
using zilkworm::Account;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

// --code-readahead's test hook: the advises get_code issued (a plain function pointer, so a global).
struct CodeRaCall {
    uintptr_t addr;
    size_t len;
};
std::vector<CodeRaCall> g_code_ra_calls;
void record_code_ra_call(void* p, size_t n) {
    g_code_ra_calls.push_back({reinterpret_cast<uintptr_t>(p), n});
}

//! Unique temp path per test, removed on scope exit.
struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_hostdb_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open() const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;  // tests do not need 2 TB of address space
        o.retention = 8;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

evmc::address addr_of(uint8_t n) {
    evmc::address a{};
    a.bytes[19] = n;
    a.bytes[0] = static_cast<uint8_t>(n * 7 + 1);
    return a;
}
evmc::bytes32 h32(uint8_t n) {
    evmc::bytes32 h{};
    for (int i = 0; i < 32; ++i) h.bytes[i] = static_cast<uint8_t>(n + i);
    return h;
}
evmc::bytes32 keccak_of(ByteView v) {
    return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v).bytes);
}

}  // namespace

// ---------------------------------------------------------------- AccountRow

TEST_CASE("AccountRow encoding round-trips", "[node][hostdb]") {
    auto roundtrip = [](const AccountRow& in) {
        uint8_t buf[kAccountRowMaxEncoded];
        const size_t n = encode(in, buf);
        REQUIRE(n <= kAccountRowMaxEncoded);
        auto out = decode_account_row(ByteView{buf, n});
        REQUIRE(out.has_value());
        CHECK(*out == in);
        return n;
    };

    SECTION("empty EOA costs one byte") {
        AccountRow a{};
        CHECK(roundtrip(a) == 1);  // bitmap only: every field at its default
    }
    SECTION("EOA with small balance stays tiny") {
        AccountRow a{};
        a.nonce = 3;
        a.balance = intx::uint256{1000000000000000000ull};
        // I-1: far below the 104 bytes a fixed layout would cost.
        CHECK(roundtrip(a) <= 14);
    }
    SECTION("contract carries both hashes") {
        AccountRow a{};
        a.nonce = 1;
        a.balance = 1;
        a.code_hash = h32(9);
        a.storage_root = h32(3);
        CHECK(roundtrip(a) >= 64);
    }
    SECTION("zero nonce and balance are distinct from absent") {
        AccountRow a{};
        a.code_hash = h32(1);
        roundtrip(a);
    }
    SECTION("max values") {
        AccountRow a{};
        a.nonce = UINT64_MAX;
        a.balance = ~intx::uint256{0};
        a.code_hash = h32(255);
        a.storage_root = h32(128);
        roundtrip(a);
    }
    SECTION("encoding is canonical") {
        AccountRow a{};
        a.nonce = 7;
        a.balance = 42;
        uint8_t b1[kAccountRowMaxEncoded], b2[kAccountRowMaxEncoded];
        const size_t n1 = encode(a, b1);
        const size_t n2 = encode(a, b2);
        REQUIRE(n1 == n2);
        CHECK(std::memcmp(b1, b2, n1) == 0);
    }
    SECTION("corrupt input is rejected, not guessed at") {
        CHECK_FALSE(decode_account_row(ByteView{}).has_value());
        const uint8_t reserved_bits[1]{0xF0};
        CHECK_FALSE(decode_account_row(ByteView{reserved_bits, 1}).has_value());
        const uint8_t truncated[2]{0x01, 0x08};  // claims 8 nonce bytes, supplies none
        CHECK_FALSE(decode_account_row(ByteView{truncated, 2}).has_value());
        const uint8_t trailing[3]{0x00, 0xAA, 0xBB};  // bitmap says nothing follows
        CHECK_FALSE(decode_account_row(ByteView{trailing, 3}).has_value());
    }
}

TEST_CASE("AccountRow::to_pod stamps the pre-block leaf RLP", "[node][hostdb][seam-a]") {
    // Seam A (impl §15.2): unit 03 stamps acc_rlp_buf at load time and unit 05
    // reads it as the update's initial value long after execution mutated the
    // record. If this ever stops matching what the witness path produces, the
    // symptom is "Pre value mismatch in existing leaf" pointing at GridMPT.
    AccountRow row{};
    row.nonce = 5;
    row.balance = intx::uint256{123456789};
    row.code_hash = h32(11);
    row.storage_root = h32(22);

    const auto a = addr_of(3);
    const Account pod = row.to_pod(a);

    CHECK(pod.nonce == 5);
    CHECK_FALSE(pod.deleted);
    CHECK_FALSE(pod.modified);
    CHECK(pod.slot_count == 0);
    CHECK(std::memcmp(pod.addr, a.bytes, 20) == 0);
    CHECK(pod.acc_rlp_len > 0);

    // The stamped buffer must equal a fresh encoding of the same account.
    Account fresh{};
    std::memcpy(fresh.addr, a.bytes, 20);
    fresh.nonce = row.nonce;
    std::memcpy(fresh.balance, &row.balance, 32);  // native-endian, see host_types.cpp
    std::memcpy(fresh.code_hash, row.code_hash.bytes, 32);
    std::memcpy(fresh.storage_root, row.storage_root.bytes, 32);
    const uint8_t n = fresh.rlp_into_cache(row.storage_root);
    REQUIRE(n == pod.acc_rlp_len);
    CHECK(std::memcmp(fresh.acc_rlp_buf, pod.acc_rlp_buf, n) == 0);

    CHECK(AccountRow::from_pod(pod) == row);
}

// ------------------------------------------------------------------ flat state

TEST_CASE("accounts and storage round-trip through mdbx", "[node][hostdb]") {
    TempDb tmp{"flat"};
    auto db = tmp.open();

    const auto a1 = addr_of(1), a2 = addr_of(2);
    AccountRow r1{};
    r1.nonce = 9;
    r1.balance = intx::uint256{7};

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_account(*w, a1, r1).has_value());
        REQUIRE(db->put_storage(*w, a1, h32(1), h32(100)).has_value());
        REQUIRE(db->put_storage(*w, a1, h32(2), h32(200)).has_value());
        REQUIRE(db->put_storage(*w, a2, h32(1), h32(30)).has_value());
        REQUIRE(w->commit().has_value());
    }

    auto r = db->begin_read();

    REQUIRE(r.has_value());
    REQUIRE(r.has_value());
    CHECK(db->get_account(*r, a1) == r1);
    CHECK_FALSE(db->get_account(*r, a2).has_value());
    CHECK(db->get_storage(*r, a1, h32(1)) == h32(100));
    CHECK(db->get_storage(*r, a1, h32(2)) == h32(200));
    CHECK_FALSE(db->get_storage(*r, a1, h32(3)).has_value());

    // DUPSORT keeps one account's slots contiguous and in slot order, which the
    // snapshot export depends on.
    const auto slots = db->storage_of(*r, a1);
    REQUIRE(slots.size() == 2);
    CHECK(slots[0].first == h32(1));
    CHECK(slots[1].first == h32(2));
}

// W8: one write txn's get_storage reuses t.storage_cursor_ across this txn's own puts and deletes.
TEST_CASE("a write txn's get_storage sees its own puts and deletes (reused storage cursor)", "[node][hostdb]") {
    TempDb tmp{"w8cursor"};
    auto db = tmp.open();
    const auto a = addr_of(6);
    auto w = db->begin_write();
    REQUIRE(w.has_value());
    REQUIRE(db->put_storage(*w, a, h32(1), h32(11)).has_value());
    REQUIRE(db->put_storage(*w, a, h32(3), h32(33)).has_value());
    CHECK(db->get_storage(*w, a, h32(1)) == h32(11));
    CHECK_FALSE(db->get_storage(*w, a, h32(2)).has_value());  // the seek lands on slot 3, not slot 1's row
    CHECK(db->get_storage(*w, a, h32(3)) == h32(33));
    REQUIRE(db->put_storage(*w, a, h32(1), evmc::bytes32{}).has_value());  // delete
    CHECK_FALSE(db->get_storage(*w, a, h32(1)).has_value());
    CHECK(db->get_storage(*w, a, h32(3)) == h32(33));
    REQUIRE(w->commit().has_value());
}

TEST_CASE("a zero storage write erases the row", "[node][hostdb]") {
    TempDb tmp{"zero"};
    auto db = tmp.open();
    const auto a = addr_of(4);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_storage(*w, a, h32(1), h32(50)).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_storage(*w, a, h32(1), evmc::bytes32{}).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    // I-2: never a row of zeros -- a zero value is an absent row.
    CHECK_FALSE(db->get_storage(*r, a, h32(1)).has_value());
    CHECK(db->storage_of(*r, a).empty());
}

TEST_CASE("storage values are stored trimmed but read back padded", "[node][hostdb]") {
    TempDb tmp{"trim"};
    auto db = tmp.open();
    const auto a = addr_of(5);
    evmc::bytes32 small{};
    small.bytes[31] = 0x2a;  // 42, one significant byte
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_storage(*w, a, h32(1), small).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_storage(*r, a, h32(1)) == small);
}

TEST_CASE("code is content-addressed and insert-only", "[node][hostdb]") {
    TempDb tmp{"code"};
    auto db = tmp.open();
    const Bytes code{0x60, 0x60, 0x60, 0x40};
    const auto ch = keccak_of(code);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_code(*w, ch, code).has_value());
        // I-4: a second put of the same hash is a no-op, never an overwrite.
        REQUIRE(db->put_code(*w, ch, code).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    auto got = db->get_code(*r, ch);
    REQUIRE(got.has_value());
    CHECK(Bytes{got->data(), got->size()} == code);
}

TEST_CASE("get_code advises a code value's pages once, only across a page, and only armed", "[node][hostdb][code]") {
    TempDb tmp{"code_ra"};
    auto db = tmp.open();
    const Bytes big(8192, 0x60);  // past one page wherever it lands in the store
    const auto big_h = keccak_of(big);
    const Bytes small{0x60, 0x60, 0x60, 0x40};
    const auto small_h = keccak_of(small);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_code(*w, big_h, big).has_value());
        REQUIRE(db->put_code(*w, small_h, small).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    auto& calls = g_code_ra_calls;
    calls.clear();
    db->set_code_readahead(true);
    db->reset_code_ra_meter();
    code_ra_madvise_hook_for_test = record_code_ra_call;
    const auto got = db->get_code(*r, big_h);
    const auto got_small = db->get_code(*r, small_h);
    code_ra_madvise_hook_for_test = nullptr;  // a failing check below must not leave the hook behind
    REQUIRE(got.has_value());
    REQUIRE(got_small.has_value());
    CHECK(Bytes{got_small->data(), got_small->size()} == small);
    CHECK(calls.size() == 1);  // the small value inside one page: no advice
    const uintptr_t addr = reinterpret_cast<uintptr_t>(got->data());
    const uintptr_t first = addr & ~uintptr_t{4095};
    const uintptr_t last = (addr + got->size() + 4095) & ~uintptr_t{4095};
    CHECK(calls[0].addr == first);
    CHECK(calls[0].len == last - first);
    CHECK(calls[0].len >= 2 * 4096);
    CHECK(calls[0].addr <= addr);
    CHECK(addr + got->size() <= calls[0].addr + calls[0].len);
    CHECK(db->code_ra_n() == 1);
    CHECK(db->code_ra_pages() == calls[0].len / 4096);
    // Off: the same reads advise nothing.
    db->set_code_readahead(false);
    db->reset_code_ra_meter();
    calls.clear();
    code_ra_madvise_hook_for_test = record_code_ra_call;
    const auto again = db->get_code(*r, big_h);
    code_ra_madvise_hook_for_test = nullptr;
    REQUIRE(again.has_value());
    CHECK(calls.empty());
    CHECK(db->code_ra_n() == 0);
    CHECK(db->code_ra_pages() == 0);
}

// ------------------------------------------------------------------ node store

TEST_CASE("node key8 matches the witness MPHF fingerprint", "[node][hostdb][gc]") {
    // If these ever diverge, the host store and the witness node_store stop
    // agreeing on what a node key is (impl unit 02 §2.7).
    std::mt19937_64 rng{12345};
    for (int i = 0; i < 64; ++i) {
        evmc::bytes32 h{};
        for (int b = 0; b < 32; ++b) h.bytes[b] = static_cast<uint8_t>(rng());
        CHECK(HostDb::node_key8(h) == zilkworm::hash_key8(h));
    }
}

TEST_CASE("node link and unlink maintain a refcount", "[node][hostdb][gc]") {
    TempDb tmp{"nodes"};
    auto db = tmp.open();
    const Bytes rlp{0xf8, 0x44, 0x01, 0x02, 0x03};
    const auto h = keccak_of(rlp);

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_link(*w, h, rlp).has_value());
        REQUIRE(db->node_link(*w, h, rlp).has_value());  // shared subtree
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->node_refcount(*r, h) == 2u);
        auto got = db->get_node(*r, h);
        REQUIRE(got.has_value());
        CHECK(Bytes{got->data(), got->size()} == rlp);
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_unlink(*w, 10, h).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->node_refcount(*r, h) == 1u);
        CHECK(db->get_node(*r, h).has_value());  // still live
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_unlink(*w, 11, h).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->node_refcount(*r, h) == 0u);
        // Refcount zero is NOT deletion: nothing inside the retention window
        // goes away, which is what keeps unwind free and in-window witnesses
        // servable.
        CHECK(db->get_node(*r, h).has_value());
    }
}

TEST_CASE("unlinking an unknown node is not an error", "[node][hostdb][gc]") {
    // Normal: the overwritten child may be embedded, or predate a compaction.
    TempDb tmp{"unlink-miss"};
    auto db = tmp.open();
    auto w = db->begin_write();
    REQUIRE(w.has_value());
    CHECK(db->node_unlink(*w, 1, h32(77)).has_value());
}

TEST_CASE("the sweeper deletes only nodes still at refcount zero", "[node][hostdb][gc]") {
    TempDb tmp{"sweep"};
    auto db = tmp.open();
    const Bytes rlp_a{0x01, 0x02, 0x03, 0x04, 0x05};
    const Bytes rlp_b{0x0a, 0x0b, 0x0c, 0x0d, 0x0e};
    const auto ha = keccak_of(rlp_a), hb = keccak_of(rlp_b);

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_link(*w, ha, rlp_a).has_value());
        REQUIRE(db->node_link(*w, hb, rlp_b).has_value());
        REQUIRE(db->node_unlink(*w, 5, ha).has_value());  // -> 0, candidate at block 5
        REQUIRE(db->node_unlink(*w, 5, hb).has_value());  // -> 0, candidate at block 5
        REQUIRE(w->commit().has_value());
    }
    {
        // hb comes back before the sweep: two accounts with identical storage
        // subtries genuinely share nodes, so the candidate list is only a hint
        // and the refcount at sweep time is the decision.
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_link(*w, hb, rlp_b).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto n = db->sweep(*w, /*horizon=*/10);
        REQUIRE(n.has_value());
        CHECK(*n == 1);  // only ha
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK_FALSE(db->get_node(*r, ha).has_value());
    CHECK(db->get_node(*r, hb).has_value());
}

TEST_CASE("the sweeper respects the horizon", "[node][hostdb][gc]") {
    TempDb tmp{"horizon"};
    auto db = tmp.open();
    const Bytes rlp{0x11, 0x22, 0x33, 0x44};
    const auto h = keccak_of(rlp);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->node_link(*w, h, rlp).has_value());
        REQUIRE(db->node_unlink(*w, 100, h).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto n = db->sweep(*w, /*horizon=*/99);  // candidate is newer than the horizon
        REQUIRE(n.has_value());
        CHECK(*n == 0);
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_node(*r, h).has_value());
}

// -------------------------------------------------------------- commit/unwind

namespace {

BlockWriteSet make_block(uint64_t n, const evmc::address& a, const AccountRow& row,
                         const evmc::bytes32& slot, const evmc::bytes32& value,
                         std::optional<AccountRow> pre_account,
                         const evmc::bytes32& pre_value) {
    BlockWriteSet s{};
    s.number = n;
    s.block_hash = h32(static_cast<uint8_t>(n));
    s.state_root = h32(static_cast<uint8_t>(n + 100));
    s.header.number = n;
    s.header.state_root = s.state_root;
    s.accounts.emplace_back(a, row);
    s.storage.emplace_back(a, slot, value);
    s.undo.accounts.emplace_back(a, pre_account);
    s.undo.storage.emplace_back(a, slot, pre_value);
    return s;
}

}  // namespace

TEST_CASE("commit_block advances the head atomically", "[node][hostdb]") {
    TempDb tmp{"commit"};
    auto db = tmp.open();
    const auto a = addr_of(6);

    AccountRow r1{};
    r1.nonce = 1;
    r1.balance = 10;
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{});
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    const Meta m = db->get_meta(*r);
    CHECK(m.head == 1);
    CHECK(m.head_hash == h32(1));
    CHECK(db->get_account(*r, a) == r1);
    CHECK(db->get_storage(*r, a, h32(1)) == h32(11));
    CHECK(db->get_canonical(*r, 1) == h32(1));
}

TEST_CASE("commit_block refuses a gap in the chain", "[node][hostdb]") {
    TempDb tmp{"gap"};
    auto db = tmp.open();
    const auto a = addr_of(7);
    AccountRow r1{};
    r1.nonce = 1;
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{});
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto w = db->begin_write();
    REQUIRE(w.has_value());
    // I-3: the pipeline must unwind first; commit_block will not paper over it.
    auto s = make_block(3, a, r1, h32(1), h32(11), r1, h32(11));
    CHECK_FALSE(db->commit_block(*w, s).has_value());
}

TEST_CASE("unwind_to restores the pre-block state", "[node][hostdb][seam-b]") {
    TempDb tmp{"unwind"};
    auto db = tmp.open();
    const auto a = addr_of(8);

    AccountRow r1{};
    r1.nonce = 1;
    r1.balance = 100;
    AccountRow r2{};
    r2.nonce = 2;
    r2.balance = 200;

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{});
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        // Block 2's undo carries block 1's values -- the recorder's pre-values.
        auto s = make_block(2, a, r2, h32(1), h32(22), r1, h32(11));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_account(*r, a) == r2);
        CHECK(db->get_storage(*r, a, h32(1)) == h32(22));
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_meta(*r).head == 1);
    CHECK(db->get_account(*r, a) == r1);
    CHECK(db->get_storage(*r, a, h32(1)) == h32(11));
    CHECK_FALSE(db->get_canonical(*r, 2).has_value());
}

TEST_CASE("block_number_by_hash tracks the canonical unwind window",
          "[node][hostdb][reorg]") {
    // This index is what lets newPayload recognise a shallow reorg's fork point:
    // the CL feeds the new branch from a block we recently had canonical, and a
    // hit here (with the canonical row still agreeing) is the guarantee we can
    // unwind to it. So its lifecycle is the whole safety of the feature: present
    // while canonical and unwindable, gone the moment either stops being true.
    TempDb tmp{"h2n"};
    auto db = tmp.open();  // retention = 8
    const auto a = addr_of(7);
    AccountRow row{};
    auto commit = [&](uint64_t n) {
        row.nonce = n;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = make_block(n, a, row, h32(1), h32(static_cast<uint8_t>(n)),
                            n == 1 ? std::nullopt : std::optional<AccountRow>{row},
                            h32(static_cast<uint8_t>(n - 1)));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    };

    for (uint64_t n = 1; n <= 5; ++n) commit(n);

    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        // Every committed block is findable at its height.
        for (uint64_t n = 1; n <= 5; ++n) {
            const auto got = db->block_number_by_hash(*r, h32(static_cast<uint8_t>(n)));
            REQUIRE(got.has_value());
            CHECK(*got == n);
        }
        // A hash we never committed is not.
        CHECK_FALSE(db->block_number_by_hash(*r, h32(200)).has_value());
    }

    // Unwind to 3: blocks 4 and 5 leave the canonical chain, so their hashes
    // must stop being recognised -- otherwise a later reorg could target a block
    // we no longer have.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 3).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->block_number_by_hash(*r, h32(3)) == std::optional<uint64_t>{3});
        CHECK_FALSE(db->block_number_by_hash(*r, h32(4)).has_value());
        CHECK_FALSE(db->block_number_by_hash(*r, h32(5)).has_value());
    }

    // Advance well past retention: the oldest entries fall out with their undo
    // records, because a block that can no longer be unwound to is not a reorg
    // target and a stale hit would send a reorg to a block whose state is gone.
    for (uint64_t n = 4; n <= 20; ++n) commit(n);
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        const auto head = db->get_meta(*r).head;
        CHECK(head == 20);
        // The prune drops block `n - retention` on the commit of n, so at head
        // 20 the retained undo window is (12, 20]. The index tracks exactly that:
        // 13 is the oldest still unwindable, 12 has gone with its undo record.
        CHECK(db->block_number_by_hash(*r, h32(20)) == std::optional<uint64_t>{20});
        CHECK(db->block_number_by_hash(*r, h32(13)) == std::optional<uint64_t>{13});
        CHECK_FALSE(db->block_number_by_hash(*r, h32(12)).has_value());
        CHECK_FALSE(db->block_number_by_hash(*r, h32(3)).has_value());
    }
}

TEST_CASE("block_number_by_hash backfills a database that predates the index",
          "[node][hostdb][reorg]") {
    // A database imported before this table existed has canonical rows but an
    // empty index. Open must seed the recent window, or a reorg right after an
    // upgrade would go unrecognised until retention fresh blocks had passed.
    TempDb tmp{"h2n-backfill"};
    {
        auto db = tmp.open();
        const auto a = addr_of(7);
        AccountRow row{};
        for (uint64_t n = 1; n <= 6; ++n) {
            row.nonce = n;
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            auto s = make_block(n, a, row, h32(1), h32(static_cast<uint8_t>(n)),
                                n == 1 ? std::nullopt : std::optional<AccountRow>{row},
                                h32(static_cast<uint8_t>(n - 1)));
            REQUIRE(db->commit_block(*w, s).has_value());
            REQUIRE(w->commit().has_value());
        }
        // Wipe the index to mimic a pre-index database, keeping canonical intact.
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->clear_hash_index_for_test(*w).has_value());
        REQUIRE(w->commit().has_value());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        REQUIRE_FALSE(db->block_number_by_hash(*r, h32(6)).has_value());
    }
    // Reopen: the backfill runs, and the recent window is recognised again.
    auto db = tmp.open();
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    for (uint64_t n = 1; n <= 6; ++n) {
        CHECK(db->block_number_by_hash(*r, h32(static_cast<uint8_t>(n))) ==
              std::optional<uint64_t>{n});
    }
}

TEST_CASE("unwind_to refuses to go deeper than retention", "[node][hostdb]") {
    TempDb tmp{"deep"};
    auto db = tmp.open();  // retention = 8 in TempDb::open
    const auto a = addr_of(9);
    AccountRow row{};
    for (uint64_t n = 1; n <= 20; ++n) {
        row.nonce = n;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = make_block(n, a, row, h32(1), h32(static_cast<uint8_t>(n)),
                            n == 1 ? std::nullopt : std::optional<AccountRow>{row},
                            h32(static_cast<uint8_t>(n - 1)));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto w = db->begin_write();
    REQUIRE(w.has_value());
    // Beyond the window the undo records are gone; resync rather than guess.
    CHECK_FALSE(db->unwind_to(*w, 2).has_value());
}

namespace {

//! The commits carry a correct undo chain (block n's journal holds block n-1's
//! values), so an unwind lands on the state the block numbers claim.
auto commit_chain(HostDb& db, const evmc::address& a, uint64_t n) {
    AccountRow cur{};
    cur.nonce = n;
    std::optional<AccountRow> pre;
    if (n > 1) {
        AccountRow p{};
        p.nonce = n - 1;
        pre = p;
    }
    const auto pre_val = n == 1 ? evmc::bytes32{} : h32(static_cast<uint8_t>(n - 1));
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    auto s = make_block(n, a, cur, h32(1), h32(static_cast<uint8_t>(n)), pre, pre_val);
    REQUIRE(db.commit_block(*w, s).has_value());
    REQUIRE(w->commit().has_value());
}

//! Open with a stated window (TempDb::open fixes 8; --unwind-to is told the
//! window the store actually ran with).
auto open_with_window(const TempDb& tmp, uint32_t window) {
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    o.retention = window;
    auto db = HostDb::open(tmp.path, o);
    REQUIRE(db.has_value());
    return std::move(*db);
}

}  // namespace

TEST_CASE("a store kept with a larger window unwinds past 512 when told the window",
          "[node][hostdb][reorg]") {
    // The window is not recorded in the store: z6m_import --unwind-to must be
    // told it. The same store and the same target succeed or refuse on nothing
    // but the window the reopened handle claims.
    TempDb tmp{"unwind-window"};
    const auto a = addr_of(11);
    {
        auto db = open_with_window(tmp, 600);
        for (uint64_t n = 1; n <= 600; ++n) commit_chain(*db, a, n);
    }
    {
        // Told the 512 default: the 550-block distance is past it, refused, and
        // the store stays where it was.
        auto db = open_with_window(tmp, 512);
        {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            CHECK_FALSE(db->unwind_to(*w, 50).has_value());
            w->abort();
        }
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_meta(*r).head == 600);
    }
    {
        // Told the window the store kept: the same target unwinds.
        auto db = open_with_window(tmp, 600);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 50).has_value());
        REQUIRE(w->commit().has_value());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_meta(*r).head == 50);
        AccountRow at50{};
        at50.nonce = 50;
        CHECK(db->get_account(*r, a) == at50);
        CHECK(db->get_storage(*r, a, h32(1)) == h32(50));
        CHECK(db->get_canonical(*r, 50) == h32(50));
    }
}

TEST_CASE("an over-claimed window leaves the store unchanged", "[node][hostdb][reorg]") {
    // Telling --unwind-to a window above what the store kept walks until the
    // journal actually ends, which is deep into the transaction's work -- the
    // failure must still leave the store exactly as it was (the caller drops
    // the transaction), and z6m_import probes the journal first so the operator
    // is told where it ends rather than "error 4, retention is N blocks".
    TempDb tmp{"unwind-overclaim"};
    const auto a = addr_of(12);
    {
        auto db = open_with_window(tmp, 512);
        for (uint64_t n = 1; n <= 600; ++n) commit_chain(*db, a, n);
        // Commit 600 pruned block 88's record: the journal holds 89..600.
    }
    auto db = open_with_window(tmp, 1000);  // over-claims what the store kept
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_undo(*r, 89).has_value());
        CHECK_FALSE(db->get_undo(*r, 88).has_value());
        AccountRow at600{};
        at600.nonce = 600;
        CHECK(db->get_account(*r, a) == at600);
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        CHECK_FALSE(db->unwind_to(*w, 1).has_value());
        // w dies uncommitted; nothing it did in the transaction survives.
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_meta(*r).head == 600);
    AccountRow at600{};
    at600.nonce = 600;
    CHECK(db->get_account(*r, a) == at600);
    CHECK(db->get_storage(*r, a, h32(1)) == h32(static_cast<uint8_t>(600)));
    CHECK(db->get_canonical(*r, 600).has_value());
    CHECK(db->get_undo(*r, 600).has_value());  // the journal is untouched
    CHECK(db->verify_head_root(*r).has_value());
}

TEST_CASE("readers see a consistent snapshot across a concurrent write",
          "[node][hostdb]") {
    // MDBX binds a transaction to its thread (sticky threads), so a reader and
    // a writer must live on different threads -- which is exactly the
    // production shape: the pipeline owns the sole writer, RPC handlers take
    // readers. HostDb deliberately keeps that constraint rather than setting
    // MDBX_NOSTICKYTHREADS.
    TempDb tmp{"mvcc"};
    auto db = tmp.open();
    const auto a = addr_of(10);

    AccountRow r1{};
    r1.nonce = 1;
    {
        std::thread writer{[&] {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->put_account(*w, a, r1).has_value());
            REQUIRE(w->commit().has_value());
        }};
        writer.join();
    }

    auto snapshot = db->begin_read();  // pinned before the next write lands
    REQUIRE(snapshot.has_value());

    AccountRow r2{};
    r2.nonce = 2;
    {
        std::thread writer{[&] {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->put_account(*w, a, r2).has_value());
            REQUIRE(w->commit().has_value());
        }};
        writer.join();
    }

    // The pinned snapshot still sees the old value: this is what lets an RPC
    // thread serve a witness for block N while the pipeline commits N+1.
    CHECK(db->get_account(*snapshot, a) == r1);

    std::optional<AccountRow> after;
    std::thread reader{[&] {
        auto fresh = db->begin_read();
        REQUIRE(fresh.has_value());
        after = db->get_account(*fresh, a);
    }};
    reader.join();
    CHECK(after == r2);
}

TEST_CASE("commit_block keeps the last write at a repeated trie position",
          "[node][hostdb][unit17]") {
    TempDb tmp{"duppos"};
    auto db = tmp.open();

    // A block can write the same position twice: the sink dedups by hash, not by
    // position, and a restructure can land a different node where one already
    // went. The final value must be the LAST one emitted.
    //
    // This exists because sorting the write set by key -- done to make mdbx's
    // copy-on-write cheaper -- reordered equal keys and silently kept the wrong
    // node. It surfaced only as a missing node eleven levels down a storage trie
    // several blocks later.
    BlockWriteSet ws{};
    ws.number = 1;
    ws.header.number = 1;

    const std::array<uint8_t, 3> path{1, 2, 3};
    auto add = [&](uint8_t fill) {
        BlockWriteSet::NodePut np{};
        np.owner = evmc::bytes32{};
        np.path_len = static_cast<uint8_t>(path.size());
        std::memcpy(np.path.data(), path.data(), path.size());
        np.rlp.assign(40, fill);
        const auto h = silkworm::keccak256(ByteView{np.rlp.data(), np.rlp.size()});
        std::memcpy(np.hash.bytes, h.bytes, 32);
        ws.nodes_put.push_back(std::move(np));
        return ws.nodes_put.back().hash;
    };
    // Enough entries that std::sort actually uses quicksort. Below ~16 elements
    // it falls back to insertion sort, which is stable -- so a small case cannot
    // distinguish sort from stable_sort and the test would pass either way.
    auto filler = [&](unsigned k) {
        BlockWriteSet::NodePut np{};
        np.path_len = 4;
        np.path[0] = static_cast<uint8_t>((k >> 8) & 0x0F);
        np.path[1] = static_cast<uint8_t>((k >> 4) & 0x0F);
        np.path[2] = static_cast<uint8_t>(k & 0x0F);
        np.path[3] = static_cast<uint8_t>((k * 7) & 0x0F);
        np.rlp.assign(40, static_cast<uint8_t>(k));
        const auto h = silkworm::keccak256(ByteView{np.rlp.data(), np.rlp.size()});
        std::memcpy(np.hash.bytes, h.bytes, 32);
        ws.nodes_put.push_back(std::move(np));
    };
    for (unsigned k = 0; k < 300; ++k) filler(k);
    add(0xAA);
    for (unsigned k = 300; k < 600; ++k) filler(k);
    const auto last = add(0xBB);
    for (unsigned k = 600; k < 900; ++k) filler(k);

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }

    auto r = db->begin_read();
    REQUIRE(r.has_value());
    const auto got = db->get_node_at(*r, evmc::bytes32{},
                                     std::span<const uint8_t>{path.data(), path.size()});
    REQUIRE(got.has_value());
    CHECK(node_hash_matches(got->first, last));          // the later emission, not the earlier
    REQUIRE(got->second.size() == 40);
    CHECK(got->second[0] == 0xBB);
}

TEST_CASE("unwind_to refuses to leave the trie behind the meta",
          "[node][hostdb][seam-b]") {
    // What actually happened, on hoodi, in one run:
    //
    //   the node was executing blocks with a binary that had no node journal;
    //   the CL asked for a different 3471834; the reorg unwound one block; the
    //   undo record restored flat state and had no trie rows to restore, so the
    //   meta went back to 3471833 while every trie row stayed on 3471834.
    //
    // Nothing failed. The hash-keyed table answered the reads the path store got
    // wrong, and the database limped through 284,032 stale positions before a
    // fold asked for a node neither store had -- a day and a reorg from the
    // cause. The has_node_journal guard stops that record being used; this is
    // the check that the guard actually covered it, taken from the result rather
    // than from the reasoning.
    TempDb tmp{"unwind_root"};
    auto db = tmp.open();
    const auto a = addr_of(9);

    AccountRow r1{};
    r1.nonce = 1;
    AccountRow r2{};
    r2.nonce = 2;

    // Each block moves the account trie's root position, as a real one does.
    auto with_root = [](BlockWriteSet s, uint8_t fill) {
        BlockWriteSet::NodePut np{};
        np.owner = evmc::bytes32{};
        np.path_len = 0;
        np.rlp.assign(64, fill);
        const auto h = silkworm::keccak256(ByteView{np.rlp.data(), np.rlp.size()});
        std::memcpy(np.hash.bytes, h.bytes, 32);
        s.state_root = np.hash;
        s.header.state_root = np.hash;
        s.nodes_put.push_back(std::move(np));
        return s;
    };

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = with_root(make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{}),
                           0xA1);
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = with_root(make_block(2, a, r2, h32(1), h32(22), r1, h32(11)), 0xB2);
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->verify_head_root(*r).has_value());
    }

    // A journalled unwind puts the root position back with the rest.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    const Meta m = db->get_meta(*r);
    CHECK(m.head == 1);
    auto row = db->get_node_at(*r, evmc::bytes32{}, {});
    REQUIRE(row.has_value());
    CHECK(node_hash_matches(row->first, m.state_root));
    CHECK(db->verify_head_root(*r).has_value());
}

TEST_CASE("verify_head_root catches a trie left on the newer branch",
          "[node][hostdb][seam-b]") {
    TempDb tmp{"headroot"};
    auto db = tmp.open();
    const auto a = addr_of(10);
    AccountRow r1{};
    r1.nonce = 1;

    BlockWriteSet::NodePut np{};
    np.rlp.assign(64, 0xC3);
    const auto h = silkworm::keccak256(ByteView{np.rlp.data(), np.rlp.size()});
    std::memcpy(np.hash.bytes, h.bytes, 32);

    auto s = make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{});
    s.state_root = np.hash;
    s.header.state_root = np.hash;
    s.nodes_put.push_back(np);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->verify_head_root(*r).has_value());
    }
    // Move the root position on without the meta, which is the shape a
    // half-undone reorg leaves.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        Bytes other(64, 0xD4);
        auto oh = silkworm::keccak256(ByteView{other.data(), other.size()});
        evmc::bytes32 ohash{};
        std::memcpy(ohash.bytes, oh.bytes, 32);
        REQUIRE(db->put_node_at(*w, evmc::bytes32{}, {}, ohash, ByteView{other}).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    auto v = db->verify_head_root(*r);
    REQUIRE_FALSE(v.has_value());
    CHECK(v.error() == Error::kRootMismatch);
}

TEST_CASE("write_hash_nodes=false writes positions and nothing else",
          "[node][hostdb][unit17]") {
    // The hash-keyed table is what answers reads the path store gets wrong, so
    // while it is written a hole in the path store costs nothing and shows up as
    // a counter rather than a failure. That is why §17.9 stayed invisible. This
    // is the switch that makes a hole fail, and this test is that it actually
    // stops the write rather than merely intending to.
    TempDb tmp{"nohash"};
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    o.write_hash_nodes = false;
    auto opened = HostDb::open(tmp.path, o);
    REQUIRE(opened.has_value());
    auto& db = *opened;

    const auto a = addr_of(12);
    AccountRow r1{};
    r1.nonce = 1;

    auto s = make_block(1, a, r1, h32(1), h32(11), std::nullopt, evmc::bytes32{});
    BlockWriteSet::NodePut np{};
    np.path_len = 2;
    np.path[0] = 3;
    np.path[1] = 9;
    np.rlp.assign(48, 0xEE);
    const auto hh = silkworm::keccak256(ByteView{np.rlp.data(), np.rlp.size()});
    std::memcpy(np.hash.bytes, hh.bytes, 32);
    s.nodes_put.push_back(np);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }

    auto r = db->begin_read();
    REQUIRE(r.has_value());
    // The position is there...
    const std::array<uint8_t, 2> path{3, 9};
    auto row = db->get_node_at(*r, evmc::bytes32{}, {path.data(), path.size()});
    REQUIRE(row.has_value());
    CHECK(node_hash_matches(row->first, np.hash));
    // ...and there is nothing to fall back to.
    CHECK(db->node_row_count(*r) == 0);
    CHECK_FALSE(db->get_node(*r, np.hash).has_value());
}

TEST_CASE("layout capabilities: schema 3 has every capability and refuses no option", "[node][hostdb][layout]") {
    const auto c = caps_of(StoreLayout::kSchema3);
    CHECK((c.extent && c.stubs && c.hash_nodes && c.owner_ids));
    HostDb::Options o;
    o.extent_dir = "/x";
    o.stub_storage_leaves = true;
    o.verify_stub_reads = true;
    o.write_hash_nodes = false;
    CHECK(HostDb::unsupported_option(StoreLayout::kSchema3, o) == nullptr);
}

TEST_CASE("Txn::adopt wraps a bare env's transaction: commit lands, destruction aborts", "[node][hostdb][layout]") {
    const auto path = std::filesystem::temp_directory_path() / ("z6m_adopt_" + std::to_string(::getpid()) + ".mdbx");
    std::filesystem::remove(path);
    std::filesystem::remove(path.string() + "-lck");
    MDBX_env* env = nullptr;
    REQUIRE(mdbx_env_create(&env) == MDBX_SUCCESS);
    REQUIRE(mdbx_env_set_maxdbs(env, 2) == MDBX_SUCCESS);
    REQUIRE(mdbx_env_open(env, path.c_str(), static_cast<MDBX_env_flags_t>(MDBX_NOSUBDIR | MDBX_SAFE_NOSYNC), 0644) ==
            MDBX_SUCCESS);
    MDBX_dbi dbi = 0;
    const char k[] = "k", v[] = "v";
    MDBX_val key{const_cast<char*>(k), 1}, dat{const_cast<char*>(v), 1}, got{};
    {
        MDBX_txn* t = nullptr;
        REQUIRE(mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &t) == MDBX_SUCCESS);
        auto w = HostDb::Txn::adopt(t, false);
        CHECK_FALSE(w.read_only());
        CHECK(w.raw() == t);
        REQUIRE(mdbx_dbi_open(w.raw(), "t", MDBX_CREATE, &dbi) == MDBX_SUCCESS);
        REQUIRE(mdbx_put(w.raw(), dbi, &key, &dat, MDBX_UPSERT) == MDBX_SUCCESS);
        CHECK(w.overlay() == nullptr);
        REQUIRE(w.commit().has_value());
    }
    {
        MDBX_txn* t = nullptr;
        REQUIRE(mdbx_txn_begin(env, nullptr, MDBX_TXN_RDONLY, &t) == MDBX_SUCCESS);
        auto r = HostDb::Txn::adopt(t, true);
        CHECK(r.read_only());
        CHECK(mdbx_get(r.raw(), dbi, &key, &got) == MDBX_SUCCESS);
    }  // the destructor aborted the read txn: a second one can open on this thread
    {
        MDBX_txn* t = nullptr;
        REQUIRE(mdbx_txn_begin(env, nullptr, MDBX_TXN_RDONLY, &t) == MDBX_SUCCESS);
        auto r = HostDb::Txn::adopt(t, true);
        CHECK(r);
    }
    mdbx_env_close(env);
    std::filesystem::remove(path);
    std::filesystem::remove(path.string() + "-lck");
}
