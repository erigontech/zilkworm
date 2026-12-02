// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// End-to-end cold-start import (impl unit 09). Builds a synthetic Erigon dump,
// imports it, and checks the rebuilt state root against a root computed by a
// different trie engine.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include <unistd.h>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/snapshot_export.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <zilk_core/node/trie_test_util.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::Account;

namespace {

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_import_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

void write_all(const std::filesystem::path& p, const std::vector<uint8_t>& v) {
    std::FILE* f = std::fopen(p.c_str(), "wb");
    REQUIRE(f != nullptr);
    if (!v.empty()) REQUIRE(std::fwrite(v.data(), 1, v.size(), f) == v.size());
    REQUIRE(std::fclose(f) == 0);
}

evmc::bytes32 kec(ByteView v) {
    return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v));
}

evmc::bytes32 be32(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}


//! One canonical header, which is what anchors the dump. state_root must match
//! what meta.json claims or the importer refuses the dump as self-inconsistent.
std::pair<std::vector<uint8_t>, evmc::bytes32> make_hdrs(uint64_t number,
                                                         const evmc::bytes32& state_root) {
    silkworm::BlockHeader h{};
    h.number = number;
    h.state_root = state_root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    Bytes rlp;
    silkworm::rlp::encode(rlp, h);

    std::vector<uint8_t> out;
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(number >> (8 * i)));
    const uint32_t len = static_cast<uint32_t>(rlp.size());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(len >> (8 * i)));
    out.insert(out.end(), rlp.begin(), rlp.end());
    return {out, h.hash()};
}

struct SynthAccount {
    evmc::address addr{};
    uint64_t nonce{};
    evmc::bytes32 balance{};
    Bytes code;                                    // empty = no code
    std::map<evmc::bytes32, evmc::bytes32,
             zilkworm::host::testutil::Bytes32Less> slots;  // plain slot -> value
};

}  // namespace

TEST_CASE("import_dump rebuilds state and matches an independently computed root",
          "[node][import][unit09]") {
    Temp t{"e2e"};

    // ---- synthesise a dump ------------------------------------------------
    constexpr size_t kN = 300;
    std::map<evmc::address, SynthAccount, std::less<>> by_addr_cmp;
    std::vector<SynthAccount> accts;
    accts.reserve(kN);
    for (size_t i = 0; i < kN; ++i) {
        SynthAccount a{};
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&i), sizeof i});
        std::memcpy(a.addr.bytes, seed.bytes, 20);
        a.nonce = i;
        a.balance = be32(1000 + i * 7);
        if (i % 7 == 0) {
            a.code.assign(3 + i % 11, static_cast<uint8_t>(0x60 + (i % 16)));
        }
        if (i % 3 == 0) {
            const size_t n = 1 + (i % 5);
            for (size_t s = 0; s < n; ++s) {
                a.slots.emplace(be32(s + 1), be32((i + 1) * (s + 3)));
            }
        }
        accts.push_back(std::move(a));
    }
    // Dump order is plain-key order, which is what the domains produce.
    std::sort(accts.begin(), accts.end(), [](const SynthAccount& x, const SynthAccount& y) {
        return std::memcmp(x.addr.bytes, y.addr.bytes, 20) < 0;
    });

    std::vector<uint8_t> acct_buf, stor_buf, code_buf;
    for (const auto& a : accts) {
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
        acct_buf.insert(acct_buf.end(), a.addr.bytes, a.addr.bytes + 20);
        for (int i = 0; i < 8; ++i) acct_buf.push_back(static_cast<uint8_t>(a.nonce >> (8 * i)));
        acct_buf.insert(acct_buf.end(), a.balance.bytes, a.balance.bytes + 32);
        acct_buf.insert(acct_buf.end(), ch.bytes, ch.bytes + 32);

        for (const auto& [slot, val] : a.slots) {
            stor_buf.insert(stor_buf.end(), a.addr.bytes, a.addr.bytes + 20);
            stor_buf.insert(stor_buf.end(), slot.bytes, slot.bytes + 32);
            stor_buf.insert(stor_buf.end(), val.bytes, val.bytes + 32);
        }
        if (!a.code.empty()) {
            code_buf.insert(code_buf.end(), a.addr.bytes, a.addr.bytes + 20);
            const uint32_t len = static_cast<uint32_t>(a.code.size());
            for (int i = 0; i < 4; ++i) code_buf.push_back(static_cast<uint8_t>(len >> (8 * i)));
            code_buf.insert(code_buf.end(), a.code.begin(), a.code.end());
        }
    }

    // ---- independent root -------------------------------------------------
    // Storage roots and the account trie both via GridMPT. The leaf *encoding*
    // is shared with the code under test (Account::rlp_into), so this pins the
    // trie structure rather than the encoding; the encoding is what the mainnet
    // import's root check covers.
    zilkworm::host::testutil::LeafMap acct_leaves;
    for (const auto& a : accts) {
        zilkworm::host::testutil::LeafMap sl;
        for (const auto& [slot, val] : a.slots) {
            Bytes v;
            silkworm::rlp::encode(v, silkworm::zeroless_view(ByteView{val.bytes, 32}));
            sl.emplace(kec(ByteView{slot.bytes, 32}), v);
        }
        bool bad = false;
        const auto sroot = zilkworm::host::testutil::gridmpt_root(sl, &bad);
        REQUIRE_FALSE(bad);

        Account acc{};
        std::memcpy(acc.addr, a.addr.bytes, 20);
        acc.nonce = a.nonce;
        // a.balance is big-endian, like the dump's; Account::balance holds the
        // native representation. Converting here rather than copying is the
        // whole point -- this test previously did the copy, agreed with an
        // import that did the same, and both were wrong together.
        {
            const auto b = intx::be::load<intx::uint256>(a.balance.bytes);
            std::memcpy(acc.balance, &b, 32);
        }
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
        std::memcpy(acc.code_hash, ch.bytes, 32);
        uint8_t buf[zilkworm::kAccRlpBufSize];
        const uint8_t n = acc.rlp_into(buf, sroot);
        acct_leaves.emplace(kec(ByteView{a.addr.bytes, 20}), Bytes{buf, buf + n});
    }
    bool bad = false;
    const auto expected_root = zilkworm::host::testutil::gridmpt_root(acct_leaves, &bad);
    REQUIRE_FALSE(bad);

    write_all(t.dir / "d.acct", acct_buf);
    write_all(t.dir / "d.stor", stor_buf);
    write_all(t.dir / "d.code", code_buf);
    const auto [hdrs, anchor_hash] = make_hdrs(1234, expected_root);
    write_all(t.dir / "d.hdrs", hdrs);
    {
        const std::string meta =
            "{\"chain\": \"mainnet\", \"block_number\": 1234, \"block_hash\": \"0x" +
            silkworm::to_hex(ByteView{anchor_hash.bytes, 32}) + "\", \"state_root\": \"0x" +
            silkworm::to_hex(ByteView{expected_root.bytes, 32}) + "\"}\n";
        write_all(t.dir / "d.meta.json",
                  std::vector<uint8_t>{meta.begin(), meta.end()});
    }

    // ---- import -----------------------------------------------------------
    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    o.retention = 8;
    auto db = HostDb::open(t.dir / "state.mdbx", o);
    REQUIRE(db.has_value());

    ImportOptions io{};
    io.dump = {t.dir / "d.acct", t.dir / "d.stor", t.dir / "d.code", t.dir / "d.hdrs",
               t.dir / "d.meta.json"};
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;  // tiny, so the spill/merge path runs
    io.txn_batch_rows = 64;            // tiny, so transaction rotation runs

    auto rep = import_dump(**db, io);
    REQUIRE(rep.has_value());
    CHECK(rep->accounts == kN);
    CHECK(rep->computed_root == expected_root);
    CHECK(rep->root_ok);
    CHECK(rep->block_number == 1234);
    CHECK(rep->zero_slots == 0);
    CHECK(rep->node_rows > 0);
    CHECK(rep->headers == 1);
    CHECK(rep->chain_id == 1);

    // ---- flat state must agree with the dump ------------------------------
    auto rtxn = (*db)->begin_read();
    REQUIRE(rtxn.has_value());
    size_t checked_slots = 0;
    for (const auto& a : accts) {
        const auto row = (*db)->get_account(*rtxn, a.addr);
        REQUIRE(row.has_value());
        CHECK(row->nonce == a.nonce);
        for (const auto& [slot, val] : a.slots) {
            const auto got = (*db)->get_storage(*rtxn, a.addr, slot);
            REQUIRE(got.has_value());
            CHECK(*got == val);
            ++checked_slots;
        }
        if (!a.code.empty()) {
            const auto ch = kec(ByteView{a.code.data(), a.code.size()});
            const auto got = (*db)->get_code(*rtxn, ch);
            REQUIRE(got.has_value());
            CHECK(got->size() == a.code.size());
        }
    }
    CHECK(checked_slots == rep->slots);

    // The head must point at the imported block, or the node would not know
    // which block its state is.
    const auto m = (*db)->get_meta(*rtxn);
    CHECK(m.head == 1234);
    CHECK(m.state_root == expected_root);
}

TEST_CASE("import_dump refuses a dump whose root does not match", "[node][import][unit09]") {
    Temp t{"badroot"};
    // One account, but meta claims a root that cannot be right.
    std::vector<uint8_t> acct_buf;
    evmc::address addr{};
    addr.bytes[19] = 1;
    acct_buf.insert(acct_buf.end(), addr.bytes, addr.bytes + 20);
    for (int i = 0; i < 8; ++i) acct_buf.push_back(0);
    const auto bal = be32(5);
    acct_buf.insert(acct_buf.end(), bal.bytes, bal.bytes + 32);
    acct_buf.insert(acct_buf.end(), silkworm::kEmptyHash.bytes, silkworm::kEmptyHash.bytes + 32);

    write_all(t.dir / "d.acct", acct_buf);
    write_all(t.dir / "d.stor", {});
    write_all(t.dir / "d.code", {});
    // The header agrees with meta about the root, so the dump is internally
    // consistent; what fails is the rebuilt trie disagreeing with both. Those
    // are different faults and must not be conflated.
    const auto bogus_root = be32(0xdead);
    const auto [hdrs, anchor_hash] = make_hdrs(9, bogus_root);
    write_all(t.dir / "d.hdrs", hdrs);
    const std::string meta =
        "{\"chain\": \"mainnet\", \"block_number\": 9, \"block_hash\": \"0x" +
        silkworm::to_hex(ByteView{anchor_hash.bytes, 32}) + "\", \"state_root\": \"0x" +
        silkworm::to_hex(ByteView{bogus_root.bytes, 32}) + "\"}\n";
    write_all(t.dir / "d.meta.json", std::vector<uint8_t>{meta.begin(), meta.end()});

    HostDb::Options o{};
    o.map_size = 256ull << 20;
    auto db = HostDb::open(t.dir / "state.mdbx", o);
    REQUIRE(db.has_value());

    ImportOptions io{};
    io.dump = {t.dir / "d.acct", t.dir / "d.stor", t.dir / "d.code", t.dir / "d.hdrs",
               t.dir / "d.meta.json"};
    io.tmp_dir = t.dir / "tmp";

    auto rep = import_dump(**db, io);
    REQUIRE(rep.has_value());
    CHECK_FALSE(rep->root_ok);

    // And it must not have left a usable head behind: a store whose trie does
    // not match its claimed root must not be reachable as a node's state.
    auto rtxn = (*db)->begin_read();
    REQUIRE(rtxn.has_value());
    CHECK((*db)->get_meta(*rtxn).head == 0);
    CHECK_FALSE((*db)->get_account(*rtxn, addr).has_value());
}

TEST_CASE("dump_account_leaf matches an independently computed canonical leaf",
          "[node][import][unit09]") {
    // Ground truth, not a fixture of my own making: hoodi account
    // 0x00000000000a78c8727b6ae386f004e7e37a4875 at block 3465048, whose nonce,
    // balance and codeHash were read back from Erigon's eth_getProof and whose
    // leaf RLP was then computed with an independent keccak and RLP encoder.
    //
    // This exists because the synthetic end-to-end test above cannot catch a
    // field-encoding error: it builds its expected leaves with the very function
    // under test, so both sides agree for the same wrong reason. A balance whose
    // byte order was reversed on the way in passed that test and produced a
    // wrong state root on two real chains.
    constexpr uint64_t kNonce = 3;
    constexpr uint64_t kBalance = 324202789067770211ull;  // 0x47fccb80d934963

    uint8_t rec[92]{};
    // addr is not part of the leaf, only of the key; any value will do.
    for (int i = 0; i < 20; ++i) rec[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 8; ++i) rec[20 + i] = static_cast<uint8_t>(kNonce >> (8 * i));
    // Balance big-endian, exactly as the dump writes it.
    for (int i = 0; i < 8; ++i) {
        rec[59 - static_cast<size_t>(i)] = static_cast<uint8_t>(kBalance >> (8 * i));
    }
    const auto chash = *silkworm::from_hex(
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    std::memcpy(rec + 60, chash.data(), 32);

    evmc::bytes32 sroot{};
    const auto sr = *silkworm::from_hex(
        "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
    std::memcpy(sroot.bytes, sr.data(), 32);

    uint8_t out[zilkworm::kAccRlpBufSize];
    const uint8_t n = dump_account_leaf(rec, sroot, out);
    CHECK(silkworm::to_hex(ByteView{out, n}) ==
          "f84c0388047fccb80d934963"
          "a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
          "a0c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
}

TEST_CASE("export and import round-trip to the same state root", "[node][import][unit09]") {
    Temp t{"roundtrip"};

    // Build a dump, import it, export the result, import that, and require the
    // two databases to agree on the state root.
    //
    // This is a much stronger test of both halves than either has alone: an
    // exporter that drops a field, reverses a byte order or misses a table
    // produces a second root that differs, and the check needs no oracle beyond
    // the two runs agreeing.
    constexpr size_t kN = 250;
    std::vector<SynthAccount> accts;
    for (size_t i = 0; i < kN; ++i) {
        SynthAccount a{};
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&i), sizeof i});
        std::memcpy(a.addr.bytes, seed.bytes, 20);
        a.nonce = i * 3 + 1;
        // Large balances on purpose: a byte-order slip is invisible on small ones.
        a.balance = be32(0x0123456789abcdefull + i);
        if (i % 5 == 0) a.code.assign(4 + i % 23, static_cast<uint8_t>(0x60 + (i % 13)));
        if (i % 2 == 0) {
            for (size_t s = 0; s < 1 + (i % 7); ++s) {
                a.slots.emplace(be32(s * 31 + 1), be32((i + 3) * (s + 11)));
            }
        }
        accts.push_back(std::move(a));
    }
    std::sort(accts.begin(), accts.end(), [](const SynthAccount& x, const SynthAccount& y) {
        return std::memcmp(x.addr.bytes, y.addr.bytes, 20) < 0;
    });

    std::vector<uint8_t> acct_buf, stor_buf, code_buf;
    for (const auto& a : accts) {
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
        acct_buf.insert(acct_buf.end(), a.addr.bytes, a.addr.bytes + 20);
        for (int i = 0; i < 8; ++i) acct_buf.push_back(static_cast<uint8_t>(a.nonce >> (8 * i)));
        acct_buf.insert(acct_buf.end(), a.balance.bytes, a.balance.bytes + 32);
        acct_buf.insert(acct_buf.end(), ch.bytes, ch.bytes + 32);
        for (const auto& [slot, val] : a.slots) {
            stor_buf.insert(stor_buf.end(), a.addr.bytes, a.addr.bytes + 20);
            stor_buf.insert(stor_buf.end(), slot.bytes, slot.bytes + 32);
            stor_buf.insert(stor_buf.end(), val.bytes, val.bytes + 32);
        }
        if (!a.code.empty()) {
            code_buf.insert(code_buf.end(), a.addr.bytes, a.addr.bytes + 20);
            const uint32_t len = static_cast<uint32_t>(a.code.size());
            for (int i = 0; i < 4; ++i) code_buf.push_back(static_cast<uint8_t>(len >> (8 * i)));
            code_buf.insert(code_buf.end(), a.code.begin(), a.code.end());
        }
    }

    // Root computed independently, so the first import is anchored on something
    // other than its own output.
    zilkworm::host::testutil::LeafMap acct_leaves;
    for (const auto& a : accts) {
        zilkworm::host::testutil::LeafMap sl;
        for (const auto& [slot, val] : a.slots) {
            Bytes v;
            silkworm::rlp::encode(v, silkworm::zeroless_view(ByteView{val.bytes, 32}));
            sl.emplace(kec(ByteView{slot.bytes, 32}), v);
        }
        bool bad = false;
        const auto sroot = zilkworm::host::testutil::gridmpt_root(sl, &bad);
        REQUIRE_FALSE(bad);
        Account acc{};
        std::memcpy(acc.addr, a.addr.bytes, 20);
        acc.nonce = a.nonce;
        {
            const auto b = intx::be::load<intx::uint256>(a.balance.bytes);
            std::memcpy(acc.balance, &b, 32);
        }
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
        std::memcpy(acc.code_hash, ch.bytes, 32);
        uint8_t buf[zilkworm::kAccRlpBufSize];
        const uint8_t n = acc.rlp_into(buf, sroot);
        acct_leaves.emplace(kec(ByteView{a.addr.bytes, 20}), Bytes{buf, buf + n});
    }
    bool bad = false;
    const auto expected_root = zilkworm::host::testutil::gridmpt_root(acct_leaves, &bad);
    REQUIRE_FALSE(bad);

    write_all(t.dir / "a.acct", acct_buf);
    write_all(t.dir / "a.stor", stor_buf);
    write_all(t.dir / "a.code", code_buf);
    const auto [hdrs, anchor_hash] = make_hdrs(7000, expected_root);
    write_all(t.dir / "a.hdrs", hdrs);
    {
        const std::string meta =
            "{\"chain\": \"mainnet\", \"block_number\": 7000, \"block_hash\": \"0x" +
            silkworm::to_hex(ByteView{anchor_hash.bytes, 32}) + "\", \"state_root\": \"0x" +
            silkworm::to_hex(ByteView{expected_root.bytes, 32}) + "\"}\n";
        write_all(t.dir / "a.meta.json", std::vector<uint8_t>{meta.begin(), meta.end()});
    }

    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    auto db1 = HostDb::open(t.dir / "one.mdbx", o);
    REQUIRE(db1.has_value());

    ImportOptions io{};
    io.dump = {t.dir / "a.acct", t.dir / "a.stor", t.dir / "a.code", t.dir / "a.hdrs",
               t.dir / "a.meta.json"};
    io.tmp_dir = t.dir / "tmp1";
    io.sort_buffer_bytes = 16 * 1024;
    io.txn_batch_rows = 64;
    auto rep1 = import_dump(**db1, io);
    REQUIRE(rep1.has_value());
    REQUIRE(rep1->root_ok);

    // ---- export it back out ------------------------------------------------
    ExportOptions eo{};
    eo.out_prefix = t.dir / "b";
    auto exp = export_dump(**db1, eo);
    REQUIRE(exp.has_value());
    CHECK(exp->accounts == rep1->accounts);
    CHECK(exp->slots == rep1->slots);
    CHECK(exp->state_root == expected_root);
    CHECK(exp->block_number == 7000);
    CHECK(exp->code_missing == 0);

    // ---- and import the export --------------------------------------------
    auto db2 = HostDb::open(t.dir / "two.mdbx", o);
    REQUIRE(db2.has_value());
    ImportOptions io2{};
    io2.dump = {t.dir / "b.acct", t.dir / "b.stor", t.dir / "b.code", t.dir / "b.hdrs",
                t.dir / "b.meta.json"};
    io2.tmp_dir = t.dir / "tmp2";
    io2.sort_buffer_bytes = 16 * 1024;
    io2.txn_batch_rows = 64;
    auto rep2 = import_dump(**db2, io2);
    REQUIRE(rep2.has_value());

    CHECK(rep2->root_ok);
    CHECK(rep2->computed_root == expected_root);
    CHECK(rep2->accounts == rep1->accounts);
    CHECK(rep2->slots == rep1->slots);
    CHECK(rep2->node_rows == rep1->node_rows);
}
