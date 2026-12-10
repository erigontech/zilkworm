// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The state checkpoint (checkpoint.hpp): range records, the trie walk, the
// proof check, and the export/import round trip on a small schema-3 store.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/trie_builder.hpp>
#include <zilk_core/node/trie_test_util.hpp>
#include <zilk_core/node/z6s.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::checkpoint;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::host::testutil::Bytes32Less;
using zilkworm::host::testutil::LeafMap;

namespace {

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_checkpoint_" + std::string{tag} + "_" + std::to_string(seq++));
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

evmc::bytes32 be32(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

int cmp32(const evmc::bytes32& a, const evmc::bytes32& b) { return std::memcmp(a.bytes, b.bytes, 32); }

struct SynthAccount {
    evmc::address addr{};
    uint64_t nonce{};
    evmc::bytes32 balance{};  // big-endian
    Bytes code;
    std::map<evmc::bytes32, evmc::bytes32, Bytes32Less> slots;  // slot -> value, both as stored
};

//! Two slots whose keccaks share their first ten nibbles. A storage leaf
//! under a branch that deep has 54 nibbles of path left, which with a
//! one-byte value makes a 31-byte leaf: under 32, so the MPT embeds it in
//! the branch instead of hashing it. That is the only way an embedded leaf
//! arises in a state trie, and a test that wants one has to find a collision.
std::pair<evmc::bytes32, evmc::bytes32> colliding_slots() {
    static const std::pair<evmc::bytes32, evmc::bytes32> found = [] {
        std::unordered_map<uint64_t, uint64_t> seen;
        seen.reserve(1u << 21);
        for (uint64_t i = 1;; ++i) {
            const auto h = kec(ByteView{be32(i).bytes, 32});
            uint64_t prefix = 0;
            for (size_t b = 0; b < 5; ++b) prefix = (prefix << 8) | h.bytes[b];
            if (const auto it = seen.find(prefix); it != seen.end()) {
                return std::pair<evmc::bytes32, evmc::bytes32>{be32(it->second), be32(i)};
            }
            seen.emplace(prefix, i);
        }
    }();
    return found;
}

std::vector<SynthAccount> make_state(size_t n) {
    std::vector<SynthAccount> accts;
    for (size_t i = 0; i < n; ++i) {
        SynthAccount a{};
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&i), sizeof i});
        std::memcpy(a.addr.bytes, seed.bytes, 20);
        a.nonce = i * 3 + 1;
        a.balance = be32(0x0123456789abcdefull + i * 977);
        if (i % 5 == 0) a.code.assign(4 + i % 23, static_cast<uint8_t>(0x60 + (i % 13)));
        if (i % 4 == 0) {
            for (size_t s = 0; s < 1 + (i % 7); ++s) a.slots.emplace(be32(s * 31 + 1), be32((i + 3) * (s + 11)));
        }
        accts.push_back(std::move(a));
    }
    // One contract with enough storage to need several ranges at a small
    // range budget, and one whose two colliding slots become embedded leaves.
    {
        SynthAccount big{};
        big.addr.bytes[19] = 0xb1;
        big.nonce = 1;
        big.balance = be32(1);
        big.code.assign(40, 0x5b);
        for (size_t s = 0; s < 400; ++s) big.slots.emplace(be32(1000 + s), be32(0x1000 + s * 3));
        accts.push_back(std::move(big));
        SynthAccount emb{};
        emb.addr.bytes[19] = 0xe1;
        emb.nonce = 1;
        emb.balance = be32(2);
        emb.code.assign(12, 0x5b);
        const auto [s1, s2] = colliding_slots();
        emb.slots.emplace(s1, be32(5));
        emb.slots.emplace(s2, be32(7));
        emb.slots.emplace(be32(9), be32(0x4242));
        accts.push_back(std::move(emb));
    }
    return accts;
}

Bytes slot_value_rlp(const evmc::bytes32& v) {
    Bytes out;
    silkworm::rlp::encode(out, silkworm::zeroless_view(ByteView{v.bytes, 32}));
    return out;
}

Bytes account_rlp(const SynthAccount& a, const evmc::bytes32& sroot) {
    zilkworm::Account acc{};
    std::memcpy(acc.addr, a.addr.bytes, 20);
    acc.nonce = a.nonce;
    const auto b = intx::be::load<intx::uint256>(a.balance.bytes);
    std::memcpy(acc.balance, &b, 32);
    const auto ch = a.code.empty() ? silkworm::kEmptyHash : kec(ByteView{a.code.data(), a.code.size()});
    std::memcpy(acc.code_hash, ch.bytes, 32);
    uint8_t buf[zilkworm::kAccRlpBufSize];
    const uint8_t n = acc.rlp_into(buf, sroot);
    return Bytes{buf, buf + n};
}

//! Root by the independent engine, for the whole state.
evmc::bytes32 oracle_root(const std::vector<SynthAccount>& accts) {
    LeafMap acct_leaves;
    for (const auto& a : accts) {
        LeafMap sl;
        for (const auto& [slot, val] : a.slots) sl.emplace(kec(ByteView{slot.bytes, 32}), slot_value_rlp(val));
        bool bad = false;
        const auto sroot = zilkworm::host::testutil::gridmpt_root(sl, &bad);
        REQUIRE_FALSE(bad);
        acct_leaves.emplace(kec(ByteView{a.addr.bytes, 20}), account_rlp(a, sroot));
    }
    bool bad = false;
    const auto root = zilkworm::host::testutil::gridmpt_root(acct_leaves, &bad);
    REQUIRE_FALSE(bad);
    return root;
}

HostDb::Options store_options() {
    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    o.retention = 8;
    o.stub_storage_leaves = true;  // so storage leaves are stubs and PRES has every slot
    o.verify_stub_reads = true;
    return o;
}

//! Populate a store the way the import does: flat rows, owners, stub leaf
//! rows via the builder, the anchor header and the meta. Returns the root.
evmc::bytes32 populate(HostDb& db, const std::vector<SynthAccount>& accts, uint64_t block, bool name_owners = true) {
    auto txn = db.begin_write();
    REQUIRE(txn.has_value());
    LeafMap acct_leaves;
    // Two maps: the storage one is cleared after every trie (PreimageMap::clear
    // drops accounts and slots alike), the account one lives to the end.
    PreimageMap pre, acct_pre;
    auto writer = [&](const evmc::bytes32& o, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
        return db.put_node_at(*txn, o, p, h, rlp, evmc::is_zero(o) ? acct_pre : pre).has_value();
    };
    BulkTrieBuilder builder{writer, evmc::bytes32{}};
    for (const auto& a : accts) {
        evmc::bytes32 sroot = silkworm::kEmptyRoot;
        if (!a.slots.empty()) {
            if (name_owners) REQUIRE(db.put_owner(*txn, a.addr).has_value());
            const auto owner = kec(ByteView{a.addr.bytes, 20});
            LeafMap sl;
            for (const auto& [slot, val] : a.slots) {
                REQUIRE(db.put_storage(*txn, a.addr, slot, val).has_value());
                pre.add_slot(owner, slot);
                sl.emplace(kec(ByteView{slot.bytes, 32}), slot_value_rlp(val));
            }
            builder.reset(owner);
            for (const auto& [k, v] : sl) builder.add_leaf(k, ByteView{v.data(), v.size()});
            auto r = builder.finish();
            REQUIRE(r.has_value());
            sroot = *r;
            pre.clear();
        }
        AccountRow row{};
        row.nonce = a.nonce;
        row.balance = intx::be::load<intx::uint256>(a.balance.bytes);
        row.code_hash = a.code.empty() ? silkworm::kEmptyHash : kec(ByteView{a.code.data(), a.code.size()});
        row.storage_root = sroot;
        REQUIRE(db.put_account(*txn, a.addr, row).has_value());
        if (!a.code.empty()) REQUIRE(db.put_code(*txn, row.code_hash, ByteView{a.code.data(), a.code.size()}).has_value());
        acct_leaves.emplace(kec(ByteView{a.addr.bytes, 20}), account_rlp(a, sroot));
        acct_pre.add_account(a.addr);
    }
    builder.reset(evmc::bytes32{});
    for (const auto& [k, v] : acct_leaves) builder.add_leaf(k, ByteView{v.data(), v.size()});
    auto root = builder.finish();
    REQUIRE(root.has_value());

    silkworm::BlockHeader h{};
    h.number = block;
    h.state_root = *root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000;
    h.base_fee_per_gas = 7;
    Bytes rlp;
    silkworm::rlp::encode(rlp, h);
    REQUIRE(db.put_header(*txn, block, ByteView{rlp.data(), rlp.size()}).has_value());
    REQUIRE(db.put_canonical(*txn, block, h.hash()).has_value());
    Meta m = db.get_meta(*txn);
    m.head = block;
    m.head_hash = h.hash();
    m.state_root = *root;
    m.chain_id = 1;
    m.schema_version = 3;
    REQUIRE(db.put_meta(*txn, m).has_value());
    REQUIRE(txn->commit().has_value());
    return *root;
}

evmc::bytes32 key_after(evmc::bytes32 k) {
    for (size_t i = 32; i-- > 0;) {
        if (++k.bytes[i] != 0) break;
    }
    return k;
}

//! Every range of a trie, paged with `from` = last key + 1; `froms`, when
//! given, receives the key each page was read at.
std::vector<Range> page_all(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                            const evmc::bytes32& root, size_t max_bytes,
                            std::vector<evmc::bytes32>* froms = nullptr) {
    std::vector<Range> out;
    evmc::bytes32 from{};
    for (int guard = 0; guard < 10'000; ++guard) {
        auto r = read_range(db, txn, owner, root, from, max_bytes);
        REQUIRE(r.has_value());
        if (froms != nullptr) froms->push_back(from);
        const bool done = r->complete;
        if (!done) {
            REQUIRE_FALSE(r->leaves.empty());
            from = key_after(r->leaves.back().key);
        }
        out.push_back(std::move(*r));
        if (done) break;
    }
    return out;
}

//! verify_range, with the reason surfaced on failure.
bool verified(const Range& r, const evmc::bytes32& root, const evmc::bytes32* from = nullptr) {
    const auto pc = verify_range(r, root, from);
    if (!pc.ok) WARN("verify_range: " << pc.why);
    return pc.ok;
}

//! The reason verify_range gives, empty when it passes.
std::string rejected_why(const Range& r, const evmc::bytes32& root, const evmc::bytes32* from = nullptr) {
    return verify_range(r, root, from).why;
}

std::vector<evmc::bytes32> keys_of(const std::vector<Range>& ranges) {
    std::vector<evmc::bytes32> keys;
    for (const auto& r : ranges) {
        for (const auto& l : r.leaves) keys.push_back(l.key);
    }
    return keys;
}

//! The imported store `db2` is `db1` row for row: meta, flat rows, codes,
//! raw trie rows under the same owner ids, and every slot read back through
//! the stubs. `node_rows` is what the import reported writing.
void expect_identical(HostDb& db1, HostDb& db2, const std::vector<SynthAccount>& accts, const evmc::bytes32& root,
                      size_t slots, const std::vector<evmc::bytes32>& code_hashes, uint64_t node_rows) {
    auto t1 = db1.begin_read();
    auto t2 = db2.begin_read();
    REQUIRE(t1.has_value());
    REQUIRE(t2.has_value());
    {
        const auto m1 = db1.get_meta(*t1);
        const auto m2 = db2.get_meta(*t2);
        CHECK(m2.head == m1.head);
        CHECK(m2.head_hash == m1.head_hash);
        CHECK(m2.state_root == root);
        CHECK(m2.chain_id == 1);
        CHECK(m2.schema_version == 3);
        CHECK(m2.next_owner_id == m1.next_owner_id);
        CHECK(db2.verify_head_root(*t2).has_value());
    }
    // Identical flat rows, iterated on both sides.
    {
        using Acct = std::pair<evmc::address, AccountRow>;
        std::vector<Acct> a1, a2;
        REQUIRE(db1.for_each_account(*t1, [&](const evmc::address& a, const AccountRow& r) {
            a1.emplace_back(a, r);
            return true;
        }).has_value());
        REQUIRE(db2.for_each_account(*t2, [&](const evmc::address& a, const AccountRow& r) {
            a2.emplace_back(a, r);
            return true;
        }).has_value());
        CHECK(a1.size() == accts.size());
        CHECK(a1 == a2);
        using Slot = std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>;
        std::vector<Slot> s1, s2;
        REQUIRE(db1.for_each_storage(*t1, [&](const evmc::address& a, const evmc::bytes32& k,
                                                  const evmc::bytes32& v) {
            s1.emplace_back(a, k, v);
            return true;
        }).has_value());
        REQUIRE(db2.for_each_storage(*t2, [&](const evmc::address& a, const evmc::bytes32& k,
                                                  const evmc::bytes32& v) {
            s2.emplace_back(a, k, v);
            return true;
        }).has_value());
        CHECK(s1.size() == slots);
        CHECK(s1 == s2);
        for (const auto& h : code_hashes) {
            const auto c1 = db1.get_code(*t1, h);
            const auto c2 = db2.get_code(*t2, h);
            REQUIRE(c1.has_value());
            REQUIRE(c2.has_value());
            CHECK(*c1 == *c2);
        }
    }
    // Identical trie rows: the same stubs at the same positions, under the
    // same owner ids (the export walks ids in order; the import allocates in
    // file order).
    {
        auto c1 = db1.node_cursor(*t1);
        auto c2 = db2.node_cursor(*t2);
        REQUIRE(c1.has_value());
        REQUIRE(c2.has_value());
        size_t rows = 0;
        bool ok1 = c1->first(), ok2 = c2->first();
        while (ok1 && ok2) {
            CHECK(c1->owner() == c2->owner());
            CHECK(c1->owner_id() == c2->owner_id());
            CHECK(std::equal(c1->path().begin(), c1->path().end(), c2->path().begin(), c2->path().end()));
            CHECK(c1->raw() == c2->raw());
            ++rows;
            ok1 = c1->next();
            ok2 = c2->next();
        }
        CHECK_FALSE(ok1);
        CHECK_FALSE(ok2);
        CHECK(rows == node_rows);
        CHECK(rows > 0);
    }
    // And the imported trie reads back through the stubs.
    for (const auto& a : accts) {
        const auto row = db2.get_account(*t2, a.addr);
        REQUIRE(row.has_value());
        for (const auto& [slot, val] : a.slots) {
            const auto got = db2.get_storage(*t2, a.addr, slot);
            REQUIRE(got.has_value());
            CHECK(*got == val);
        }
    }
    CHECK(db2.stub_stats().stub_hash_bad == 0);
}

}  // namespace

TEST_CASE("checkpoint: range records round-trip, including empty ranges and tiny values", "[node][checkpoint]") {
    Range r{};
    for (size_t i = 0; i < 3; ++i) {
        Leaf l{};
        l.key.bytes[0] = static_cast<uint8_t>(i + 1);
        l.rlp.assign(i == 1 ? 300 : 7 * (i + 1), static_cast<uint8_t>(0xa0 + i));  // one over 255: the u16 width
        r.leaves.push_back(std::move(l));
    }
    r.leaves[2].rlp.clear();  // a zero-length value survives too
    r.proof.push_back(Bytes(600, 0xc1));
    r.proof.push_back(Bytes(1, 0x05));
    r.complete = true;

    Bytes enc;
    encode_range(r, enc);
    auto back = decode_range(std::span<const uint8_t>{enc.data(), enc.size()}, /*storage=*/false);
    REQUIRE(back.has_value());
    CHECK(back->owner == evmc::bytes32{});
    REQUIRE(back->leaves.size() == 3);
    for (size_t i = 0; i < 3; ++i) {
        CHECK(back->leaves[i].key == r.leaves[i].key);
        CHECK(back->leaves[i].rlp == r.leaves[i].rlp);
    }
    CHECK(back->proof == r.proof);
    CHECK(back->complete);

    // Storage: the owner leads the record, values are at most 33 bytes and an
    // embedded leaf's one-byte value is the smallest of them.
    Range s{};
    s.owner.bytes[31] = 0x77;
    Leaf one{};
    one.key.bytes[5] = 1;
    one.rlp = Bytes{0x05};
    Leaf big{};
    big.key.bytes[5] = 2;
    big.rlp = Bytes(33, 0xff);
    big.rlp[0] = 0xa0;
    s.leaves.push_back(one);
    s.leaves.push_back(big);
    s.complete = false;
    enc.clear();
    encode_range(s, enc);
    auto sb = decode_range(std::span<const uint8_t>{enc.data(), enc.size()}, /*storage=*/true);
    REQUIRE(sb.has_value());
    CHECK(sb->owner == s.owner);
    REQUIRE(sb->leaves.size() == 2);
    CHECK(sb->leaves[0].rlp == Bytes{0x05});
    CHECK(sb->leaves[1].rlp == big.rlp);
    CHECK(sb->proof.empty());
    CHECK_FALSE(sb->complete);
    // The same bytes read with the wrong flag are not a record.
    CHECK_FALSE(decode_range(std::span<const uint8_t>{enc.data(), enc.size()}, /*storage=*/false).has_value());

    // Empty range, both flavours.
    Range e{};
    e.complete = true;
    enc.clear();
    encode_range(e, enc);
    CHECK(enc.size() == 4 + 2 + 1);
    auto eb = decode_range(std::span<const uint8_t>{enc.data(), enc.size()}, false);
    REQUIRE(eb.has_value());
    CHECK(eb->leaves.empty());
    CHECK(eb->proof.empty());
    CHECK(eb->complete);

    // Truncation and trailing bytes are both rejected.
    CHECK_FALSE(decode_range(std::span<const uint8_t>{enc.data(), enc.size() - 1}, false).has_value());
    enc.push_back(0);
    CHECK_FALSE(decode_range(std::span<const uint8_t>{enc.data(), enc.size()}, false).has_value());
}

TEST_CASE("checkpoint: read_range walks a trie in key order with boundary proofs and pages without overlap",
          "[node][checkpoint]") {
    Temp t{"walk"};
    const auto accts = make_state(300);
    auto db = HostDb::open(t.dir / "state.mdbx", store_options());
    REQUIRE(db.has_value());
    const auto root = populate(**db, accts, 100);
    CHECK(root == oracle_root(accts));

    auto txn = (*db)->begin_read();
    REQUIRE(txn.has_value());

    // ---- the account trie, in 2 KB pages ------------------------------------
    std::vector<evmc::bytes32> froms;
    const auto pages = page_all(**db, *txn, evmc::bytes32{}, root, 2048, &froms);
    REQUIRE(pages.size() > 5);
    REQUIRE(froms.size() == pages.size());
    const auto keys = keys_of(pages);
    REQUIRE(keys.size() == accts.size());
    for (size_t i = 1; i < keys.size(); ++i) CHECK(cmp32(keys[i - 1], keys[i]) < 0);  // ascending, no overlap
    std::vector<evmc::bytes32> expected;
    for (const auto& a : accts) expected.push_back(kec(ByteView{a.addr.bytes, 20}));
    std::sort(expected.begin(), expected.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    CHECK(keys == expected);
    for (size_t i = 0; i < pages.size(); ++i) {
        const auto& p = pages[i];
        CHECK(p.complete == (i + 1 == pages.size()));
        CHECK(p.stopped_at.empty());
        REQUIRE_FALSE(p.proof.empty());
        CHECK(kec(ByteView{p.proof[0].data(), p.proof[0].size()}) == root);  // root first
        const auto pc = check_range(p, root, false);
        CHECK(pc.ok);
        if (!pc.ok) WARN(pc.why);
        CHECK(verified(p, root, &froms[i]));  // rebuilt at the key it was read from
        CHECK(verified(p, root));             // and without one
    }
    // Leaf values are the account RLPs the oracle hashed.
    {
        std::map<evmc::bytes32, const SynthAccount*, Bytes32Less> by_hash;
        for (const auto& a : accts) by_hash.emplace(kec(ByteView{a.addr.bytes, 20}), &a);
        for (const auto& p : pages) {
            for (const auto& l : p.leaves) {
                const auto* a = by_hash.at(l.key);
                const auto row = (*db)->get_account(*txn, a->addr);
                REQUIRE(row.has_value());
                CHECK(l.rlp == account_rlp(*a, row->storage_root));
            }
        }
    }

    // ---- a big storage trie, in 1 KB pages; and the one with embedded leaves --
    // (the two are named by their whole address: a seeded account can share
    // their last byte by chance)
    evmc::address big_addr{}, emb_addr{};
    big_addr.bytes[19] = 0xb1;
    emb_addr.bytes[19] = 0xe1;
    size_t seen_big = 0, seen_emb = 0;
    for (const auto& a : accts) {
        if (a.slots.size() < 3) continue;
        const auto owner = kec(ByteView{a.addr.bytes, 20});
        const auto row = (*db)->get_account(*txn, a.addr);
        REQUIRE(row.has_value());
        std::vector<evmc::bytes32> sfroms;
        const auto spages = page_all(**db, *txn, owner, row->storage_root, 1024, &sfroms);
        const auto skeys = keys_of(spages);
        REQUIRE(skeys.size() == a.slots.size());
        std::vector<evmc::bytes32> want;
        for (const auto& [slot, val] : a.slots) want.push_back(kec(ByteView{slot.bytes, 32}));
        std::sort(want.begin(), want.end(), [](const auto& x, const auto& y) { return cmp32(x, y) < 0; });
        CHECK(skeys == want);
        size_t one_byte = 0;
        for (size_t i = 0; i < spages.size(); ++i) {
            const auto& p = spages[i];
            CHECK(p.owner == owner);
            const auto pc = check_range(p, row->storage_root, false);
            CHECK(pc.ok);
            if (!pc.ok) WARN(pc.why);
            CHECK(verified(p, row->storage_root, &sfroms[i]));
            for (const auto& l : p.leaves) one_byte += l.rlp.size() == 1;
        }
        if (a.addr == big_addr) CHECK(spages.size() > 3);
        if (a.addr == emb_addr) CHECK(one_byte == 2);  // the colliding pair, embedded in their branch
        seen_big += a.addr == big_addr;
        seen_emb += a.addr == emb_addr;
    }
    CHECK(seen_big == 1);
    CHECK(seen_emb == 1);

    // ---- faults are reported, not fatal ---------------------------------------
    {
        evmc::bytes32 wrong = root;
        wrong.bytes[0] ^= 1;
        auto r = read_range(**db, *txn, evmc::bytes32{}, wrong, evmc::bytes32{}, 4096);
        REQUIRE(r.has_value());
        CHECK_FALSE(r->complete);
        CHECK(r->leaves.empty());
        CHECK_FALSE(r->stopped_at.empty());

        evmc::bytes32 nobody{};
        nobody.bytes[3] = 0x99;
        auto e = read_range(**db, *txn, nobody, evmc::bytes32{}, evmc::bytes32{}, 4096);  // no such trie, no expectation
        REQUIRE(e.has_value());
        CHECK(e->complete);
        CHECK(e->leaves.empty());
        auto f = read_range(**db, *txn, nobody, wrong, evmc::bytes32{}, 4096);  // expected a root, found none
        REQUIRE(f.has_value());
        CHECK_FALSE(f->complete);
        CHECK_FALSE(f->stopped_at.empty());
    }
    // A `from` past the last key: an empty, complete range.
    {
        evmc::bytes32 past{};
        std::memset(past.bytes, 0xff, 32);
        auto r = read_range(**db, *txn, evmc::bytes32{}, root, past, 4096);
        REQUIRE(r.has_value());
        CHECK(r->complete);
        CHECK(r->leaves.empty());
        CHECK(check_range(*r, root, false).ok);
        CHECK(verified(*r, root, &past));
    }
}

TEST_CASE("checkpoint: check_range accepts a good range and rejects a tampered one", "[node][checkpoint]") {
    Temp t{"check"};
    const auto accts = make_state(120);
    auto db = HostDb::open(t.dir / "state.mdbx", store_options());
    REQUIRE(db.has_value());
    const auto root = populate(**db, accts, 100);
    auto txn = (*db)->begin_read();
    REQUIRE(txn.has_value());
    auto good = read_range(**db, *txn, evmc::bytes32{}, root, evmc::bytes32{}, 3000);
    REQUIRE(good.has_value());
    REQUIRE(good->leaves.size() >= 3);
    REQUIRE(good->proof.size() >= 2);
    CHECK(check_range(*good, root, false).ok);

    SECTION("wrong root") {
        evmc::bytes32 wrong = root;
        wrong.bytes[31] ^= 1;
        CHECK_FALSE(check_range(*good, wrong, false).ok);
    }
    SECTION("a flipped byte in a boundary leaf") {
        Range r = *good;
        r.leaves.front().rlp.back() ^= 1;
        CHECK_FALSE(check_range(r, root, false).ok);
        Range r2 = *good;
        r2.leaves.back().rlp.back() ^= 1;
        CHECK_FALSE(check_range(r2, root, false).ok);
    }
    SECTION("an interior leaf is not covered by the cheap check; verify_range sees it") {
        Range r = *good;
        r.leaves[1].rlp.back() ^= 1;
        CHECK(check_range(r, root, false).ok);
        CHECK_FALSE(verify_range(r, root).ok);
    }
    SECTION("a dropped proof node") {
        Range r = *good;
        r.proof.pop_back();
        CHECK_FALSE(check_range(r, root, false).ok);
        Range r2 = *good;
        r2.proof.erase(r2.proof.begin());  // the root itself
        CHECK_FALSE(check_range(r2, root, false).ok);
    }
    SECTION("reordered leaves") {
        Range r = *good;
        std::swap(r.leaves[0], r.leaves[1]);
        CHECK_FALSE(check_range(r, root, false).ok);
        Range r2 = *good;
        const Leaf dup = r2.leaves.back();
        r2.leaves.push_back(dup);  // a duplicate is not ascending either
        CHECK_FALSE(check_range(r2, root, false).ok);
    }
    SECTION("a leaf that is not the one the proof reaches") {
        Range r = *good;
        r.leaves.back().key.bytes[31] ^= 1;
        CHECK_FALSE(check_range(r, root, false).ok);
    }
    SECTION("unproven ranges pass only when allowed") {
        Range r = *good;
        r.proof.clear();
        CHECK_FALSE(check_range(r, root, false).ok);
        CHECK(check_range(r, root, true).ok);
    }
}

TEST_CASE("checkpoint: verify_range rebuilds a range from its leaves and proof", "[node][checkpoint]") {
    Temp t{"verify"};
    const auto accts = make_state(300);
    auto db = HostDb::open(t.dir / "state.mdbx", store_options());
    REQUIRE(db.has_value());
    const auto root = populate(**db, accts, 100);
    auto txn = (*db)->begin_read();
    REQUIRE(txn.has_value());

    std::vector<evmc::bytes32> froms;
    const auto pages = page_all(**db, *txn, evmc::bytes32{}, root, 2048, &froms);
    REQUIRE(pages.size() > 5);
    // A page in the middle with room for interior tampering, and its successor.
    const size_t mid = pages.size() / 2;
    const Range& page = pages[mid];
    const Range& next = pages[mid + 1];
    REQUIRE(page.leaves.size() >= 4);
    REQUIRE(page.proof.size() >= 2);
    REQUIRE_FALSE(page.complete);
    REQUIRE(next.leaves.size() >= 3);
    const evmc::bytes32 from = froms[mid];
    const evmc::bytes32 next_from = froms[mid + 1];
    REQUIRE(verified(page, root, &from));

    SECTION("a dropped interior leaf") {
        Range r = page;
        r.leaves.erase(r.leaves.begin() + 1);
        const auto why = rejected_why(r, root, &from);
        CHECK_FALSE(why.empty());
        CHECK(why.find("reconstructed root") != std::string::npos);
        CHECK_FALSE(verify_range(r, root).ok);
    }
    SECTION("an altered interior leaf") {
        Range r = page;
        r.leaves[2].rlp.back() ^= 1;
        CHECK(rejected_why(r, root, &from).find("reconstructed root") != std::string::npos);
    }
    SECTION("an invented interior leaf") {
        Range r = page;
        Leaf fake{};
        fake.key = key_after(r.leaves[1].key);
        REQUIRE(cmp32(fake.key, r.leaves[2].key) < 0);
        fake.rlp = r.leaves[1].rlp;
        r.leaves.insert(r.leaves.begin() + 2, fake);
        REQUIRE(check_range(r, root, false).ok);  // the cheap check cannot see it
        CHECK(rejected_why(r, root, &from).find("reconstructed root") != std::string::npos);
    }
    SECTION("the last leaf dropped from a page still marked complete") {
        Range r = pages.back();
        REQUIRE(r.complete);
        REQUIRE(r.leaves.size() >= 2);
        r.leaves.pop_back();
        CHECK_FALSE(verify_range(r, root, &froms.back()).ok);
        CHECK_FALSE(verify_range(r, root).ok);
        // ...and from a page that is not: the proof no longer reaches its last leaf.
        Range r2 = page;
        r2.leaves.pop_back();
        CHECK_FALSE(verify_range(r2, root, &from).ok);
    }
    SECTION("a leaf moved across the boundary between two pages") {
        // The successor's first leaf appended to this page.
        Range a = page;
        a.leaves.push_back(next.leaves.front());
        CHECK_FALSE(verify_range(a, root, &from).ok);
        CHECK_FALSE(verify_range(a, root).ok);
        // The successor without it: a gap below its new first leaf.
        Range b = next;
        b.leaves.erase(b.leaves.begin());
        CHECK_FALSE(verify_range(b, root, &next_from).ok);
        CHECK_FALSE(verify_range(b, root).ok);
        // This page's last leaf prepended to the successor: below the key
        // the successor was read at. (Without that key it can pass: the
        // successor's proof carries the rows read along its start key, which
        // reach that leaf, and [that leaf, last] is a range the trie has.)
        Range c = next;
        c.leaves.insert(c.leaves.begin(), page.leaves.back());
        CHECK(rejected_why(c, root, &next_from).find("below the range's start key") != std::string::npos);
    }
    SECTION("the start key must be accounted for") {
        // The page claims to start where an earlier one did: the keys in
        // between are not in it and the proof cannot say they do not exist.
        const evmc::bytes32 early = froms[1];
        CHECK_FALSE(verify_range(page, root, &early).ok);
        // A start key equal to a leaf's: the walk begins exactly there.
        const evmc::bytes32 exact = page.leaves[1].key;
        auto r = read_range(**db, *txn, evmc::bytes32{}, root, exact, 2048);
        REQUIRE(r.has_value());
        REQUIRE(r->leaves.front().key == exact);
        CHECK(verified(*r, root, &exact));
    }
    SECTION("an empty range proves there is nothing at or above its start key") {
        evmc::bytes32 past{};
        std::memset(past.bytes, 0xff, 32);
        auto r = read_range(**db, *txn, evmc::bytes32{}, root, past, 4096);
        REQUIRE(r.has_value());
        REQUIRE(r->leaves.empty());
        REQUIRE(r->complete);
        REQUIRE_FALSE(r->proof.empty());
        CHECK(verified(*r, root, &past));
        CHECK(verified(*r, root));  // without a start key it proves only its root
        // Just above the last leaf: the proof must show the leaf and nothing after.
        const evmc::bytes32 after_last = key_after(pages.back().leaves.back().key);
        auto r2 = read_range(**db, *txn, evmc::bytes32{}, root, after_last, 4096);
        REQUIRE(r2.has_value());
        REQUIRE(r2->leaves.empty());
        CHECK(verified(*r2, root, &after_last));
        // The same proof cannot cover a start key with leaves above it.
        const evmc::bytes32 zero{};
        CHECK(rejected_why(*r2, root, &zero).find("not ruled out") != std::string::npos);
        // A page emptied of its leaves does not become an absence proof.
        Range e = page;
        e.leaves.clear();
        e.complete = true;
        CHECK_FALSE(verify_range(e, root, &from).ok);
    }
    SECTION("a range that is the whole trie") {
        auto whole = read_range(**db, *txn, evmc::bytes32{}, root, evmc::bytes32{}, 1u << 30);
        REQUIRE(whole.has_value());
        REQUIRE(whole->complete);
        REQUIRE(whole->leaves.size() == accts.size());
        const evmc::bytes32 zero{};
        CHECK(verified(*whole, root, &zero));
        CHECK(verified(*whole, root));
        // The root alone is proof enough: the leaves hash to it.
        Range root_only = *whole;
        root_only.proof.resize(1);
        CHECK(verified(root_only, root, &zero));
        // And no proof at all, for a producer with no trie.
        Range unproven = *whole;
        unproven.proof.clear();
        CHECK(verified(unproven, root));
        unproven.complete = false;
        CHECK_FALSE(verify_range(unproven, root).ok);
        // A leaf short, and neither form passes.
        Range gap = root_only;
        gap.leaves.erase(gap.leaves.begin() + 7);
        CHECK_FALSE(verify_range(gap, root, &zero).ok);
        gap.proof.clear();
        CHECK_FALSE(verify_range(gap, root).ok);
    }
    SECTION("the usual refusals") {
        evmc::bytes32 wrong = root;
        wrong.bytes[0] ^= 1;
        CHECK_FALSE(verify_range(page, wrong, &from).ok);
        Range r = page;
        r.proof.clear();
        CHECK(rejected_why(r, root, &from) == "range carries no proof");
        Range r2 = page;
        std::swap(r2.leaves[0], r2.leaves[1]);
        CHECK_FALSE(verify_range(r2, root, &from).ok);
        Range r3 = page;
        r3.proof.erase(r3.proof.begin() + 1);
        CHECK_FALSE(verify_range(r3, root, &from).ok);
    }
    SECTION("storage tries, embedded leaves included") {
        evmc::address emb_addr{};
        emb_addr.bytes[19] = 0xe1;
        size_t tries = 0, embedded = 0;
        for (const auto& a : accts) {
            if (a.slots.empty()) continue;
            const auto owner = kec(ByteView{a.addr.bytes, 20});
            const auto row = (*db)->get_account(*txn, a.addr);
            REQUIRE(row.has_value());
            std::vector<evmc::bytes32> sfroms;
            const auto spages = page_all(**db, *txn, owner, row->storage_root, 1024, &sfroms);
            for (size_t i = 0; i < spages.size(); ++i) CHECK(verified(spages[i], row->storage_root, &sfroms[i]));
            ++tries;
            if (a.addr != emb_addr) continue;
            // The colliding pair are leaves their branch holds inline: a
            // range with them rebuilds the same way, and loses them the same way.
            REQUIRE(spages.size() == 1);
            Range r = spages[0];
            for (size_t i = 0; i < r.leaves.size(); ++i) {
                if (r.leaves[i].rlp.size() != 1) continue;
                ++embedded;
                Range drop = r;
                drop.leaves.erase(drop.leaves.begin() + static_cast<std::ptrdiff_t>(i));
                CHECK_FALSE(verify_range(drop, row->storage_root, &sfroms[0]).ok);
                Range alter = r;
                alter.leaves[i].rlp[0] ^= 1;
                CHECK_FALSE(verify_range(alter, row->storage_root, &sfroms[0]).ok);
            }
        }
        CHECK(tries > 10);
        CHECK(embedded == 2);
    }
}

TEST_CASE("checkpoint: export and import round-trip to an identical store", "[node][checkpoint]") {
    Temp t{"roundtrip"};
    const auto accts = make_state(300);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    REQUIRE(root == oracle_root(accts));

    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "cp.z6s";
    eo.range_bytes = 4096;
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->block_number == 500);
    CHECK(ex->state_root == root);
    CHECK(ex->accounts == accts.size());
    CHECK(ex->account_ranges > 3);
    size_t owners = 0, slots = 0, codes = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        owners += !a.slots.empty();
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    codes = static_cast<size_t>(std::unique(code_hashes.begin(), code_hashes.end()) - code_hashes.begin());
    CHECK(ex->owners == owners);
    CHECK(ex->slots == slots);
    CHECK(ex->storage_ranges > owners);  // the 400-slot contract needs several
    CHECK(ex->codes == codes);
    CHECK(ex->preimages_addr == accts.size());  // every account leaf is a stub, so every preimage is harvested
    CHECK(ex->preimages_slot > 0);
    CHECK(ex->headers == 1);
    CHECK(ex->incomplete.empty());
    CHECK(ex->proof_nodes > 0);
    CHECK(ex->files == 1);

    // The container: section order and self-description.
    {
        z6s::Reader rd;
        REQUIRE(rd.open(eo.out).has_value());
        CHECK(rd.header().is_checkpoint());
        CHECK(rd.header().block_number == 500);
        CHECK(rd.header().state_root == root);
        CHECK((rd.header().flags & z6s::kFlagUnproven) == 0);
        std::vector<std::string> kinds;
        for (const auto& s : rd.sections()) kinds.emplace_back(s.kind_view());
        CHECK(kinds == std::vector<std::string>{"ACCR", "STRR", "CODE", "PREA", "PRES", "HDRS"});
        CHECK_FALSE(rd.verify_all().has_value());
        const auto meta = nlohmann::json::parse(rd.metadata());
        CHECK(meta.value("producer", "") == "z6m export_checkpoint");
        CHECK_FALSE(meta.value("generated_at", "").empty());
        CHECK(meta.value("bounded", true) == false);
        CHECK(meta["options"]["range_bytes"] == 4096);
        CHECK(rd.find(z6s::kind::kPreimSlot)->len == rd.find(z6s::kind::kPreimSlot)->count * 64);
    }

    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = eo.out;
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;  // tiny, so the spill/merge path runs
    io.txn_batch_rows = 64;            // tiny, so transaction rotation runs
    auto im = import_checkpoint(**db2, io);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == root);
    CHECK(im->expected_root == root);
    CHECK(im->accounts == accts.size());
    CHECK(im->slots == slots);
    CHECK(im->codes == codes);
    CHECK(im->headers == 1);
    CHECK(im->ranges_checked == ex->account_ranges + ex->storage_ranges);
    CHECK(im->block_number == 500);
    CHECK(im->chain_id == 1);
    CHECK(im->extent_rows == 0);

    expect_identical(**db1, **db2, accts, root, slots, code_hashes, im->node_rows);
}

TEST_CASE("checkpoint: the import's storage pass writes the same rows with one thread or several", "[node][checkpoint]") {
    // The ranges are checked on a pool and the rows written by the writer
    // thread; neither may change a row, its order of arrival (owner ids) or
    // what is stubbed.
    Temp t{"import-threads"};
    const auto accts = make_state(300);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    size_t slots = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());
    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "cp.z6s";
    eo.range_bytes = 1024;  // many ranges per owner, for the pool to split
    REQUIRE(export_checkpoint(**db1, eo).has_value());

    struct Row {
        uint64_t owner_id;
        Bytes path, raw;
        bool operator==(const Row&) const = default;
    };
    auto import_with = [&](unsigned threads, const char* name) {
        auto db = HostDb::open(t.dir / name, store_options());
        REQUIRE(db.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / (std::string{name} + ".tmp");
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        io.threads = threads;
        auto im = import_checkpoint(**db, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->slots == slots);
        expect_identical(**db1, **db, accts, root, slots, code_hashes, im->node_rows);
        std::vector<Row> rows;
        auto txn = (*db)->begin_read();
        REQUIRE(txn.has_value());
        auto c = (*db)->node_cursor(*txn);
        REQUIRE(c.has_value());
        for (bool ok = c->first(); ok; ok = c->next()) {
            rows.push_back(Row{c->owner_id(), Bytes{c->path().begin(), c->path().end()}, Bytes{c->raw()}});
        }
        return rows;
    };
    const auto serial = import_with(1, "serial.mdbx");
    const auto pooled = import_with(4, "pooled.mdbx");
    REQUIRE(serial.size() > 1000);
    CHECK(serial == pooled);
}

TEST_CASE("checkpoint: the import builds the extent region and the store reads through it", "[node][checkpoint][extent]") {
    Temp t{"extent"};
    const auto accts = make_state(300);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "cp.z6s";
    eo.range_bytes = 4096;
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());

    const auto edir = t.dir / "region";
    constexpr uint8_t kK = 2;  // 300 accounts: leaves at depth 2-3, so a split at 2 routes rows
    uint64_t extent_rows = 0, node_rows = 0;
    {
        auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / "tmp";
        io.txn_batch_rows = 64;
        io.extent_dir = edir;
        io.extent_k = kK;
        auto im = import_checkpoint(**db2, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->extent_rows > 0);
        CHECK(im->node_rows > im->extent_rows);
        extent_rows = im->extent_rows;
        node_rows = im->node_rows;
    }
    // The meta says the trie is split: an open without the region is refused.
    CHECK_FALSE(HostDb::open(t.dir / "two.mdbx", store_options()).has_value());

    HostDb::Options o = store_options();
    o.extent_dir = edir;
    auto db2 = HostDb::open(t.dir / "two.mdbx", o);
    REQUIRE(db2.has_value());
    CHECK((*db2)->extent_k() == kK);
    REQUIRE((*db2)->extent_region() != nullptr);
    {
        // (the record count is not kept across an open; walk for it)
        size_t records = 0, shallow = 0;
        const auto walked = (*db2)->extent_region()->for_each([&](std::span<const uint8_t> path, ByteView) {
            shallow += path.size() < kK;
            ++records;
            return true;
        });
        REQUIRE(walked.has_value());
        CHECK(records == extent_rows);
        CHECK(shallow == 0);
        CHECK((*db2)->extent_region()->stats().extents > 0);
        CHECK((*db2)->extent_region()->stats().wal_bytes == 0);  // the builder's finish truncated the log
    }

    auto t2 = (*db2)->begin_read();
    REQUIRE(t2.has_value());
    CHECK((*db2)->get_meta(*t2).extent_k == kK);
    CHECK((*db2)->get_meta(*t2).state_root == root);
    CHECK((*db2)->verify_head_root(*t2).has_value());
    // nodes_p holds the crown of the account trie (depth < k) and the storage
    // tries; everything else went to the region.
    {
        auto cur = (*db2)->node_cursor(*t2);
        REQUIRE(cur.has_value());
        size_t rows = 0, crown = 0;
        for (bool ok = cur->first(); ok; ok = cur->next()) {
            ++rows;
            if (cur->owner_id() != 0) continue;
            ++crown;
            CHECK(cur->path().size() < kK);
        }
        CHECK(rows == node_rows - extent_rows);
        CHECK(crown > 1);
    }
    // Every account read through the trie, which means through the region.
    {
        std::vector<evmc::bytes32> froms;
        const auto pages = page_all(**db2, *t2, evmc::bytes32{}, root, 2048, &froms);
        std::vector<evmc::bytes32> expected;
        for (const auto& a : accts) expected.push_back(kec(ByteView{a.addr.bytes, 20}));
        std::sort(expected.begin(), expected.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
        CHECK(keys_of(pages) == expected);
        for (size_t i = 0; i < pages.size(); ++i) CHECK(verified(pages[i], root, &froms[i]));
        for (const auto& a : accts) {
            const auto row = (*db2)->get_account(*t2, a.addr);
            REQUIRE(row.has_value());
            CHECK(row->nonce == a.nonce);
            for (const auto& [slot, val] : a.slots) {
                const auto got = (*db2)->get_storage(*t2, a.addr, slot);
                REQUIRE(got.has_value());
                CHECK(*got == val);
            }
        }
    }
    CHECK((*db2)->stub_stats().stub_hash_bad == 0);

    // A store that already routes rows to a region of its own is refused:
    // the importer would write every deep row twice.
    {
        HostDb::Options o3 = store_options();
        o3.extent_dir = t.dir / "region3";
        o3.extent_k = kK;
        auto db3 = HostDb::open(t.dir / "three.mdbx", o3);
        REQUIRE(db3.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / "tmp3";
        io.extent_dir = t.dir / "region3b";
        io.extent_k = kK;
        auto im = import_checkpoint(**db3, io);
        REQUIRE_FALSE(im.has_value());
        CHECK(im.error() == Error::kBadSnapshot);
    }
}

TEST_CASE("checkpoint: a bounded export is refused by the import", "[node][checkpoint]") {
    Temp t{"bounded"};
    const auto accts = make_state(60);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    populate(**db1, accts, 7);

    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "part.z6s";
    eo.range_bytes = 1024;
    eo.max_account_ranges = 1;
    eo.only_owners.push_back(accts[0].addr);
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->account_ranges == 1);
    CHECK(ex->accounts < accts.size());
    CHECK(ex->owners <= 1);
    {
        z6s::Reader rd;
        REQUIRE(rd.open(eo.out).has_value());
        CHECK(nlohmann::json::parse(rd.metadata()).value("bounded", false));
    }
    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = eo.out;
    io.tmp_dir = t.dir / "tmp";
    auto im = import_checkpoint(**db2, io);
    REQUIRE_FALSE(im.has_value());
    CHECK(im.error() == Error::kBadSnapshot);
    auto t2 = (*db2)->begin_read();
    REQUIRE(t2.has_value());
    CHECK((*db2)->get_meta(*t2).head == 0);
}

TEST_CASE("checkpoint: a corrupted section or a wrong magic fails before any import work", "[node][checkpoint]") {
    Temp t{"corrupt"};
    const auto accts = make_state(60);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    populate(**db1, accts, 7);
    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "good.z6s";
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());

    const auto code_hash = kec(ByteView{accts[0].code.data(), accts[0].code.size()});
    REQUIRE_FALSE(accts[0].code.empty());

    SECTION("a flipped byte in the account ranges") {
        uint64_t off = 0;
        {
            z6s::Reader rd;
            REQUIRE(rd.open(eo.out).has_value());
            const auto* s = rd.find(z6s::kind::kAcctRange);
            REQUIRE(s != nullptr);
            off = s->off + s->len / 2;
        }
        {
            std::FILE* f = std::fopen(eo.out.c_str(), "r+b");
            REQUIRE(f != nullptr);
            REQUIRE(std::fseek(f, static_cast<long>(off), SEEK_SET) == 0);
            int c = std::fgetc(f);
            REQUIRE(c != EOF);
            REQUIRE(std::fseek(f, static_cast<long>(off), SEEK_SET) == 0);
            REQUIRE(std::fputc(c ^ 0x40, f) != EOF);
            REQUIRE(std::fclose(f) == 0);
        }
        auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / "tmp";
        auto im = import_checkpoint(**db2, io);
        REQUIRE_FALSE(im.has_value());
        CHECK(im.error() == Error::kBadSnapshot);
        auto t2 = (*db2)->begin_read();
        REQUIRE(t2.has_value());
        CHECK((*db2)->get_meta(*t2).head == 0);
        CHECK_FALSE((*db2)->get_code(*t2, code_hash).has_value());  // nothing was loaded
        CHECK_FALSE((*db2)->get_header_rlp(*t2, 7).has_value());
    }
    SECTION("a diff container is not a checkpoint") {
        z6s::Header h{};
        h.magic = {{'Z', '6', 'S', 'D'}};
        h.chain_id = 1;
        h.block_number = 7;
        h.from_block = 6;
        z6s::Writer w;
        REQUIRE(w.open(t.dir / "diff.z6s", h).has_value());
        REQUIRE(w.close("{}").has_value());
        auto db2 = HostDb::open(t.dir / "three.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = t.dir / "diff.z6s";
        io.tmp_dir = t.dir / "tmp";
        auto im = import_checkpoint(**db2, io);
        REQUIRE_FALSE(im.has_value());
        CHECK(im.error() == Error::kBadSnapshot);
    }
    SECTION("not a container at all") {
        std::FILE* f = std::fopen((t.dir / "junk.z6s").c_str(), "wb");
        REQUIRE(f != nullptr);
        std::vector<uint8_t> junk(4096, 0x5a);
        REQUIRE(std::fwrite(junk.data(), 1, junk.size(), f) == junk.size());
        REQUIRE(std::fclose(f) == 0);
        auto db2 = HostDb::open(t.dir / "four.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = t.dir / "junk.z6s";
        io.tmp_dir = t.dir / "tmp";
        auto im = import_checkpoint(**db2, io);
        REQUIRE_FALSE(im.has_value());
        CHECK(im.error() == Error::kBadSnapshot);
    }
}

namespace {

//! The manifest of a chunk directory, parsed, with its files grouped by kind in index order.
struct Manifest {
    nlohmann::json doc;
    std::map<std::string, std::vector<nlohmann::json>> by_kind;
    explicit Manifest(const std::filesystem::path& dir) {
        std::FILE* f = std::fopen((dir / "manifest.json").c_str(), "rb");
        REQUIRE(f != nullptr);
        std::string text;
        char buf[4096];
        for (size_t got; (got = std::fread(buf, 1, sizeof buf, f)) != 0;) text.append(buf, got);
        std::fclose(f);
        doc = nlohmann::json::parse(text);
        for (const auto& e : doc["files"]) by_kind[e["kind"].get<std::string>()].push_back(e);
        for (auto& [k, v] : by_kind) {
            std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a["index"] < b["index"]; });
        }
    }
};

evmc::bytes32 key_of(const nlohmann::json& v) {
    const auto raw = silkworm::from_hex(v.get<std::string>());
    REQUIRE(raw.has_value());
    REQUIRE(raw->size() == 32);
    evmc::bytes32 k{};
    std::memcpy(k.bytes, raw->data(), 32);
    return k;
}

std::vector<uint8_t> read_file(const std::filesystem::path& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    REQUIRE(f != nullptr);
    std::vector<uint8_t> out;
    uint8_t buf[1 << 16];
    for (size_t got; (got = std::fread(buf, 1, sizeof buf, f)) != 0;) out.insert(out.end(), buf, buf + got);
    std::fclose(f);
    return out;
}

void flip_byte_at(const std::filesystem::path& p, long off) {
    std::FILE* f = std::fopen(p.c_str(), "r+b");
    REQUIRE(f != nullptr);
    REQUIRE(std::fseek(f, off, SEEK_SET) == 0);
    int c = std::fgetc(f);
    REQUIRE(c != EOF);
    REQUIRE(std::fseek(f, off, SEEK_SET) == 0);
    REQUIRE(std::fputc(c ^ 0x40, f) != EOF);
    REQUIRE(std::fclose(f) == 0);
}

//! A 300-account store exported as 16 KiB chunks of 4 KiB ranges into `dir`.
struct ChunkedFixture {
    Temp t;
    std::vector<SynthAccount> accts;
    std::optional<std::unique_ptr<HostDb>> db1;
    evmc::bytes32 root{};
    checkpoint::ExportOptions eo{};
    Result<checkpoint::ExportReport> ex{std::unexpected(Error::kDbIo)};
    explicit ChunkedFixture(const char* tag, size_t n = 300) : t{tag}, accts{make_state(n)} {
        auto d = HostDb::open(t.dir / "one.mdbx", store_options());
        REQUIRE(d.has_value());
        db1 = std::move(*d);
        root = populate(**db1, accts, 500);
        eo.out_dir = t.dir / "chunks";
        eo.range_bytes = 4096;
        eo.chunk_bytes = 16 * 1024;
        ex = export_checkpoint(**db1, eo);
        REQUIRE(ex.has_value());
    }
    //! Import into a fresh store; the report, with the head left where it is on refusal.
    Result<checkpoint::ImportReport> import(const char* name, std::unique_ptr<HostDb>* keep = nullptr) {
        auto db2 = HostDb::open(t.dir / name, store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in_dir = eo.out_dir;
        io.tmp_dir = t.dir / "tmp";
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db2, io);
        if (keep != nullptr) *keep = std::move(*db2);
        return im;
    }
};

void expect_untouched(HostDb& db) {
    auto t2 = db.begin_read();
    REQUIRE(t2.has_value());
    CHECK(db.get_meta(*t2).head == 0);
    CHECK_FALSE(db.get_header_rlp(*t2, 500).has_value());
}

}  // namespace

TEST_CASE("checkpoint: a chunked export round-trips through its manifest", "[node][checkpoint][chunks]") {
    ChunkedFixture fx{"chunks"};
    const auto& accts = fx.accts;
    const auto& ex = fx.ex;
    const auto dir = fx.eo.out_dir;
    CHECK(ex->accounts == accts.size());
    CHECK(ex->files > 6);
    size_t slots = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());

    const Manifest man{dir};
    CHECK(man.doc["format"] == "z6s-chunks/1");
    CHECK(man.doc["chunk_bytes"] == 16 * 1024);
    CHECK(man.doc["meta"]["bounded"] == false);
    CHECK(man.doc["meta"]["accounts"] == accts.size());
    CHECK(man.doc["meta"]["options"]["range_bytes"] == 4096);
    REQUIRE(man.by_kind.size() == 6);
    CHECK(man.by_kind.at("ACCR").size() > 1);
    CHECK(man.by_kind.at("STRR").size() > 1);
    CHECK(man.by_kind.at("PRES").size() > 1);
    CHECK(man.by_kind.at("HDRS").size() == 1);

    // The 400-slot contract's ranges straddle storage files.
    {
        evmc::address big{};
        big.bytes[19] = 0xb1;
        const auto owner = kec(ByteView{big.bytes, 20});
        bool straddles = false;
        const auto& files = man.by_kind.at("STRR");
        for (size_t i = 0; i + 1 < files.size(); ++i) {
            if (files[i]["last_owner"].is_null() || files[i + 1]["first_owner"].is_null()) continue;
            if (key_of(files[i]["last_owner"]) == owner && key_of(files[i + 1]["first_owner"]) == owner) straddles = true;
        }
        CHECK(straddles);
    }
    // Preimage files partition the key space in order.
    {
        const auto& files = man.by_kind.at("PRES");
        for (size_t i = 0; i + 1 < files.size(); ++i) {
            CHECK(cmp32(key_of(files[i]["last_key"]), key_of(files[i + 1]["first_key"])) < 0);
        }
        const auto& af = man.by_kind.at("ACCR");
        for (size_t i = 0; i + 1 < af.size(); ++i) {
            CHECK(cmp32(key_of(af[i]["last_key"]), key_of(af[i + 1]["first_key"])) < 0);
        }
    }
    // Every file: one section of its kind, the header of file 0, the
    // manifest's size, record count and whole-file SHA-256; the file names
    // are the convention and nothing else lies in the directory.
    {
        std::optional<z6s::Header> ref;
        uint64_t total = 0, n = 0;
        for (const auto& [kind, files] : man.by_kind) {
            for (size_t i = 0; i < files.size(); ++i) {
                const auto& e = files[i];
                CHECK(e["index"] == i);
                const auto path = dir / e["path"].get<std::string>();
                z6s::Reader rd;
                REQUIRE(rd.open(path).has_value());
                REQUIRE(rd.sections().size() == 1);
                CHECK(rd.sections()[0].kind_view() == kind);
                CHECK(rd.sections()[0].count == e["records"].get<uint64_t>());
                CHECK(rd.file_size() == e["bytes"].get<uint64_t>());
                const auto cm = nlohmann::json::parse(rd.metadata());
                CHECK(cm["chunk"]["format"] == "z6s-chunks/1");
                CHECK(cm["chunk"]["kind"] == kind);
                CHECK(cm["chunk"]["index"] == i);
                if (!ref) ref = rd.header();
                CHECK(rd.header().chain_id == ref->chain_id);
                CHECK(rd.header().block_number == ref->block_number);
                CHECK(rd.header().block_hash == ref->block_hash);
                CHECK(rd.header().state_root == ref->state_root);
                CHECK(rd.header().timestamp == ref->timestamp);
                CHECK(rd.header().flags == ref->flags);
                const auto bytes = read_file(path);
                CHECK(silkworm::to_hex(ByteView{z6s::Sha256::of(bytes).data(), 32}) == e["sha256"].get<std::string>());
                total += bytes.size();
                ++n;
            }
        }
        CHECK(ex->bytes == total);
        CHECK(ex->files == n);
        size_t entries = 0;
        for (const auto& de : std::filesystem::directory_iterator{dir}) {
            (void)de;
            ++entries;
        }
        CHECK(entries == n + 1);  // plus manifest.json
        CHECK_FALSE(std::filesystem::exists(dir.string() + ".tmp"));
    }

    std::unique_ptr<HostDb> db2;
    auto im = fx.import("two.mdbx", &db2);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == fx.root);
    CHECK(im->accounts == accts.size());
    CHECK(im->slots == slots);
    CHECK(im->codes == code_hashes.size());
    CHECK(im->headers == 1);
    CHECK(im->ranges_checked == ex->account_ranges + ex->storage_ranges);
    expect_identical(**fx.db1, *db2, accts, fx.root, slots, code_hashes, im->node_rows);

    // A second export into the same directory is refused: the manifest is there.
    auto again = export_checkpoint(**fx.db1, fx.eo);
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == Error::kBadSnapshot);
}

TEST_CASE("checkpoint: a chunk directory with a bad hash is refused", "[node][checkpoint][chunks]") {
    ChunkedFixture fx{"chunkhash"};
    const auto dir = fx.eo.out_dir;
    SECTION("a sha256 altered in the manifest") {
        const auto mp = dir / "manifest.json";
        auto bytes = read_file(mp);
        std::string text{bytes.begin(), bytes.end()};
        const auto at = text.find("\"sha256\": \"");
        REQUIRE(at != std::string::npos);
        char& c = text[at + std::strlen("\"sha256\": \"")];
        c = c == '0' ? '1' : '0';  // still hex: a mismatch, not a parse error
        std::FILE* f = std::fopen(mp.c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite(text.data(), 1, text.size(), f) == text.size());
        REQUIRE(std::fclose(f) == 0);
    }
    SECTION("a byte flipped in the middle of storage-0001.z6s") {
        const auto p = dir / "storage-0001.z6s";
        REQUIRE(std::filesystem::exists(p));
        flip_byte_at(p, static_cast<long>(std::filesystem::file_size(p) / 2));
    }
    std::unique_ptr<HostDb> db2;
    auto im = fx.import("two.mdbx", &db2);
    REQUIRE_FALSE(im.has_value());
    CHECK(im.error() == Error::kBadSnapshot);
    expect_untouched(*db2);
}

TEST_CASE("checkpoint: a chunk directory missing a middle file is refused", "[node][checkpoint][chunks]") {
    ChunkedFixture fx{"chunkmissing"};
    const auto p = fx.eo.out_dir / "storage-0001.z6s";
    REQUIRE(std::filesystem::exists(p));
    REQUIRE(std::filesystem::remove(p));
    std::unique_ptr<HostDb> db2;
    auto im = fx.import("two.mdbx", &db2);
    REQUIRE_FALSE(im.has_value());
    CHECK(im.error() == Error::kBadSnapshot);
    expect_untouched(*db2);
}

TEST_CASE("checkpoint: a bounded chunk directory is refused", "[node][checkpoint][chunks]") {
    Temp t{"chunkbounded"};
    const auto accts = make_state(60);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    populate(**db1, accts, 500);
    checkpoint::ExportOptions eo{};
    eo.out_dir = t.dir / "chunks";
    eo.range_bytes = 1024;
    eo.max_account_ranges = 1;
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->account_ranges == 1);
    CHECK(Manifest{eo.out_dir}.doc["meta"]["bounded"] == true);
    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in_dir = eo.out_dir;
    io.tmp_dir = t.dir / "tmp";
    auto im = import_checkpoint(**db2, io);
    REQUIRE_FALSE(im.has_value());
    CHECK(im.error() == Error::kBadSnapshot);
    expect_untouched(**db2);
}

TEST_CASE("checkpoint: the single-file importer refuses a lone chunk", "[node][checkpoint][chunks]") {
    ChunkedFixture fx{"lonechunk", 60};
    auto db2 = HostDb::open(fx.t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = fx.eo.out_dir / "accounts-0000.z6s";
    io.tmp_dir = fx.t.dir / "tmp";
    auto im = import_checkpoint(**db2, io);
    REQUIRE_FALSE(im.has_value());
    CHECK(im.error() == Error::kBadSnapshot);
    expect_untouched(**db2);
}

TEST_CASE("checkpoint: at_boundary takes a head on the boundary and times out off it", "[node][checkpoint]") {
    Temp t{"boundary"};
    const auto accts = make_state(20);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    populate(**db1, accts, 500);
    checkpoint::ExportOptions eo{};
    eo.out = t.dir / "cp.z6s";
    eo.at_boundary = 100;  // 500 is on it
    eo.at_boundary_wait_s = 0;
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->block_number == 500);
    eo.out = t.dir / "cp2.z6s";
    eo.at_boundary = 300;  // 500 is not
    auto ex2 = export_checkpoint(**db1, eo);
    REQUIRE_FALSE(ex2.has_value());
    CHECK(ex2.error() == Error::kNotFound);
    CHECK_FALSE(std::filesystem::exists(eo.out));
}

namespace {

//! The ranges of one section of a checkpoint: a single file's section, or the
//! chunk files of that kind in index order.
std::vector<Range> ranges_of(const std::filesystem::path& out, const std::filesystem::path& out_dir,
                             std::string_view kind) {
    std::vector<std::filesystem::path> files;
    if (out_dir.empty()) {
        files.push_back(out);
    } else {
        const Manifest man{out_dir};
        for (const auto& e : man.by_kind.at(std::string{kind})) files.push_back(out_dir / e["path"].get<std::string>());
    }
    std::vector<Range> out_ranges;
    for (const auto& f : files) {
        z6s::Reader rd;
        REQUIRE(rd.open(f).has_value());
        const auto* s = rd.find(kind);
        REQUIRE(s != nullptr);
        z6s::RecordCursor cur{rd.body(*s)};
        while (auto rec = cur.next()) {
            auto r = decode_range(*rec, kind == z6s::kind::kStorRange);
            REQUIRE(r.has_value());
            out_ranges.push_back(std::move(*r));
        }
        REQUIRE_FALSE(cur.truncated());
    }
    return out_ranges;
}

}  // namespace

TEST_CASE("checkpoint: accounts from the flat table round-trip without proofs", "[node][checkpoint]") {
    Temp t{"flat"};
    const auto accts = make_state(300);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    size_t slots = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());

    // The walked export is the oracle for the leaves: same range budget.
    checkpoint::ExportOptions walked{};
    walked.range_bytes = 4096;
    checkpoint::ExportOptions eo{};
    eo.range_bytes = 4096;
    eo.accounts_from_flat = true;
    std::vector<std::filesystem::path> header_files;  // every file whose header must carry the flag
    SECTION("single file") {
        walked.out = t.dir / "walked.z6s";
        eo.out = t.dir / "flat.z6s";
        header_files.push_back(eo.out);
    }
    SECTION("chunk directory") {
        walked.out_dir = t.dir / "walked";
        walked.chunk_bytes = 16 * 1024;
        eo.out_dir = t.dir / "flat";
        eo.chunk_bytes = 16 * 1024;
    }
    auto wx = export_checkpoint(**db1, walked);
    REQUIRE(wx.has_value());
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->block_number == 500);
    CHECK(ex->state_root == root);
    CHECK(ex->accounts == accts.size());
    CHECK(ex->accounts == wx->accounts);
    CHECK(ex->account_ranges == wx->account_ranges);
    REQUIRE(ex->account_ranges > 1);  // a lone complete range would pass verify_range unproven (the whole trie)
    CHECK(ex->owners == wx->owners);
    CHECK(ex->slots == wx->slots);
    CHECK(ex->storage_ranges == wx->storage_ranges);
    CHECK(ex->codes == code_hashes.size());
    CHECK(ex->preimages_addr == accts.size());
    CHECK(ex->preimages_slot == wx->preimages_slot);
    CHECK(ex->incomplete.empty());
    CHECK(ex->proof_nodes > 0);  // the storage ranges' proofs
    CHECK(ex->proof_nodes < wx->proof_nodes);

    if (!eo.out_dir.empty()) {
        const Manifest man{eo.out_dir};
        CHECK(man.doc["meta"]["options"]["accounts_from_flat"] == true);
        CHECK(man.doc["meta"]["addr_no_preimage"] == 0);
        for (const auto& [kind, files] : man.by_kind) {
            for (const auto& e : files) header_files.push_back(eo.out_dir / e["path"].get<std::string>());
        }
        CHECK(header_files.size() == ex->files);
    }
    for (const auto& f : header_files) {
        z6s::Reader rd;
        REQUIRE(rd.open(f).has_value());
        CHECK((rd.header().flags & z6s::kFlagUnproven) != 0);
        CHECK(rd.header().state_root == root);
        if (eo.out_dir.empty()) {
            const auto meta = nlohmann::json::parse(rd.metadata());
            CHECK(meta["options"]["accounts_from_flat"] == true);
            CHECK(meta["addr_no_preimage"] == 0);
            CHECK(meta["bounded"] == false);
        }
    }

    // Leaf by leaf against the walk: the same keys, the same RLP bytes, the
    // same cuts; no proof; complete only on the last range.
    {
        const auto flat = ranges_of(eo.out, eo.out_dir, z6s::kind::kAcctRange);
        const auto walk = ranges_of(walked.out, walked.out_dir, z6s::kind::kAcctRange);
        REQUIRE(flat.size() == walk.size());
        REQUIRE(flat.size() == ex->account_ranges);
        size_t leaves = 0;
        for (size_t i = 0; i < flat.size(); ++i) {
            CHECK(flat[i].proof.empty());
            CHECK_FALSE(walk[i].proof.empty());
            CHECK(flat[i].complete == (i + 1 == flat.size()));
            CHECK(flat[i].complete == walk[i].complete);
            CHECK(evmc::is_zero(flat[i].owner));
            REQUIRE(flat[i].leaves.size() == walk[i].leaves.size());
            for (size_t j = 0; j < flat[i].leaves.size(); ++j) {
                CHECK(flat[i].leaves[j].key == walk[i].leaves[j].key);
                CHECK(flat[i].leaves[j].rlp == walk[i].leaves[j].rlp);
            }
            leaves += flat[i].leaves.size();
        }
        CHECK(leaves == accts.size());
        // Storage ranges keep their proofs.
        const auto stor = ranges_of(eo.out, eo.out_dir, z6s::kind::kStorRange);
        CHECK(stor.size() == ex->storage_ranges);
        for (const auto& r : stor) {
            CHECK_FALSE(r.proof.empty());
            CHECK_FALSE(r.leaves.empty());
        }
    }

    // The default import accepts the file and the store is the walked one, row for row.
    {
        auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.in_dir = eo.out_dir;
        io.tmp_dir = t.dir / "tmp";
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db2, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->accounts == accts.size());
        CHECK(im->slots == slots);
        CHECK(im->codes == code_hashes.size());
        CHECK(im->ranges_checked == ex->account_ranges + ex->storage_ranges);
        expect_identical(**db1, **db2, accts, root, slots, code_hashes, im->node_rows);
    }
    // require_proofs refuses it: the first account range carries no proof.
    {
        auto db3 = HostDb::open(t.dir / "three.mdbx", store_options());
        REQUIRE(db3.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.in_dir = eo.out_dir;
        io.tmp_dir = t.dir / "tmp3";
        io.require_proofs = true;
        auto im = import_checkpoint(**db3, io);
        REQUIRE_FALSE(im.has_value());
        CHECK(im.error() == Error::kBadSnapshot);
        // Refused at the account section, after CODE and HDRS went in; no head.
        auto t3 = (*db3)->begin_read();
        REQUIRE(t3.has_value());
        CHECK((*db3)->get_meta(*t3).head == 0);
    }
}

namespace {

//! One section's bytes across a checkpoint: a single file's section body, or
//! the chunk files of that kind concatenated in index order, with each file's
//! record count (the cuts must match too).
struct SectionBytes {
    std::vector<uint8_t> body;
    std::vector<uint64_t> counts;
};

SectionBytes section_bytes(const std::filesystem::path& out, const std::filesystem::path& out_dir,
                           std::string_view kind) {
    std::vector<std::filesystem::path> files;
    if (out_dir.empty()) {
        files.push_back(out);
    } else {
        const Manifest man{out_dir};
        for (const auto& e : man.by_kind.at(std::string{kind})) files.push_back(out_dir / e["path"].get<std::string>());
    }
    SectionBytes sb;
    for (const auto& f : files) {
        z6s::Reader rd;
        REQUIRE(rd.open(f).has_value());
        const auto* sec = rd.find(kind);
        REQUIRE(sec != nullptr);
        const auto body = rd.body(*sec);
        sb.body.insert(sb.body.end(), body.begin(), body.end());
        sb.counts.push_back(sec->count);
    }
    return sb;
}

}  // namespace

TEST_CASE("checkpoint: the parallel storage walk writes the same bytes as one thread", "[node][checkpoint]") {
    Temp t{"parallel"};
    const auto accts = make_state(300);  // ~77 contracts: with 3 ids per block, ~26 blocks over 4 workers
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);

    checkpoint::ExportOptions one{}, four{};
    one.range_bytes = four.range_bytes = 4096;
    one.storage_threads = 1;
    four.storage_threads = 4;
    four.storage_block_ids = 3;
    SECTION("single file") {
        one.out = t.dir / "one.z6s";
        four.out = t.dir / "four.z6s";
    }
    SECTION("chunk directory, blocks straddling chunk files, blocks spilled to disk") {
        one.out_dir = t.dir / "one";
        four.out_dir = t.dir / "four";
        one.chunk_bytes = four.chunk_bytes = 16 * 1024;
        four.storage_spill_bytes = 4096;  // every block with more than a range or so goes through its spill file
    }
    auto ex1 = export_checkpoint(**db1, one);
    REQUIRE(ex1.has_value());
    auto ex4 = export_checkpoint(**db1, four);
    REQUIRE(ex4.has_value());
    CHECK(ex4->owners == ex1->owners);
    CHECK(ex4->slots == ex1->slots);
    CHECK(ex4->storage_ranges == ex1->storage_ranges);
    CHECK(ex4->proof_nodes == ex1->proof_nodes);
    CHECK(ex4->preimages_slot == ex1->preimages_slot);
    CHECK(ex4->preimages_slot > 0);
    CHECK(ex4->files == ex1->files);
    CHECK(ex4->incomplete.empty());
    CHECK(ex1->incomplete.empty());
    CHECK(ex1->storage_ranges > ex1->owners);

    for (const auto kind : {z6s::kind::kStorRange, z6s::kind::kPreimSlot}) {
        const auto a = section_bytes(one.out, one.out_dir, kind);
        const auto b = section_bytes(four.out, four.out_dir, kind);
        CHECK_FALSE(a.body.empty());
        CHECK(a.counts == b.counts);
        CHECK(a.body == b.body);
    }
    if (!one.out_dir.empty()) {
        const Manifest m1{one.out_dir}, m4{four.out_dir};
        CHECK(m1.by_kind.at("STRR").size() > 2);
        CHECK(m4.by_kind.at("STRR").size() == m1.by_kind.at("STRR").size());
        CHECK(m4.doc["meta"]["options"]["storage_threads"] == 4);
    }

    // The parallel file imports to the same store as any other.
    size_t slots = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());
    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = four.out;
    io.in_dir = four.out_dir;
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;
    io.txn_batch_rows = 64;
    auto im = import_checkpoint(**db2, io);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == root);
    CHECK(im->slots == slots);
    CHECK(im->ranges_checked == ex4->account_ranges + ex4->storage_ranges);
    expect_identical(**db1, **db2, accts, root, slots, code_hashes, im->node_rows);
}

TEST_CASE("checkpoint: the parallel storage walk reports an unresolvable row as one thread does",
          "[node][checkpoint]") {
    Temp t{"parallel_stop"};
    const auto accts = make_state(60);  // 17 contracts: 6 blocks of 3 ids over 4 workers
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    populate(**db1, accts, 500);
    // The 400-slot contract loses the row under nibble 3 of its root: the
    // walk stops there ("row missing"), resumes above the subtree, and the
    // owner is reported incomplete.
    evmc::address big{};
    big.bytes[19] = 0xb1;
    const auto big_owner = kec(ByteView{big.bytes, 20});
    {
        auto wt = (*db1)->begin_write();
        REQUIRE(wt.has_value());
        const uint8_t path[1] = {0x3};
        REQUIRE((*db1)->get_node_row_raw(*wt, big_owner, path).has_value());
        REQUIRE((*db1)->del_node_at(*wt, big_owner, path).has_value());
        REQUIRE(wt->commit().has_value());
    }

    checkpoint::ExportOptions one{}, four{};
    one.range_bytes = four.range_bytes = 4096;
    one.out = t.dir / "one.z6s";
    four.out = t.dir / "four.z6s";
    one.storage_threads = 1;
    four.storage_threads = 4;
    four.storage_block_ids = 3;
    four.storage_spill_bytes = 1;  // every block spilled
    auto ex1 = export_checkpoint(**db1, one);
    REQUIRE(ex1.has_value());
    auto ex4 = export_checkpoint(**db1, four);
    REQUIRE(ex4.has_value());
    CHECK_FALSE(std::filesystem::exists(four.out.string() + ".tmp"));  // the spill files went with the .tmp
    REQUIRE(ex1->incomplete.size() == 1);
    REQUIRE(ex4->incomplete.size() == 1);
    CHECK(ex1->incomplete[0].first == big_owner);
    CHECK(ex4->incomplete[0] == ex1->incomplete[0]);
    CHECK(ex1->incomplete[0].second.find("row missing") != std::string::npos);
    CHECK(ex4->slots == ex1->slots);
    CHECK(ex4->storage_ranges == ex1->storage_ranges);
    CHECK(ex4->preimages_slot == ex1->preimages_slot);
    for (const auto kind : {z6s::kind::kStorRange, z6s::kind::kPreimSlot}) {
        const auto a = section_bytes(one.out, {}, kind);
        const auto b = section_bytes(four.out, {}, kind);
        CHECK_FALSE(a.body.empty());
        CHECK(a.body == b.body);
    }
    // The damaged owner's ranges: one ended at the stop, the walk went on past it.
    const auto stor = ranges_of(one.out, {}, z6s::kind::kStorRange);
    size_t big_ranges = 0, big_incomplete = 0;
    for (const auto& r : stor) {
        if (r.owner != big_owner) continue;
        ++big_ranges;
        big_incomplete += !r.complete;
    }
    CHECK(big_ranges > 1);
    CHECK(big_incomplete >= 1);
    CHECK(stor.back().complete);
}

TEST_CASE("checkpoint: an owner stopped by a missing row is finished from its flat slots", "[node][checkpoint]") {
    // The shape of impl/18 §18.3: a trie row present nowhere a lookup can
    // find it, the flat slots intact. The unproven export finishes the owner
    // from flat once the flat root equals the account's storage_root, and the
    // import of that file is the undamaged store, row for row.
    Temp t{"flat_fill"};
    const auto accts = make_state(60);
    auto db0 = HostDb::open(t.dir / "clean.mdbx", store_options());
    auto db1 = HostDb::open(t.dir / "damaged.mdbx", store_options());
    REQUIRE(db0.has_value());
    REQUIRE(db1.has_value());
    const auto root = populate(**db0, accts, 500);
    REQUIRE(populate(**db1, accts, 500) == root);
    size_t slots = 0;
    std::vector<evmc::bytes32> code_hashes;
    for (const auto& a : accts) {
        slots += a.slots.size();
        if (!a.code.empty()) code_hashes.push_back(kec(ByteView{a.code.data(), a.code.size()}));
    }
    std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
    code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());

    evmc::address big{};
    big.bytes[19] = 0xb1;
    const auto big_owner = kec(ByteView{big.bytes, 20});
    auto drop_row = [&](HostDb& db) {
        auto wt = db.begin_write();
        REQUIRE(wt.has_value());
        const uint8_t path[1] = {0x3};
        REQUIRE(db.del_node_at(*wt, big_owner, path).has_value());
        REQUIRE(wt->commit().has_value());
    };
    drop_row(**db1);

    checkpoint::ExportOptions one{}, four{};
    one.range_bytes = four.range_bytes = 4096;
    one.accounts_from_flat = four.accounts_from_flat = true;
    one.out = t.dir / "one.z6s";
    four.out = t.dir / "four.z6s";
    one.storage_threads = 1;
    four.storage_threads = 4;
    four.storage_block_ids = 3;
    four.storage_spill_bytes = 1;
    one.flat_fallback_sort_bytes = four.flat_fallback_sort_bytes = 1024;  // the fallback's sort spills too
    auto ex1 = export_checkpoint(**db1, one);
    REQUIRE(ex1.has_value());
    auto ex4 = export_checkpoint(**db1, four);
    REQUIRE(ex4.has_value());
    CHECK(ex1->incomplete.empty());
    CHECK(ex4->incomplete.empty());
    CHECK(ex1->holes_from_flat == 1);  // the subtree under nibble 3, checked against its parent's reference
    CHECK(ex4->holes_from_flat == 1);
    CHECK(ex1->owners_from_flat == 0);
    CHECK(ex1->slots == slots);
    CHECK(ex4->slots == ex1->slots);
    CHECK(ex4->storage_ranges == ex1->storage_ranges);
    CHECK(ex4->preimages_slot == ex1->preimages_slot);
    CHECK_FALSE(std::filesystem::exists(one.out.string() + ".tmp"));  // the fallback's files went with it
    {
        z6s::Reader rd;
        REQUIRE(rd.open(one.out).has_value());
        const auto meta = nlohmann::json::parse(rd.metadata());
        CHECK(meta["holes_from_flat"] == 1);
        CHECK(meta["slot_no_preimage"] == 0);
        CHECK(meta["incomplete"].empty());
    }
    for (const auto kind : {z6s::kind::kStorRange, z6s::kind::kPreimSlot}) {
        const auto a = section_bytes(one.out, {}, kind);
        const auto b = section_bytes(four.out, {}, kind);
        CHECK_FALSE(a.body.empty());
        CHECK(a.body == b.body);
    }
    // The damaged owner: proven ranges, the hole's leaves without a proof,
    // proven ranges again past it -- every leaf once, in key order.
    {
        const auto stor = ranges_of(one.out, {}, z6s::kind::kStorRange);
        size_t proven = 0, unproven = 0, leaves = 0;
        std::optional<evmc::bytes32> last;
        bool complete_last = false;
        for (const auto& r : stor) {
            if (r.owner != big_owner) continue;
            (r.proof.empty() ? unproven : proven) += 1;
            for (const auto& l : r.leaves) {
                if (last) CHECK(cmp32(*last, l.key) < 0);
                last = l.key;
                ++leaves;
            }
            complete_last = r.complete;
        }
        CHECK(proven >= 1);
        CHECK(unproven >= 1);
        CHECK(leaves == 400);
        CHECK(complete_last);
    }
    // The import is the clean store, the dropped row rebuilt.
    {
        auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = one.out;
        io.tmp_dir = t.dir / "tmp";
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db2, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->slots == slots);
        expect_identical(**db0, **db2, accts, root, slots, code_hashes, im->node_rows);
    }

    SECTION("a flat side that disagrees too leaves the owner incomplete") {
        auto db3 = HostDb::open(t.dir / "both.mdbx", store_options());
        REQUIRE(db3.has_value());
        REQUIRE(populate(**db3, accts, 500) == root);
        drop_row(**db3);
        {
            // A slot under the dropped row (keccak's first nibble 3), so the
            // subtree rebuilt from flat is not the one its parent names.
            std::optional<evmc::bytes32> under;
            for (uint64_t s = 0; s < 400 && !under; ++s) {
                if ((kec(ByteView{be32(1000 + s).bytes, 32}).bytes[0] >> 4) == 0x3) under = be32(1000 + s);
            }
            REQUIRE(under.has_value());
            auto wt = (*db3)->begin_write();
            REQUIRE(wt.has_value());
            evmc::bytes32 v{};
            v.bytes[31] = 0x77;  // not what the trie's leaf for this slot holds
            REQUIRE((*db3)->put_storage(*wt, big, *under, v).has_value());
            REQUIRE(wt->commit().has_value());
        }
        checkpoint::ExportOptions eo{};
        eo.range_bytes = 4096;
        eo.accounts_from_flat = true;
        eo.storage_threads = 1;
        eo.out = t.dir / "both.z6s";
        auto ex = export_checkpoint(**db3, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->owners_from_flat == 0);
        CHECK(ex->holes_from_flat == 0);
        REQUIRE(ex->incomplete.size() == 1);
        CHECK(ex->incomplete[0].first == big_owner);
        CHECK(ex->incomplete[0].second.find("row missing") != std::string::npos);
        // Nothing of the flat side went out: the owner's leaves are the walk's alone.
        size_t leaves = 0;
        for (const auto& r : ranges_of(eo.out, {}, z6s::kind::kStorRange)) {
            if (r.owner != big_owner) continue;
            CHECK_FALSE(r.proof.empty());
            leaves += r.leaves.size();
        }
        CHECK(leaves < 400);
    }
    SECTION("a flat row wrong outside the hole does not stop the hole's fill") {
        // 0x06450dee…'s shape: hundreds of flat values the trie disagrees
        // with, far from its holes. With full leaves the walk never reads
        // flat, the whole-owner rebuild would be refused, the hole's is not.
        auto opts = store_options();
        opts.stub_storage_leaves = false;
        auto db5 = HostDb::open(t.dir / "full.mdbx", opts);
        REQUIRE(db5.has_value());
        REQUIRE(populate(**db5, accts, 500) == root);
        drop_row(**db5);
        std::optional<evmc::bytes32> outside;
        for (uint64_t s = 0; s < 400 && !outside; ++s) {
            if ((kec(ByteView{be32(1000 + s).bytes, 32}).bytes[0] >> 4) != 0x3) outside = be32(1000 + s);
        }
        REQUIRE(outside.has_value());
        evmc::bytes32 truth{};
        {
            auto wt = (*db5)->begin_write();
            REQUIRE(wt.has_value());
            truth = *(*db5)->get_storage(*wt, big, *outside);
            evmc::bytes32 v{};
            v.bytes[31] = 0x77;
            REQUIRE((*db5)->put_storage(*wt, big, *outside, v).has_value());
            REQUIRE(wt->commit().has_value());
        }
        checkpoint::ExportOptions eo{};
        eo.range_bytes = 4096;
        eo.accounts_from_flat = true;
        eo.storage_threads = 1;
        eo.out = t.dir / "full.z6s";
        auto ex = export_checkpoint(**db5, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->incomplete.empty());
        CHECK(ex->holes_from_flat == 1);
        CHECK(ex->owners_from_flat == 0);
        auto db6 = HostDb::open(t.dir / "six.mdbx", store_options());
        REQUIRE(db6.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / "tmp6";
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db6, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        // The import takes the trie's word for the slot, not the wrong flat row.
        auto rt = (*db6)->begin_read();
        REQUIRE(rt.has_value());
        CHECK((*db6)->get_storage(*rt, big, *outside) == truth);
    }
    SECTION("a proven export does not fall back") {
        checkpoint::ExportOptions eo{};
        eo.range_bytes = 4096;
        eo.storage_threads = 1;
        eo.out = t.dir / "proven.z6s";
        auto ex = export_checkpoint(**db1, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->owners_from_flat == 0);
        CHECK(ex->incomplete.size() == 1);
    }
}

TEST_CASE("checkpoint: a full leaf whose flat slot lost one bit gets its preimage back", "[node][checkpoint]") {
    // impl/18 §18.3's flat-key flips: the trie's full leaf is keyed by the
    // true slot's keccak, the flat row sits under the slot with one bit
    // changed, so no flat slot hashes to the leaf. The export finds the slot
    // by hashing every one-bit change of the owner's flat slots, and the
    // import writes the flat row under the true slot.
    Temp t{"flip"};
    const auto accts = make_state(60);
    auto opts = store_options();
    opts.stub_storage_leaves = false;  // full leaves: their preimage comes from flat, not the row
    auto db1 = HostDb::open(t.dir / "one.mdbx", opts);
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    evmc::address big{};
    big.bytes[19] = 0xb1;
    const auto true_slot = be32(1000);
    evmc::bytes32 flipped = true_slot;
    flipped.bytes[15] ^= 0x08;  // bit 3, the lineage's signature
    evmc::bytes32 value{};
    {
        auto wt = (*db1)->begin_write();
        REQUIRE(wt.has_value());
        const auto v = (*db1)->get_storage(*wt, big, true_slot);
        REQUIRE(v.has_value());
        value = *v;
        REQUIRE((*db1)->put_storage(*wt, big, true_slot, evmc::bytes32{}).has_value());
        REQUIRE((*db1)->put_storage(*wt, big, flipped, value).has_value());
        REQUIRE(wt->commit().has_value());
    }

    checkpoint::ExportOptions eo{};
    eo.range_bytes = 4096;
    eo.accounts_from_flat = true;
    eo.storage_threads = 1;
    eo.out = t.dir / "flip.z6s";
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->incomplete.empty());
    {
        z6s::Reader rd;
        REQUIRE(rd.open(eo.out).has_value());
        CHECK(nlohmann::json::parse(rd.metadata())["slot_no_preimage"] == 0);
    }

    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = eo.out;
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;
    io.txn_batch_rows = 64;
    auto im = import_checkpoint(**db2, io);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == root);
    auto rt = (*db2)->begin_read();
    REQUIRE(rt.has_value());
    CHECK((*db2)->get_storage(*rt, big, true_slot) == value);
    CHECK_FALSE((*db2)->get_storage(*rt, big, flipped).has_value());
}

TEST_CASE("checkpoint: a leaf whose slot nothing holds is imported without a flat row", "[node][checkpoint]") {
    // impl/18 §18.3's two unexplained owners: a full leaf under a verified
    // root whose slot no flat row, no one-bit change of one, and no other
    // client holds. The export declares it (slot_no_preimage); the import
    // keeps the leaf in the trie so the root comes out and writes no flat row.
    Temp t{"nopre"};
    auto accts = make_state(60);
    // An account of its own with two slots far apart: PRES is one map for
    // every owner, so a slot another account also holds would be found
    // through that owner; and neither is a one-bit change of the other.
    {
        SynthAccount a{};
        a.addr.bytes[0] = 0x5e;
        a.addr.bytes[19] = 0xed;
        a.nonce = 1;
        a.balance = be32(7);
        evmc::bytes32 x{}, y{};
        for (size_t i = 0; i < 32; ++i) {
            x.bytes[i] = 0xa5;
            y.bytes[i] = 0x3c;
        }
        a.slots.emplace(x, be32(11));
        a.slots.emplace(y, be32(22));
        accts.push_back(std::move(a));
    }
    auto opts = store_options();
    opts.stub_storage_leaves = false;
    auto db1 = HostDb::open(t.dir / "one.mdbx", opts);
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    const SynthAccount* victim = &accts.back();
    const auto lost = victim->slots.begin()->first;
    {
        auto wt = (*db1)->begin_write();
        REQUIRE(wt.has_value());
        REQUIRE((*db1)->put_storage(*wt, victim->addr, lost, evmc::bytes32{}).has_value());
        REQUIRE(wt->commit().has_value());
    }
    checkpoint::ExportOptions eo{};
    eo.range_bytes = 4096;
    eo.accounts_from_flat = true;
    eo.storage_threads = 1;
    eo.out = t.dir / "nopre.z6s";
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    {
        z6s::Reader rd;
        REQUIRE(rd.open(eo.out).has_value());
        CHECK(nlohmann::json::parse(rd.metadata())["slot_no_preimage"] == 1);
    }
    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = eo.out;
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;
    io.txn_batch_rows = 64;
    auto im = import_checkpoint(**db2, io);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == root);
    auto rt = (*db2)->begin_read();
    REQUIRE(rt.has_value());
    CHECK_FALSE((*db2)->get_storage(*rt, victim->addr, lost).has_value());
    for (const auto& [slot, value] : victim->slots) {
        if (slot != lost) CHECK((*db2)->get_storage(*rt, victim->addr, slot) == value);
    }
}

TEST_CASE("checkpoint: owners the index knows by hash only get their address from the flat accounts",
          "[node][checkpoint]") {
    // A store imported without storage stubs: full storage leaves, owners
    // allocated by hash, no address. Every slot needs a preimage at import.
    Temp t{"hashonly"};
    const auto accts = make_state(80);
    auto opts = store_options();
    opts.stub_storage_leaves = false;
    auto db1 = HostDb::open(t.dir / "one.mdbx", opts);
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500, /*name_owners=*/false);
    uint64_t with_storage = 0, slots = 0;
    for (const auto& a : accts) {
        if (!a.slots.empty()) ++with_storage;
        slots += a.slots.size();
    }
    REQUIRE(with_storage > 0);
    for (const unsigned threads : {1u, 3u}) {
        checkpoint::ExportOptions eo{};
        eo.range_bytes = 4096;
        eo.accounts_from_flat = true;
        eo.storage_threads = threads;
        eo.out = t.dir / ("hashonly-" + std::to_string(threads) + ".z6s");
        auto ex = export_checkpoint(**db1, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->owners_addr_resolved == with_storage);
        CHECK(ex->owners_without_account == 0);
        {
            z6s::Reader rd;
            REQUIRE(rd.open(eo.out).has_value());
            CHECK(nlohmann::json::parse(rd.metadata())["slot_no_preimage"] == 0);
        }
        auto db2 = HostDb::open(t.dir / ("two-" + std::to_string(threads) + ".mdbx"), store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / ("tmp-" + std::to_string(threads));
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db2, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->slots == slots);
        auto rt = (*db2)->begin_read();
        REQUIRE(rt.has_value());
        for (const auto& a : accts) {
            for (const auto& [slot, value] : a.slots) CHECK((*db2)->get_storage(*rt, a.addr, slot) == value);
        }
    }
}

TEST_CASE("checkpoint: an owner allocated after the exporter opened the store is exported", "[node][checkpoint]") {
    // The release export opens the live store, then waits for a boundary head
    // while the node allocates owner ids for new contracts.
    Temp t{"lateowner"};
    auto accts = make_state(60);
    SynthAccount late{};
    late.addr.bytes[19] = 0x1a;
    late.nonce = 1;
    late.balance = be32(3);
    late.code.assign(8, 0x5b);
    late.slots.emplace(be32(4), be32(0x77));
    late.slots.emplace(be32(5), be32(0x78));
    {
        auto writer = HostDb::open(t.dir / "one.mdbx", store_options());
        REQUIRE(writer.has_value());
        (void)populate(**writer, accts, 500);
    }
    auto ro = store_options();
    ro.read_only = true;
    auto exporter = HostDb::open(t.dir / "one.mdbx", ro);
    REQUIRE(exporter.has_value());
    const uint64_t ids_at_open = (*exporter)->next_owner_id();
    accts.push_back(late);
    // The node is another process: one store handle per process.
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int rc = 1;
        try {
            auto writer = HostDb::open(t.dir / "one.mdbx", store_options());
            if (writer.has_value()) {
                (void)populate(**writer, accts, 600);
                rc = 0;
            }
        } catch (...) {
        }
        ::_exit(rc);
    }
    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    REQUIRE((WIFEXITED(status) && WEXITSTATUS(status) == 0));
    evmc::bytes32 root{};
    {
        auto rt = (*exporter)->begin_read();
        REQUIRE(rt.has_value());
        root = (*exporter)->get_meta(*rt).state_root;
        REQUIRE((*exporter)->get_meta(*rt).head == 600);
    }
    REQUIRE((*exporter)->next_owner_id() == ids_at_open);
    size_t slots = 0;
    for (const auto& a : accts) slots += a.slots.size();

    for (const unsigned threads : {1u, 3u}) {
        checkpoint::ExportOptions eo{};
        eo.range_bytes = 4096;
        eo.accounts_from_flat = true;
        eo.storage_threads = threads;
        eo.out = t.dir / ("late-" + std::to_string(threads) + ".z6s");
        auto ex = export_checkpoint(**exporter, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->block_number == 600);
        auto db2 = HostDb::open(t.dir / ("two-" + std::to_string(threads) + ".mdbx"), store_options());
        REQUIRE(db2.has_value());
        checkpoint::ImportOptions io{};
        io.in = eo.out;
        io.tmp_dir = t.dir / ("tmp-" + std::to_string(threads));
        io.sort_buffer_bytes = 16 * 1024;
        io.txn_batch_rows = 64;
        auto im = import_checkpoint(**db2, io);
        REQUIRE(im.has_value());
        CHECK(im->root_ok);
        CHECK(im->computed_root == root);
        CHECK(im->slots == slots);
        auto rt = (*db2)->begin_read();
        REQUIRE(rt.has_value());
        for (const auto& [slot, value] : late.slots) CHECK((*db2)->get_storage(*rt, late.addr, slot) == value);
    }
}

TEST_CASE("checkpoint: a flat account row whose code hash lost one bit is exported with the held one",
          "[node][checkpoint]") {
    // impl/18 §18.1's 0xdfad4074…: the flat row's code hash differs from the
    // trie's (and the chain's) in one bit, the code table holds the true one.
    // A leaf built from the row would break the state root at import.
    Temp t{"codebit"};
    const auto accts = make_state(60);
    auto db1 = HostDb::open(t.dir / "one.mdbx", store_options());
    REQUIRE(db1.has_value());
    const auto root = populate(**db1, accts, 500);
    const SynthAccount* victim = nullptr;
    for (const auto& a : accts) {
        if (!a.code.empty()) {
            victim = &a;
            break;
        }
    }
    REQUIRE(victim != nullptr);
    const auto true_hash = kec(ByteView{victim->code.data(), victim->code.size()});
    {
        auto wt = (*db1)->begin_write();
        REQUIRE(wt.has_value());
        auto row = (*db1)->get_account(*wt, victim->addr);
        REQUIRE(row.has_value());
        row->code_hash.bytes[14] ^= 0x08;
        REQUIRE((*db1)->put_account(*wt, victim->addr, *row).has_value());
        REQUIRE(wt->commit().has_value());
    }
    checkpoint::ExportOptions eo{};
    eo.range_bytes = 4096;
    eo.accounts_from_flat = true;
    eo.storage_threads = 1;
    eo.out = t.dir / "codebit.z6s";
    auto ex = export_checkpoint(**db1, eo);
    REQUIRE(ex.has_value());
    CHECK(ex->code_hashes_repaired == 1);
    CHECK(ex->codes_missing == 0);
    auto db2 = HostDb::open(t.dir / "two.mdbx", store_options());
    REQUIRE(db2.has_value());
    checkpoint::ImportOptions io{};
    io.in = eo.out;
    io.tmp_dir = t.dir / "tmp";
    io.sort_buffer_bytes = 16 * 1024;
    io.txn_batch_rows = 64;
    auto im = import_checkpoint(**db2, io);
    REQUIRE(im.has_value());
    CHECK(im->root_ok);
    CHECK(im->computed_root == root);
    auto rt = (*db2)->begin_read();
    REQUIRE(rt.has_value());
    const auto got = (*db2)->get_account(*rt, victim->addr);
    REQUIRE(got.has_value());
    CHECK(got->code_hash == true_hash);
    CHECK((*db2)->get_code(*rt, true_hash).has_value());
}

TEST_CASE("diag: the importer's range checks over one owner in one STRR chunk", "[.diag]") {
    // Every owner when Z6M_DIAG_OWNER is unset: the importer's per-owner state
    // resets at each owner change, as here.
    const char* path = std::getenv("Z6M_DIAG_STRR");
    const char* own = std::getenv("Z6M_DIAG_OWNER");
    if (path == nullptr) return;
    std::optional<evmc::bytes32> only;
    if (own != nullptr) {
        const auto ob = silkworm::from_hex(own);
        REQUIRE(ob.has_value());
        evmc::bytes32 o{};
        std::memcpy(o.bytes, ob->data(), 32);
        only = o;
    }
    const auto rs = ranges_of(path, {}, z6s::kind::kStorRange);
    std::optional<evmc::bytes32> claimed;
    evmc::bytes32 from{}, owner{};
    bool prev_unproven = false, first = true, have_owner = false;
    size_t idx = 0, failures = 0;
    for (const auto& r : rs) {
        const size_t i = idx++;
        if (only && r.owner != *only) continue;
        if (!have_owner || r.owner != owner) {
            owner = r.owner;
            have_owner = true;
            claimed.reset();
            from = evmc::bytes32{};
            prev_unproven = false;
            first = true;
        }
        evmc::bytes32 check_root = silkworm::kEmptyRoot;
        if (!r.proof.empty()) {
            const auto h = kec(ByteView{r.proof[0].data(), r.proof[0].size()});
            if (claimed && *claimed != h) std::printf("range %zu: proof root differs from the owner's\n", i);
            claimed = h;
            check_root = h;
        }
        const bool unproven = r.proof.empty();
        const auto pc = unproven ? checkpoint::check_range(r, check_root, true)
                                 : checkpoint::verify_range(r, check_root, (prev_unproven || first) ? nullptr : &from);
        if (!pc.ok) {
            ++failures;
            std::printf("owner %s ", silkworm::to_hex(ByteView{owner.bytes, 32}).c_str());
            std::printf("range %zu FAILED (%zu leaves, first %s, last %s, proof %zu, prev_unproven %d): %s\n", i,
                        r.leaves.size(), silkworm::to_hex(ByteView{r.leaves.front().key.bytes, 32}).substr(0, 14).c_str(),
                        silkworm::to_hex(ByteView{r.leaves.back().key.bytes, 32}).substr(0, 14).c_str(), r.proof.size(),
                        prev_unproven ? 1 : 0, pc.why.c_str());
            // and without the gap check, to tell the two apart
            const auto pc2 = checkpoint::verify_range(r, check_root, nullptr);
            std::printf("   without the gap check: %s\n", pc2.ok ? "ok" : pc2.why.c_str());
        }
        prev_unproven = unproven;
        first = false;
        if (!r.leaves.empty()) from = r.leaves.back().key;
        // the importer's `from` is the last key + 1
        for (int b = 31; b >= 0; --b) {
            if (++from.bytes[b] != 0) break;
        }
    }
    std::printf("checked %zu ranges, %zu failed\n", idx, failures);
}

TEST_CASE("diag: find the one-bit repair of a leaf that breaks its range", "[.diag]") {
    const char* path = std::getenv("Z6M_DIAG_STRR");
    const char* keyhex = std::getenv("Z6M_DIAG_KEY");
    if (path == nullptr || keyhex == nullptr) return;
    const auto kb = silkworm::from_hex(keyhex);
    REQUIRE(kb.has_value());
    evmc::bytes32 bad{};
    std::memcpy(bad.bytes, kb->data(), 32);
    const auto rs = ranges_of(path, {}, z6s::kind::kStorRange);
    for (size_t i = 0; i < rs.size(); ++i) {
        const auto& r = rs[i];
        size_t li = r.leaves.size();
        for (size_t j = 0; j < r.leaves.size(); ++j) {
            if (r.leaves[j].key == bad) li = j;
        }
        if (li == r.leaves.size() || r.proof.empty()) continue;
        const auto root = kec(ByteView{r.proof[0].data(), r.proof[0].size()});
        std::printf("range %zu holds the leaf (index %zu of %zu); as stored: %s\n", i, li, r.leaves.size(),
                    checkpoint::verify_range(r, root, nullptr).ok ? "ok" : "fails");
        const auto& l = r.leaves[li];
        std::printf("leaf rlp %s\n", silkworm::to_hex(ByteView{l.rlp.data(), l.rlp.size()}).c_str());
        auto trial = r;
        // one bit of the key
        for (unsigned bit = 0; bit < 256; ++bit) {
            trial.leaves[li] = l;
            trial.leaves[li].key.bytes[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
            if (li > 0 && !(trial.leaves[li - 1].key < trial.leaves[li].key)) continue;
            if (li + 1 < trial.leaves.size() && !(trial.leaves[li].key < trial.leaves[li + 1].key)) continue;
            if (checkpoint::verify_range(trial, root, nullptr).ok) {
                std::printf("REPAIR key bit %u: key %s\n", bit,
                            silkworm::to_hex(ByteView{trial.leaves[li].key.bytes, 32}).c_str());
            }
        }
        // one bit of the value RLP
        for (size_t byte = 0; byte < l.rlp.size(); ++byte) {
            for (unsigned b = 0; b < 8; ++b) {
                trial.leaves[li] = l;
                trial.leaves[li].rlp[byte] ^= static_cast<uint8_t>(1u << b);
                if (checkpoint::verify_range(trial, root, nullptr).ok) {
                    std::printf("REPAIR value byte %zu bit %u: rlp %s\n", byte, b,
                                silkworm::to_hex(ByteView{trial.leaves[li].rlp.data(), trial.leaves[li].rlp.size()}).c_str());
                }
            }
        }
    }
}

TEST_CASE("diag: find the flat slot whose keccak is a given key", "[.diag]") {
    // Z6M_DIAG_DB (opened read-only at meta Z6M_DIAG_META, as z6m_export
    // --recovery-meta), Z6M_DIAG_EXTENT, Z6M_DIAG_FIND = addr:key[,addr:key...]
    const char* dbp = std::getenv("Z6M_DIAG_DB");
    const char* find = std::getenv("Z6M_DIAG_FIND");
    if (dbp == nullptr || find == nullptr) return;
    HostDb::Options o{};
    o.read_only = true;
    if (const char* m = std::getenv("Z6M_DIAG_META")) o.recovery_meta = std::atoi(m);
    if (const char* e = std::getenv("Z6M_DIAG_EXTENT")) o.extent_dir = e;
    auto db = HostDb::open(dbp, o);
    REQUIRE(db.has_value());
    auto rt = (*db)->begin_read();
    REQUIRE(rt.has_value());
    std::string spec{find};
    size_t pos = 0;
    while (pos < spec.size()) {
        const size_t comma = spec.find(',', pos);
        const std::string item = spec.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        pos = comma == std::string::npos ? spec.size() : comma + 1;
        const auto colon = item.find(':');
        const auto ab = silkworm::from_hex(item.substr(0, colon));
        const auto kb = silkworm::from_hex(item.substr(colon + 1));
        REQUIRE(ab.has_value());
        REQUIRE(kb.has_value());
        evmc::address addr{};
        std::memcpy(addr.bytes, ab->data(), 20);
        evmc::bytes32 key{};
        std::memcpy(key.bytes, kb->data(), 32);
        uint64_t n = 0;
        bool found = false;
        REQUIRE((*db)->for_each_slot_of(*rt, addr, [&](const evmc::bytes32& slot, const evmc::bytes32& value) {
            ++n;
            if (kec(ByteView{slot.bytes, 32}) == key) {
                found = true;
                std::printf("FOUND %s key %s slot %s value %s\n", item.substr(0, colon).c_str(),
                            item.substr(colon + 1).c_str(), silkworm::to_hex(ByteView{slot.bytes, 32}).c_str(),
                            silkworm::to_hex(ByteView{value.bytes, 32}).c_str());
            }
        }).has_value());
        if (!found) std::printf("NOT FOUND %s key %s among %llu slots\n", item.substr(0, colon).c_str(),
                                item.substr(colon + 1).c_str(), static_cast<unsigned long long>(n));
    }
}

TEST_CASE("diag: find the one-bit repair of a proof node that breaks its range", "[.diag]") {
    const char* path = std::getenv("Z6M_DIAG_STRR");
    const char* which = std::getenv("Z6M_DIAG_RANGE");
    if (path == nullptr || which == nullptr) return;
    const size_t want = std::strtoull(which, nullptr, 10);
    const auto rs = ranges_of(path, {}, z6s::kind::kStorRange);
    REQUIRE(want < rs.size());
    const auto& r = rs[want];
    const auto root = kec(ByteView{r.proof[0].data(), r.proof[0].size()});
    std::printf("range %zu: %zu leaves, %zu proof nodes; as stored: %s\n", want, r.leaves.size(), r.proof.size(),
                checkpoint::verify_range(r, root, nullptr).why.c_str());
    auto trial = r;
    for (size_t k = 1; k < r.proof.size(); ++k) {  // the root node is what the account names: not a candidate
        for (size_t byte = 0; byte < r.proof[k].size(); ++byte) {
            for (unsigned b = 0; b < 8; ++b) {
                trial.proof[k] = r.proof[k];
                trial.proof[k][byte] ^= static_cast<uint8_t>(1u << b);
                if (checkpoint::verify_range(trial, root, nullptr).ok) {
                    std::printf("REPAIR proof node %zu byte %zu bit %u: %02x -> %02x, node hash %s -> %s\n", k, byte, b,
                                r.proof[k][byte], trial.proof[k][byte],
                                silkworm::to_hex(ByteView{kec(ByteView{r.proof[k].data(), r.proof[k].size()}).bytes, 32}).c_str(),
                                silkworm::to_hex(ByteView{kec(ByteView{trial.proof[k].data(), trial.proof[k].size()}).bytes, 32}).c_str());
                }
            }
        }
    }
}

TEST_CASE("diag: a range's proof graph -- missing references and orphan nodes", "[.diag]") {
    const char* path = std::getenv("Z6M_DIAG_STRR");
    const char* which = std::getenv("Z6M_DIAG_RANGE");
    if (path == nullptr || which == nullptr) return;
    const auto rs = ranges_of(path, {}, z6s::kind::kStorRange);
    auto r = rs[std::strtoull(which, nullptr, 10)];
    // Z6M_DIAG_FIX = node:byte:bit[,node:byte:bit...] applied first
    if (const char* fx = std::getenv("Z6M_DIAG_FIX")) {
        std::string f{fx};
        size_t pos = 0;
        while (pos < f.size()) {
            size_t c = f.find(',', pos);
            const std::string it = f.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
            pos = c == std::string::npos ? f.size() : c + 1;
            unsigned k = 0, byte = 0, bit = 0;
            REQUIRE(std::sscanf(it.c_str(), "%u:%u:%u", &k, &byte, &bit) == 3);
            r.proof[k][byte] ^= static_cast<uint8_t>(1u << bit);
            std::printf("applied node %u byte %u bit %u\n", k, byte, bit);
        }
        const auto root = kec(ByteView{r.proof[0].data(), r.proof[0].size()});
        std::printf("verify_range after fixes: %s\n", [&] {
            const auto pc = checkpoint::verify_range(r, root, nullptr);
            return pc.ok ? std::string{"ok"} : pc.why;
        }().c_str());
    }
    // 32-byte string items of an RLP list (branch children, extension child)
    auto refs_of = [](const Bytes& n) {
        std::vector<evmc::bytes32> out;
        ByteView v{n};
        auto h = silkworm::rlp::decode_header(v);
        if (!h || !h->list) return out;
        ByteView body = v.substr(0, h->payload_length);
        while (!body.empty()) {
            auto ih = silkworm::rlp::decode_header(body);
            if (!ih) break;
            if (!ih->list && ih->payload_length == 32) {
                evmc::bytes32 x{};
                std::memcpy(x.bytes, body.data(), 32);
                out.push_back(x);
            }
            body.remove_prefix(ih->payload_length);
        }
        return out;
    };
    std::vector<evmc::bytes32> hashes;
    for (const auto& n : r.proof) hashes.push_back(kec(ByteView{n.data(), n.size()}));
    std::set<std::string> provided, referenced;
    for (const auto& h : hashes) provided.insert(silkworm::to_hex(ByteView{h.bytes, 32}));
    std::vector<evmc::bytes32> all_refs;
    for (size_t k = 0; k < r.proof.size(); ++k) {
        for (const auto& x : refs_of(r.proof[k])) {
            referenced.insert(silkworm::to_hex(ByteView{x.bytes, 32}));
            all_refs.push_back(x);
        }
    }
    std::vector<evmc::bytes32> missing;  // referenced by a proof node, provided by none, and a hash of no leaf
    for (size_t k = 0; k < r.proof.size(); ++k) {
        std::printf("node %zu: %zu bytes, hash %s%s\n", k, r.proof[k].size(),
                    silkworm::to_hex(ByteView{hashes[k].bytes, 32}).substr(0, 16).c_str(),
                    k > 0 && !referenced.contains(silkworm::to_hex(ByteView{hashes[k].bytes, 32})) ? "  ORPHAN" : "");
    }
    // Only the references on the boundary paths matter; print every unprovided one and let the reader judge.
    size_t unprovided = 0;
    for (const auto& x : all_refs) {
        if (!provided.contains(silkworm::to_hex(ByteView{x.bytes, 32}))) ++unprovided;
    }
    std::printf("%zu child references not provided by the proof (subtrees off the paths, normally)\n", unprovided);
    // Orphans against every unprovided reference: one and two bits.
    for (size_t k = 1; k < r.proof.size(); ++k) {
        if (referenced.contains(silkworm::to_hex(ByteView{hashes[k].bytes, 32}))) continue;
        std::set<std::string> targets;
        for (const auto& x : all_refs) {
            if (!provided.contains(silkworm::to_hex(ByteView{x.bytes, 32}))) targets.insert(silkworm::to_hex(ByteView{x.bytes, 32}));
        }
        Bytes t = r.proof[k];
        const size_t bits = t.size() * 8;
        for (size_t i = 0; i < bits; ++i) {
            t[i / 8] ^= static_cast<uint8_t>(1u << (i % 8));
            if (targets.contains(silkworm::to_hex(ByteView{kec(ByteView{t.data(), t.size()}).bytes, 32}))) {
                std::printf("node %zu repairs with ONE bit: byte %zu bit %zu\n", k, i / 8, i % 8);
            }
            for (size_t j = i + 1; j < bits; ++j) {
                t[j / 8] ^= static_cast<uint8_t>(1u << (j % 8));
                if (targets.contains(silkworm::to_hex(ByteView{kec(ByteView{t.data(), t.size()}).bytes, 32}))) {
                    std::printf("node %zu repairs with TWO bits: byte %zu bit %zu, byte %zu bit %zu\n", k, i / 8, i % 8, j / 8, j % 8);
                }
                t[j / 8] ^= static_cast<uint8_t>(1u << (j % 8));
            }
            t[i / 8] ^= static_cast<uint8_t>(1u << (i % 8));
        }
    }
}

TEST_CASE("diag: the storage pass's CPU stages over one STRR chunk", "[.diag]") {
    // Where the importer's storage pass spends its time, stage by stage, on
    // one chunk and one core: decode, the range proof check, the keccak that
    // binds a slot to its leaf (of the key here; the same 32-byte input), the
    // trie hashing with no row written, and, with Z6M_DIAG_DB naming a scratch
    // store that does not exist yet, the rows written as the importer writes
    // them. Which of these a pool of workers could take decides the design.
    const char* path = std::getenv("Z6M_DIAG_STRR");
    if (path == nullptr) return;
    const char* dbp = std::getenv("Z6M_DIAG_DB");
    using clk = std::chrono::steady_clock;
    auto secs = [](clk::duration d) { return std::chrono::duration<double>(d).count(); };

    z6s::Reader rd;
    REQUIRE(rd.open(path).has_value());
    const auto* sec = rd.find(z6s::kind::kStorRange);
    REQUIRE(sec != nullptr);

    // Z6M_DIAG_RANGES caps the ranges read, for a short profile.
    const char* cap = std::getenv("Z6M_DIAG_RANGES");
    const size_t max_ranges = cap != nullptr ? std::strtoull(cap, nullptr, 10) : SIZE_MAX;
    std::vector<Range> rs;
    auto t = clk::now();
    {
        z6s::RecordCursor cur{rd.body(*sec)};
        while (rs.size() < max_ranges) {
            auto rec = cur.next();
            if (!rec) break;
            auto r = decode_range(*rec, true);
            REQUIRE(r.has_value());
            rs.push_back(std::move(*r));
        }
        REQUIRE_FALSE(cur.truncated());
    }
    const double t_decode = secs(clk::now() - t);

    size_t leaves = 0, owners = 0;
    t = clk::now();
    {
        evmc::bytes32 owner{}, from{};
        bool have_owner = false, prev_unproven = false;
        for (const auto& r : rs) {
            if (!have_owner || r.owner != owner) {
                owner = r.owner;
                have_owner = true;
                from = evmc::bytes32{};
                prev_unproven = false;
                ++owners;
            }
            const evmc::bytes32 root =
                r.proof.empty() ? silkworm::kEmptyRoot : kec(ByteView{r.proof[0].data(), r.proof[0].size()});
            const bool unproven = r.proof.empty();
            // A chunk can begin inside an owner, whose previous key is in the
            // chunk before: the first range is checked without the gap check.
            const bool gap_check = !prev_unproven && &r != &rs.front();
            const auto pc = unproven ? check_range(r, root, true) : verify_range(r, root, gap_check ? &from : nullptr);
            CHECK(pc.ok);
            prev_unproven = unproven;
            if (!r.leaves.empty()) {
                from = r.leaves.back().key;
                for (int b = 31; b >= 0; --b) {
                    if (++from.bytes[b] != 0) break;
                }
            }
            leaves += r.leaves.size();
        }
    }
    const double t_verify = secs(clk::now() - t);

    t = clk::now();
    uint8_t sink = 0;
    for (const auto& r : rs) {
        for (const auto& l : r.leaves) sink ^= kec(ByteView{l.key.bytes, 32}).bytes[0];
    }
    const double t_bind = secs(clk::now() - t);

    size_t rows = 0;
    t = clk::now();
    {
        BulkTrieBuilder hb{[&](const evmc::bytes32&, std::span<const uint8_t>, const evmc::bytes32&, ByteView) {
                               ++rows;
                               return true;
                           },
                           evmc::bytes32{}};
        evmc::bytes32 owner{};
        bool have_owner = false;
        for (const auto& r : rs) {
            if (!have_owner || r.owner != owner) {
                if (have_owner) REQUIRE(hb.finish().has_value());
                owner = r.owner;
                have_owner = true;
                hb.reset(owner);
            }
            for (const auto& l : r.leaves) hb.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
        }
        if (have_owner) REQUIRE(hb.finish().has_value());
    }
    const double t_hash = secs(clk::now() - t);

    double t_write = 0;
    if (dbp != nullptr) {
        REQUIRE_FALSE(std::filesystem::exists(dbp));
        HostDb::Options o{};
        o.exclusive = true;
        o.write_hash_nodes = false;
        o.stub_storage_leaves = true;
        auto db = HostDb::open(dbp, o);
        REQUIRE(db.has_value());
        HostDb& d = **db;
        // Each leaf's preimage is a stand-in (its own key): the stub is
        // written either way, which is the cost being measured.
        std::optional<HostDb::Txn> txn;
        size_t n = 0;
        auto get = [&]() -> HostDb::Txn& {
            if (!txn) txn.emplace(std::move(*d.begin_write()));
            return *txn;
        };
        PreimageMap pre;
        t = clk::now();
        // As the importer's writer: a leaf's preimage is dropped once its row is in.
        BulkTrieBuilder hb{[&](const evmc::bytes32& o2, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
                               LeafView leaf{};
                               evmc::bytes32 key{};
                               const bool is_leaf = parse_leaf(rlp, leaf) && leaf_full_key(p, leaf, key);
                               if (!d.put_node_at(get(), o2, p, h, rlp, pre)) return false;
                               if (is_leaf) pre.erase_slot(o2, key);
                               if (++n % 2'000'000 == 0) {
                                   REQUIRE(txn->commit().has_value());
                                   txn.reset();
                               }
                               return true;
                           },
                           evmc::bytes32{}};
        evmc::bytes32 owner{};
        bool have_owner = false;
        uint64_t oid = 0;
        for (const auto& r : rs) {
            if (!have_owner || r.owner != owner) {
                if (have_owner) REQUIRE(hb.finish().has_value());
                pre.clear();
                owner = r.owner;
                have_owner = true;
                evmc::address a{};
                std::memcpy(a.bytes, &++oid, sizeof(oid));
                REQUIRE(d.put_owner(get(), a).has_value());
                hb.reset(owner);
            }
            for (const auto& l : r.leaves) {
                pre.add_slot_hashed(owner, l.key, l.key);
                hb.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
            }
        }
        if (have_owner) REQUIRE(hb.finish().has_value());
        if (txn) REQUIRE(txn->commit().has_value());
        t_write = secs(clk::now() - t) - t_hash;  // the hashing again is in there
    }

    std::printf("ranges %zu, owners %zu, leaves %zu, rows %zu (sink %u)\n", rs.size(), owners, leaves, rows, sink);
    std::printf("decode %.1f s, verify %.1f s, bind keccak %.1f s, trie hash %.1f s, row writes %.1f s\n", t_decode,
                t_verify, t_bind, t_hash, t_write);
}

TEST_CASE("diag: the state root of a chunk directory's account section", "[.diag]") {
    // The importer's last check, ahead of time: every ACCR leaf, streamed in
    // order into a trie with no rows written; its root against the header's.
    const char* dir = std::getenv("Z6M_DIAG_DIR");
    if (dir == nullptr) return;
    const Manifest man{dir};
    BulkTrieBuilder hb{[](const evmc::bytes32&, std::span<const uint8_t>, const evmc::bytes32&, ByteView) { return true; },
                       evmc::bytes32{}};
    evmc::bytes32 last{}, header_root{};
    bool have_last = false;
    uint64_t n = 0;
    for (const auto& e : man.by_kind.at(std::string{z6s::kind::kAcctRange})) {
        z6s::Reader rd;
        REQUIRE(rd.open(std::filesystem::path{dir} / e["path"].get<std::string>()).has_value());
        header_root = rd.header().state_root;
        z6s::RecordCursor cur{rd.body(*rd.find(z6s::kind::kAcctRange))};
        while (auto rec = cur.next()) {
            auto r = decode_range(*rec, false);
            REQUIRE(r.has_value());
            for (const auto& l : r->leaves) {
                if (have_last) REQUIRE(cmp32(last, l.key) < 0);
                last = l.key;
                have_last = true;
                hb.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
                ++n;
            }
        }
        REQUIRE_FALSE(cur.truncated());
    }
    const auto root = hb.finish();
    REQUIRE(root.has_value());
    std::printf("accounts %llu, computed root %s, header root %s: %s\n", static_cast<unsigned long long>(n),
                silkworm::to_hex(ByteView{root->bytes, 32}).c_str(), silkworm::to_hex(ByteView{header_root.bytes, 32}).c_str(),
                *root == header_root ? "MATCH" : "MISMATCH");
}

#endif  // HOST_EXEC
