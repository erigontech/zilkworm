// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Leaf stubs (leaf_stub.hpp): a leaf row that holds the key's preimage and is
// rebuilt from the flat row on read. The checks that matter: the rebuilt RLP
// is byte-identical to what the trie hashed, every write path that can know
// a preimage stores the stub, the undo journal moves stubs verbatim, and a
// flat row the trie disagrees with is caught rather than served.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <bit>
#include <cstring>
#include <filesystem>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/leaf_stub.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_stub_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open(bool storage_stubs = false, bool verify = true) const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 8;
        o.write_hash_nodes = false;
        o.stub_account_leaves = true;
        o.stub_storage_leaves = storage_stubs;
        o.verify_stub_reads = verify;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

evmc::bytes32 kec(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

evmc::address addr_of(uint8_t n) {
    evmc::address a{};
    a.bytes[19] = n;
    a.bytes[0] = static_cast<uint8_t>(n * 7 + 1);
    return a;
}

//! What the fold writes for this leaf: encode_leaf over the remaining path.
Bytes leaf_rlp(const evmc::bytes32& hashed_key, size_t depth, ByteView value) {
    const auto nibs = ::zilkworm::nibbles64::from_bytes32(hashed_key);
    ::zilkworm::LeafNode l{};
    l.path.len = static_cast<uint8_t>(64 - depth);
    std::memcpy(l.path.nib.data(), nibs.nib.data() + depth, 64 - depth);
    l.value = value;
    return Bytes{::zilkworm::encode_leaf(l)};  // a view of the encoder's buffer
}

Bytes account_leaf(const evmc::address& a, const AccountRow& row, size_t depth) {
    const auto value = row.to_pod(a).rlp(row.storage_root);
    return leaf_rlp(kec(ByteView{a.bytes, 20}), depth, ByteView{value});
}

Bytes storage_leaf(const evmc::bytes32& slot, const evmc::bytes32& value, size_t depth) {
    Bytes v;
    silkworm::rlp::encode(v, silkworm::zeroless_view(ByteView{value.bytes, 32}));
    return leaf_rlp(kec(ByteView{slot.bytes, 32}), depth, ByteView{v});
}

//! A 17-item list that is not a leaf: two hash children, the rest empty.
Bytes some_branch(const evmc::bytes32& c0, const evmc::bytes32& c1, unsigned s0, unsigned s1) {
    Bytes out;
    out.push_back(0xf8);
    out.push_back(static_cast<uint8_t>(2 * 33 + 15));
    for (unsigned i = 0; i < 17; ++i) {
        if (i == s0 || i == s1) {
            out.push_back(0xa0);
            const auto& c = i == s0 ? c0 : c1;
            out.append(c.bytes, c.bytes + 32);
        } else {
            out.push_back(0x80);
        }
    }
    return out;
}

BlockWriteSet::NodePut put_at(const evmc::bytes32& owner, std::initializer_list<uint8_t> path,
                              const Bytes& rlp) {
    BlockWriteSet::NodePut np{};
    np.owner = owner;
    np.hash = kec(ByteView{rlp});
    np.rlp = rlp;
    np.path_len = static_cast<uint8_t>(path.size());
    size_t i = 0;
    for (uint8_t n : path) np.path[i++] = n;
    return np;
}

BlockWriteSet block(uint64_t n) {
    BlockWriteSet s{};
    s.number = n;
    s.block_hash.bytes[31] = static_cast<uint8_t>(n);
    s.header.number = n;
    return s;
}

}  // namespace

TEST_CASE("a stub rebuilds the leaf RLP the trie hashed", "[node][stub]") {
    const auto a = addr_of(3);
    AccountRow row{};
    row.nonce = 7;
    row.balance = intx::uint256{1} << 70;
    row.code_hash.bytes[0] = 0xcc;
    row.storage_root.bytes[0] = 0x55;
    const auto hk = kec(ByteView{a.bytes, 20});

    for (size_t depth : {size_t{0}, size_t{1}, size_t{7}, size_t{8}, size_t{9}, size_t{63}}) {
        const Bytes want = account_leaf(a, row, depth);
        uint8_t buf[kLeafRlpMax];
        const size_t n = synth_account_leaf(hk, depth, row, buf);
        REQUIRE(n == want.size());
        CHECK(std::memcmp(buf, want.data(), n) == 0);

        LeafView leaf{};
        REQUIRE(parse_leaf(ByteView{buf, n}, leaf));
        CHECK(leaf.plen == 64 - depth);
        const auto nibs = ::zilkworm::nibbles64::from_bytes32(hk);
        evmc::bytes32 key{};
        REQUIRE(leaf_full_key({nibs.nib.data(), depth}, leaf, key));
        CHECK(key == hk);
    }

    SECTION("an empty account still encodes its two hashes") {
        AccountRow eoa{};
        const Bytes want = account_leaf(a, eoa, 8);
        uint8_t buf[kLeafRlpMax];
        const size_t n = synth_account_leaf(hk, 8, eoa, buf);
        REQUIRE(n == want.size());
        CHECK(std::memcmp(buf, want.data(), n) == 0);
    }

    SECTION("storage values are zeroless and double-encoded") {
        evmc::bytes32 slot{};
        slot.bytes[31] = 5;
        for (uint8_t v : {uint8_t{0x01}, uint8_t{0x7f}, uint8_t{0x80}, uint8_t{0xff}}) {
            evmc::bytes32 value{};
            value.bytes[31] = v;
            value.bytes[20] = static_cast<uint8_t>(v / 3);
            const Bytes want = storage_leaf(slot, value, 6);
            uint8_t buf[kLeafRlpMax];
            const size_t n = synth_storage_leaf(kec(ByteView{slot.bytes, 32}), 6, value, buf);
            REQUIRE(n == want.size());
            CHECK(std::memcmp(buf, want.data(), n) == 0);
        }
    }

    SECTION("a branch is not a leaf") {
        LeafView leaf{};
        CHECK_FALSE(parse_leaf(ByteView{some_branch(hk, hk, 1, 2)}, leaf));
        // Nor an extension: same shape, flag without the leaf bit.
        Bytes ext = account_leaf(a, row, 8);
        REQUIRE(parse_leaf(ByteView{ext}, leaf));
        // Flip the hp flag nibble: 0x2x/0x3x -> 0x0x/0x1x.
        ext[2] = static_cast<uint8_t>(ext[2] & 0x1f);
        CHECK_FALSE(parse_leaf(ByteView{ext}, leaf));
    }
}

TEST_CASE("stub_payload chooses by preimage and owner", "[node][stub]") {
    const auto a = addr_of(4);
    AccountRow row{};
    row.nonce = 1;
    const auto hk = kec(ByteView{a.bytes, 20});
    const auto nibs = ::zilkworm::nibbles64::from_bytes32(hk);
    const Bytes rlp = account_leaf(a, row, 8);

    PreimageMap pre;
    Bytes out;
    CHECK(stub_payload(evmc::bytes32{}, {nibs.nib.data(), 8}, ByteView{rlp}, pre, false, out) ==
          StubKind::kNone);
    CHECK(out == rlp);

    pre.add_account(a);
    REQUIRE(stub_payload(evmc::bytes32{}, {nibs.nib.data(), 8}, ByteView{rlp}, pre, false, out) ==
            StubKind::kAccount);
    REQUIRE(out.size() == 21);
    CHECK(out[0] == kStubAccount);
    CHECK(std::memcmp(out.data() + 1, a.bytes, 20) == 0);

    // The row's path and the leaf's path must add up to the key, or it is not
    // this leaf: at depth 7 the same RLP names a different key.
    CHECK(stub_payload(evmc::bytes32{}, {nibs.nib.data(), 7}, ByteView{rlp}, pre, false, out) ==
          StubKind::kNone);

    // Harvesting a stub gives the preimage back.
    PreimageMap again;
    Bytes stub_bytes{kStubAccount};
    stub_bytes.append(a.bytes, 20);
    again.harvest(evmc::bytes32{}, ByteView{stub_bytes});
    REQUIRE(again.account(hk) != nullptr);
    CHECK(*again.account(hk) == a);

    SECTION("storage: owner-scoped, and only when allowed") {
        evmc::bytes32 slot{};
        slot.bytes[31] = 9;
        evmc::bytes32 value{};
        value.bytes[31] = 1;
        const auto owner = kec(ByteView{a.bytes, 20});
        const auto hs = kec(ByteView{slot.bytes, 32});
        const auto snibs = ::zilkworm::nibbles64::from_bytes32(hs);
        const Bytes srlp = storage_leaf(slot, value, 5);
        PreimageMap sp;
        sp.add_slot(owner, slot);
        CHECK(stub_payload(owner, {snibs.nib.data(), 5}, ByteView{srlp}, sp, false, out) ==
              StubKind::kNone);
        REQUIRE(stub_payload(owner, {snibs.nib.data(), 5}, ByteView{srlp}, sp, true, out) ==
                StubKind::kStorage);
        REQUIRE(out.size() == 33);
        CHECK(out[0] == kStubStorage);
        // Another owner's trie does not see this slot.
        evmc::bytes32 other = owner;
        other.bytes[0] ^= 1;
        CHECK(stub_payload(other, {snibs.nib.data(), 5}, ByteView{srlp}, sp, true, out) ==
              StubKind::kNone);
    }
}

TEST_CASE("HostDb stores a leaf as a stub and serves the exact RLP", "[node][stub][hostdb]") {
    TempDb tmp{"roundtrip"};
    auto db = tmp.open(/*storage_stubs=*/true);
    const auto a = addr_of(5);
    AccountRow row{};
    row.nonce = 3;
    row.balance = 12345;
    const auto hk = kec(ByteView{a.bytes, 20});
    const auto nibs = ::zilkworm::nibbles64::from_bytes32(hk);
    const Bytes want = account_leaf(a, row, 8);
    const auto want_hash = kec(ByteView{want});
    const std::span<const uint8_t> pos{nibs.nib.data(), 8};
    const auto c = addr_of(6);
    const auto cnibs = ::zilkworm::nibbles64::from_bytes32(kec(ByteView{c.bytes, 20}));
    const Bytes cwant = account_leaf(c, row, 7);
    const std::span<const uint8_t> cpos{cnibs.nib.data(), 7};

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_account(*w, a, row).has_value());
        REQUIRE(db->put_account(*w, c, row).has_value());
        PreimageMap pre;
        pre.add_account(a);
        REQUIRE(db->put_node_at(*w, evmc::bytes32{}, pos, want_hash, ByteView{want}, pre).has_value());
        // Without a preimage anywhere -- not in the map, not at a child row --
        // a leaf is written in full.
        PreimageMap none;
        REQUIRE(db->put_node_at(*w, evmc::bytes32{}, cpos, kec(ByteView{cwant}), ByteView{cwant}, none)
                    .has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto raw = db->get_node_row_raw(*r, evmc::bytes32{}, pos);
        REQUIRE(raw.has_value());
        REQUIRE(raw->size() == kRowHash + 21);
        CHECK((*raw)[kRowHash] == kStubAccount);

        auto full = db->get_node_row_raw(*r, evmc::bytes32{}, cpos);
        REQUIRE(full.has_value());
        CHECK(full->size() == kRowHash + cwant.size());
        auto cnode = db->get_node_at(*r, evmc::bytes32{}, cpos);
        REQUIRE(cnode.has_value());
        const auto served = db->node_at(*r, evmc::bytes32{}, cpos);
        REQUIRE(served.has_value());
        CHECK(served->second == cnode->second);
        CHECK(cnode->second == ByteView{cwant});

        auto node = db->get_node_at(*r, evmc::bytes32{}, pos);
        REQUIRE(node.has_value());
        CHECK(node_hash_matches(node->first, want_hash));
        CHECK(node->second == ByteView{want});
        // Views live as long as the transaction: a second read must not move
        // the first.
        auto node2 = db->get_node_at(*r, evmc::bytes32{}, pos);
        REQUIRE(node2.has_value());
        CHECK(node->second == ByteView{want});
        CHECK(node2->second == ByteView{want});
        CHECK(r->scratch_bytes() == 2 * kLeafRlpMax);
    }
    auto st = db->stub_stats();
    CHECK(st.leaves_stubbed == 1);
    CHECK(st.leaves_full_no_preimage == 1);
    CHECK(st.stub_reads == 2);
    CHECK(st.stub_hash_bad == 0);
    CHECK(st.stub_unresolved == 0);

    SECTION("a flat row the trie disagrees with is refused, not served") {
        {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            AccountRow changed = row;
            changed.balance = 1;
            REQUIRE(db->put_account(*w, a, changed).has_value());
            REQUIRE(w->commit().has_value());
        }
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK_FALSE(db->get_node_at(*r, evmc::bytes32{}, pos).has_value());
        CHECK(db->stub_stats().stub_hash_bad == 1);
        // A row that is there and not served is the store's damage; no row at all is an absent node.
        const auto dbad = db->node_at(*r, evmc::bytes32{}, pos);
        REQUIRE_FALSE(dbad.has_value());
        CHECK(dbad.error() == ::zilkworm::TrieFault::corrupt);
        const auto dnone = db->node_at(*r, evmc::bytes32{}, std::span<const uint8_t>{nibs.nib.data(), 3});
        REQUIRE_FALSE(dnone.has_value());
        CHECK(dnone.error() == ::zilkworm::TrieFault::absent);
        DbHostBackend be{*db, *r};
        const auto bad = be.node_at(evmc::bytes32{}, pos);
        REQUIRE_FALSE(bad.has_value());
        CHECK(bad.error() == ::zilkworm::TrieFault::corrupt);
        const auto none = be.node_at(evmc::bytes32{}, std::span<const uint8_t>{nibs.nib.data(), 3});
        REQUIRE_FALSE(none.has_value());
        CHECK(none.error() == ::zilkworm::TrieFault::absent);
    }

    SECTION("a storage stub goes through the owners index") {
        evmc::bytes32 slot{};
        slot.bytes[31] = 0x42;
        evmc::bytes32 value{};
        value.bytes[30] = 0x01;
        const auto owner = hk;
        const auto hs = kec(ByteView{slot.bytes, 32});
        const auto snibs = ::zilkworm::nibbles64::from_bytes32(hs);
        const Bytes swant = storage_leaf(slot, value, 6);
        const std::span<const uint8_t> spos{snibs.nib.data(), 6};
        {
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->put_owner(*w, a).has_value());
            REQUIRE(db->put_storage(*w, a, slot, value).has_value());
            PreimageMap pre;
            pre.add_slot(owner, slot);
            REQUIRE(db->put_node_at(*w, owner, spos, kec(ByteView{swant}), ByteView{swant}, pre)
                        .has_value());
            REQUIRE(w->commit().has_value());
        }
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_owner(*r, owner) == a);
        auto raw = db->get_node_row_raw(*r, owner, spos);
        REQUIRE(raw.has_value());
        REQUIRE(raw->size() == kRowHash + 33);
        CHECK((*raw)[kRowHash] == kStubStorage);
        auto node = db->get_node_at(*r, owner, spos);
        REQUIRE(node.has_value());
        CHECK(node->second == ByteView{swant});
    }
}

TEST_CASE("commit_block journals stub rows verbatim and unwind restores them",
          "[node][stub][hostdb]") {
    TempDb tmp{"unwind"};
    auto db = tmp.open();
    const auto a = addr_of(9);
    AccountRow r1{};
    r1.nonce = 1;
    AccountRow r2{};
    r2.nonce = 2;
    const Bytes l1 = account_leaf(a, r1, 0);  // a one-account trie: the root is the leaf
    const Bytes l2 = account_leaf(a, r2, 0);

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(1);
        s.accounts.emplace_back(a, r1);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, l1));
        s.state_root = s.nodes_put[0].hash;
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(2);
        s.accounts.emplace_back(a, r2);
        s.undo.accounts.emplace_back(a, r1);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, l2));
        s.state_root = s.nodes_put[0].hash;
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto raw = db->get_node_row_raw(*r, evmc::bytes32{}, {});
        REQUIRE(raw.has_value());
        CHECK(raw->size() == kRowHash + 21);
        auto node = db->get_node_at(*r, evmc::bytes32{}, {});
        REQUIRE(node.has_value());
        CHECK(node->second == ByteView{l2});
        // The journal kept block 1's row as stored, 21 bytes, not 100.
        auto u = db->get_undo(*r, 2);
        REQUIRE(u.has_value());
        REQUIRE(u->nodes.size() == 1);
        CHECK(u->nodes[0].present);
        CHECK(u->nodes[0].raw.size() == kRowHash + 21);
        evmc::bytes32 jh{};
        std::memcpy(jh.bytes, u->nodes[0].raw.data(), kRowHash);
        CHECK(node_hash_matches(jh, kec(ByteView{l1})));
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_account(*r, a) == r1);
    auto raw = db->get_node_row_raw(*r, evmc::bytes32{}, {});
    REQUIRE(raw.has_value());
    CHECK(raw->size() == kRowHash + 21);
    auto node = db->get_node_at(*r, evmc::bytes32{}, {});
    REQUIRE(node.has_value());
    CHECK(node_hash_matches(node->first, kec(ByteView{l1})));
    CHECK(node->second == ByteView{l1});
    CHECK(db->stub_stats().stub_hash_bad == 0);
}

TEST_CASE("a displaced leaf keeps its stub and a lifted one finds it by probing",
          "[node][stub][hostdb]") {
    TempDb tmp{"displace"};
    auto db = tmp.open();
    const auto a = addr_of(10);
    const auto ha = kec(ByteView{a.bytes, 20});
    const auto na = ::zilkworm::nibbles64::from_bytes32(ha);
    // Any second account whose key starts with a different nibble.
    evmc::address b{};
    evmc::bytes32 hb{};
    for (uint8_t i = 11;; ++i) {
        b = addr_of(i);
        hb = kec(ByteView{b.bytes, 20});
        if ((hb.bytes[0] >> 4) != (ha.bytes[0] >> 4)) break;
    }
    const auto nb = ::zilkworm::nibbles64::from_bytes32(hb);
    AccountRow ra{};
    ra.nonce = 1;
    AccountRow rb{};
    rb.nonce = 2;

    // Block 1: a alone, the leaf at the root.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(1);
        s.accounts.emplace_back(a, ra);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, account_leaf(a, ra, 0)));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    // Block 2: b arrives. The root becomes a branch; a's leaf moves to depth 1
    // with its value unchanged, so a is NOT in the block's account writes --
    // the only place its preimage can come from is the row being overwritten.
    const Bytes la1 = account_leaf(a, ra, 1);
    const Bytes lb1 = account_leaf(b, rb, 1);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(2);
        s.accounts.emplace_back(b, rb);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {na.nib[0]}, la1));
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {nb.nib[0]}, lb1));
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {},
                                     some_branch(kec(ByteView{la1}), kec(ByteView{lb1}), na.nib[0],
                                                 nb.nib[0])));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto rawa = db->get_node_row_raw(*r, evmc::bytes32{}, {na.nib.data(), 1});
        auto rawb = db->get_node_row_raw(*r, evmc::bytes32{}, {nb.nib.data(), 1});
        REQUIRE(rawa.has_value());
        REQUIRE(rawb.has_value());
        CHECK(rawa->size() == kRowHash + 21);
        CHECK(rawb->size() == kRowHash + 21);
        auto nodea = db->get_node_at(*r, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(nodea.has_value());
        CHECK(nodea->second == ByteView{la1});
        const auto st = db->stub_stats();
        CHECK(st.leaves_stubbed == 3);
        CHECK(st.leaves_full_no_preimage == 0);
        CHECK(st.leaves_probed == 0);
    }
    // Block 3: b is deleted and a's leaf is lifted back to the root. Its old
    // row at depth 1 is left behind (nothing deletes stale positions), which
    // is exactly where the write looks for the preimage.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(3);
        s.accounts.emplace_back(b, std::nullopt);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, account_leaf(a, ra, 0)));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    auto r = db->begin_read();
    REQUIRE(r.has_value());
    auto raw = db->get_node_row_raw(*r, evmc::bytes32{}, {});
    REQUIRE(raw.has_value());
    CHECK(raw->size() == kRowHash + 21);
    auto node = db->get_node_at(*r, evmc::bytes32{}, {});
    REQUIRE(node.has_value());
    CHECK(node->second == ByteView{account_leaf(a, ra, 0)});
    const auto st = db->stub_stats();
    CHECK(st.leaves_stubbed == 4);
    CHECK(st.leaves_full_no_preimage == 0);
    CHECK(st.leaves_probed == 1);
    CHECK(st.stub_hash_bad == 0);
}

TEST_CASE("owner ids: allocated on first write, permanent, and never published by an aborted transaction",
          "[node][stub][hostdb]") {
    TempDb tmp{"owners"};
    auto db = tmp.open(/*storage_stubs=*/true);
    const auto a = addr_of(5), b = addr_of(6);
    const auto ha = kec(ByteView{a.bytes, 20});
    const auto hb = kec(ByteView{b.bytes, 20});
    CHECK(db->next_owner_id() == 1);
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK_FALSE(db->owner_id(*r, ha).has_value());
        CHECK(db->owner_id(*r, evmc::bytes32{}) == kAccountTrieId);
        CHECK_FALSE(db->get_node_row_raw(*r, ha, {}).has_value());
    }
    // An aborted transaction leaves no id behind: not in the table, not in the cache.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto id = db->ensure_owner(*w, a);
        REQUIRE(id.has_value());
        CHECK(*id == 1);
        CHECK(db->owner_id(*w, ha) == 1);  // visible to the transaction that allocated it
        w->abort();
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK_FALSE(db->owner_id(*r, ha).has_value());
    }
    // Committed: the counter moved on (ids are never reused in a process), the
    // address is recorded both ways, and the meta counter follows.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto id = db->ensure_owner(*w, a);
        REQUIRE(id.has_value());
        CHECK(*id == 2);
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->owner_id(*r, ha) == 2);
        auto o = db->owner_by_id(*r, 2);
        REQUIRE(o.has_value());
        CHECK(o->hashed == ha);
        CHECK(o->has_addr);
        CHECK(o->addr == a);
        CHECK(db->get_owner(*r, ha) == a);
        CHECK(db->get_meta(*r).next_owner_id == 3);
    }
    // A trie written by its keccak alone gets an id without an address, so its
    // rows are reachable but a storage stub there cannot resolve; naming the
    // address later completes the entry under the same id.
    const Bytes fake_branch{0xc1, 0x80};
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_node_at(*w, hb, {}, kec(ByteView{fake_branch}), ByteView{fake_branch}).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->owner_id(*r, hb) == 3);
        CHECK_FALSE(db->get_owner(*r, hb).has_value());
        auto o = db->owner_by_id(*r, 3);
        REQUIRE(o.has_value());
        CHECK(o->hashed == hb);
        CHECK_FALSE(o->has_addr);
        auto raw = db->get_node_row_raw(*r, hb, {});
        REQUIRE(raw.has_value());
        CHECK(raw->size() == kRowHash + fake_branch.size());
        auto cur = db->node_cursor(*r);
        REQUIRE(cur.has_value());
        REQUIRE(cur->seek(hb, {}));
        CHECK(cur->owner() == hb);
        CHECK(cur->owner_id() == 3);
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_owner(*w, b).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->owner_id(*r, hb) == 3);
        CHECK(db->get_owner(*r, hb) == b);
    }
    // Reopen: the counter reloads from the table; a deleted account keeps its id.
    db.reset();
    db = tmp.open(true);
    CHECK(db->next_owner_id() == 4);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->del_account(*w, a).has_value());
        auto id = db->ensure_owner(*w, a);
        REQUIRE(id.has_value());
        CHECK(*id == 2);
        REQUIRE(w->commit().has_value());
    }
}

TEST_CASE("HostDb with an extent region: account-trie rows below k live in the region, through commit, unwind and reopen",
          "[node][stub][hostdb][extent]") {
    TempDb tmp{"extent"};
    const auto edir = tmp.path.parent_path() / (tmp.path.filename().string() + "-ext");
    std::error_code ec;
    std::filesystem::remove_all(edir, ec);
    auto open = [&](bool read_only = false) {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 8;
        o.write_hash_nodes = false;
        o.stub_account_leaves = true;
        o.verify_stub_reads = true;
        o.extent_dir = edir;
        o.extent_k = 1;  // every row with a path of one nibble or more
        o.extent_checkpoint_every = 2;
        o.read_only = read_only;
        auto db = HostDb::open(tmp.path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    };
    auto db = open();
    CHECK(db->extent_k() == 1);
    REQUIRE(db->extent_region() != nullptr);

    const auto a = addr_of(1), b = addr_of(2);
    AccountRow ra{}, rb{};
    ra.nonce = 1;
    rb.nonce = 2;
    const auto na = ::zilkworm::nibbles64::from_bytes32(kec(ByteView{a.bytes, 20}));
    const auto nb = ::zilkworm::nibbles64::from_bytes32(kec(ByteView{b.bytes, 20}));
    REQUIRE(na.nib[0] != nb.nib[0]);
    const Bytes la = account_leaf(a, ra, 1), lb = account_leaf(b, rb, 1);
    const Bytes root = some_branch(kec(ByteView{la}), kec(ByteView{lb}), na.nib[0], nb.nib[0]);
    // Block 1: two leaves at depth 1 (region) under a root branch (nodes_p).
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(1);
        s.accounts.emplace_back(a, ra);
        s.accounts.emplace_back(b, rb);
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {na.nib[0]}, la));
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {nb.nib[0]}, lb));
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, root));
        // Visible inside the transaction before it commits.
        REQUIRE(db->commit_block(*w, s).has_value());
        auto pending = db->get_node_row_raw(*w, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(pending.has_value());
        CHECK(pending->size() == kRowHash + 21);
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto rowa = db->get_node_at(*r, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(rowa.has_value());
        CHECK(rowa->second == ByteView{la});
        CHECK(node_hash_matches(rowa->first, kec(ByteView{la})));
        auto rootrow = db->get_node_at(*r, evmc::bytes32{}, {});
        REQUIRE(rootrow.has_value());
        CHECK(rootrow->second == ByteView{root});
        CHECK(db->extent_region()->stats().records == 2);
        CHECK(db->get_meta(*r).extent_seq == 1);
        // The region's rows are not in nodes_p: a cursor over nodes_p sees the root only.
        auto cur = db->node_cursor(*r);
        REQUIRE(cur.has_value());
        REQUIRE(cur->first());
        CHECK(cur->path().empty());
        CHECK_FALSE(cur->next());
    }
    // Block 2 changes a's leaf (same position, new value); block 3 lifts b away.
    AccountRow ra2 = ra;
    ra2.balance = 7;
    const Bytes la2 = account_leaf(a, ra2, 1);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto s = block(2);
        s.accounts.emplace_back(a, ra2);
        s.undo.accounts.emplace_back(a, ra);  // what the pipeline journals for the flat side
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {na.nib[0]}, la2));
        s.nodes_put.push_back(put_at(evmc::bytes32{}, {}, some_branch(kec(ByteView{la2}), kec(ByteView{lb}), na.nib[0], nb.nib[0])));
        REQUIRE(db->commit_block(*w, s).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto rowa = db->get_node_at(*r, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(rowa.has_value());
        CHECK(rowa->second == ByteView{la2});
        CHECK(db->extent_region()->stats().wal_bytes == 0);  // checkpointed every 2 batches
    }
    // Unwind block 2: the journaled region row comes back.
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 1).has_value());
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto rawa = db->get_node_row_raw(*r, evmc::bytes32{}, {na.nib.data(), 1});
        const auto ss = db->stub_stats();
        const auto es = db->extent_region()->stats();
        CAPTURE(rawa.has_value(), rawa ? rawa->size() : 0, ss.stub_unresolved, ss.stub_hash_bad, es.records,
                es.applies, es.last_tag, db->get_meta(*r).extent_seq);
        auto rowa = db->get_node_at(*r, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(rowa.has_value());
        CHECK(rowa->second == ByteView{la});
        CHECK(db->get_meta(*r).head == 1);
    }
    // Reopen (region recovery against the store's sequence) and read again;
    // an open without the region is refused.
    db.reset();
    {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.write_hash_nodes = false;
        CHECK_FALSE(HostDb::open(tmp.path, o).has_value());
    }
    db = open(true);  // the close checkpointed the region, so a read-only open finds no log
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        auto rowa = db->get_node_at(*r, evmc::bytes32{}, {na.nib.data(), 1});
        REQUIRE(rowa.has_value());
        CHECK(rowa->second == ByteView{la});
        auto rowb = db->get_node_at(*r, evmc::bytes32{}, {nb.nib.data(), 1});
        REQUIRE(rowb.has_value());
        CHECK(rowb->second == ByteView{lb});
    }
    db.reset();
    std::filesystem::remove_all(edir, ec);
}
