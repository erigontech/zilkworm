// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The checkpoint and diff GET routes on the diff port (diff_api.cpp, design
// doc §4): the JSON summary, account and storage ranges under a pinned read
// transaction, code by hash, preimage pages, BALX diffs and per-block lists,
// the pin's lease and the refusals.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/preimage_walk.hpp>
#include <zilk_core/node/trie_builder.hpp>
#include <zilk_core/node/trie_test_util.hpp>
#include <zilk_core/node/z6s.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using nlohmann::json;

namespace {

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_ckapi_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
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
evmc::bytes32 kec_addr(const evmc::address& a) { return kec(ByteView{a.bytes, 20}); }

evmc::bytes32 be32(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

std::string hex(const evmc::bytes32& h) { return silkworm::to_hex(ByteView{h.bytes, 32}, true); }
std::string hex_bare(const evmc::bytes32& h) { return silkworm::to_hex(ByteView{h.bytes, 32}); }

//! The key after `k`: what a client asks the next range from.
evmc::bytes32 next_key(evmc::bytes32 k) {
    for (int i = 31; i >= 0; --i) {
        if (++k.bytes[i] != 0) break;
    }
    return k;
}

bool less32(const evmc::bytes32& a, const evmc::bytes32& b) { return std::memcmp(a.bytes, b.bytes, 32) < 0; }

struct Acct {
    uint64_t nonce{0};
    uint64_t balance{0};
    Bytes code;
    std::map<evmc::bytes32, evmc::bytes32, zilkworm::host::testutil::Bytes32Less> slots;
};
struct AddrLess {
    bool operator()(const evmc::address& a, const evmc::address& b) const {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    }
};
using World = std::map<evmc::address, Acct, AddrLess>;

evmc::address addr_of(uint64_t tag) {
    const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
    evmc::address a{};
    std::memcpy(a.bytes, seed.bytes, 20);
    return a;
}

//! A few dozen EOAs and some contracts with storage and code.
World make_world() {
    World w;
    for (uint64_t i = 0; i < 40; ++i) {
        Acct a{};
        a.nonce = i + 1;
        a.balance = 1000 + i * 7;
        if (i % 8 == 0) {
            a.code.assign(5 + i % 9, static_cast<uint8_t>(0x60 + i % 16));
            for (uint64_t s = 0; s < 3 + i % 4; ++s) a.slots.emplace(be32(s + 1), be32((i + 1) * (s + 3)));
        }
        w.emplace(addr_of(i), std::move(a));
    }
    return w;
}

Bytes slot_rlp(const evmc::bytes32& v) {
    alignas(8) uint8_t buf[32];
    std::memcpy(buf, v.bytes, 32);
    Bytes out;
    silkworm::rlp::encode(out, silkworm::zeroless_view(ByteView{buf, 32}));
    return out;
}

Bytes account_leaf(const evmc::address& addr, const Acct& a, const evmc::bytes32& sroot) {
    zilkworm::Account acc{};
    std::memcpy(acc.addr, addr.bytes, 20);
    acc.nonce = a.nonce;
    const intx::uint256 b{a.balance};
    std::memcpy(acc.balance, &b, 32);
    const auto ch = a.code.empty() ? silkworm::kEmptyHash : kec(ByteView{a.code.data(), a.code.size()});
    std::memcpy(acc.code_hash, ch.bytes, 32);
    uint8_t buf[zilkworm::kAccRlpBufSize];
    const uint8_t n = acc.rlp_into(buf, sroot);
    return Bytes{buf, buf + n};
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

//! A store at block 1 holding `w` with its trie built the way the importer
//! builds one (BulkTrieBuilder through put_node_at with the preimages, so
//! every leaf is a stub, storage leaves included), and the API over it.
//! `full_leaves` > 0 withholds the preimage of that many accounts (the last
//! ones in address order), so their leaves are written in full: what a
//! store without a preimage holds, and what the preimage walk must count.
struct Store {
    Temp tmp{"store"};
    std::unique_ptr<HostDb> db;
    World w;
    evmc::bytes32 root{};
    evmc::bytes32 hash1{};
    std::unique_ptr<DiffApi> api;
    std::vector<evmc::bytes32> full_leaf_keys;  //!< keccak(address) of the accounts written in full

    explicit Store(DiffApiConfig cfg = {}, size_t full_leaves = 0) {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 8;
        o.stub_storage_leaves = true;  // slot preimages exist only in storage stubs
        // Every synthesized leaf is checked against its stored hash. After
        // commit_next the mover's flat row has moved on while its stub has
        // not (the trie is not folded), so a range reaching that leaf stops
        // short; the tests that commit read only the envelope's block.
        o.verify_stub_reads = true;
        auto opened = HostDb::open(tmp.dir / "state.mdbx", o);
        REQUIRE(opened.has_value());
        db = std::move(*opened);
        w = make_world();

        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        // Two maps, as the import keeps them: the storage one is cleared after
        // every trie, the account one lives until the account trie is built.
        PreimageMap pre, acct_pre;
        auto writer = [&](const evmc::bytes32& o2, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
            return db->put_node_at(*txn, o2, p, h, rlp, evmc::is_zero(o2) ? acct_pre : pre).has_value();
        };
        // Storage tries and flat rows first; the account trie needs the storage roots.
        std::vector<std::pair<evmc::bytes32, Bytes>> leaves;
        size_t index = 0;
        for (const auto& [addr, a] : w) {
            evmc::bytes32 sroot = silkworm::kEmptyRoot;
            if (!a.slots.empty()) {
                REQUIRE(db->put_owner(*txn, addr).has_value());  // the owners index names the address
                std::vector<std::pair<evmc::bytes32, Bytes>> sl;
                for (const auto& [slot, val] : a.slots) {
                    REQUIRE(db->put_storage(*txn, addr, slot, val).has_value());
                    pre.add_slot(kec_addr(addr), slot);
                    sl.emplace_back(kec(ByteView{slot.bytes, 32}), slot_rlp(val));
                }
                std::sort(sl.begin(), sl.end(), [](const auto& x, const auto& y) { return less32(x.first, y.first); });
                BulkTrieBuilder b{writer, kec_addr(addr)};
                for (const auto& [k, v] : sl) b.add_leaf(k, ByteView{v});
                auto r = b.finish();
                REQUIRE(r.has_value());
                sroot = *r;
                pre.clear();
            }
            if (index + full_leaves < w.size()) {
                acct_pre.add_account(addr);
            } else {
                full_leaf_keys.push_back(kec_addr(addr));
            }
            ++index;
            AccountRow row{};
            row.nonce = a.nonce;
            row.balance = a.balance;
            row.storage_root = sroot;
            if (!a.code.empty()) {
                row.code_hash = kec(ByteView{a.code.data(), a.code.size()});
                REQUIRE(db->put_code(*txn, row.code_hash, ByteView{a.code}).has_value());
            }
            REQUIRE(db->put_account(*txn, addr, row).has_value());
            leaves.emplace_back(kec_addr(addr), account_leaf(addr, a, sroot));
        }
        std::sort(leaves.begin(), leaves.end(), [](const auto& x, const auto& y) { return less32(x.first, y.first); });
        {
            BulkTrieBuilder b{writer, evmc::bytes32{}};
            for (const auto& [k, v] : leaves) b.add_leaf(k, ByteView{v});
            auto r = b.finish();
            REQUIRE(r.has_value());
            root = *r;
        }
        // The builder stubbed exactly the leaves it had a preimage for.
        CHECK(db->stub_stats().leaves_full_no_preimage == full_leaves);
        const auto h = header_of(1, root, evmc::bytes32{});
        hash1 = h.hash();
        Bytes hrlp;
        silkworm::rlp::encode(hrlp, h);
        REQUIRE(db->put_header(*txn, 1, ByteView{hrlp}).has_value());
        REQUIRE(db->put_canonical(*txn, 1, hash1).has_value());
        Meta m = db->get_meta(*txn);
        m.head = 1;
        m.head_hash = hash1;
        m.state_root = root;
        m.chain_id = 1337;
        REQUIRE(db->put_meta(*txn, m).has_value());
        REQUIRE(txn->commit().has_value());

        cfg.cache_dir = tmp.dir / "cache";
        api = std::make_unique<DiffApi>(*db, cfg);
    }

    //! keccak(address) of every account, ascending: the order the trie's leaves come in.
    std::vector<evmc::bytes32> hashed_keys() const {
        std::vector<evmc::bytes32> out;
        for (const auto& [addr, a] : w) out.push_back(kec_addr(addr));
        std::sort(out.begin(), out.end(), less32);
        return out;
    }

    const evmc::address& contract() const {
        for (const auto& [addr, a] : w) {
            if (!a.slots.empty()) return addr;
        }
        FAIL("no contract in the world");
        return w.begin()->first;
    }

    //! Commit the next block through the pipeline's path (undo journal, header,
    //! canonical, meta): one EOA's nonce moves, a fresh account appears, the
    //! contract gains a slot. The trie is not folded -- the ranges still read
    //! the trie block 1 built, under the root the meta keeps naming -- which is
    //! what these tests need: the journal for /diff and a moving head for the pin.
    void commit_next() {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const Meta before = db->get_meta(*rt);
        rt->abort();
        const uint64_t n = before.head + 1;

        BlockWriteSet ws{};
        ws.number = n;
        ws.header = header_of(n, root, before.head_hash);
        ws.block_hash = ws.header.hash();
        ws.state_root = root;

        const auto& mover = w.begin()->first;
        auto& ma = w.begin()->second;
        AccountRow old{};
        old.nonce = ma.nonce;
        old.balance = ma.balance;
        old.code_hash = ma.code.empty() ? silkworm::kEmptyHash : kec(ByteView{ma.code.data(), ma.code.size()});
        AccountRow row = old;
        row.nonce = ++ma.nonce;
        ws.accounts.emplace_back(mover, row);
        ws.undo.accounts.emplace_back(mover, old);

        AccountRow fresh{};
        fresh.nonce = 1;
        fresh.balance = n;
        ws.accounts.emplace_back(fresh_account(n), fresh);
        ws.undo.accounts.emplace_back(fresh_account(n), std::nullopt);

        const auto& c = contract();
        ws.storage.emplace_back(c, be32(500 + n), be32(n));
        ws.undo.storage.emplace_back(c, be32(500 + n), evmc::bytes32{});

        auto txn = db->begin_write();
        REQUIRE(txn.has_value());
        REQUIRE(db->commit_block(*txn, ws).has_value());
        REQUIRE(txn->commit().has_value());
    }
    static evmc::address fresh_account(uint64_t n) { return addr_of(0xF00D0000ull + n); }
};

std::span<const uint8_t> bytes_of(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

//! One range reply, decoded: the envelope and the record.
struct RangeReply {
    uint64_t block{0};
    evmc::bytes32 root{};
    checkpoint::Range range;
};
RangeReply range_of(const GetReply& reply, bool storage) {
    REQUIRE(reply.status == 200);
    REQUIRE(reply.content_type == "application/octet-stream");
    REQUIRE(reply.body.size() > 40);
    const auto b = bytes_of(reply.body);
    RangeReply out;
    out.block = z6s::get_u64_le(b.data());
    std::memcpy(out.root.bytes, b.data() + 8, 32);
    auto r = checkpoint::decode_range(b.subspan(40), storage);
    REQUIRE(r.has_value());
    out.range = std::move(*r);
    return out;
}

int status_of(const std::optional<GetReply>& r) { return r ? r->status : 404; }

}  // namespace

TEST_CASE("GET /checkpoint describes the state the ranges are served from", "[node][checkpoint][api]") {
    Store s;
    s.commit_next();  // head 2, journal from 1
    auto r = s.api->get("/checkpoint");
    REQUIRE(r.has_value());
    CHECK(r->status == 200);
    CHECK(r->content_type == "application/json");
    json j = json::parse(r->body);
    CHECK(j["chain_id"] == 1337);
    CHECK(j["head"] == 2);
    CHECK(j["block"] == 2);
    CHECK(j["state_root"] == hex(s.root));
    CHECK(j["pinned"] == false);
    CHECK(j["pinned_block"].is_null());
    CHECK(j["retention_from"] == 1);  // block 2 has a journal entry, block 1 (built directly) has none
    CHECK(j["range_bytes"] == checkpoint::kDefaultRangeBytes);
    CHECK(j["lease_seconds"] == 120.0);

    // ?pin=1 pins now, and the summary says which block that is.
    r = s.api->get("/checkpoint?pin=1");
    REQUIRE(r.has_value());
    j = json::parse(r->body);
    CHECK(j["pinned"] == true);
    CHECK(j["pinned_block"] == 2);
    CHECK(j["block_hash"] == hex(s.db->get_meta(*s.db->begin_read()).head_hash));
    CHECK(s.api->pinned_block() == 2);
    s.api->release_pin();
    CHECK_FALSE(s.api->pinned_block().has_value());
}

TEST_CASE("GET /checkpoint/accounts pages the account trie in key order under one pinned state",
          "[node][checkpoint][api]") {
    DiffApiConfig cfg;
    cfg.range_bytes = 600;  // a handful of leaves per range, so paging is exercised
    Store s{cfg};
    const auto expected = s.hashed_keys();

    std::vector<evmc::bytes32> seen;
    evmc::bytes32 from{};
    size_t pages = 0;
    for (;;) {
        const auto r = s.api->get("/checkpoint/accounts?from=" + hex_bare(from));
        REQUIRE(r.has_value());
        const auto page = range_of(*r, false);
        CHECK(page.block == 1);
        CHECK(page.root == s.root);
        CHECK(evmc::is_zero(page.range.owner));
        CHECK_FALSE(page.range.proof.empty());  // the trie is there, so the range is proven
        CHECK(checkpoint::check_range(page.range, s.root, false).ok);
        REQUIRE_FALSE(page.range.leaves.empty());
        for (size_t i = 0; i < page.range.leaves.size(); ++i) {
            if (i > 0) CHECK(less32(page.range.leaves[i - 1].key, page.range.leaves[i].key));
            CHECK_FALSE(less32(page.range.leaves[i].key, from));  // nothing before `from`
            seen.push_back(page.range.leaves[i].key);
        }
        ++pages;
        if (page.range.complete) break;
        from = next_key(page.range.leaves.back().key);
        REQUIRE(pages < 100);
    }
    CHECK(pages > 1);
    CHECK(seen == expected);  // every account once, ascending, no overlap between pages
    CHECK(s.api->pinned_block() == 1);
    // Every leaf is a stub, so every proof above was built from synthesized
    // leaf RLP: a synth that differs from the builder's encoding shows here
    // by name, not as a proof rejection.
    CHECK(s.db->stub_stats().stub_hash_bad == 0);
    CHECK(s.db->stub_stats().stub_reads > 0);

    // from=0 and the bare/0x spellings name the first key; a key past the last leaf is an empty, complete range.
    CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0"), false).range.leaves.front().key == expected.front());
    CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0x0"), false).range.leaves.front().key == expected.front());
    CHECK(range_of(*s.api->get("/checkpoint/accounts"), false).range.leaves.front().key == expected.front());
    const auto past = s.api->get("/checkpoint/accounts?from=0x" + std::string(64, 'f'));
    REQUIRE(past.has_value());
    if (past->status == 200) {
        const auto tail = range_of(*past, false);
        CHECK(tail.range.leaves.empty());
        CHECK(tail.range.complete);
    }
}

TEST_CASE("GET /checkpoint/storage serves one contract's slots, and /code the bytecode",
          "[node][checkpoint][api]") {
    Store s;
    const auto& c = s.contract();
    const auto& acct = s.w.at(c);
    const auto r = s.api->get("/checkpoint/storage?account=" + hex(kec_addr(c)) + "&from=0");
    REQUIRE(r.has_value());
    const auto page = range_of(*r, true);
    CHECK(page.block == 1);
    CHECK(page.range.owner == kec_addr(c));
    CHECK(page.range.complete);
    REQUIRE(page.range.leaves.size() == acct.slots.size());
    std::set<std::string> want;
    for (const auto& [slot, val] : acct.slots) want.insert(hex_bare(kec(ByteView{slot.bytes, 32})));
    std::set<std::string> got;
    for (size_t i = 0; i < page.range.leaves.size(); ++i) {
        if (i > 0) CHECK(less32(page.range.leaves[i - 1].key, page.range.leaves[i].key));
        got.insert(hex_bare(page.range.leaves[i].key));
    }
    CHECK(got == want);
    // The storage root in the flat row is what the range is checked against.
    const auto row = s.db->get_account(*s.db->begin_read(), c);
    REQUIRE(row.has_value());
    CHECK(checkpoint::check_range(page.range, row->storage_root, false).ok);

    const auto ch = kec(ByteView{acct.code.data(), acct.code.size()});
    const auto code = s.api->get("/checkpoint/code?hash=" + hex(ch));
    REQUIRE(code.has_value());
    CHECK(code->status == 200);
    CHECK(code->content_type == "application/octet-stream");
    CHECK(code->body == std::string(reinterpret_cast<const char*>(acct.code.data()), acct.code.size()));
    CHECK_FALSE(s.api->get("/checkpoint/code?hash=" + hex(be32(12345))).has_value());  // unknown: 404
}

namespace {

//! One preimage page, decoded:
//!   u64 block ‖ state_root[32] ‖ u64 reserved(0) ‖ next_key[32] ‖ u8 complete ‖ u32 n
//!   ‖ n × (keccak[32] ‖ preimage[rec - 32]) ‖ u32 no_preimage
struct PreimagePageReply {
    uint64_t block{0};
    evmc::bytes32 root{};
    evmc::bytes32 next{};
    bool complete{false};
    std::vector<std::pair<evmc::bytes32, Bytes>> records;
    uint32_t no_preimage{0};
};
PreimagePageReply preimage_page_of(const std::optional<GetReply>& reply, size_t rec) {
    REQUIRE(reply.has_value());
    REQUIRE(reply->status == 200);
    REQUIRE(reply->content_type == "application/octet-stream");
    const auto b = bytes_of(reply->body);
    REQUIRE(b.size() >= 89);
    PreimagePageReply out;
    out.block = z6s::get_u64_le(b.data());
    std::memcpy(out.root.bytes, b.data() + 8, 32);
    CHECK(z6s::get_u64_le(b.data() + 40) == 0);  // reserved
    std::memcpy(out.next.bytes, b.data() + 48, 32);
    REQUIRE((b[80] == 0 || b[80] == 1));
    out.complete = b[80] == 1;
    const uint32_t n = z6s::get_u32_le(b.data() + 81);
    REQUIRE(b.size() == 89 + static_cast<size_t>(n) * rec);
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t* r = b.data() + 85 + i * rec;
        evmc::bytes32 h{};
        std::memcpy(h.bytes, r, 32);
        out.records.emplace_back(h, Bytes{r + 32, r + rec});
    }
    out.no_preimage = z6s::get_u32_le(b.data() + 85 + n * rec);
    return out;
}

}  // namespace

TEST_CASE("GET /checkpoint/preimages?kind=addr pages the account trie's preimages in keccak order",
          "[node][checkpoint][api]") {
    Store s;
    const auto expected = s.hashed_keys();

    std::vector<evmc::bytes32> seen;
    evmc::bytes32 from{};
    size_t pages = 0;
    for (;;) {
        const auto page = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=" + hex_bare(from) + "&limit=3"), 52);
        CHECK(page.block == 1);
        CHECK(page.root == s.root);
        CHECK(page.no_preimage == 0);  // every leaf of the fixture is a stub
        CHECK((page.records.size() == 3 || page.complete));
        for (const auto& [h, pre] : page.records) {
            REQUIRE(pre.size() == 20);
            evmc::address a{};
            std::memcpy(a.bytes, pre.data(), 20);
            CHECK(kec_addr(a) == h);  // the record is a real preimage
            if (!seen.empty()) CHECK(less32(seen.back(), h));  // ascending within and across pages
            CHECK_FALSE(less32(h, from));
            seen.push_back(h);
        }
        ++pages;
        if (page.complete) break;
        // `next` is what the client continues from: the key after the last leaf visited.
        REQUIRE(less32(page.records.back().first, page.next));
        from = page.next;
        REQUIRE(pages < 100);
    }
    CHECK(pages > 1);
    CHECK(seen == expected);  // every account once, ascending, no overlap between pages
    CHECK(s.api->pinned_block() == 1);

    // The default limit takes the whole fixture in one complete page; `from`
    // at a key starts there; the spellings of zero all name the first key.
    const auto all = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr"), 52);
    CHECK(all.complete);
    CHECK(all.records.size() == expected.size());
    const auto mid = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=" + hex(expected[7]) + "&limit=1"), 52);
    REQUIRE(mid.records.size() == 1);
    CHECK(mid.records[0].first == expected[7]);
    CHECK_FALSE(mid.complete);
    CHECK(mid.next == next_key(expected[7]));
    CHECK(preimage_page_of(s.api->get("/checkpoint/preimages?from=0x0&limit=1"), 52).records[0].first == expected.front());
    // A `from` past the last leaf is an empty, complete page; so is the key after it.
    const auto past = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=0x" + std::string(64, 'f')), 52);
    CHECK(past.records.empty());
    CHECK(past.complete);
    CHECK(past.no_preimage == 0);
    const auto after = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=" + hex(next_key(expected.back()))), 52);
    CHECK(after.records.empty());
    CHECK(after.complete);
    // A limit that lands exactly on the last leaf: not complete yet, and the
    // page after it is empty and complete.
    const auto exact = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=" + hex(expected.back()) + "&limit=1"), 52);
    REQUIRE(exact.records.size() == 1);
    CHECK_FALSE(exact.complete);
    CHECK(preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr&from=" + hex(exact.next)), 52).complete);
}

TEST_CASE("GET /checkpoint/preimages?kind=slot pages one contract's slot preimages", "[node][checkpoint][api]") {
    Store s;
    const auto& c = s.contract();
    const auto& acct = s.w.at(c);
    std::set<std::string> want;
    for (const auto& [slot, val] : acct.slots) want.insert(hex_bare(kec(ByteView{slot.bytes, 32})));

    std::set<std::string> got;
    evmc::bytes32 from{}, last{};
    size_t pages = 0;
    for (;;) {
        const auto page = preimage_page_of(
            s.api->get("/checkpoint/preimages?kind=slot&account=" + hex(kec_addr(c)) + "&from=" + hex(from) + "&limit=2"), 64);
        CHECK(page.block == 1);
        CHECK(page.no_preimage == 0);
        for (const auto& [h, pre] : page.records) {
            REQUIRE(pre.size() == 32);
            CHECK(kec(ByteView{pre.data(), 32}) == h);  // keccak(slot) is the key
            evmc::bytes32 slot{};
            std::memcpy(slot.bytes, pre.data(), 32);
            CHECK(acct.slots.count(slot) == 1);
            if (!got.empty()) CHECK(less32(last, h));
            last = h;
            got.insert(hex_bare(h));
        }
        ++pages;
        if (page.complete) break;
        from = page.next;
        REQUIRE(pages < 100);
    }
    CHECK(got == want);
    CHECK(pages > 1);

    // An account without a storage trie (an EOA, or one the store never
    // wrote) is an empty, complete page, as /checkpoint/storage answers it.
    const evmc::address* eoa = nullptr;
    for (const auto& [addr, a] : s.w) {
        if (a.slots.empty()) { eoa = &addr; break; }
    }
    REQUIRE(eoa != nullptr);
    const auto none = preimage_page_of(s.api->get("/checkpoint/preimages?kind=slot&account=" + hex(kec_addr(*eoa))), 64);
    CHECK(none.records.empty());
    CHECK(none.complete);
    const auto unknown = preimage_page_of(s.api->get("/checkpoint/preimages?kind=slot&account=" + hex(be32(77))), 64);
    CHECK(unknown.records.empty());
    CHECK(unknown.complete);
}

TEST_CASE("a leaf written in full is counted as no_preimage by the walk and the route", "[node][checkpoint][api]") {
    Store s{{}, 1};
    REQUIRE(s.full_leaf_keys.size() == 1);
    const auto& missing = s.full_leaf_keys.front();
    auto expected = s.hashed_keys();
    expected.erase(std::find(expected.begin(), expected.end(), missing));

    // The walker itself: the key is reported, the record is not there.
    auto txn = s.db->begin_read();
    REQUIRE(txn.has_value());
    const auto page = walk_preimages(*s.db, *txn, evmc::bytes32{}, evmc::bytes32{}, 1000);
    REQUIRE(page.has_value());
    CHECK(page->complete);
    CHECK(page->no_preimage == 1);
    REQUIRE(page->no_preimage_keys.size() == 1);
    CHECK(page->no_preimage_keys[0] == missing);
    CHECK(page->stopped_at.empty());
    REQUIRE(page->records.size() == expected.size());
    for (size_t i = 0; i < expected.size(); ++i) CHECK(page->records[i].keccak == expected[i]);
    // A full leaf counts toward the limit, so a page that lands on it moves past it.
    const auto one = walk_preimages(*s.db, *txn, evmc::bytes32{}, missing, 1);
    REQUIRE(one.has_value());
    CHECK(one->records.empty());
    CHECK(one->no_preimage == 1);
    CHECK_FALSE(one->complete);
    CHECK(one->next == next_key(missing));
    txn->abort();

    // Over HTTP: the trailing count says the page is not the whole truth.
    const auto all = preimage_page_of(s.api->get("/checkpoint/preimages?kind=addr"), 52);
    CHECK(all.complete);
    CHECK(all.no_preimage == 1);
    CHECK(all.records.size() == expected.size());
    // And the ranges still read the mixed trie: stubs rebuilt, the full leaf as it is.
    const auto r = range_of(*s.api->get("/checkpoint/accounts?from=0"), false);
    CHECK(r.range.complete);
    CHECK(checkpoint::check_range(r.range, s.root, false).ok);
}

TEST_CASE("GET /checkpoint/preimages?kind=owner pages the owners index by id, and bad params are 400",
          "[node][checkpoint][api]") {
    Store s;
    std::set<std::string> want;
    for (const auto& [addr, a] : s.w) {
        if (!a.slots.empty()) want.insert(hex_bare(kec_addr(addr)));
    }
    REQUIRE_FALSE(want.empty());

    // The by-id form keeps its own envelope:
    // u64 block ‖ root[32] ‖ u64 next ‖ u8 complete ‖ u32 n ‖ n × (keccak[32] ‖ addr[20])
    std::set<std::string> got;
    uint64_t from = 1;
    for (int guard = 0; guard < 50; ++guard) {
        const auto r = s.api->get("/checkpoint/preimages?kind=owner&from=" + std::to_string(from) + "&limit=2");
        REQUIRE(r.has_value());
        REQUIRE(r->status == 200);
        const auto b = bytes_of(r->body);
        REQUIRE(b.size() >= 53);
        CHECK(z6s::get_u64_le(b.data()) == 1);
        const uint64_t next = z6s::get_u64_le(b.data() + 40);
        const bool complete = b[48] == 1;
        const uint32_t n = z6s::get_u32_le(b.data() + 49);
        REQUIRE(b.size() == 53 + static_cast<size_t>(n) * 52);
        CHECK(n <= 2);
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t* rec = b.data() + 53 + i * 52;
            evmc::bytes32 h{};
            evmc::address a{};
            std::memcpy(h.bytes, rec, 32);
            std::memcpy(a.bytes, rec + 32, 20);
            CHECK(kec_addr(a) == h);  // the record is a real preimage
            got.insert(hex_bare(h));
        }
        if (complete) break;
        REQUIRE(next > from);
        from = next;
    }
    CHECK(got == want);
    // The 32-byte spelling of an id is accepted when its value fits.
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=owner&from=0x" + std::string(63, '0') + "1")) == 200);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=owner&from=zz")) == 400);

    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=nope")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?limit=0")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?limit=x")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=addr&from=zz")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=addr&from=0x" + std::string(65, '0'))) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=slot")) == 400);  // account: required
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=slot&account=0")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=slot&account=zz")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/preimages?kind=slot&account=12&from=q")) == 400);
    const auto bad = s.api->get("/checkpoint/preimages?kind=slot");
    REQUIRE(bad.has_value());
    CHECK(bad->content_type == "application/json");
    CHECK(json::parse(bad->body).contains("error"));
}

TEST_CASE("GET /diff serves a BALX naming what the range touched, and /diff/block one block's list",
          "[node][checkpoint][api][diff]") {
    Store s;
    s.commit_next();  // 2
    s.commit_next();  // 3
    const auto& mover = s.w.begin()->first;
    const auto& c = s.contract();

    const auto r = s.api->get("/diff?from=1&to=3");
    REQUIRE(r.has_value());
    REQUIRE(r->status == 200);
    CHECK(r->content_type == "application/octet-stream");
    const auto b = bytes_of(r->body);
    REQUIRE(b.size() > 80);
    // u64 from ‖ u64 to ‖ from_root[32] ‖ to_root[32] ‖ ssz
    CHECK(z6s::get_u64_le(b.data()) == 1);
    CHECK(z6s::get_u64_le(b.data() + 8) == 3);
    evmc::bytes32 to_root{};
    std::memcpy(to_root.bytes, b.data() + 48, 32);
    CHECK(to_root == s.root);
    const auto list = bal::decode_ssz_collapsed(b.subspan(80));
    REQUIRE(list.has_value());
    std::set<std::string> touched;
    for (const auto& ac : *list) touched.insert(silkworm::to_hex(ByteView{ac.address.bytes, 20}));
    CHECK(touched.count(silkworm::to_hex(ByteView{mover.bytes, 20})) == 1);
    CHECK(touched.count(silkworm::to_hex(ByteView{c.bytes, 20})) == 1);
    CHECK(touched.count(silkworm::to_hex(ByteView{Store::fresh_account(2).bytes, 20})) == 1);
    CHECK(touched.count(silkworm::to_hex(ByteView{Store::fresh_account(3).bytes, 20})) == 1);
    for (const auto& ac : *list) {
        if (ac.address == mover) {
            REQUIRE_FALSE(ac.nonce_changes.empty());
            CHECK(ac.nonce_changes.back().new_nonce == s.w.begin()->second.nonce);
        }
    }

    // Hex block numbers too, as the JSON-RPC params take them.
    CHECK(status_of(s.api->get("/diff?from=0x1&to=0x3")) == 200);

    // One block's list: the recorded row only. This rig records none, so 3 is 416
    // ("no list"); a stored row is served as its SSZ tail.
    CHECK(status_of(s.api->get("/diff/block/3")) == 416);
    const Bytes bal_row(40, 0xAB);  // a stored row: 32-byte hash + the SSZ tail
    {
        auto w = s.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(s.db->put_bal(*w, 3, bal_row).has_value());
        REQUIRE(w->commit().has_value());
    }
    const auto one = s.api->get("/diff/block/3");
    REQUIRE(one.has_value());
    REQUIRE(one->status == 200);
    const Bytes served(bytes_of(one->body).begin(), bytes_of(one->body).end());
    CHECK(served == Bytes(bal_row.begin() + 32, bal_row.end()));

    // Refusals: the retention window is 416, bad parameters are 400.
    CHECK(status_of(s.api->get("/diff?from=0&to=3")) == 416);  // block 1 has no journal entry
    CHECK(status_of(s.api->get("/diff?from=1&to=4")) == 416);  // above the head
    CHECK(status_of(s.api->get("/diff/block/1")) == 416);
    CHECK(status_of(s.api->get("/diff/block/4")) == 416);
    CHECK(status_of(s.api->get("/diff?from=3&to=1")) == 400);
    CHECK(status_of(s.api->get("/diff?from=1&to=1")) == 400);
    CHECK(status_of(s.api->get("/diff?from=1")) == 400);
    CHECK(status_of(s.api->get("/diff?from=x&to=3")) == 400);
    CHECK(status_of(s.api->get("/diff/block/zz")) == 400);
    CHECK(status_of(s.api->get("/diff/block/")) == 400);
    const auto bad = s.api->get("/diff?from=3&to=1");
    REQUIRE(bad.has_value());
    CHECK(bad->content_type == "application/json");
    CHECK(json::parse(bad->body).contains("error"));
}

TEST_CASE("the checkpoint routes refuse bad input with 400 and unknown paths with 404",
          "[node][checkpoint][api]") {
    Store s;
    CHECK(status_of(s.api->get("/checkpoint/accounts?from=zz")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/accounts?from=0x" + std::string(65, '0'))) == 400);
    CHECK(status_of(s.api->get("/checkpoint/accounts?from=")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/storage")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/storage?account=0")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/storage?account=12&from=q")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/code")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/code?hash=0x")) == 400);
    CHECK(status_of(s.api->get("/checkpoint/nope")) == 404);
    CHECK(status_of(s.api->get("/checkpoints")) == 404);
    CHECK(status_of(s.api->get("/witness/1")) == 404);  // no witness source: as before
    // A stray '&' or a repeated name does not trip the parser; the first value wins.
    CHECK(status_of(s.api->get("/checkpoint?&pin=0&&pin=1")) == 200);
    CHECK(json::parse(s.api->get("/checkpoint?&pin=0&&pin=1")->body)["pinned"] == false);
}

TEST_CASE("the pinned snapshot is renewed by use and dropped after the lease", "[node][checkpoint][api]") {
    DiffApiConfig cfg;
    // Generous against a loaded machine: a commit between two requests must
    // not eat the lease, and the idle sleep must clear it with room to spare.
    cfg.pin_lease = std::chrono::milliseconds{400};
    Store s{cfg};

    auto block_served = [&] {
        const auto r = s.api->get("/checkpoint/accounts?from=0");
        REQUIRE(r.has_value());
        return range_of(*r, false).block;
    };
    CHECK(block_served() == 1);
    CHECK(s.api->pinned_block() == 1);
    s.commit_next();  // head 2
    // Within the lease the pull keeps seeing block 1: the pin is the state, not the head.
    CHECK(block_served() == 1);
    std::this_thread::sleep_for(std::chrono::milliseconds{150});
    CHECK(block_served() == 1);  // renewed by the request before
    CHECK(json::parse(s.api->get("/checkpoint")->body)["pinned_block"] == 1);
    CHECK(json::parse(s.api->get("/checkpoint")->body)["head"] == 2);
    // Idle past the lease: the pin goes, and the next request pins the current head.
    std::this_thread::sleep_for(std::chrono::milliseconds{1000});
    CHECK_FALSE(s.api->pinned_block().has_value());
    CHECK(block_served() == 2);
    CHECK(s.api->pinned_block() == 2);
    // An explicit release does the same, at once.
    s.commit_next();  // head 3
    s.api->release_pin();
    CHECK_FALSE(s.api->pinned_block().has_value());
    CHECK(block_served() == 3);
}

TEST_CASE("a lease of zero re-pins on every request, and the hard cap re-pins a long pull",
          "[node][checkpoint][api]") {
    {
        DiffApiConfig cfg;
        cfg.pin_lease = std::chrono::milliseconds{0};
        Store s{cfg};
        CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0"), false).block == 1);
        s.commit_next();
        CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0"), false).block == 2);
    }
    {
        DiffApiConfig cfg;
        cfg.pin_max_age = std::chrono::milliseconds{0};  // every pin is already too old
        Store s{cfg};
        CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0"), false).block == 1);
        s.commit_next();
        CHECK(range_of(*s.api->get("/checkpoint/accounts?from=0"), false).block == 2);
    }
}

TEST_CASE("range requests from several threads serialise on the one pin and all answer",
          "[node][checkpoint][api]") {
    Store s;
    std::atomic<int> ok{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 5; ++i) {
                const auto r = s.api->get("/checkpoint/accounts?from=0");
                if (r && r->status == 200 && z6s::get_u64_le(bytes_of(r->body).data()) == 1) ++ok;
            }
        });
    }
    for (auto& t : threads) t.join();
    CHECK(ok == 20);
    CHECK(s.api->pinned_block() == 1);
}

#endif  // HOST_EXEC
