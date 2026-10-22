// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EIP-7928 access lists as state diffs (bal.hpp): the SSZ against bytes laid
// out by hand, the decoder's refusals, and the round trip through a store --
// write_diff over executed blocks, read_diff back, apply onto a copy at the
// base block and land on the end block's root.
//
// The world machinery (a map of accounts the test folds its own root over,
// imported through a dump and advanced by commit_block with a journal) is
// state_diff_test.cpp's, copied: it sits in that file's anonymous namespace,
// and it is exactly what gives a journal with storage, code and deletions.

#ifdef HOST_EXEC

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

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <zilk_core/node/trie_test_util.hpp>
#include <zilk_core/node/z6s.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::Account;

namespace {

// ---------------------------------------------------------------- SSZ fixtures

evmc::address addr_of(uint8_t fill, uint64_t tail = 0) {
    evmc::address a{};
    std::memset(a.bytes, fill, 20);
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(tail >> (8 * i));
    return a;
}
evmc::bytes32 word_of(uint8_t fill) {
    evmc::bytes32 w{};
    std::memset(w.bytes, fill, 32);
    return w;
}
void push_u32(Bytes& o, uint32_t v) {
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

//! One account with one slot change and one balance change: the smallest list
//! with every kind of part (a variable list, a fixed list, empty lists).
bal::BlockAccessList small_list() {
    bal::AccountChanges a;
    a.address = addr_of(0x11);
    a.storage_changes.push_back(bal::SlotChanges{word_of(0x22), {bal::StorageChange{1, word_of(0x33)}}});
    a.balance_changes.push_back(bal::BalanceChange{2, intx::uint128{1000}});
    return {a};
}

//! The same, laid out by hand from the EIP's SSZ types.
Bytes small_list_bytes() {
    Bytes b;
    push_u32(b, 4);  // List[AccountChanges]: one item, right after the table
    // AccountChanges fixed part: address + 5 offsets
    b.append(addr_of(0x11).bytes, 20);
    push_u32(b, 40);   // storage_changes: 74 bytes
    push_u32(b, 114);  // storage_reads: empty
    push_u32(b, 114);  // balance_changes: 18 bytes
    push_u32(b, 132);  // nonce_changes: empty
    push_u32(b, 132);  // code_changes: empty
    // storage_changes = List[SlotChanges] with one item
    push_u32(b, 4);
    b.append(word_of(0x22).bytes, 32);  // slot
    push_u32(b, 36);                    // changes start after the fixed part
    b.push_back(1);                     // block_access_index = 1
    b.push_back(0);
    b.append(word_of(0x33).bytes, 32);  // new_value
    // balance_changes: one BalanceChange
    b.push_back(2);  // block_access_index = 2
    b.push_back(0);
    b.push_back(0xe8);  // 1000 as uint128 little-endian
    b.push_back(0x03);
    b.append(Bytes(14, 0));
    return b;
}

bool same(const bal::BlockAccessList& x, const bal::BlockAccessList& y) {
    if (x.size() != y.size()) return false;
    for (size_t i = 0; i < x.size(); ++i) {
        const auto& a = x[i];
        const auto& b = y[i];
        if (a.address != b.address) return false;
        if (a.storage_changes.size() != b.storage_changes.size()) return false;
        for (size_t s = 0; s < a.storage_changes.size(); ++s) {
            if (a.storage_changes[s].slot != b.storage_changes[s].slot) return false;
            if (a.storage_changes[s].changes.size() != b.storage_changes[s].changes.size()) return false;
            for (size_t c = 0; c < a.storage_changes[s].changes.size(); ++c) {
                const auto& p = a.storage_changes[s].changes[c];
                const auto& q = b.storage_changes[s].changes[c];
                if (p.block_access_index != q.block_access_index || p.new_value != q.new_value) return false;
            }
        }
        if (a.storage_reads != b.storage_reads) return false;
        if (a.balance_changes.size() != b.balance_changes.size()) return false;
        for (size_t k = 0; k < a.balance_changes.size(); ++k) {
            if (a.balance_changes[k].block_access_index != b.balance_changes[k].block_access_index ||
                a.balance_changes[k].post_balance != b.balance_changes[k].post_balance) {
                return false;
            }
        }
        if (a.nonce_changes.size() != b.nonce_changes.size()) return false;
        for (size_t k = 0; k < a.nonce_changes.size(); ++k) {
            if (a.nonce_changes[k].block_access_index != b.nonce_changes[k].block_access_index ||
                a.nonce_changes[k].new_nonce != b.nonce_changes[k].new_nonce) {
                return false;
            }
        }
        if (a.code_changes.size() != b.code_changes.size()) return false;
        for (size_t k = 0; k < a.code_changes.size(); ++k) {
            if (a.code_changes[k].block_access_index != b.code_changes[k].block_access_index ||
                a.code_changes[k].new_code != b.code_changes[k].new_code) {
                return false;
            }
        }
    }
    return true;
}

std::span<const uint8_t> as_span(const Bytes& b) { return {b.data(), b.size()}; }

// ---------------------------------------------------------------- the world

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_bal_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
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

evmc::bytes32 kec(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

evmc::bytes32 be32(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

void put_u64_le(uint64_t v, std::vector<uint8_t>& o) {
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void put_u32_le(uint32_t v, std::vector<uint8_t>& o) {
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

struct Acct {
    uint64_t nonce{};
    evmc::bytes32 balance{};  // big-endian, as in a dump
    Bytes code;
    std::map<evmc::bytes32, evmc::bytes32> slots;  // a zero value is a cleared slot
};
using World = std::map<evmc::address, Acct>;

evmc::bytes32 code_hash_of(const Bytes& code) {
    return code.empty() ? silkworm::kEmptyHash : kec(ByteView{code.data(), code.size()});
}
intx::uint256 balance_of(const Acct& a) { return intx::be::load<intx::uint256>(a.balance.bytes); }

//! The root of `w`, via GridMPT over leaf encodings -- the importer's own
//! independent check, not the apply's fold.
evmc::bytes32 world_root(const World& w) {
    zilkworm::host::testutil::LeafMap acct_leaves;
    for (const auto& [addr, a] : w) {
        zilkworm::host::testutil::LeafMap sl;
        for (const auto& [slot, val] : a.slots) {
            if (evmc::is_zero(val)) continue;
            Bytes v;
            silkworm::rlp::encode(v, silkworm::zeroless_view(ByteView{val.bytes, 32}));
            sl.emplace(kec(ByteView{slot.bytes, 32}), v);
        }
        bool bad = false;
        const auto sroot = zilkworm::host::testutil::gridmpt_root(sl, &bad);
        REQUIRE_FALSE(bad);

        Account acc{};
        std::memcpy(acc.addr, addr.bytes, 20);
        acc.nonce = a.nonce;
        const auto b = balance_of(a);
        std::memcpy(acc.balance, &b, 32);
        const auto ch = code_hash_of(a.code);
        std::memcpy(acc.code_hash, ch.bytes, 32);
        uint8_t buf[zilkworm::kAccRlpBufSize];
        const uint8_t n = acc.rlp_into(buf, sroot);
        acct_leaves.emplace(kec(ByteView{addr.bytes, 20}), Bytes{buf, buf + n});
    }
    bool bad = false;
    const auto r = zilkworm::host::testutil::gridmpt_root(acct_leaves, &bad);
    REQUIRE_FALSE(bad);
    return r;
}

//! A header whose parent hash chains to `parent` (zero for a world's base
//! block): read_diff checks that a diff's headers chain, as real ones do.
std::pair<Bytes, evmc::bytes32> header_rlp(uint64_t number, const evmc::bytes32& state_root,
                                           const evmc::bytes32& parent = {}) {
    silkworm::BlockHeader h{};
    h.number = number;
    h.parent_hash = parent;
    h.state_root = state_root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000 + number;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    Bytes rlp;
    silkworm::rlp::encode(rlp, h);
    return {rlp, h.hash()};
}

//! Write a base snapshot for `w` at `block` and import it into a fresh db.
std::unique_ptr<HostDb> import_world(const Temp& t, const char* tag, const World& w, uint64_t block,
                                     evmc::bytes32& out_root) {
    out_root = world_root(w);
    std::vector<uint8_t> acct, stor, code;
    for (const auto& [addr, a] : w) {
        const auto ch = code_hash_of(a.code);
        acct.insert(acct.end(), addr.bytes, addr.bytes + 20);
        put_u64_le(a.nonce, acct);
        acct.insert(acct.end(), a.balance.bytes, a.balance.bytes + 32);
        acct.insert(acct.end(), ch.bytes, ch.bytes + 32);
        for (const auto& [slot, val] : a.slots) {
            if (evmc::is_zero(val)) continue;
            stor.insert(stor.end(), addr.bytes, addr.bytes + 20);
            stor.insert(stor.end(), slot.bytes, slot.bytes + 32);
            stor.insert(stor.end(), val.bytes, val.bytes + 32);
        }
        if (!a.code.empty()) {
            code.insert(code.end(), addr.bytes, addr.bytes + 20);
            put_u32_le(static_cast<uint32_t>(a.code.size()), code);
            code.insert(code.end(), a.code.begin(), a.code.end());
        }
    }
    const auto [hrlp, hhash] = header_rlp(block, out_root);
    std::vector<uint8_t> hdrs;
    put_u64_le(block, hdrs);
    put_u32_le(static_cast<uint32_t>(hrlp.size()), hdrs);
    hdrs.insert(hdrs.end(), hrlp.begin(), hrlp.end());

    const std::string base = std::string{tag};
    write_all(t.dir / (base + ".acct"), acct);
    write_all(t.dir / (base + ".stor"), stor);
    write_all(t.dir / (base + ".code"), code);
    write_all(t.dir / (base + ".hdrs"), hdrs);
    const std::string meta = "{\"chain\": \"mainnet\", \"block_number\": " + std::to_string(block) +
                             ", \"block_hash\": \"0x" + silkworm::to_hex(ByteView{hhash.bytes, 32}) +
                             "\", \"state_root\": \"0x" + silkworm::to_hex(ByteView{out_root.bytes, 32}) +
                             "\"}\n";
    write_all(t.dir / (base + ".meta.json"), std::vector<uint8_t>{meta.begin(), meta.end()});

    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    o.retention = 64;
    auto db = HostDb::open(t.dir / (base + ".mdbx"), o);
    REQUIRE(db.has_value());

    ImportOptions io{};
    io.dump = {t.dir / (base + ".acct"), t.dir / (base + ".stor"), t.dir / (base + ".code"),
               t.dir / (base + ".hdrs"), t.dir / (base + ".meta.json")};
    io.tmp_dir = t.dir / (base + "_tmp");
    auto rep = import_dump(**db, io);
    REQUIRE(rep.has_value());
    REQUIRE(rep->root_ok);
    REQUIRE(rep->computed_root == out_root);
    return std::move(*db);
}

World make_world(size_t n) {
    World w;
    for (size_t i = 0; i < n; ++i) {
        Acct a{};
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&i), sizeof i});
        evmc::address addr{};
        std::memcpy(addr.bytes, seed.bytes, 20);
        a.nonce = i;
        a.balance = be32(1000 + i * 7);
        if (i % 7 == 0) a.code.assign(3 + i % 11, static_cast<uint8_t>(0x60 + (i % 16)));
        if (i % 3 == 0) {
            for (size_t s = 0; s < 1 + (i % 5); ++s) a.slots.emplace(be32(s + 1), be32((i + 1) * (s + 3)));
        }
        w.emplace(addr, std::move(a));
    }
    return w;
}

//! The contract block `n` creates (advance_blocks), its code and the one slot it sets.
evmc::address fresh_addr(uint64_t n) {
    const uint64_t tag = 0xBEEF0000ull + n;
    const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
    evmc::address addr{};
    std::memcpy(addr.bytes, seed.bytes, 20);
    return addr;
}
Bytes fresh_code(uint64_t n) { return Bytes(6, static_cast<uint8_t>(n)); }
const evmc::bytes32 kHotSlot = be32(777);

//! The "hot" account of a world: its first contract. advance_blocks moves its
//! nonce and one slot in every block and never deletes it, so a contract whose
//! code stays put, with a key that has a history inside the range, exists.
evmc::address hot_addr(const World& w) {
    for (const auto& [addr, a] : w) {
        if (!a.code.empty()) return addr;
    }
    FAIL("a world without a contract");
    return {};
}

//! Commit real blocks (from, to] -- write set, undo journal, header, canonical,
//! meta -- so the journal has something to say. The trie is not folded here;
//! each header carries the root the flat state really has, which is what the
//! receiver's own fold is checked against. `snapshots[k]` is the world at
//! block from + k.
World advance_blocks(HostDb& db, World w, uint64_t from, uint64_t to, std::vector<World>& snapshots) {
    snapshots.clear();
    snapshots.push_back(w);
    const evmc::address hot = hot_addr(w);
    evmc::bytes32 parent{};
    {  // chain from the hash the store holds for `from`
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        if (auto h = db.get_canonical(*rt, from)) parent = *h;
    }
    for (uint64_t n = from + 1; n <= to; ++n) {
        World next = w;
        size_t i = 0;
        std::vector<evmc::address> erased;
        for (auto& [addr, a] : next) {
            if (addr == hot) {
                a.nonce += 1;
                a.slots[kHotSlot] = be32(n);
                ++i;
                continue;
            }
            if ((i + n) % 17 == 0) a.nonce += 1;
            if ((i + n) % 19 == 0) a.slots[be32(500 + n)] = be32(n * 3 + i);
            if ((i + n) % 29 == 0 && !a.slots.empty()) a.slots.begin()->second = evmc::bytes32{};
            if ((i + n) % 61 == 0) erased.push_back(addr);
            ++i;
        }
        for (const auto& a : erased) next.erase(a);
        {  // one fresh contract per block: code and a new account every block
            Acct a{};
            a.nonce = 1;
            a.balance = be32(n);
            a.code = fresh_code(n);
            a.slots.emplace(be32(1), be32(n));
            next.emplace(fresh_addr(n), std::move(a));
        }

        BlockWriteSet ws{};
        ws.number = n;
        const auto next_root = world_root(next);
        const auto [hrlp, hhash] = header_rlp(n, next_root, parent);
        parent = hhash;
        ByteView hv{hrlp};
        REQUIRE(silkworm::rlp::decode(hv, ws.header, silkworm::rlp::Leftover::kProhibit));
        ws.block_hash = hhash;
        ws.state_root = next_root;
        ws.undo.has_node_journal = true;

        for (const auto& [addr, a] : next) {
            auto it = w.find(addr);
            const bool fresh = it == w.end();
            if (fresh || it->second.nonce != a.nonce || it->second.balance != a.balance ||
                it->second.code != a.code) {
                AccountRow row{};
                row.nonce = a.nonce;
                row.balance = balance_of(a);
                row.code_hash = code_hash_of(a.code);
                ws.accounts.emplace_back(addr, row);
                if (fresh) {
                    ws.undo.accounts.emplace_back(addr, std::nullopt);
                } else {
                    AccountRow old{};
                    old.nonce = it->second.nonce;
                    old.balance = balance_of(it->second);
                    old.code_hash = code_hash_of(it->second.code);
                    ws.undo.accounts.emplace_back(addr, old);
                }
                if (!a.code.empty()) ws.code.emplace_back(code_hash_of(a.code), a.code);
            }
            for (const auto& [slot, val] : a.slots) {
                evmc::bytes32 old{};
                if (it != w.end()) {
                    auto s = it->second.slots.find(slot);
                    if (s != it->second.slots.end()) old = s->second;
                }
                if (old == val) continue;
                ws.storage.emplace_back(addr, slot, val);
                ws.undo.storage.emplace_back(addr, slot, old);
            }
        }
        for (const auto& [addr, a] : w) {
            if (next.count(addr)) continue;
            ws.accounts.emplace_back(addr, std::nullopt);
            AccountRow old{};
            old.nonce = a.nonce;
            old.balance = balance_of(a);
            old.code_hash = code_hash_of(a.code);
            ws.undo.accounts.emplace_back(addr, old);
            // A self-destruct takes the storage with it, and the journal has to
            // say so (as the pipeline's does) or the diff never mentions those slots.
            for (const auto& [slot, val] : a.slots) {
                if (evmc::is_zero(val)) continue;
                ws.undo.storage.emplace_back(addr, slot, val);
            }
        }

        auto wtxn = db.begin_write();
        REQUIRE(wtxn.has_value());
        REQUIRE(db.commit_block(*wtxn, ws).has_value());
        REQUIRE(db.put_header(*wtxn, n, ByteView{hrlp}).has_value());
        REQUIRE(db.put_canonical(*wtxn, n, hhash).has_value());
        {
            Meta m = db.get_meta(*wtxn);
            m.head = n;
            m.head_hash = hhash;
            m.state_root = next_root;
            REQUIRE(db.put_meta(*wtxn, m).has_value());
        }
        REQUIRE(wtxn->commit().has_value());
        w = std::move(next);
        snapshots.push_back(w);
    }
    return w;
}

//! Every row and slot of `ds` holds `w`'s value: what a diff ending at `w`'s block must say.
void check_values_are(const bal::DiffSet& ds, const World& w) {
    for (const auto& [addr, row] : ds.accounts) {
        const auto it = w.find(addr);
        if (!row) {
            CHECK(it == w.end());
            continue;
        }
        REQUIRE(it != w.end());
        CHECK(row->nonce == it->second.nonce);
        CHECK(row->balance == balance_of(it->second));
        if (!evmc::is_zero(row->code_hash)) CHECK(row->code_hash == code_hash_of(it->second.code));
    }
    for (const auto& [key, value] : ds.slots) {
        const auto it = w.find(key.first);
        REQUIRE(it != w.end());
        const auto s = it->second.slots.find(key.second);
        const evmc::bytes32 want = s == it->second.slots.end() ? evmc::bytes32{} : s->second;
        CHECK(value == want);
    }
}

//! The flat state of `db` is `w`, key for key.
void check_flat_state(HostDb& db, const World& w, const World& before) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    for (const auto& [addr, a] : w) {
        const auto row = db.get_account(*rt, addr);
        REQUIRE(row.has_value());
        CHECK(row->nonce == a.nonce);
        CHECK(row->balance == balance_of(a));
        CHECK(row->code_hash == code_hash_of(a.code));
        for (const auto& [slot, val] : a.slots) {
            const auto got = db.get_storage(*rt, addr, slot);
            if (evmc::is_zero(val)) {
                CHECK_FALSE(got.has_value());
            } else {
                REQUIRE(got.has_value());
                CHECK(*got == val);
            }
        }
    }
    for (const auto& [addr, a] : before) {
        if (w.count(addr)) continue;
        CHECK_FALSE(db.get_account(*rt, addr).has_value());
        CHECK(db.storage_of(*rt, addr).empty());
    }
}

}  // namespace

// ---------------------------------------------------------------- SSZ

TEST_CASE("bal: SSZ of a small list matches the bytes laid out by hand", "[node][bal]") {
    const auto list = small_list();
    const Bytes enc = bal::encode_ssz(list);
    const Bytes want = small_list_bytes();
    REQUIRE(want.size() == 136);
    CHECK(enc == want);

    const auto dec = bal::decode_ssz(as_span(want));
    REQUIRE(dec.has_value());
    CHECK(same(*dec, list));
    REQUIRE(dec->size() == 1);
    CHECK((*dec)[0].balance_changes[0].post_balance == intx::uint128{1000});
    CHECK((*dec)[0].storage_changes[0].changes[0].block_access_index == 1);

    // The empty list is zero bytes, and decodes back to nothing.
    CHECK(bal::encode_ssz({}).empty());
    const auto empty = bal::decode_ssz({});
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
}

TEST_CASE("bal: SSZ round-trips every field of a fuller list", "[node][bal]") {
    bal::BlockAccessList list;
    {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.storage_changes.push_back(bal::SlotChanges{be32(1), {bal::StorageChange{0, be32(9)},
                                                                bal::StorageChange{3, evmc::bytes32{}}}});
        a.storage_changes.push_back(bal::SlotChanges{be32(2), {bal::StorageChange{5, be32(10)}}});
        a.storage_reads = {be32(3), be32(4)};
        a.nonce_changes.push_back(bal::NonceChange{1, 42});
        a.code_changes.push_back(bal::CodeChange{1, Bytes{0x60, 0x00, 0x60, 0x00, 0xf3}});
        list.push_back(a);
    }
    {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 2);
        a.balance_changes.push_back(bal::BalanceChange{0, intx::uint128{1} << 100});
        a.balance_changes.push_back(bal::BalanceChange{7, intx::uint128{0}});
        list.push_back(a);
    }
    {
        bal::AccountChanges a;  // only an address: nothing at all
        a.address = addr_of(0x00, 3);
        list.push_back(a);
    }
    const Bytes enc = bal::encode_ssz(list);
    const auto dec = bal::decode_ssz(as_span(enc));
    REQUIRE(dec.has_value());
    CHECK(same(*dec, list));
    CHECK(bal::encode_ssz(*dec) == enc);
}

TEST_CASE("bal: the decoder refuses malformed offsets, unsorted and over-limit lists", "[node][bal]") {
    const Bytes good = small_list_bytes();
    REQUIRE(bal::decode_ssz(as_span(good)).has_value());

    SECTION("a list offset that is not a multiple of 4") {
        Bytes b = good;
        b[0] = 5;
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("a list offset past the end") {
        Bytes b = good;
        b[0] = 140;
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("a container whose first offset is not its fixed size") {
        Bytes b = good;
        b[4 + 20] = 41;
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("an offset that goes backwards") {
        Bytes b = good;
        b[4 + 24] = 113;  // storage_reads before the end of storage_changes
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("a SlotChanges whose changes do not start at its fixed size") {
        Bytes b = good;
        b[4 + 40 + 4 + 32] = 37;
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("a fixed-item list that is not a whole number of items") {
        Bytes b = good;
        b.pop_back();
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("a truncated offset table") {
        Bytes b = good;
        b.resize(3);
        CHECK_FALSE(bal::decode_ssz(as_span(b)).has_value());
    }
    SECTION("accounts out of order, and duplicated") {
        bal::AccountChanges lo, hi;
        lo.address = addr_of(0x00, 1);
        hi.address = addr_of(0x00, 2);
        CHECK(bal::decode_ssz(as_span(bal::encode_ssz({lo, hi}))).has_value());
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({hi, lo}))).has_value());
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({lo, lo}))).has_value());
    }
    SECTION("slots out of order") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.storage_changes.push_back(bal::SlotChanges{be32(2), {bal::StorageChange{0, be32(1)}}});
        a.storage_changes.push_back(bal::SlotChanges{be32(1), {bal::StorageChange{0, be32(1)}}});
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
        std::swap(a.storage_changes[0], a.storage_changes[1]);
        CHECK(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("storage reads out of order") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.storage_reads = {be32(2), be32(2)};
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("block_access_index not ascending within a change list") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.balance_changes = {bal::BalanceChange{2, intx::uint128{1}}, bal::BalanceChange{2, intx::uint128{2}}};
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
        a.balance_changes[1].block_access_index = 3;
        CHECK(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("more code changes than MAX_CODE_CHANGES") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.code_changes = {bal::CodeChange{0, Bytes{0x00}}, bal::CodeChange{1, Bytes{0x01}}};
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("code over MAX_CODE_SIZE") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        a.code_changes = {bal::CodeChange{0, Bytes(bal::kMaxCodeSize, 0xfe)}};
        CHECK(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
        a.code_changes[0].new_code.push_back(0xfe);
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("more changes of one slot than MAX_TXS") {
        bal::AccountChanges a;
        a.address = addr_of(0x00, 1);
        bal::SlotChanges s{be32(1), {}};
        for (uint64_t i = 0; i <= bal::kMaxTxs; ++i) {
            s.changes.push_back(bal::StorageChange{static_cast<uint16_t>(i), be32(i)});
        }
        a.storage_changes.push_back(s);
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz({a}))).has_value());
    }
    SECTION("more accounts than MAX_ACCOUNTS") {
        bal::BlockAccessList list;
        list.reserve(bal::kMaxAccounts + 1);
        for (uint64_t i = 0; i <= bal::kMaxAccounts; ++i) {
            bal::AccountChanges a;
            a.address = addr_of(0x00, i);
            list.push_back(std::move(a));
        }
        CHECK_FALSE(bal::decode_ssz(as_span(bal::encode_ssz(list))).has_value());
        list.pop_back();
        CHECK(bal::decode_ssz(as_span(bal::encode_ssz(list))).has_value());
    }
}

// ---------------------------------------------------------------- the store

TEST_CASE("bal: write_diff and read_diff carry a range's net change, and apply lands on its root",
          "[node][bal]") {
    Temp t{"rt"};
    const World w0 = make_world(120);
    evmc::bytes32 root0{}, mirror{};
    auto sender = import_world(t, "send", w0, 1000, root0);
    auto receiver = import_world(t, "recv", w0, 1000, mirror);
    REQUIRE(root0 == mirror);
    std::vector<World> worlds;
    const World w4 = advance_blocks(*sender, w0, 1000, 1004, worlds);
    REQUIRE(worlds.size() == 5);
    const auto root4 = world_root(w4);

    const auto file = t.dir / "d.z6s";
    bal::WriteOptions wo{};
    wo.out = file;
    wo.from = 1000;
    wo.to = 1004;
    wo.per_block = true;
    const auto rep = bal::write_diff(*sender, wo);
    REQUIRE(rep.has_value());
    CHECK(rep->from_block == 1000);
    CHECK(rep->to_block == 1004);
    CHECK(rep->from_state_root == root0);
    CHECK(rep->to_state_root == root4);
    CHECK(rep->headers == 4);
    CHECK(rep->codes == 4);  // the fresh contract of each block; touched contracts whose code stayed carry none
    CHECK(rep->accounts_gone > 0);
    CHECK(rep->slots_gone > 0);

    const auto ds = bal::read_diff(file);
    REQUIRE(ds.has_value());
    CHECK(ds->chain_id == rep->chain_id);
    CHECK(ds->from_block == 1000);
    CHECK(ds->to_block == 1004);
    CHECK(ds->from_state_root == root0);
    CHECK(ds->to_state_root == root4);

    // What came back is what the journal said.
    {
        auto txn = sender->begin_read();
        REQUIRE(txn.has_value());
        const auto cd = bal::collect_diff(*sender, *txn, 1000, 1004);
        REQUIRE(cd.has_value());
        CHECK(ds->accounts == cd->accounts);
        CHECK(ds->slots == cd->slots);
        CHECK(ds->codes == cd->codes);
        CHECK(ds->headers == cd->headers);
        CHECK(cd->from_state_root == root0);
        CHECK(cd->to_state_root == root4);
    }

    // ...and what the journal said is the difference between the two worlds:
    // every key that differs, with its value at the end, and nothing else.
    size_t rows = 0, gone = 0, kept_code = 0, changed_code = 0;
    for (const auto& [addr, row] : ds->accounts) {
        const auto a4 = w4.find(addr);
        const auto a0 = w0.find(addr);
        if (!row) {
            ++gone;
            CHECK(a4 == w4.end());
            CHECK(a0 != w0.end());
            continue;
        }
        REQUIRE(a4 != w4.end());
        ++rows;
        CHECK(row->nonce == a4->second.nonce);
        CHECK(row->balance == balance_of(a4->second));
        const auto h4 = code_hash_of(a4->second.code);
        const auto h0 = a0 != w0.end() ? code_hash_of(a0->second.code) : silkworm::kEmptyHash;
        if (h4 == h0) {
            CHECK(evmc::is_zero(row->code_hash));  // kept: the list does not carry it
            ++kept_code;
        } else {
            CHECK(row->code_hash == h4);
            CHECK(ds->codes.count(h4) == 1);
            ++changed_code;
        }
    }
    CHECK(rows > 0);
    CHECK(gone > 0);
    CHECK(kept_code > 0);
    CHECK(changed_code == 4);
    for (const auto& [addr, a4] : w4) {
        const auto a0 = w0.find(addr);
        const bool moved = a0 == w0.end() || a0->second.nonce != a4.nonce || a0->second.balance != a4.balance ||
                           a0->second.code != a4.code;
        const auto it = ds->accounts.find(addr);
        if (moved) {
            REQUIRE(it != ds->accounts.end());
            CHECK(it->second.has_value());
        } else {
            CHECK(it == ds->accounts.end());
        }
        for (const auto& [slot, v4] : a4.slots) {
            evmc::bytes32 v0{};
            if (a0 != w0.end()) {
                const auto s = a0->second.slots.find(slot);
                if (s != a0->second.slots.end()) v0 = s->second;
            }
            const auto sit = ds->slots.find({addr, slot});
            if (v0 != v4) {
                REQUIRE(sit != ds->slots.end());
                CHECK(sit->second == v4);
            } else {
                CHECK(sit == ds->slots.end());
            }
        }
    }
    for (const auto& [addr, a0] : w0) {
        if (w4.count(addr)) continue;
        const auto it = ds->accounts.find(addr);
        REQUIRE(it != ds->accounts.end());
        CHECK_FALSE(it->second.has_value());
    }
    for (const auto& [key, value] : ds->slots) CHECK(w4.count(key.first) == 1);  // a deletion implies its slots

    // The per-block section: one list per block in order, each within the
    // EIP's bounds, naming the contract that block created -- and the same
    // list block_access_list builds on its own.
    {
        z6s::Reader r;
        REQUIRE(r.open(file).has_value());
        CHECK(r.header().is_diff());
        CHECK(r.header().from_block == 1000);
        CHECK(r.header().block_number == 1004);
        CHECK(r.header().state_root == root4);
        const auto* bs = r.find(z6s::kind::kBal);
        REQUIRE(bs != nullptr);
        CHECK(bs->count == 4);
        auto txn = sender->begin_read();
        REQUIRE(txn.has_value());
        z6s::RecordCursor c{r.body(*bs)};
        uint64_t expect = 1001;
        while (const auto rec = c.next()) {
            REQUIRE(rec->size() >= 8);
            CHECK(z6s::get_u64_le(rec->data()) == expect);
            const auto ssz = rec->subspan(8);
            const auto l = bal::decode_ssz(ssz);
            REQUIRE(l.has_value());
            const auto fresh = fresh_addr(expect);
            const auto it = std::find_if(l->begin(), l->end(),
                                         [&](const bal::AccountChanges& a) { return a.address == fresh; });
            REQUIRE(it != l->end());
            REQUIRE(it->code_changes.size() == 1);
            CHECK(it->code_changes[0].new_code == fresh_code(expect));
            REQUIRE(it->balance_changes.size() == 1);
            CHECK(it->balance_changes[0].post_balance == intx::uint128{expect});
            REQUIRE(it->nonce_changes.size() == 1);
            CHECK(it->nonce_changes[0].new_nonce == 1);
            REQUIRE(it->storage_changes.size() == 1);
            CHECK(it->storage_changes[0].slot == be32(1));
            REQUIRE(it->storage_changes[0].changes.size() == 1);
            CHECK(it->storage_changes[0].changes[0].new_value == be32(expect));
            // the hot account moves in every block, with the value of that block
            const auto hot = std::find_if(l->begin(), l->end(), [&](const bal::AccountChanges& a) {
                return a.address == hot_addr(w0);
            });
            REQUIRE(hot != l->end());
            REQUIRE(hot->nonce_changes.size() == 1);
            CHECK(hot->nonce_changes[0].new_nonce == worlds[expect - 1000].at(hot->address).nonce);
            CHECK(hot->code_changes.empty());
            const auto one = bal::block_access_list(*sender, *txn, expect);
            REQUIRE(one.has_value());
            CHECK(bal::encode_ssz(*one) == Bytes{ssz.data(), ssz.size()});
            ++expect;
        }
        CHECK(expect == 1005);
        CHECK_FALSE(c.truncated());
    }

    // Apply onto the copy at the base: the fold lands on the root the test
    // computed independently, and the flat state underneath agrees.
    const auto arep = bal::apply_diff(*receiver, file);
    REQUIRE(arep.has_value());
    CHECK(arep->to_block == 1004);
    CHECK(arep->accounts_gone == gone);
    {
        auto rt = receiver->begin_read();
        REQUIRE(rt.has_value());
        const auto m = receiver->get_meta(*rt);
        CHECK(m.head == 1004);
        CHECK(m.state_root == root4);
        CHECK(receiver->verify_head_root(*rt).has_value());
        CHECK(receiver->block_number_by_hash(*rt, m.head_hash) == std::optional<uint64_t>{1004});
        // The hot account is a contract whose code the range left alone: its
        // row was carried without a code hash and took the receiver's.
        const auto& hot0 = w0.at(hot_addr(w0));
        const auto hot = receiver->get_account(*rt, hot_addr(w0));
        REQUIRE(hot.has_value());
        REQUIRE_FALSE(hot0.code.empty());
        CHECK(hot->code_hash == code_hash_of(hot0.code));
        CHECK(hot->nonce == hot0.nonce + 4);
    }
    check_flat_state(*receiver, w4, w0);

    // A second apply finds the store past the diff's base and refuses.
    const auto again = bal::apply_diff(*receiver, file);
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == Error::kBadPayload);
}

TEST_CASE("bal: a diff ending below the head carries the values at its end block", "[node][bal]") {
    Temp t{"mid"};
    const World w0 = make_world(90);
    evmc::bytes32 root0{}, mirror{};
    auto sender = import_world(t, "send", w0, 1000, root0);
    auto receiver = import_world(t, "recv", w0, 1000, mirror);
    std::vector<World> worlds;
    const World w4 = advance_blocks(*sender, w0, 1000, 1004, worlds);
    const World& w2 = worlds[2];
    const auto hot = hot_addr(w0);

    const auto f2 = t.dir / "1000-1002.z6s";
    const auto f4 = t.dir / "1002-1004.z6s";
    REQUIRE(bal::write_diff(*sender, bal::WriteOptions{f2, 1000, 1002, false}).has_value());
    REQUIRE(bal::write_diff(*sender, bal::WriteOptions{f4, 1002, 1004, false}).has_value());

    const auto d2 = bal::read_diff(f2);
    REQUIRE(d2.has_value());
    CHECK(d2->to_state_root == world_root(w2));
    CHECK(d2->headers.size() == 2);
    // The hot key moved in every block: the diff says block 1002's value,
    // which is neither the base's nor the head's.
    REQUIRE(d2->accounts.count(hot) == 1);
    REQUIRE(d2->accounts.at(hot).has_value());
    CHECK(d2->accounts.at(hot)->nonce == w2.at(hot).nonce);
    CHECK(d2->accounts.at(hot)->nonce == w0.at(hot).nonce + 2);
    CHECK(w2.at(hot).nonce != w4.at(hot).nonce);
    REQUIRE(d2->slots.count({hot, kHotSlot}) == 1);
    CHECK(d2->slots.at({hot, kHotSlot}) == be32(1002));
    check_values_are(*d2, w2);

    const auto d4 = bal::read_diff(f4);
    REQUIRE(d4.has_value());
    CHECK(d4->from_state_root == world_root(w2));
    CHECK(d4->to_state_root == world_root(w4));
    CHECK(d4->accounts.at(hot)->nonce == w4.at(hot).nonce);
    CHECK(d4->slots.at({hot, kHotSlot}) == be32(1004));
    check_values_are(*d4, w4);

    // The second diff does not apply first: the store is not at its base.
    const auto early = bal::apply_diff(*receiver, f4);
    REQUIRE_FALSE(early.has_value());
    CHECK(early.error() == Error::kBadPayload);

    // In order, each lands on its block's root.
    REQUIRE(bal::apply_diff(*receiver, f2).has_value());
    {
        auto rt = receiver->begin_read();
        REQUIRE(rt.has_value());
        CHECK(receiver->get_meta(*rt).head == 1002);
        CHECK(receiver->get_meta(*rt).state_root == world_root(w2));
        CHECK(receiver->verify_head_root(*rt).has_value());
    }
    check_flat_state(*receiver, w2, w0);
    REQUIRE(bal::apply_diff(*receiver, f4).has_value());
    {
        auto rt = receiver->begin_read();
        REQUIRE(rt.has_value());
        CHECK(receiver->get_meta(*rt).head == 1004);
        CHECK(receiver->get_meta(*rt).state_root == world_root(w4));
        CHECK(receiver->verify_head_root(*rt).has_value());
    }
    check_flat_state(*receiver, w4, w0);
}

TEST_CASE("bal: a diff from executed blocks moves a node at its base to the same root", "[node][bal]") {
    // Blocks the pipeline really runs, so the journal is the one project_undo
    // writes: withdrawals create and fund accounts, transfers move nonces and
    // balances and pay the beneficiary in every block.
    const fork_test::Signer alice{1};
    auto w_to = [](uint64_t index, const evmc::address& to, uint64_t gwei) {
        silkworm::Withdrawal w;
        w.index = index;
        w.validator_index = 1000 + index;
        w.address = to;
        w.amount = gwei;
        return w;
    };
    const auto a1 = fork_test::addr(1), a2 = fork_test::addr(2), a3 = fork_test::addr(3);
    const auto beneficiary = fork_test::addr(7);
    std::vector<fork_test::BlockSpec> specs;
    specs.push_back({{w_to(1, alice.address, 10'000'000'000ull), w_to(2, a1, 10)}, {}});              // 2
    specs.push_back({{w_to(3, a1, 20)}, {fork_test::transfer(alice, 0, a2, 1000)}});                   // 3
    specs.push_back({{}, {fork_test::transfer(alice, 1, a2, 1000), fork_test::transfer(alice, 2, a3, 5)}});  // 4
    specs.push_back({{w_to(4, a3, 7)}, {fork_test::transfer(alice, 3, a2, 1000)}});                    // 5
    specs.push_back({{}, {fork_test::transfer(alice, 4, a1, 1)}});                                     // 6
    specs.push_back({{w_to(5, a1, 30)}, {fork_test::transfer(alice, 5, a2, 1000)}});                   // 7
    const auto blocks = fork_test::build_branch({}, specs);
    REQUIRE(blocks.size() == 6);

    fork_test::Rig src{"bal_src", 64};
    fork_test::feed(src, blocks);
    src.settle();
    REQUIRE(src.head().number == 7);

    fork_test::TempDir out;
    const auto f37 = out.path / "3-7.z6s";
    const auto f35 = out.path / "3-5.z6s";
    const auto f57 = out.path / "5-7.z6s";
    const auto r37 = bal::write_diff(*src.db, bal::WriteOptions{f37, 3, 7, true});
    REQUIRE(r37.has_value());
    CHECK(r37->headers == 4);
    CHECK(r37->from_state_root == blocks[1].header.state_root);
    CHECK(r37->to_state_root == blocks[5].header.state_root);
    REQUIRE(bal::write_diff(*src.db, bal::WriteOptions{f35, 3, 5, false}).has_value());
    REQUIRE(bal::write_diff(*src.db, bal::WriteOptions{f57, 5, 7, false}).has_value());
    // Not servable: block 1 is the base and has no journal entry.
    CHECK_FALSE(bal::write_diff(*src.db, bal::WriteOptions{out.path / "x.z6s", 0, 7, false}).has_value());
    CHECK_FALSE(bal::write_diff(*src.db, bal::WriteOptions{out.path / "y.z6s", 3, 8, false}).has_value());

    const std::vector<evmc::address> keys{alice.address, a1, a2, a3, beneficiary};

    // (3, 7]: the head's values, as the node holds them.
    const auto d37 = bal::read_diff(f37);
    REQUIRE(d37.has_value());
    {
        auto rt = src.db->begin_read();
        REQUIRE(rt.has_value());
        const auto cd = bal::collect_diff(*src.db, *rt, 3, 7);
        REQUIRE(cd.has_value());
        CHECK(d37->accounts == cd->accounts);
        CHECK(d37->slots == cd->slots);
        CHECK(d37->headers == cd->headers);
        for (const auto& k : keys) {
            const auto row = src.db->get_account(*rt, k);
            REQUIRE(row.has_value());
            REQUIRE(d37->accounts.count(k) == 1);
            REQUIRE(d37->accounts.at(k).has_value());
            CHECK(d37->accounts.at(k)->nonce == row->nonce);
            CHECK(d37->accounts.at(k)->balance == row->balance);
            CHECK(evmc::is_zero(d37->accounts.at(k)->code_hash));  // EOAs: code unchanged
        }
        CHECK(d37->accounts.at(alice.address)->nonce == 6);
        CHECK(d37->slots.empty());
        CHECK(d37->codes.empty());
    }

    // (3, 5]: block 5's values, which a node that stopped there holds -- not the head's.
    const auto d35 = bal::read_diff(f35);
    REQUIRE(d35.has_value());
    {
        fork_test::Reference at5{std::vector<silkworm::Block>(blocks.begin(), blocks.begin() + 4)};
        REQUIRE(at5.node.head().number == 5);
        {
            auto rt = at5.node.db->begin_read();
            REQUIRE(rt.has_value());
            for (const auto& k : {alice.address, a2, a3, beneficiary}) {
                const auto row = at5.node.db->get_account(*rt, k);
                REQUIRE(row.has_value());
                REQUIRE(d35->accounts.count(k) == 1);
                REQUIRE(d35->accounts.at(k).has_value());
                CHECK(d35->accounts.at(k)->nonce == row->nonce);
                CHECK(d35->accounts.at(k)->balance == row->balance);
            }
        }
        CHECK(d35->accounts.at(alice.address)->nonce == 4);
        CHECK(d35->accounts.at(a2)->balance != d37->accounts.at(a2)->balance);
        CHECK(d35->accounts.count(a1) == 0);  // a1 does not move in (3, 5]
        CHECK(d35->to_state_root == blocks[3].header.state_root);

        // A node at 5 is not at the diff's base. (The reader above is released
        // first: mdbx allows one transaction per thread, and the refusal check
        // takes its own.)
        const auto wrong = bal::apply_diff(*at5.node.db, f35);
        REQUIRE_FALSE(wrong.has_value());
        CHECK(wrong.error() == Error::kBadPayload);
    }

    // A node at 3 takes (3, 5] and then (5, 7], and ends where the source is.
    fork_test::Rig base{"bal_base", 64};
    fork_test::feed(base, {blocks[0], blocks[1]});
    base.settle();
    REQUIRE(base.head().number == 3);
    {
        const auto early = bal::apply_diff(*base.db, f57);
        REQUIRE_FALSE(early.has_value());
        CHECK(early.error() == Error::kBadPayload);
    }
    REQUIRE(bal::apply_diff(*base.db, f35).has_value());
    {
        auto rt = base.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK(base.db->get_meta(*rt).head == 5);
        CHECK(base.db->get_meta(*rt).state_root == blocks[3].header.state_root);
        CHECK(base.db->get_meta(*rt).head_hash == blocks[3].header.hash());
        CHECK(base.db->verify_head_root(*rt).has_value());
    }
    REQUIRE(bal::apply_diff(*base.db, f57).has_value());
    {
        auto rt = base.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK(base.db->get_meta(*rt).head == 7);
        CHECK(base.db->get_meta(*rt).state_root == blocks[5].header.state_root);
        CHECK(base.db->verify_head_root(*rt).has_value());
        auto st = src.db->begin_read();
        REQUIRE(st.has_value());
        for (const auto& k : keys) {
            const auto got = base.db->get_account(*rt, k);
            const auto want = src.db->get_account(*st, k);
            REQUIRE(got.has_value());
            REQUIRE(want.has_value());
            CHECK(got->nonce == want->nonce);
            CHECK(got->balance == want->balance);
            CHECK(got->code_hash == want->code_hash);
        }
    }
}

#endif  // HOST_EXEC
