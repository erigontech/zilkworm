// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// State diffs: a base snapshot at N brought forward to M without re-exporting
// all of it.
//
// The check that matters is that apply_diff's INCREMENTAL fold lands on the
// same root a full rebuild reaches. Those are two different trie engines --
// GridMPT unfold/fold against the importer's HashBuilder -- so agreement is
// evidence, not a tautology. A test that folded the diff and then compared it
// against a root the same fold produced would pass on a broken fold, which is
// exactly how the balance-endianness bug survived its first test.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/state_diff.hpp>
#include <zilk_core/node/trie_test_util.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::Account;
using nlohmann::json;

namespace {

struct Temp {
    std::filesystem::path dir;
    explicit Temp(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_diff_" + std::string{tag} + "_" + std::to_string(seq++));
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

std::vector<uint8_t> read_all(const std::filesystem::path& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    REQUIRE(f != nullptr);
    std::vector<uint8_t> out;
    uint8_t buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out.insert(out.end(), buf, buf + n);
    std::fclose(f);
    return out;
}

struct AddrLess {
    bool operator()(const evmc::address& a, const evmc::address& b) const {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    }
};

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
    std::map<evmc::bytes32, evmc::bytes32, zilkworm::host::testutil::Bytes32Less> slots;
};
using World = std::map<evmc::address, Acct, AddrLess>;

//! The root of `w`, via GridMPT over leaf encodings -- the same route the
//! importer's own independent check uses.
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
        const auto b = intx::be::load<intx::uint256>(a.balance.bytes);
        std::memcpy(acc.balance, &b, 32);
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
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
std::unique_ptr<HostDb> import_world(const Temp& t, const char* tag, const World& w,
                                     uint64_t block, evmc::bytes32& out_root) {
    out_root = world_root(w);
    std::vector<uint8_t> acct, stor, code;
    for (const auto& [addr, a] : w) {
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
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
    const std::string meta =
        "{\"chain\": \"mainnet\", \"block_number\": " + std::to_string(block) +
        ", \"block_hash\": \"0x" + silkworm::to_hex(ByteView{hhash.bytes, 32}) +
        "\", \"state_root\": \"0x" + silkworm::to_hex(ByteView{out_root.bytes, 32}) + "\"}\n";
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

//! Hand-write the diff files for `before` -> `after`. Deliberately not produced
//! by export_diff: this test is about apply_diff, and generating the input with
//! the code under test would let a shared misunderstanding pass.
void write_diff(const Temp& t, const char* tag, const World& before, const World& after,
                uint64_t from_block, uint64_t to_block, const evmc::bytes32& from_root,
                const evmc::bytes32& to_root) {
    std::vector<uint8_t> da, ds, dc, dh;
    for (const auto& [addr, a] : after) {
        auto it = before.find(addr);
        const bool same = it != before.end() && it->second.nonce == a.nonce &&
                          it->second.balance == a.balance && it->second.code == a.code;
        if (!same) {
            da.insert(da.end(), addr.bytes, addr.bytes + 20);
            da.push_back(1);
            put_u64_le(a.nonce, da);
            da.insert(da.end(), a.balance.bytes, a.balance.bytes + 32);
            const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                           : kec(ByteView{a.code.data(), a.code.size()});
            da.insert(da.end(), ch.bytes, ch.bytes + 32);
            if (!a.code.empty()) {
                dc.insert(dc.end(), addr.bytes, addr.bytes + 20);
                put_u32_le(static_cast<uint32_t>(a.code.size()), dc);
                dc.insert(dc.end(), a.code.begin(), a.code.end());
            }
        }
        for (const auto& [slot, val] : a.slots) {
            evmc::bytes32 old{};
            if (it != before.end()) {
                auto s = it->second.slots.find(slot);
                if (s != it->second.slots.end()) old = s->second;
            }
            if (old == val) continue;
            ds.insert(ds.end(), addr.bytes, addr.bytes + 20);
            ds.insert(ds.end(), slot.bytes, slot.bytes + 32);
            ds.insert(ds.end(), val.bytes, val.bytes + 32);
        }
    }
    for (const auto& [addr, a] : before) {
        if (after.count(addr)) continue;
        da.insert(da.end(), addr.bytes, addr.bytes + 20);
        da.push_back(0);
        da.resize(da.size() + 72, 0);
    }
    const auto [hrlp, hhash] = header_rlp(to_block, to_root);
    put_u64_le(to_block, dh);
    put_u32_le(static_cast<uint32_t>(hrlp.size()), dh);
    dh.insert(dh.end(), hrlp.begin(), hrlp.end());

    const std::string base = std::string{tag};
    write_all(t.dir / (base + ".dacct"), da);
    write_all(t.dir / (base + ".dstor"), ds);
    write_all(t.dir / (base + ".dcode"), dc);
    write_all(t.dir / (base + ".dhdrs"), dh);
    const std::string meta =
        "{\"chain\": \"mainnet\", \"from_block\": " + std::to_string(from_block) +
        ", \"to_block\": " + std::to_string(to_block) + ", \"from_state_root\": \"0x" +
        silkworm::to_hex(ByteView{from_root.bytes, 32}) + "\", \"to_state_root\": \"0x" +
        silkworm::to_hex(ByteView{to_root.bytes, 32}) + "\"}\n";
    write_all(t.dir / (base + ".dmeta.json"),
              std::vector<uint8_t>{meta.begin(), meta.end()});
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

//! Every shape a range can produce: value change, slot add, slot delete, whole
//! account delete, brand-new account, brand-new contract with code.
World advance(const World& base) {
    World w = base;
    size_t i = 0;
    std::vector<evmc::address> to_erase;
    for (auto& [addr, a] : w) {
        if (i % 5 == 0) {
            uint64_t v = 0;
            for (int b = 24; b < 32; ++b) v = (v << 8) | a.balance.bytes[b];
            a.nonce += 1;
            a.balance = be32(v + 41);
        }
        if (i % 6 == 0 && !a.slots.empty()) a.slots.begin()->second = evmc::bytes32{};  // slot deleted
        if (i % 4 == 0) a.slots[be32(900 + i)] = be32(7 * i + 3);                       // slot added
        if (i % 23 == 7) to_erase.push_back(addr);                                       // selfdestruct
        ++i;
    }
    for (const auto& a : to_erase) w.erase(a);
    for (size_t k = 0; k < 12; ++k) {
        Acct a{};
        const uint64_t tag = 0xF00D0000ull + k;
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
        evmc::address addr{};
        std::memcpy(addr.bytes, seed.bytes, 20);
        a.nonce = k + 1;
        a.balance = be32(5555 + k);
        if (k % 2 == 0) {
            a.code.assign(4 + k, static_cast<uint8_t>(0xA0 + k));
            a.slots.emplace(be32(1), be32(100 + k));
            a.slots.emplace(be32(2), be32(200 + k));
        }
        w.emplace(addr, std::move(a));
    }
    return w;
}

//! Commit real blocks -- write set, undo journal, header, canonical, meta --
//! so export_diff has a journal to read. The trie is not folded here; the
//! header of each block carries the root the flat state really has, which is
//! the anchor a receiver checks its own fold against.
World advance_blocks(HostDb& db, World w, uint64_t from, uint64_t to) {
    // Advance `db` through blocks (from, to]. The trie is not folded here -- export_diff
    // reads flat state, the undo journal and headers, and nothing else -- but the
    // header of each block must carry the root that state really has, because
    // that is the anchor the receiver checks its own fold against. Each header
    // names the one before it, as a chain does: the Z6SD reader refuses a
    // range whose headers do not link (bal::read_diff).
    evmc::bytes32 parent{};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        if (auto h = db.get_canonical(*rt, from)) parent = *h;
    }
    for (uint64_t n = from + 1; n <= to; ++n) {
        World next = w;
        size_t i = 0;
        std::vector<evmc::address> erased;
        for (auto& [addr, a] : next) {
            if ((i + n) % 17 == 0) a.nonce += 1;
            if ((i + n) % 19 == 0) a.slots[be32(500 + n)] = be32(n * 3 + i);
            if ((i + n) % 29 == 0 && !a.slots.empty()) a.slots.begin()->second = evmc::bytes32{};
            if ((i + n) % 61 == 0) erased.push_back(addr);
            ++i;
        }
        for (const auto& a : erased) next.erase(a);
        {   // one fresh contract per block, so code and new accounts are covered
            Acct a{};
            const uint64_t tag = 0xBEEF0000ull + n;
            const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
            evmc::address addr{};
            std::memcpy(addr.bytes, seed.bytes, 20);
            a.nonce = 1;
            a.balance = be32(n);
            a.code.assign(6, static_cast<uint8_t>(n));
            a.slots.emplace(be32(1), be32(n));
            next.emplace(addr, std::move(a));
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
                row.balance = intx::be::load<intx::uint256>(a.balance.bytes);
                row.code_hash = a.code.empty() ? silkworm::kEmptyHash
                                               : kec(ByteView{a.code.data(), a.code.size()});
                ws.accounts.emplace_back(addr, row);
                if (fresh) {
                    ws.undo.accounts.emplace_back(addr, std::nullopt);
                } else {
                    AccountRow old{};
                    old.nonce = it->second.nonce;
                    old.balance = intx::be::load<intx::uint256>(it->second.balance.bytes);
                    old.code_hash = it->second.code.empty()
                                        ? silkworm::kEmptyHash
                                        : kec(ByteView{it->second.code.data(),
                                                       it->second.code.size()});
                    ws.undo.accounts.emplace_back(addr, old);
                }
                if (!a.code.empty()) {
                    ws.code.emplace_back(kec(ByteView{a.code.data(), a.code.size()}), a.code);
                }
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
            old.balance = intx::be::load<intx::uint256>(a.balance.bytes);
            old.code_hash = a.code.empty() ? silkworm::kEmptyHash
                                           : kec(ByteView{a.code.data(), a.code.size()});
            ws.undo.accounts.emplace_back(addr, old);
            // A self-destruct takes the storage with it, and the journal has to
            // say so or the diff never mentions those slots.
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
    }

    return w;
}

}  // namespace

TEST_CASE("apply_diff reaches the root a full rebuild reaches", "[node][diff][unit17]") {
    Temp t{"apply"};
    const World w_n = make_world(300);
    const World w_m = advance(w_n);

    evmc::bytes32 root_n{}, root_m{};
    auto db_base = import_world(t, "base", w_n, 1000, root_n);
    auto db_full = import_world(t, "full", w_m, 1100, root_m);
    REQUIRE(root_n != root_m);

    write_diff(t, "d", w_n, w_m, 1000, 1100, root_n, root_m);

    auto rep = apply_diff(*db_base, t.dir / "d");
    REQUIRE(rep.has_value());
    CHECK(rep->to_block == 1100);
    CHECK(rep->to_state_root == root_m);
    CHECK(rep->accounts_gone > 0);
    CHECK(rep->slots_gone > 0);

    // The claim that matters: the incrementally folded database now says the
    // same root as the one rebuilt from scratch.
    auto rtxn = db_base->begin_read();
    REQUIRE(rtxn.has_value());
    const auto m = db_base->get_meta(*rtxn);
    CHECK(m.head == 1100);
    CHECK(m.state_root == root_m);
    // The applied range is reachable by hash too, so a shallow reorg off a
    // diff-applied head resolves from cache like any other.
    CHECK(db_base->block_number_by_hash(*rtxn, m.head_hash) == std::optional<uint64_t>{1100});

    auto ftxn = db_full->begin_read();
    REQUIRE(ftxn.has_value());
    CHECK(db_full->get_meta(*ftxn).state_root == m.state_root);

    // ...and the flat state underneath it agrees key for key, so the root is
    // not right by accident over the wrong data.
    size_t slots_checked = 0;
    for (const auto& [addr, a] : w_m) {
        const auto row = db_base->get_account(*rtxn, addr);
        REQUIRE(row.has_value());
        CHECK(row->nonce == a.nonce);
        CHECK(row->balance == intx::be::load<intx::uint256>(a.balance.bytes));
        for (const auto& [slot, val] : a.slots) {
            const auto got = db_base->get_storage(*rtxn, addr, slot);
            if (evmc::is_zero(val)) {
                CHECK_FALSE(got.has_value());
            } else {
                REQUIRE(got.has_value());
                CHECK(*got == val);
                ++slots_checked;
            }
        }
    }
    CHECK(slots_checked > 100);
    for (const auto& [addr, a] : w_n) {
        if (w_m.count(addr)) continue;
        CHECK_FALSE(db_base->get_account(*rtxn, addr).has_value());
    }
}

TEST_CASE("apply_diff puts the range's keys in a live absence filter", "[node][diff][unit17][absent]") {
    Temp t{"apply-absent"};
    const World w_n = make_world(60);
    const World w_m = advance(w_n);
    evmc::bytes32 root_n{}, root_m{};
    auto db = import_world(t, "base", w_n, 1000, root_n);
    root_m = world_root(w_m);
    auto filter = std::make_shared<AbsenceFilter>(AbsenceFilter::Mode::kOn);
    db->set_absent_filter(filter);
    REQUIRE(filter->begin_build(*db));
    while (!filter->scan_done()) (void)filter->build_step(*db);
    filter->finish_build();

    // The scan covers every base key; a "no" here would be a false negative.
    for (const auto& [addr, a] : w_n) {
        CHECK(filter->probe_account(addr));
        for (const auto& [slot, val] : a.slots) {
            if (!evmc::is_zero(val)) CHECK(filter->probe_slot(addr, slot));
        }
        if (!a.code.empty()) CHECK(filter->probe_code(kec(ByteView{a.code.data(), a.code.size()})));
    }

    // A contract the range creates, code and slots included.
    evmc::address fresh{};
    Bytes fresh_code;
    for (const auto& [addr, a] : w_m) {
        if (!w_n.count(addr) && !a.code.empty()) {
            fresh = addr;
            fresh_code = a.code;
            break;
        }
    }
    REQUIRE(!evmc::is_zero(fresh));
    const auto fresh_ch = kec(ByteView{fresh_code.data(), fresh_code.size()});
    CHECK_FALSE(filter->probe_account(fresh));
    CHECK_FALSE(filter->probe_code(fresh_ch));

    write_diff(t, "d", w_n, w_m, 1000, 1100, root_n, root_m);
    auto rep = apply_diff(*db, t.dir / "d");
    INFO(to_string(rep.error()));
    REQUIRE(rep.has_value());

    // Readable through the probe path: "absent" would have skipped mdbx.
    auto rtxn = db->begin_read();
    REQUIRE(rtxn.has_value());
    CHECK(db->get_account(*rtxn, fresh).has_value());
    CHECK(filter->probe_account(fresh));
    CHECK(filter->probe_slot(fresh, be32(1)));
    CHECK(db->get_storage(*rtxn, fresh, be32(1)).has_value());
    CHECK(filter->probe_code(fresh_ch));
    CHECK(db->get_code(*rtxn, fresh_ch).has_value());
}

TEST_CASE("apply_diff on a database with no hash-keyed table keeps it that way",
          "[node][diff][unit17]") {
    // apply_diff writes trie nodes, and until it was gated it wrote hash-keyed
    // rows unconditionally -- so a node running with the write off would have
    // grown a table back the first time it applied a diff, silently, and that
    // table would start answering reads the path store got wrong again.
    Temp t{"nohash"};
    const World w_n = make_world(80);
    const World w_m = advance(w_n);
    const auto root_m = world_root(w_m);

    evmc::bytes32 root_n{};
    auto db = import_world(t, "base", w_n, 8000, root_n);
    // Reopen with the hash-keyed write off; the import wrote none either way.
    {
        auto rtxn = db->begin_read();
        REQUIRE(rtxn.has_value());
        REQUIRE(db->node_row_count(*rtxn) == 0);
    }
    db.reset();
    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    o.retention = 64;
    o.write_hash_nodes = false;
    auto reopened = HostDb::open(t.dir / "base.mdbx", o);
    REQUIRE(reopened.has_value());

    write_diff(t, "d", w_n, w_m, 8000, 8100, root_n, root_m);
    auto rep = apply_diff(**reopened, t.dir / "d");
    REQUIRE(rep.has_value());

    auto rtxn = (*reopened)->begin_read();
    REQUIRE(rtxn.has_value());
    // The fold ran and the root still verifies -- from positions alone.
    CHECK((*reopened)->get_meta(*rtxn).state_root == root_m);
    CHECK((*reopened)->node_row_count(*rtxn) == 0);
}

TEST_CASE("apply_diff rejects a diff whose contents do not produce its root",
          "[node][diff][unit17]") {
    Temp t{"mutate"};
    const World w_n = make_world(120);
    const World w_m = advance(w_n);
    evmc::bytes32 root_n{}, root_m{};
    auto db_base = import_world(t, "base", w_n, 1000, root_n);
    write_diff(t, "d", w_n, w_m, 1000, 1100, root_n, world_root(w_m));
    root_m = world_root(w_m);

    // Flip one byte of one storage value. Nothing else changes -- the meta, the
    // account records and the header all still claim to_state_root -- so only a
    // real fold can tell the difference.
    SECTION("a storage value") {
        auto ds = read_all(t.dir / "d.dstor");
        REQUIRE(ds.size() >= 84);
        ds[83] ^= 0x01;
        write_all(t.dir / "d.dstor", ds);
    }
    SECTION("an account nonce") {
        auto da = read_all(t.dir / "d.dacct");
        REQUIRE(da.size() >= 93);
        da[21] ^= 0x01;
        write_all(t.dir / "d.dacct", da);
    }

    auto rep = apply_diff(*db_base, t.dir / "d");
    REQUIRE_FALSE(rep.has_value());
    CHECK(rep.error() == Error::kRootMismatch);
}

TEST_CASE("apply_diff refuses a database that is not at the diff's base",
          "[node][diff][unit17]") {
    Temp t{"wrongbase"};
    const World w_n = make_world(80);
    const World w_m = advance(w_n);
    evmc::bytes32 root_n{};
    auto db_base = import_world(t, "base", w_n, 1000, root_n);

    // Right contents, wrong anchor: the diff says it starts one block later.
    write_diff(t, "d", w_n, w_m, 1001, 1100, root_n, world_root(w_m));
    auto rep = apply_diff(*db_base, t.dir / "d");
    REQUIRE_FALSE(rep.has_value());
}

TEST_CASE("apply_diff names a trie node the database lacks (kTrieNodeMissing)",
          "[node][diff][unit17]") {
    // The shape of the 26518301 stall: a crash left the store inconsistent --
    // the meta and the flat rows still say the fold's base, but the row at the
    // account trie's root position is gone. The fold cannot even unfold the
    // root, and the answer must be a database fault's kind, not
    // kWitnessIncomplete: no witness was anywhere involved, and the two names
    // send the next diagnosis to different places.
    Temp t{"missing"};
    const World w_n = make_world(80);
    const World w_m = advance(w_n);
    evmc::bytes32 root_n{}, root_m{};
    auto db_base = import_world(t, "base", w_n, 1000, root_n);
    write_diff(t, "d", w_n, w_m, 1000, 1100, root_n, world_root(w_m));
    root_m = world_root(w_m);

    {
        auto wt = db_base->begin_write();
        REQUIRE(wt.has_value());
        // The account trie owns the empty owner; its root sits at the empty path.
        REQUIRE(db_base->del_node_at(*wt, evmc::bytes32{}, {}).has_value());
        REQUIRE(wt->commit().has_value());
    }
    // Gone both ways: no position row, and the importer wrote no hash-keyed
    // table to fall back to.
    {
        auto rt = db_base->begin_read();
        REQUIRE(rt.has_value());
        REQUIRE_FALSE(db_base->get_node_at(*rt, evmc::bytes32{}, {}).has_value());
    }

    auto rep = apply_diff(*db_base, t.dir / "d");
    REQUIRE_FALSE(rep.has_value());
    CHECK(rep.error() == Error::kTrieNodeMissing);
    // The refused diff changed nothing: the meta still says the base.
    {
        auto rt = db_base->begin_read();
        REQUIRE(rt.has_value());
        const auto m = db_base->get_meta(*rt);
        CHECK(m.state_root == root_n);
    }
}

TEST_CASE("apply_diff calls a row that is there but is not a node kDbCorrupt",
          "[node][diff][unit17]") {
    // The store's two faults, kept apart: a position whose row is GONE is missing
    // data (the test above), a position whose row is there but is not a node is
    // CORRUPT data. GridMPT counts both into missing_count() -- an extension's
    // child that fetches but does not unfold increments it too (grid_mpt.cpp's
    // ext-child path) -- so a corrupt row was reported as "trie node missing from
    // the database", the wrong fault and the wrong next diagnosis. The kind has to
    // rest on whether an ABSENT row was hit, not on the count.
    Temp t{"corruptrow"};
    const World w_n = make_world(120);
    const World w_m = advance(w_n);
    evmc::bytes32 root_n{}, root_m{};
    auto db_base = import_world(t, "base", w_n, 1000, root_n);
    write_diff(t, "d", w_n, w_m, 1000, 1100, root_n, world_root(w_m));
    root_m = world_root(w_m);

    // Descend the account trie by position, as the fold reads it, and take every
    // extension whose child is a 32-byte hash ref: that child's row is the one to
    // spoil. A row's stored hash is an 8-byte fingerprint (node_key.hpp kRowHash),
    // so the position is this trie's own when those 8 bytes are the ref's.
    std::vector<std::pair<std::vector<uint8_t>, evmc::bytes32>> ext_children;
    {
        auto rt = db_base->begin_read();
        REQUIRE(rt.has_value());
        struct Step {
            std::vector<uint8_t> path;
            evmc::bytes32 hash;
        };
        std::vector<Step> queue{{{}, root_n}};
        while (!queue.empty()) {
            const Step s = std::move(queue.back());
            queue.pop_back();
            const auto row = db_base->get_node_at(*rt, evmc::bytes32{},
                                                  {s.path.data(), s.path.size()});
            if (!row) continue;  // nothing at this position: the walk ends here
            if (std::memcmp(row->first.bytes, s.hash.bytes, 8) != 0) continue;  // stale: not this test's fault
            ByteView v{row->second};
            const auto lh = silkworm::rlp::decode_header(v);
            if (!lh || !lh->list) continue;
            std::vector<ByteView> items;
            while (!v.empty() && items.size() < 17) {
                const auto ih = silkworm::rlp::decode_header(v);
                if (!ih || ih->list || ih->payload_length > v.size()) break;
                items.emplace_back(v.data(), ih->payload_length);
                v.remove_prefix(ih->payload_length);
            }
            auto descend = [&](std::vector<uint8_t> child_path, ByteView ref) {
                if (ref.size() != 32) return;  // an embedded child: no row below it
                evmc::bytes32 child{};
                std::memcpy(child.bytes, ref.data(), 32);
                queue.push_back({std::move(child_path), child});
            };
            if (items.size() == 17) {  // a branch: its children sit at path + slot
                for (size_t i = 0; i < 16; ++i) {
                    std::vector<uint8_t> child_path = s.path;
                    child_path.push_back(static_cast<uint8_t>(i));
                    descend(std::move(child_path), items[i]);
                }
                continue;
            }
            if (items.size() != 2 || items[0].empty()) continue;  // a leaf (1 item) or not a node
            const uint8_t prefix = items[0][0] >> 4;
            if (prefix > 1) continue;  // 2/3 is a leaf: it has no child row
            std::vector<uint8_t> child_path = s.path;
            for (size_t i = 0; i < items[0].size(); ++i) {
                const uint8_t b = items[0][i];
                if (i != 0 || prefix == 0) child_path.push_back(b >> 4);
                child_path.push_back(b & 0x0F);
            }
            if (child_path.size() <= s.path.size()) continue;  // a degenerate path: nothing below
            if (items[1].size() == 32) {
                ext_children.emplace_back(child_path, [&] {
                    evmc::bytes32 child{};
                    std::memcpy(child.bytes, items[1].data(), 32);
                    return child;
                }());
            }
            descend(std::move(child_path), items[1]);
        }
    }

    // Spoil them: the row stays, and keeps the hash its parent names, but its
    // bytes are no longer a node. (An RLP empty string: `unfold_node_from_rlp`
    // refuses anything that is not a list.)
    size_t spoiled = 0;
    {
        auto wt = db_base->begin_write();
        REQUIRE(wt.has_value());
        const Bytes junk{0x80};
        for (const auto& [path, hash] : ext_children) {
            REQUIRE(db_base->put_node_at(*wt, evmc::bytes32{}, {path.data(), path.size()}, hash,
                                         ByteView{junk})
                        .has_value());
            ++spoiled;
        }
        REQUIRE(wt->commit().has_value());
    }
    // 120 accounts give a trie with extensions; if this world had none the test
    // would pass without ever reaching the fold's ext-child path.
    REQUIRE(spoiled > 0);

    auto rep = apply_diff(*db_base, t.dir / "d");
    REQUIRE_FALSE(rep.has_value());
    // Corrupt data, not missing data: no row is absent from this database.
    CHECK(rep.error() == Error::kDbCorrupt);
    // The refused diff changed nothing: the meta still says the base.
    {
        auto rt = db_base->begin_read();
        REQUIRE(rt.has_value());
        CHECK(db_base->get_meta(*rt).state_root == root_n);
    }
}

TEST_CASE("export_diff then apply_diff moves a base snapshot to the sender's root",
          "[node][diff][unit17]") {
    Temp t{"roundtrip"};
    const World w0 = make_world(200);

    evmc::bytes32 root0{}, unused{};
    auto sender = import_world(t, "send", w0, 2000, root0);
    auto receiver = import_world(t, "recv", w0, 2000, unused);
    REQUIRE(root0 == unused);

    const World w = advance_blocks(*sender, w0, 2000, 2004);

    const auto root4 = world_root(w);

    // Before blaming the diff: the sender's own flat state must be the world the
    // test thinks it built, or every root below is measured against fiction.
    {
        auto stxn = sender->begin_read();
        REQUIRE(stxn.has_value());
        size_t acct_bad = 0, slot_bad = 0, ghost = 0;
        for (const auto& [addr, a] : w) {
            const auto row = sender->get_account(*stxn, addr);
            if (!row || row->nonce != a.nonce) { ++acct_bad; continue; }
            for (const auto& [slot, val] : a.slots) {
                const auto got = sender->get_storage(*stxn, addr, slot);
                const bool want_zero = evmc::is_zero(val);
                if (want_zero ? got.has_value() : (!got || *got != val)) ++slot_bad;
            }
        }
        for (const auto& [addr, a] : w0) {
            if (w.count(addr)) continue;
            if (sender->get_account(*stxn, addr)) ++ghost;
        }
        CHECK(acct_bad == 0);
        CHECK(slot_bad == 0);
        CHECK(ghost == 0);
    }

    auto erep = export_diff(*sender, 2000, 2004, t.dir / "rt");
    REQUIRE(erep.has_value());
    CHECK(erep->from_block == 2000);
    CHECK(erep->to_block == 2004);
    CHECK(erep->from_state_root == root0);
    CHECK(erep->to_state_root == root4);
    CHECK(erep->headers == 4);
    CHECK(erep->accounts_gone > 0);
    CHECK(erep->slots_gone > 0);

    // Split the blame before applying: replay the diff FILES onto w0 by hand.
    // If that world's root is root4 the files are complete and any mismatch is
    // the fold's; if it is not, the export left something out.
    {
        World rebuilt = w0;
        const auto da = read_all(t.dir / "rt.dacct");
        REQUIRE(da.size() % 93 == 0);
        for (size_t o = 0; o < da.size(); o += 93) {
            evmc::address addr{};
            std::memcpy(addr.bytes, da.data() + o, 20);
            if (da[o + 20] == 0) { rebuilt.erase(addr); continue; }
            auto& a = rebuilt[addr];
            a.nonce = 0;
            for (int b = 7; b >= 0; --b) a.nonce = (a.nonce << 8) | da[o + 21 + static_cast<size_t>(b)];
            std::memcpy(a.balance.bytes, da.data() + o + 29, 32);
        }
        const auto dc = read_all(t.dir / "rt.dcode");
        for (size_t o = 0; o + 24 <= dc.size();) {
            evmc::address addr{};
            std::memcpy(addr.bytes, dc.data() + o, 20);
            uint32_t len = 0;
            for (int b = 3; b >= 0; --b) len = (len << 8) | dc[o + 20 + static_cast<size_t>(b)];
            o += 24;
            auto it = rebuilt.find(addr);
            if (it != rebuilt.end()) it->second.code.assign(dc.begin() + static_cast<long>(o),
                                                           dc.begin() + static_cast<long>(o + len));
            o += len;
        }
        const auto ds = read_all(t.dir / "rt.dstor");
        REQUIRE(ds.size() % 84 == 0);
        for (size_t o = 0; o < ds.size(); o += 84) {
            evmc::address addr{};
            evmc::bytes32 slot{}, val{};
            std::memcpy(addr.bytes, ds.data() + o, 20);
            std::memcpy(slot.bytes, ds.data() + o + 20, 32);
            std::memcpy(val.bytes, ds.data() + o + 52, 32);
            auto it = rebuilt.find(addr);
            if (it != rebuilt.end()) it->second.slots[slot] = val;
        }
        INFO("diff files replayed by hand must reproduce the sender's world");
        CHECK(world_root(rebuilt) == root4);
    }

    auto arep = apply_diff(*receiver, t.dir / "rt");
    REQUIRE(arep.has_value());

    auto rtxn = receiver->begin_read();
    REQUIRE(rtxn.has_value());
    const auto m = receiver->get_meta(*rtxn);
    CHECK(m.head == 2004);
    CHECK(m.state_root == root4);

    for (const auto& [addr, a] : w) {
        const auto row = receiver->get_account(*rtxn, addr);
        REQUIRE(row.has_value());
        CHECK(row->nonce == a.nonce);
        for (const auto& [slot, val] : a.slots) {
            const auto got = receiver->get_storage(*rtxn, addr, slot);
            if (evmc::is_zero(val)) {
                CHECK_FALSE(got.has_value());
            } else {
                REQUIRE(got.has_value());
                CHECK(*got == val);
            }
        }
    }
    for (const auto& [addr, a] : w0) {
        if (w.count(addr)) continue;
        CHECK_FALSE(receiver->get_account(*rtxn, addr).has_value());
    }
}

TEST_CASE("apply_diff ignores keys the range touched but left absent",
          "[node][diff][unit17]") {
    // The undo journal reports every key a block wrote, and over a range some of
    // those end where they started: a contract created and self-destructed, a
    // slot set and cleared. Both endpoints show nothing, so there is no leaf --
    // and handing GridMPT a deletion for a leaf that is not there does not
    // no-op, it inserts one holding the empty value and reshapes the trie around
    // a key the state never had. This was a real bug; the round-trip test found
    // it by accident, so it is pinned here on purpose.
    Temp t{"phantom"};
    World w_n = make_world(60);
    World w_m = w_n;
    w_m.begin()->second.nonce += 1;  // one genuine change, so the diff is not empty
    const auto root_m = world_root(w_m);

    evmc::bytes32 root_n{};
    auto db = import_world(t, "base", w_n, 3000, root_n);

    std::vector<uint8_t> da, ds, dc, dh;
    {   // the genuine change
        const auto& [addr, a] = *w_m.begin();
        da.insert(da.end(), addr.bytes, addr.bytes + 20);
        da.push_back(1);
        put_u64_le(a.nonce, da);
        da.insert(da.end(), a.balance.bytes, a.balance.bytes + 32);
        const auto ch = a.code.empty() ? silkworm::kEmptyHash
                                       : kec(ByteView{a.code.data(), a.code.size()});
        da.insert(da.end(), ch.bytes, ch.bytes + 32);
    }
    {   // an account that never existed at either end, reported as gone
        const uint64_t tag = 0xDEAD0001ull;
        const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
        evmc::address ghost{};
        std::memcpy(ghost.bytes, seed.bytes, 20);
        REQUIRE(w_n.count(ghost) == 0);
        da.insert(da.end(), ghost.bytes, ghost.bytes + 20);
        da.push_back(0);
        da.resize(da.size() + 72, 0);
        // ...and a slot under it, likewise absent at both ends
        const auto gslot = be32(7);
        ds.insert(ds.end(), ghost.bytes, ghost.bytes + 20);
        ds.insert(ds.end(), gslot.bytes, gslot.bytes + 32);
        ds.resize(ds.size() + 32, 0);
    }
    {   // a slot on a live account, set and cleared inside the range
        const auto& [addr, a] = *w_n.begin();
        (void)a;
        const auto slot = be32(4242);
        REQUIRE(w_n.begin()->second.slots.count(slot) == 0);
        ds.insert(ds.end(), addr.bytes, addr.bytes + 20);
        ds.insert(ds.end(), slot.bytes, slot.bytes + 32);
        ds.resize(ds.size() + 32, 0);
    }
    const auto [hrlp, hhash] = header_rlp(3100, root_m);
    put_u64_le(3100, dh);
    put_u32_le(static_cast<uint32_t>(hrlp.size()), dh);
    dh.insert(dh.end(), hrlp.begin(), hrlp.end());

    write_all(t.dir / "p.dacct", da);
    write_all(t.dir / "p.dstor", ds);
    write_all(t.dir / "p.dcode", dc);
    write_all(t.dir / "p.dhdrs", dh);
    const std::string meta =
        "{\"chain\": \"mainnet\", \"from_block\": 3000, \"to_block\": 3100,"
        " \"from_state_root\": \"0x" + silkworm::to_hex(ByteView{root_n.bytes, 32}) +
        "\", \"to_state_root\": \"0x" + silkworm::to_hex(ByteView{root_m.bytes, 32}) + "\"}\n";
    write_all(t.dir / "p.dmeta.json", std::vector<uint8_t>{meta.begin(), meta.end()});

    auto rep = apply_diff(*db, t.dir / "p");
    REQUIRE(rep.has_value());
    auto rtxn = db->begin_read();
    REQUIRE(rtxn.has_value());
    CHECK(db->get_meta(*rtxn).state_root == root_m);
}

// ---------------------------------------------------------------------------
// Serving diffs to other nodes.
// ---------------------------------------------------------------------------

namespace {

json rpc(DiffApi& api, const std::string& method, const json& params) {
    const json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}};
    return json::parse(api.handle(req.dump()));
}

std::vector<uint8_t> unhex(std::string_view s) {
    REQUIRE(s.size() >= 2);
    REQUIRE(s.substr(0, 2) == "0x");
    s.remove_prefix(2);
    REQUIRE(s.size() % 2 == 0);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]), lo = nib(s[i + 1]);
        REQUIRE(hi >= 0);
        REQUIRE(lo >= 0);
        out.push_back(static_cast<uint8_t>(hi * 16 + lo));
    }
    return out;
}

//! Page one section out of a prepared diff, exactly as a peer would.
std::vector<uint8_t> pull(DiffApi& api, const std::string& id, const char* section,
                          uint64_t chunk) {
    std::vector<uint8_t> out;
    for (uint64_t off = 0;;) {
        const auto r = rpc(api, "z6m_stateDiffChunk", json::array({id, section, off, chunk}));
        REQUIRE(r.contains("result"));
        const auto& res = r["result"];
        const auto part = unhex(res["data"].get<std::string>());
        out.insert(out.end(), part.begin(), part.end());
        off += part.size();
        if (res["eof"].get<bool>()) break;
        REQUIRE_FALSE(part.empty());  // no progress would spin forever
    }
    return out;
}

}  // namespace

TEST_CASE("DiffApi serves a diff a peer can apply", "[node][diff][unit17]") {
    Temp t{"api"};
    const World w0 = make_world(150);
    evmc::bytes32 root0{}, mirror{};
    auto server_db = import_world(t, "srv", w0, 4000, root0);
    auto peer_db = import_world(t, "peer", w0, 4000, mirror);
    REQUIRE(root0 == mirror);

    const World w = advance_blocks(*server_db, w0, 4000, 4006);
    const auto root_final = world_root(w);

    DiffApiConfig cfg{};
    cfg.cache_dir = t.dir / "diffcache";
    cfg.max_chunk = 700;   // tiny, so the paging path runs for real
    cfg.max_range = 100;
    DiffApi api{*server_db, cfg};

    // What can this node serve? A peer asks before it asks for anything else.
    {
        const auto r = rpc(api, "z6m_stateDiffRange", json::array());
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["head"].get<std::string>() == "0x" + [&] {
            char b[19];
            std::snprintf(b, sizeof b, "%llx", 4006ull);
            return std::string{b};
        }());
        CHECK(r["result"]["headStateRoot"].get<std::string>() ==
              "0x" + silkworm::to_hex(ByteView{root_final.bytes, 32}));
    }

    std::string id;
    {
        const auto r = rpc(api, "z6m_stateDiffPrepare", json::array({4000, 4006}));
        REQUIRE(r.contains("result"));
        const auto& res = r["result"];
        id = res["id"].get<std::string>();
        CHECK(res["fromStateRoot"].get<std::string>() ==
              "0x" + silkworm::to_hex(ByteView{root0.bytes, 32}));
        CHECK(res["toStateRoot"].get<std::string>() ==
              "0x" + silkworm::to_hex(ByteView{root_final.bytes, 32}));
        CHECK(res["sections"].contains("dacct"));
    }

    // Page every section down and write it out as the peer's local diff, then
    // apply it. Reaching root_final means the bytes survived the transfer and
    // the receiver's own fold agrees -- which is the whole point of the API.
    for (const char* sect : {"dacct", "dstor", "dcode", "dhdrs", "dmeta.json"}) {
        write_all(t.dir / (std::string{"pulled."} + sect), pull(api, id, sect, cfg.max_chunk));
    }
    CHECK(api.chunks_served() > 5);  // it really did page

    auto arep = apply_diff(*peer_db, t.dir / "pulled");
    REQUIRE(arep.has_value());
    auto rtxn = peer_db->begin_read();
    REQUIRE(rtxn.has_value());
    CHECK(peer_db->get_meta(*rtxn).head == 4006);
    CHECK(peer_db->get_meta(*rtxn).state_root == root_final);

    // Released ids stop answering, so a caller cannot page a diff whose bytes
    // the node has already reclaimed and get a silent short read.
    REQUIRE(rpc(api, "z6m_stateDiffRelease", json::array({id})).contains("result"));
    const auto after = rpc(api, "z6m_stateDiffChunk", json::array({id, "dacct", 0}));
    CHECK(after.contains("error"));
}

TEST_CASE("DiffApi serves the range as one .z6s a peer can apply", "[node][diff][unit17]") {
    // The form z6m_reconcile and the published diff files take: a bridge from
    // a checkpoint at an arbitrary block to the next boundary is pulled this way.
    Temp t{"api_z6s"};
    const World w0 = make_world(150);
    evmc::bytes32 root0{}, mirror{};
    auto server_db = import_world(t, "srv", w0, 4000, root0);
    auto peer_db = import_world(t, "peer", w0, 4000, mirror);
    REQUIRE(root0 == mirror);
    const World w = advance_blocks(*server_db, w0, 4000, 4006);
    const auto root_final = world_root(w);

    DiffApiConfig cfg{};
    cfg.cache_dir = t.dir / "diffcache";
    cfg.max_chunk = 700;  // paged, as a real pull is
    cfg.max_range = 100;
    DiffApi api{*server_db, cfg};

    // Not asked for, not written: the container is a second pass over the range.
    {
        const auto r = rpc(api, "z6m_stateDiffPrepare", json::array({4000, 4006}));
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["sections"]["z6s"] == "0x0");
        const auto plain = r["result"]["id"].get<std::string>();
        CHECK_FALSE(std::filesystem::exists(cfg.cache_dir / (plain + ".z6s")));
        REQUIRE(rpc(api, "z6m_stateDiffRelease", json::array({plain})).contains("result"));
    }

    const auto r = rpc(api, "z6m_stateDiffPrepare", json::array({4000, 4006, json{{"z6s", true}}}));
    REQUIRE(r.contains("result"));
    const auto id = r["result"]["id"].get<std::string>();
    CHECK(r["result"]["sections"]["z6s"] != "0x0");
    const auto pulled = t.dir / "diff-4000-4006.z6s";
    write_all(pulled, pull(api, id, "z6s", cfg.max_chunk));

    auto arep = bal::apply_diff(*peer_db, pulled);
    REQUIRE(arep.has_value());
    auto rtxn = peer_db->begin_read();
    REQUIRE(rtxn.has_value());
    CHECK(peer_db->get_meta(*rtxn).head == 4006);
    CHECK(peer_db->get_meta(*rtxn).state_root == root_final);

    // Released with the rest of the prepared diff.
    REQUIRE(std::filesystem::exists(cfg.cache_dir / (id + ".z6s")));
    REQUIRE(rpc(api, "z6m_stateDiffRelease", json::array({id})).contains("result"));
    CHECK_FALSE(std::filesystem::exists(cfg.cache_dir / (id + ".z6s")));
}

TEST_CASE("DiffApi reports the journal's floor, not the retention window",
          "[node][diff][unit17]") {
    // A freshly imported database has a full retention window of room and not
    // one record in it. Reporting the window there tells every peer it can ask
    // for a range that prepare then refuses -- which is how the first live
    // fetch against a real node failed.
    Temp t{"apifloor"};
    const World w0 = make_world(30);
    evmc::bytes32 root0{};
    auto db = import_world(t, "srv", w0, 7000, root0);

    DiffApiConfig cfg{};
    cfg.cache_dir = t.dir / "cache";
    DiffApi api{*db, cfg};

    {
        const auto r = rpc(api, "z6m_stateDiffRange", json::array());
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["servable"].get<bool>() == false);
        CHECK(r["result"]["earliest"] == r["result"]["head"]);
    }
    // Three blocks of journal: now blocks 7000..7003 are servable and nothing
    // older is, whatever the retention window would allow.
    (void)advance_blocks(*db, w0, 7000, 7003);
    {
        const auto r = rpc(api, "z6m_stateDiffRange", json::array());
        REQUIRE(r.contains("result"));
        CHECK(r["result"]["servable"].get<bool>() == true);
        CHECK(r["result"]["earliest"].get<std::string>() == "0x1b58");  // 7000
        CHECK(r["result"]["head"].get<std::string>() == "0x1b5b");      // 7003
    }
    // And what it reports is exactly what it will serve.
    CHECK(rpc(api, "z6m_stateDiffPrepare", json::array({7000, 7003})).contains("result"));
    CHECK(rpc(api, "z6m_stateDiffPrepare", json::array({6999, 7003})).contains("error"));
}

TEST_CASE("DiffApi refuses ranges it cannot serve", "[node][diff][unit17]") {
    Temp t{"apilimits"};
    const World w0 = make_world(40);
    evmc::bytes32 root0{};
    auto db = import_world(t, "srv", w0, 5000, root0);
    (void)advance_blocks(*db, w0, 5000, 5002);

    DiffApiConfig cfg{};
    cfg.cache_dir = t.dir / "cache";
    cfg.max_range = 4;
    DiffApi api{*db, cfg};

    SECTION("wider than max_range") {
        CHECK(rpc(api, "z6m_stateDiffPrepare", json::array({0, 5002})).contains("error"));
    }
    SECTION("beyond the head") {
        CHECK(rpc(api, "z6m_stateDiffPrepare", json::array({5001, 6000})).contains("error"));
    }
    SECTION("inverted range") {
        CHECK(rpc(api, "z6m_stateDiffPrepare", json::array({5002, 5001})).contains("error"));
    }
    SECTION("unknown prepared id") {
        CHECK(rpc(api, "z6m_stateDiffChunk", json::array({"nope", "dacct", 0})).contains("error"));
    }
    SECTION("a section name that is really a path") {
        // `section` reaches the filesystem. It is matched against a fixed list
        // rather than concatenated, and this is what says so.
        const auto r = rpc(api, "z6m_stateDiffPrepare", json::array({5000, 5002}));
        REQUIRE(r.contains("result"));
        const auto id = r["result"]["id"].get<std::string>();
        for (const char* bad : {"../../etc/passwd", "dacct/../../x", ".dacct", ""}) {
            CHECK(rpc(api, "z6m_stateDiffChunk", json::array({id, bad, 0})).contains("error"));
        }
    }
    SECTION("unknown method") {
        CHECK(rpc(api, "z6m_stateDiffNope", json::array()).contains("error"));
    }
}

TEST_CASE("DiffApi evicts prepared diffs and cleans up their files",
          "[node][diff][unit17]") {
    Temp t{"apievict"};
    const World w0 = make_world(30);
    evmc::bytes32 root0{};
    auto db = import_world(t, "srv", w0, 6000, root0);
    (void)advance_blocks(*db, w0, 6000, 6004);

    DiffApiConfig cfg{};
    cfg.cache_dir = t.dir / "cache";
    cfg.max_prepared = 2;
    DiffApi api{*db, cfg};

    std::vector<std::string> ids;
    for (uint64_t to = 6001; to <= 6004; ++to) {
        const auto r = rpc(api, "z6m_stateDiffPrepare", json::array({6000, to}));
        REQUIRE(r.contains("result"));
        ids.push_back(r["result"]["id"].get<std::string>());
    }
    // The oldest two are gone, and so are their bytes: a cache that evicts the
    // handle but keeps the file fills the disk of a node that serves peers.
    CHECK(rpc(api, "z6m_stateDiffChunk", json::array({ids[0], "dacct", 0})).contains("error"));
    CHECK(rpc(api, "z6m_stateDiffChunk", json::array({ids[1], "dacct", 0})).contains("error"));
    CHECK(rpc(api, "z6m_stateDiffChunk", json::array({ids[3], "dacct", 0})).contains("result"));
    size_t files = 0;
    for (const auto& e : std::filesystem::directory_iterator{cfg.cache_dir}) {
        if (e.path().filename().string().rfind(ids[0], 0) == 0) ++files;
    }
    CHECK(files == 0);
}
