// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Reconcile (reconcile.hpp): a checkpoint plus chained diff files bring a
// fresh store to the source's head; the chaining rule; the header checks
// read_diff gained (hash of the last header, its root, the parent-hash
// chain) against a file patched behind the section checksum; and apply's
// refusal of a base with the right number and root but the wrong hash.
//
// The world machinery is bal_test.cpp's (itself state_diff_test.cpp's),
// copied with one change: the headers chain, each carrying the hash of the
// one before, since that is now what read_diff checks.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <bit>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/reconcile.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <zilk_core/node/trie_test_util.hpp>
#include <zilk_core/node/z6s.hpp>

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
              ("z6m_reconcile_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    //! Z6M_RECONCILE_KEEP set: the files stay, for driving the CLIs by hand.
    ~Temp() {
        if (std::getenv("Z6M_RECONCILE_KEEP") != nullptr) return;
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
    std::vector<uint8_t> v;
    uint8_t buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) v.insert(v.end(), buf, buf + n);
    std::fclose(f);
    return v;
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
    evmc::bytes32 balance{};
    Bytes code;
    std::map<evmc::bytes32, evmc::bytes32> slots;
};
using World = std::map<evmc::address, Acct>;

evmc::bytes32 code_hash_of(const Bytes& code) {
    return code.empty() ? silkworm::kEmptyHash : kec(ByteView{code.data(), code.size()});
}
intx::uint256 balance_of(const Acct& a) { return intx::be::load<intx::uint256>(a.balance.bytes); }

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

//! A header that chains: `parent` is the hash of the block before. `salt`
//! moves the timestamp, for a header with the same root and another hash.
std::pair<Bytes, evmc::bytes32> header_rlp(uint64_t number, const evmc::bytes32& state_root,
                                           const evmc::bytes32& parent, uint64_t salt = 0) {
    silkworm::BlockHeader h{};
    h.number = number;
    h.parent_hash = parent;
    h.state_root = state_root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000 + number + salt;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    Bytes rlp;
    silkworm::rlp::encode(rlp, h);
    return {rlp, h.hash()};
}

HostDb::Options store_options() {
    HostDb::Options o{};
    o.map_size = 1024ull << 20;
    o.retention = 64;
    o.stub_storage_leaves = true;  // so a checkpoint export carries every slot's preimage
    return o;
}

//! A base snapshot of `w` at `block`, imported into a fresh store. The base
//! header's parent is a fixed hash; `salt` gives a header with another hash.
std::unique_ptr<HostDb> import_world(const Temp& t, const char* tag, const World& w, uint64_t block,
                                     evmc::bytes32& out_root, uint64_t salt = 0) {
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
    const auto [hrlp, hhash] = header_rlp(block, out_root, be32(block - 1), salt);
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

    auto db = HostDb::open(t.dir / (base + ".mdbx"), store_options());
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

evmc::address fresh_addr(uint64_t n) {
    const uint64_t tag = 0xBEEF0000ull + n;
    const auto seed = kec(ByteView{reinterpret_cast<const uint8_t*>(&tag), sizeof tag});
    evmc::address addr{};
    std::memcpy(addr.bytes, seed.bytes, 20);
    return addr;
}
Bytes fresh_code(uint64_t n) { return Bytes(6, static_cast<uint8_t>(n)); }
const evmc::bytes32 kHotSlot = be32(777);

evmc::address hot_addr(const World& w) {
    for (const auto& [addr, a] : w) {
        if (!a.code.empty()) return addr;
    }
    FAIL("a world without a contract");
    return {};
}

//! Commit blocks (from, to] with a journal, each header chained to the one
//! before (the store's canonical hash at `from` first). The trie is not
//! folded; the headers carry the flat state's real root.
World advance_blocks(HostDb& db, World w, uint64_t from, uint64_t to) {
    const evmc::address hot = hot_addr(w);
    evmc::bytes32 parent{};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        const auto h = db.get_canonical(*rt, from);
        REQUIRE(h.has_value());
        parent = *h;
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
        {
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
        parent = hhash;
    }
    return w;
}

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

Meta meta_of(const std::filesystem::path& db_path) {
    HostDb::Options o = store_options();
    o.write_hash_nodes = false;
    auto db = HostDb::open(db_path, o);
    REQUIRE(db.has_value());
    auto rt = (*db)->begin_read();
    REQUIRE(rt.has_value());
    REQUIRE((*db)->verify_head_root(*rt).has_value());
    return (*db)->get_meta(*rt);
}

//! The source: a world imported at 1000, a checkpoint of it, twelve blocks
//! committed and three diff files of four blocks each.
struct Scenario {
    Temp t{"scn"};
    World w0 = make_world(90);
    evmc::bytes32 root0{};
    std::unique_ptr<HostDb> sender;
    World w12;
    std::filesystem::path cp;
    std::filesystem::path diffs;
    std::vector<std::filesystem::path> files;

    Scenario() {
        sender = import_world(t, "send", w0, 1000, root0);
        cp = t.dir / "cp.z6s";
        checkpoint::ExportOptions eo{};
        eo.out = cp;
        eo.range_bytes = 4096;
        auto ex = checkpoint::export_checkpoint(*sender, eo);
        REQUIRE(ex.has_value());
        REQUIRE(ex->block_number == 1000);
        REQUIRE(ex->state_root == root0);
        REQUIRE(ex->incomplete.empty());

        w12 = advance_blocks(*sender, w0, 1000, 1012);
        diffs = t.dir / "diffs";
        std::filesystem::create_directories(diffs);
        for (uint64_t from = 1000; from < 1012; from += 4) {
            const auto f = diffs / ("diff-" + std::to_string(from) + "-" + std::to_string(from + 4) + ".z6s");
            REQUIRE(bal::write_diff(*sender, bal::WriteOptions{f, from, from + 4, false}).has_value());
            files.push_back(f);
        }
    }

    Meta sender_meta() const {
        auto rt = sender->begin_read();
        REQUIRE(rt.has_value());
        return sender->get_meta(*rt);
    }

    reconcile::Options options(const char* db_tag, std::vector<json>* lines) const {
        reconcile::Options o{};
        o.db = t.dir / (std::string{db_tag} + ".mdbx");
        o.checkpoint = cp;
        o.diffs = diffs;
        o.tmp_dir = t.dir / (std::string{db_tag} + "_tmp");
        o.sort_buffer_bytes = 1u << 20;
        o.map_size = 1024ull << 20;
        o.warm_threads = 1;
        if (lines != nullptr) o.emit = [lines](std::string_view s) { lines->push_back(json::parse(s)); };
        return o;
    }
};

const json* find_line(const std::vector<json>& lines, const char* what) {
    for (const auto& l : lines) {
        if (l.value("reconcile", "") == what) return &l;
    }
    return nullptr;
}

//! Patch `file` behind its checksums: `edit` changes bytes of the mapped
//! copy, then the section's SHA-256 in the table is recomputed so that only
//! the semantic checks can refuse it. Returns the patched copy's path.
std::filesystem::path patched(const std::filesystem::path& file, const std::filesystem::path& out,
                              std::string_view kind, const std::function<void(std::vector<uint8_t>&, size_t, size_t)>& edit) {
    auto bytes = read_all(file);
    z6s::Reader r;
    REQUIRE(r.open(file).has_value());
    size_t index = 0, off = 0, len = 0;
    bool found = false;
    for (size_t i = 0; i < r.sections().size(); ++i) {
        if (r.sections()[i].kind_view() == kind) {
            index = i;
            off = r.sections()[i].off;
            len = r.sections()[i].len;
            found = true;
            break;
        }
    }
    REQUIRE(found);
    edit(bytes, off, len);
    const auto sha = z6s::Sha256::of(std::span<const uint8_t>{bytes.data() + off, len});
    std::memcpy(bytes.data() + 124 + index * z6s::kEntryBytes + 28, sha.data(), 32);
    write_all(out, bytes);
    return out;
}

}  // namespace

TEST_CASE("reconcile: the chain rule over a sorted file list", "[node][reconcile]") {
    auto f = [](uint64_t from, uint64_t to) {
        reconcile::DiffFile d{};
        d.from = from;
        d.to = to;
        return d;
    };
    const std::vector<reconcile::DiffFile> files{f(96, 100), f(100, 104), f(100, 104), f(102, 106), f(104, 108), f(112, 116)};
    {
        const auto c = reconcile::chain_from(files, 100, 0);
        REQUIRE_FALSE(c.ok);  // 108 -> 112 is the gap; the duplicate and the overlap are not
        CHECK(c.expected_from == 108);
        CHECK(c.found == 112);
    }
    {
        const auto c = reconcile::chain_from(files, 100, 108);
        REQUIRE(c.ok);
        REQUIRE(c.files.size() == 2);
        CHECK(c.files[0].from == 100);
        CHECK(c.files[1].to == 108);
    }
    {
        const auto c = reconcile::chain_from(files, 100, 106);  // no file ends at 106
        CHECK_FALSE(c.ok);
        CHECK(c.expected_from == 104);
    }
    {
        const auto c = reconcile::chain_from(files, 108, 0);  // nothing chains from 108: a gap, not "nothing to do"
        CHECK_FALSE(c.ok);
        CHECK(c.expected_from == 108);
        CHECK(c.found == 112);
    }
    {
        const auto c = reconcile::chain_from(files, 116, 0);  // everything is below the head
        CHECK(c.ok);
        CHECK(c.files.empty());
    }
    {
        const auto c = reconcile::chain_from(files, 108, 104);  // --to already reached: nothing to do
        CHECK(c.ok);
        CHECK(c.files.empty());
    }
    {
        const auto c = reconcile::chain_from(files, 98, 0);  // the head inside a file's range: that file does not chain
        CHECK_FALSE(c.ok);
        CHECK(c.expected_from == 98);
        CHECK(c.found == 100);
    }
}

TEST_CASE("reconcile: a checkpoint and chained diffs bring a fresh store to the source's head",
          "[node][reconcile]") {
    Scenario s;
    const Meta src = s.sender_meta();
    REQUIRE(src.head == 1012);
    REQUIRE(src.state_root == world_root(s.w12));

    // A dry run on a store that does not exist plans from the checkpoint's header and builds nothing.
    {
        std::vector<json> lines;
        auto o = s.options("plan", &lines);
        o.dry_run = true;
        reconcile::Report rep{};
        CHECK(reconcile::run(o, &rep) == reconcile::kDone);
        CHECK_FALSE(std::filesystem::exists(o.db));
        REQUIRE(rep.plan.size() == 3);
        CHECK(rep.plan[0].from == 1000);
        CHECK(rep.plan[2].to == 1012);
        const auto* plan = find_line(lines, "plan");
        REQUIRE(plan != nullptr);
        CHECK((*plan)["files"].size() == 3);
        CHECK((*plan)["head"] == 1000);
    }

    std::vector<json> lines;
    const auto o = s.options("recv", &lines);
    reconcile::Report rep{};
    REQUIRE(reconcile::run(o, &rep) == reconcile::kDone);
    CHECK(rep.imported);
    CHECK(rep.head_before == 1000);
    CHECK(rep.applied == 3);
    CHECK(rep.head == 1012);
    CHECK(rep.head_hash == src.head_hash);
    CHECK(rep.state_root == src.state_root);
    CHECK_FALSE(rep.beacon_ok.has_value());
    REQUIRE(find_line(lines, "imported") != nullptr);
    REQUIRE(find_line(lines, "done") != nullptr);
    CHECK((*find_line(lines, "done"))["files"] == 3);
    CHECK((*find_line(lines, "done"))["head"] == 1012);
    size_t applied = 0;
    for (const auto& l : lines) applied += l.value("reconcile", "") == "applied";
    CHECK(applied == 3);

    // The store, reopened: the head and root of the source, the flat state of w12, the trie verified.
    const Meta got = meta_of(o.db);
    CHECK(got.head == 1012);
    CHECK(got.head_hash == src.head_hash);
    CHECK(got.state_root == world_root(s.w12));
    {
        HostDb::Options ho = store_options();
        ho.write_hash_nodes = false;
        auto db = HostDb::open(o.db, ho);
        REQUIRE(db.has_value());
        check_flat_state(**db, s.w12, s.w0);
    }

    // A second run finds nothing above the head and applies nothing.
    lines.clear();
    reconcile::Report again{};
    REQUIRE(reconcile::run(o, &again) == reconcile::kDone);
    CHECK_FALSE(again.imported);
    CHECK(again.applied == 0);
    CHECK(again.plan.empty());
    CHECK(again.head == 1012);
    CHECK((*find_line(lines, "done"))["files"] == 0);
}

TEST_CASE("reconcile: a chunked checkpoint directory with an extent region reaches the same head",
          "[node][reconcile]") {
    Scenario s;
    const Meta src = s.sender_meta();
    // The same base state as cp.z6s (the sender has moved on to 1012, so a
    // second store of w0 at 1000 stands in), as a chunk directory of small files.
    const auto dir = s.t.dir / "cpdir";
    {
        evmc::bytes32 root_again{};
        auto base = import_world(s.t, "send2", s.w0, 1000, root_again);
        REQUIRE(root_again == s.root0);
        checkpoint::ExportOptions eo{};
        eo.out_dir = dir;
        eo.range_bytes = 4096;
        eo.chunk_bytes = 16 * 1024;
        auto ex = checkpoint::export_checkpoint(*base, eo);
        REQUIRE(ex.has_value());
        CHECK(ex->block_number == 1000);
        CHECK(ex->files >= 6);
        REQUIRE(std::filesystem::exists(dir / "manifest.json"));
        REQUIRE(std::filesystem::exists(dir / "headers-0000.z6s"));
    }
    // A dry run plans from the directory's header file.
    {
        std::vector<json> lines;
        auto o = s.options("plan_dir", &lines);
        o.checkpoint.clear();
        o.checkpoint_dir = dir;
        o.dry_run = true;
        reconcile::Report rep{};
        const int rc = reconcile::run(o, &rep);
        INFO(json(lines).dump());
        CHECK(rc == reconcile::kDone);
        CHECK_FALSE(std::filesystem::exists(o.db));
        REQUIRE(rep.plan.size() == 3);
        CHECK(rep.plan[0].from == 1000);
    }
    std::vector<json> lines;
    auto o = s.options("recv_dir", &lines);
    o.checkpoint.clear();
    o.checkpoint_dir = dir;
    o.extent_dir = s.t.dir / "recv_dir_extent";
    reconcile::Report rep{};
    REQUIRE(reconcile::run(o, &rep) == reconcile::kDone);
    CHECK(rep.imported);
    CHECK(rep.applied == 3);
    CHECK(rep.head == 1012);
    CHECK(rep.head_hash == src.head_hash);
    CHECK(rep.state_root == src.state_root);
    CHECK(std::filesystem::exists(o.extent_dir / "account.ext"));
    {
        HostDb::Options ho = store_options();
        ho.write_hash_nodes = false;
        ho.extent_dir = o.extent_dir;
        auto db = HostDb::open(o.db, ho);
        REQUIRE(db.has_value());
        check_flat_state(**db, s.w12, s.w0);
        auto rt = (*db)->begin_read();
        REQUIRE(rt.has_value());
        CHECK((*db)->get_meta(*rt).head == 1012);
        CHECK((*db)->verify_head_root(*rt).has_value());
    }
    // A second run with the region applies nothing; without it the store refuses to open.
    reconcile::Report again{};
    REQUIRE(reconcile::run(o, &again) == reconcile::kDone);
    CHECK(again.applied == 0);
    auto bare = o;
    bare.extent_dir.clear();
    CHECK(reconcile::run(bare, nullptr) == reconcile::kFailed);
}

TEST_CASE("reconcile: a gap in the chain refuses the run before anything is applied", "[node][reconcile]") {
    Scenario s;
    // Build to 1004 first (--to), so the gap test starts from a store with diffs still ahead of it.
    std::vector<json> lines;
    auto o = s.options("gap", &lines);
    o.to = 1004;
    reconcile::Report rep{};
    REQUIRE(reconcile::run(o, &rep) == reconcile::kDone);
    CHECK(rep.applied == 1);
    CHECK(rep.head == 1004);
    o.to = 0;

    // --to a block no file ends at: refused as a gap.
    {
        lines.clear();
        auto o2 = o;
        o2.to = 1010;
        REQUIRE(reconcile::run(o2, &rep) == reconcile::kGap);
        CHECK(rep.applied == 0);
        CHECK(meta_of(o.db).head == 1004);
    }

    // The middle file gone: 1004 -> 1008 is missing, and 1008 -> 1012 is not applied either.
    const auto middle = read_all(s.files[1]);
    std::filesystem::remove(s.files[1]);
    lines.clear();
    REQUIRE(reconcile::run(o, &rep) == reconcile::kGap);
    CHECK(rep.applied == 0);
    const auto* gap = find_line(lines, "gap");
    REQUIRE(gap != nullptr);
    CHECK((*gap)["expected_from"] == 1004);
    CHECK((*gap)["found"] == 1008);
    CHECK(find_line(lines, "applied") == nullptr);
    CHECK(meta_of(o.db).head == 1004);

    // Put it back: the chain closes and the run reaches the end.
    write_all(s.files[1], middle);
    lines.clear();
    REQUIRE(reconcile::run(o, &rep) == reconcile::kDone);
    CHECK(rep.applied == 2);
    CHECK(rep.head == 1012);
    CHECK(meta_of(o.db).state_root == world_root(s.w12));
    CHECK(meta_of(o.db).head_hash == s.sender_meta().head_hash);
}

TEST_CASE("reconcile: read_diff refuses a tampered header chain", "[node][reconcile]") {
    Scenario s;
    const auto& file = s.files[0];  // 1000 -> 1004
    REQUIRE(bal::read_diff(file).has_value());
    {
        const auto ds = bal::read_diff(file);
        REQUIRE(ds.has_value());
        REQUIRE(ds->from_block_hash.has_value());
        const auto base = s.sender->begin_read();
        REQUIRE(base.has_value());
        CHECK(*ds->from_block_hash == s.sender->get_canonical(*base, 1000));
    }
    // The record layout of HDRS: u64 num ‖ u32 len ‖ RLP. The RLP of these
    // headers is 0xf9 ‖ len(2) ‖ 0xa0 ‖ parent_hash(32) ‖ ... ‖ base_fee (0x07, last).
    auto record = [](const std::vector<uint8_t>& b, size_t off, size_t len, size_t which) {
        size_t pos = off;
        for (size_t i = 0; i < which; ++i) pos += 12 + z6s::get_u32_le(b.data() + pos + 8);
        REQUIRE(pos < off + len);
        return pos;
    };

    SECTION("a flipped byte behind the section checksum: the checksum, before anything else") {
        auto bytes = read_all(file);
        z6s::Reader r;
        REQUIRE(r.open(file).has_value());
        const auto* he = r.find(z6s::kind::kHdrs);
        REQUIRE(he != nullptr);
        bytes[he->off + he->len - 1] ^= 0x01;
        write_all(s.t.dir / "flip.z6s", bytes);
        const auto ds = bal::read_diff(s.t.dir / "flip.z6s");
        REQUIRE_FALSE(ds.has_value());
        CHECK(ds.error() == Error::kBadSnapshot);
    }
    SECTION("the last header's base fee changed, checksum repaired: its hash is no longer the file's block_hash") {
        const auto p = patched(file, s.t.dir / "tail.z6s", z6s::kind::kHdrs,
                               [&](std::vector<uint8_t>& b, size_t off, size_t len) {
                                   CHECK(b[off + len - 1] == 0x07);
                                   b[off + len - 1] = 0x06;
                               });
        z6s::Reader r;
        REQUIRE(r.open(p).has_value());
        CHECK_FALSE(r.verify_all().has_value());  // the checksum passes: only the semantic check can refuse it
        const auto ds = bal::read_diff(p);
        REQUIRE_FALSE(ds.has_value());
        CHECK(ds.error() == Error::kBadSnapshot);
    }
    SECTION("a middle header's parent_hash changed: the chain breaks at that block") {
        const auto p = patched(file, s.t.dir / "parent.z6s", z6s::kind::kHdrs,
                               [&](std::vector<uint8_t>& b, size_t off, size_t len) {
                                   const size_t rec = record(b, off, len, 1);  // block 1002
                                   CHECK(b[rec + 12] == 0xf9);
                                   CHECK(b[rec + 12 + 3] == 0xa0);
                                   b[rec + 12 + 3 + 1 + 5] ^= 0x80;
                               });
        const auto ds = bal::read_diff(p);
        REQUIRE_FALSE(ds.has_value());
        CHECK(ds.error() == Error::kBadSnapshot);
    }
    SECTION("the last header's state_root changed and the file's block_hash made to match: the root check") {
        const auto p = patched(file, s.t.dir / "root.z6s", z6s::kind::kHdrs,
                               [&](std::vector<uint8_t>& b, size_t off, size_t len) {
                                   const size_t rec = record(b, off, len, 3);  // block 1004
                                   const uint32_t rlen = z6s::get_u32_le(b.data() + rec + 8);
                                   // parent(33) ‖ ommers(33) ‖ beneficiary(21) ‖ 0xa0 ‖ state_root(32)
                                   const size_t sr = rec + 12 + 3 + 33 + 33 + 21;
                                   CHECK(b[sr] == 0xa0);
                                   b[sr + 1 + 7] ^= 0x40;
                                   silkworm::BlockHeader h;
                                   ByteView v{b.data() + rec + 12, rlen};
                                   REQUIRE(silkworm::rlp::decode(v, h, silkworm::rlp::Leftover::kProhibit));
                                   const auto hh = h.hash();
                                   std::memcpy(b.data() + 44, hh.bytes, 32);  // z6s header: block_hash at +44
                               });
        z6s::Reader r;
        REQUIRE(r.open(p).has_value());
        CHECK_FALSE(r.verify_all().has_value());
        const auto ds = bal::read_diff(p);
        REQUIRE_FALSE(ds.has_value());
        CHECK(ds.error() == Error::kBadSnapshot);
    }
    SECTION("the file as written still reads") { CHECK(bal::read_diff(file).has_value()); }
}

TEST_CASE("reconcile: apply refuses a base with the right number and root but another hash", "[node][reconcile]") {
    Temp t{"hash"};
    const World w0 = make_world(60);
    evmc::bytes32 root0{}, mirror{};
    auto sender = import_world(t, "send", w0, 1000, root0);
    // The same world at the same block under a header that differs only in its timestamp: same root, other hash.
    auto other = import_world(t, "other", w0, 1000, mirror, /*salt=*/1);
    REQUIRE(root0 == mirror);
    const Meta ms = [&] { auto rt = sender->begin_read(); REQUIRE(rt.has_value()); return sender->get_meta(*rt); }();
    const Meta mo = [&] { auto rt = other->begin_read(); REQUIRE(rt.has_value()); return other->get_meta(*rt); }();
    REQUIRE(ms.head == mo.head);
    REQUIRE(ms.state_root == mo.state_root);
    REQUIRE(ms.head_hash != mo.head_hash);

    advance_blocks(*sender, w0, 1000, 1004);
    const auto f = t.dir / "diff-1000-1004.z6s";
    REQUIRE(bal::write_diff(*sender, bal::WriteOptions{f, 1000, 1004, false}).has_value());
    const auto ds = bal::read_diff(f);
    REQUIRE(ds.has_value());
    REQUIRE(ds->from_block_hash == ms.head_hash);

    const auto r = bal::apply_diff(*other, f, 1);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == Error::kBadPayload);
    {
        auto rt = other->begin_read();
        REQUIRE(rt.has_value());
        CHECK(other->get_meta(*rt).head == 1000);  // nothing was written
    }
    // Without the hash the number and root alone would have passed: the same DiffSet, hash unset, applies.
    bal::DiffSet loose = *ds;
    loose.from_block_hash.reset();
    REQUIRE(apply_diff_set(*other, loose, 1).has_value());
    {
        auto rt = other->begin_read();
        REQUIRE(rt.has_value());
        CHECK(other->get_meta(*rt).head == 1004);
    }
}

// The beacon comparison against a Gloas+ consensus client: a block there has no
// payload header to be blinded to, its payload rides the execution payload
// envelope, and the comparison reads that (as ClFetch does). Without it every
// such slot read as an empty one and the lookup failed on a run of them.
TEST_CASE("reconcile: the beacon comparison reads a Gloas+ block's payload from its envelope", "[node][reconcile][http]") {
    Scenario s;
    const Meta src = s.sender_meta();
    const auto hex = [](const evmc::bytes32& h) { return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); };
    const auto word_of = [](uint8_t b) {
        evmc::bytes32 w{};
        std::memset(w.bytes, b, 32);
        return w;
    };
    const evmc::bytes32 parent_root = word_of(0x44);
    const evmc::bytes32 block_root = word_of(0x45);
    // What the CL serves, by case: 0 a good Gloas+ head, 1 the envelope never revealed, 2 an envelope whose payload is not
    // the one the bid names, 3 an envelope standing on another parent than the block, 4 a Gloas+ body with no bid at all,
    // 5 an envelope without its execution_requests, 6 a block message with no body.
    enum Mode { kGood, kNeverRevealed, kBidMismatch, kParentMismatch, kNoBid, kNoRequests, kNoBody };
    std::atomic<int> mode{kGood};
    std::atomic<int> envelope_requests{0};
    const auto block = [&](int m) {
        json body = json::object();
        if (m != kNoBid) {
            const auto bid = m == kBidMismatch ? word_of(0x47) : src.head_hash;
            body["signed_execution_payload_bid"] = {{"message", {{"block_hash", hex(bid)}}}};
        }
        json message{{"slot", "4242"}, {"parent_root", hex(parent_root)}};
        if (m != kNoBody) message["body"] = body;
        return json{{"version", "gloas"}, {"data", {{"message", message}}}}.dump();
    };
    const auto envelope = [&](int m) {
        json message{{"parent_beacon_block_root", hex(m == kParentMismatch ? word_of(0x48) : parent_root)},
                     {"beacon_block_root", hex(block_root)},
                     {"payload", {{"block_hash", hex(src.head_hash)},
                                  {"state_root", hex(src.state_root)},
                                  {"parent_hash", hex(word_of(0x46))},
                                  {"block_number", std::to_string(src.head)}}}};
        if (m != kNoRequests) message["execution_requests"] = json::object();
        return json{{"data", {{"message", message}}}}.dump();
    };
    ServerConfig sc{};
    sc.port = 0;
    sc.workers = 2;
    HttpServer server{sc, [](std::string_view) { return std::string{"{}"}; }};
    server.set_get_handler([&](std::string_view target) -> std::optional<GetReply> {
        const int m = mode;
        if (target == "/eth/v1/beacon/blinded_blocks/head") return GetReply{"application/json", block(m)};
        if (target == "/eth/v1/beacon/execution_payload_envelopes/head") {
            ++envelope_requests;
            if (m == kNeverRevealed) return std::nullopt;  // the builder never revealed it: 404
            return GetReply{"application/json", envelope(m)};
        }
        return std::nullopt;
    });
    REQUIRE(server.start().has_value());

    std::vector<json> lines;
    auto o = s.options("recv", &lines);
    o.beacon_url = "127.0.0.1:" + std::to_string(server.port());
    reconcile::Report rep{};
    REQUIRE(reconcile::run(o, &rep) == reconcile::kDone);
    REQUIRE(rep.head == src.head);
    REQUIRE(rep.beacon_ok.has_value());
    CHECK(*rep.beacon_ok);
    const auto* bl = find_line(lines, "beacon");
    REQUIRE(bl != nullptr);
    CHECK((*bl)["ok"] == true);
    CHECK((*bl)["slot"] == 4242);
    CHECK(envelope_requests > 0);

    // Every other case is a head the comparison could not read: it says so and does not claim a match. The bad ones would
    // all MATCH if their fault went unchecked (the payload they carry is the store's), which is what these pin.
    for (const int bad : {kNeverRevealed, kBidMismatch, kParentMismatch, kNoBid, kNoRequests, kNoBody}) {
        CAPTURE(bad);
        mode = bad;
        lines.clear();
        reconcile::Report again{};
        REQUIRE(reconcile::run(o, &again) == reconcile::kDone);
        CHECK_FALSE(again.beacon_ok.has_value());
        bl = find_line(lines, "beacon");
        REQUIRE(bl != nullptr);
        CHECK((*bl)["ok"] == false);
    }

    server.stop();
}

#endif  // HOST_EXEC
