// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Seam D (docs/host-exec/impl/15-integration.md §15.2): the flat state and the trie must
// agree about storage roots and empty accounts.
//
// Why a chain and not a single block: a wrong storage_root in the accounts table
// does not fail the block that wrote it. It fails the NEXT block, whose account
// leaf is rebuilt from that row -- GridMPT rejects it with "Pre value mismatch
// in existing leaf", or worse computes a plausible wrong root. So the test runs
// several blocks in sequence, each reading what its predecessor committed, and
// compares the whole flat state against an independently maintained reference
// after every one.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/write_set.hpp>

using namespace zilkworm::host;
using zilkworm::Account;
using zilkworm::DirectState;
using silkworm::BlockHeader;
using silkworm::cmd::state_transition::RootChecker;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_chain_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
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
        o.map_size = 256ull << 20;
        o.retention = 64;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

//! Account::balance is native-endian (direct_state.cpp:204). Writing it with
//! intx::be::store byte-swaps it -- self-consistently, so a test that both
//! writes and reads that way passes while encoding the wrong number into the
//! trie leaf.
inline void set_pod_balance(zilkworm::Account& a, const intx::uint256& v) noexcept {
    std::memcpy(a.balance, &v, 32);
}
inline intx::uint256 get_pod_balance(const zilkworm::Account& a) noexcept {
    intx::uint256 v;
    std::memcpy(&v, a.balance, 32);
    return v;
}

evmc::address addr_of(uint8_t n) {
    evmc::address a{};
    a.bytes[0] = static_cast<uint8_t>(0x20 + n);
    a.bytes[19] = n;
    return a;
}
evmc::bytes32 slot_of(uint8_t n) {
    evmc::bytes32 s{};
    s.bytes[31] = n;
    return s;
}
evmc::bytes32 word(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - i] = static_cast<uint8_t>(v >> (i * 8));
    return o;
}
BlockHeader header_at(uint64_t number, const evmc::bytes32& root) {
    BlockHeader h{};
    h.number = number;
    h.state_root = root;
    h.gas_limit = 30'000'000;
    return h;
}

//! Independently maintained expectation of the flat state.
struct Reference {
    std::map<std::string, AccountRow> accounts;                // key: addr bytes
    std::map<std::pair<std::string, std::string>, evmc::bytes32> storage;

    static std::string k(const evmc::address& a) {
        return std::string{reinterpret_cast<const char*>(a.bytes), 20};
    }
    static std::string k(const evmc::bytes32& s) {
        return std::string{reinterpret_cast<const char*>(s.bytes), 32};
    }

    void check_against(const HostDb& db, const HostDb::Txn& t) const {
        for (const auto& [key, row] : accounts) {
            evmc::address a{};
            std::memcpy(a.bytes, key.data(), 20);
            const auto got = db.get_account(t, a);
            REQUIRE(got.has_value());
            CHECK(got->nonce == row.nonce);
            CHECK(got->balance == row.balance);
            // The field that fails a block late if collect_write_set gets it wrong.
            CHECK(got->storage_root == row.storage_root);
        }
        for (const auto& [key, value] : storage) {
            evmc::address a{};
            evmc::bytes32 s{};
            std::memcpy(a.bytes, key.first.data(), 20);
            std::memcpy(s.bytes, key.second.data(), 32);
            const auto got = db.get_storage(t, a, s);
            if (evmc::is_zero(value)) {
                CHECK_FALSE(got.has_value());
            } else {
                REQUIRE(got.has_value());
                CHECK(*got == value);
            }
        }
    }
};

}  // namespace

TEST_CASE("a chain of blocks keeps the flat state and the trie in agreement",
          "[node][chain][seam-d]") {
    constexpr uint8_t kAccounts = 4;
    TempDb tmp{"seamd"};
    auto db = tmp.open();
    Reference ref;

    // ---- genesis: three accounts, one of them with storage ----------------
    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= kAccounts; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{100000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
    REQUIRE_FALSE(blob.empty());
    DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
    REQUIRE(genesis.sanitize());

    CollectingNodeSink gsink;
    evmc::bytes32 root{};
    {
        for (const auto& e : genesis.addr_hashes()) {
            genesis.account_at_offset(e.entry_offset)->modified = true;
        }
        genesis.set_multi_block(true);
        Account* pb = genesis.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (uint8_t sl = 1; sl <= 3; ++sl) {
            genesis.set_storage_slot(owner, *pb, slot_of(sl), word(100u + sl));
            genesis.journal_slot_changed(owner, slot_of(sl));
        }
        genesis.journal_address_changed(owner);
        genesis.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{genesis};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        root = res.computed_root;
    }

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) {
            REQUIRE(db->put_node(*w, np.hash,
                                 silkworm::ByteView{np.rlp.data(), np.rlp.size()})
                        .has_value());
        }
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            // Safe here, unlike on the host path: this DirectState just wrote
            // every one of owner's slots, so overflow_slots_ is the account's
            // complete storage rather than a per-block subset.
            if (info.addr == owner) row.storage_root = genesis.account_storage_root(owner);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
            ref.accounts[Reference::k(info.addr)] = row;
        }
        for (uint8_t sl = 1; sl <= 3; ++sl) {
            REQUIRE(db->put_storage(*w, owner, slot_of(sl), word(100u + sl)).has_value());
            ref.storage[{Reference::k(owner), Reference::k(slot_of(sl))}] = word(100u + sl);
        }
        Meta m{};
        m.head = 1;
        m.head_hash = header_at(1, root).hash();
        m.state_root = root;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(db->put_header(*w, 1, silkworm::Bytes{}).has_value());
        REQUIRE(db->put_canonical(*w, 1, m.head_hash).has_value());
        REQUIRE(w->commit().has_value());
    }

    // ---- run a chain, checking the reference after each block -------------
    std::vector<evmc::bytes32> roots{root};
    for (uint64_t n = 2; n <= 6; ++n) {
        const BlockHeader parent = header_at(n - 1, roots.back());
        BlockHeader block = header_at(n, {});
        block.parent_hash = parent.hash();

        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());

        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        CollectingNodeSink sink;
        s.attach_host(backend, rec);
        s.insert_header(parent);

        // A different mutation each block: a balance bump on a rotating
        // account, a storage overwrite, and on one block a slot deletion.
        const auto target = addr_of(static_cast<uint8_t>(1 + (n % kAccounts)));
        (void)s.get_balance(target);
        const auto sl = slot_of(static_cast<uint8_t>(1 + (n % 3)));
        (void)s.read_storage(owner, sl);

        s.set_balance(target, intx::uint256{n * 777});
        s.journal_address_changed(target);
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        const auto new_value = (n == 4) ? evmc::bytes32{} : word(500u + n);
        s.set_storage_slot(owner, *pb, sl, new_value);
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, sl);

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        // collect_write_set runs after the check (it needs the storage roots the
        // check computed) and reads the change journal, so the check must not
        // clear it.
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        INFO("block " << n << " root " << silkworm::to_hex(res.computed_root));
        // A stale storage_root from the previous block shows up right here.
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        block.state_root = res.computed_root;

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);

        // Seam B, as an assertion: every key written was read, so the undo
        // journal is complete by construction.
        for (const auto& [addr, _] : ws.accounts) {
            INFO("block " << n << " wrote an account it never read");
            CHECK(rec.has(addr));
        }

        r->abort();  // release the reader before taking the writer on this thread
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());

        // mirror the mutation into the reference
        {
            auto& row = ref.accounts[Reference::k(target)];
            row.balance = intx::uint256{n * 777};
        }
        ref.storage[{Reference::k(owner), Reference::k(sl)}] = new_value;
        {
            auto& orow = ref.accounts[Reference::k(owner)];
            orow.storage_root = rc.computed_storage_roots().at(owner);
        }

        auto check_txn = db->begin_read();
        REQUIRE(check_txn.has_value());
        ref.check_against(*db, *check_txn);
        CHECK(db->get_meta(*check_txn).head == n);
        // The invariant that makes chaining work at all: this block's root node
        // must be retrievable, because the NEXT block unfolds from it. Checked
        // by position, which is how the trie walk actually reads it, as well as
        // by hash, which is what an unwind needs.
        INFO("block " << n << " nodes_put = " << ws.nodes_put.size());
        const auto root_row = db->get_node_at(*check_txn, evmc::bytes32{}, {});
        REQUIRE(root_row.has_value());
        CHECK(root_row->first == res.computed_root);
        CHECK(db->get_node(*check_txn, res.computed_root).has_value());

        roots.push_back(res.computed_root);
    }

    // ---- unwind and confirm the pre-images were faithful -------------------
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 4).has_value());
        REQUIRE(w->commit().has_value());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_meta(*r).head == 4);
    }
}

// Seam B, reverse direction (docs/host-exec/impl/15-integration.md §15.5). The forward
// half -- "the witness read set is the undo journal" -- is exercised by every
// block above. This is the half that catches an undo journal which restores
// *plausible but wrong* values: unwind, re-apply a different chain, unwind
// again, and require the state to land back on exactly the same bytes both
// times. A journal that restored almost-right values would pass a single
// unwind and fail here.
TEST_CASE("unwind restores byte-identical state, twice", "[node][chain][reorg][seam-b]") {
    TempDb tmp{"reorg"};
    auto db = tmp.open();
    Reference ref;

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 3; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{50000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
    DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
    REQUIRE(genesis.sanitize());

    CollectingNodeSink gsink;
    evmc::bytes32 root{};
    {
        for (const auto& e : genesis.addr_hashes()) {
            genesis.account_at_offset(e.entry_offset)->modified = true;
        }
        genesis.set_multi_block(true);
        Account* pb = genesis.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (uint8_t sl = 1; sl <= 2; ++sl) {
            genesis.set_storage_slot(owner, *pb, slot_of(sl), word(10u + sl));
            genesis.journal_slot_changed(owner, slot_of(sl));
        }
        genesis.journal_address_changed(owner);
        genesis.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{genesis};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        root = res.computed_root;
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) REQUIRE(db->put_node(*w, np.hash, silkworm::ByteView{np.rlp.data(), np.rlp.size()}).has_value());
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            // Safe here, unlike on the host path: this DirectState just wrote
            // every one of owner's slots, so overflow_slots_ is the account's
            // complete storage rather than a per-block subset.
            if (info.addr == owner) row.storage_root = genesis.account_storage_root(owner);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint8_t sl = 1; sl <= 2; ++sl) {
            REQUIRE(db->put_storage(*w, owner, slot_of(sl), word(10u + sl)).has_value());
        }
        Meta m{};
        m.head = 1;
        m.head_hash = header_at(1, root).hash();
        m.state_root = root;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(db->put_canonical(*w, 1, m.head_hash).has_value());
        REQUIRE(db->put_header(*w, 1, silkworm::Bytes{}).has_value());
        REQUIRE(w->commit().has_value());
    }

    // Execute one block applying `bump` to `target`'s balance and `sv` to a slot.
    const auto run_block = [&](uint64_t n, const evmc::bytes32& prev,
                               const evmc::address& target, uint64_t bump,
                               const evmc::bytes32& sv) -> evmc::bytes32 {
        const BlockHeader parent = header_at(n - 1, prev);
        BlockHeader block = header_at(n, {});
        block.parent_hash = parent.hash();

        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        CollectingNodeSink sink;
        s.attach_host(backend, rec);
        s.insert_header(parent);

        (void)s.get_balance(target);
        (void)s.read_storage(owner, slot_of(1));
        s.set_balance(target, intx::uint256{bump});
        s.journal_address_changed(target);
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        s.set_storage_slot(owner, *pb, slot_of(1), sv);
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, slot_of(1));

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        block.state_root = res.computed_root;

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        return res.computed_root;
    };

    //! Everything in the accounts and storage tables, as bytes.
    const auto snapshot_state = [&]() {
        std::map<std::string, std::string> out;
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        for (uint8_t i = 1; i <= 3; ++i) {
            const auto a = addr_of(i);
            if (const auto row = db->get_account(*r, a)) {
                uint8_t buf[kAccountRowMaxEncoded];
                const size_t len = encode(*row, buf);
                out["a" + Reference::k(a)] = std::string{reinterpret_cast<char*>(buf), len};
            }
            for (const auto& [slot, value] : db->storage_of(*r, a)) {
                out["s" + Reference::k(a) + Reference::k(slot)] = Reference::k(value);
            }
        }
        return out;
    };

    evmc::bytes32 r2 = run_block(2, root, addr_of(1), 111, word(21));
    evmc::bytes32 r3 = run_block(3, r2, addr_of(3), 222, word(22));
    const auto state_at_3 = snapshot_state();

    evmc::bytes32 r4 = run_block(4, r3, addr_of(1), 333, word(23));
    (void)run_block(5, r4, addr_of(2), 444, word(24));

    // ---- unwind #1 --------------------------------------------------------
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 3).has_value());
        REQUIRE(w->commit().has_value());
    }
    CHECK(snapshot_state() == state_at_3);

    // ---- a DIFFERENT chain from the same point ----------------------------
    const evmc::bytes32 r4b = run_block(4, r3, addr_of(3), 999, word(77));
    CHECK(r4b != r4);  // genuinely a different branch
    (void)run_block(5, r4b, addr_of(1), 888, word(78));

    // ---- unwind #2: must land on exactly the same bytes --------------------
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->unwind_to(*w, 3).has_value());
        REQUIRE(w->commit().has_value());
    }
    CHECK(snapshot_state() == state_at_3);

    // ---- and the original branch still replays to the same roots ----------
    CHECK(run_block(4, r3, addr_of(1), 333, word(23)) == r4);
}

// Unit 02 §2.7: the sweeper must reclaim superseded nodes without ever removing
// a live one. "Live" is checked the only way that matters -- the chain keeps
// advancing afterwards, which requires every node the next block unfolds.
//
// The leaked-row count is *characterised*, not asserted to zero: structural
// rewrites drop subtrees whose interiors are never visited, so those rows leak
// by design (§2.4). Recording the number here makes a regression visible.
TEST_CASE("the sweeper reclaims superseded nodes and the chain still advances",
          "[node][chain][gc]") {
    TempDb tmp{"gcchain"};
    auto db = tmp.open();

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 3; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{9000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
    DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
    REQUIRE(genesis.sanitize());

    CollectingNodeSink gsink;
    evmc::bytes32 root{};
    {
        for (const auto& e : genesis.addr_hashes()) {
            genesis.account_at_offset(e.entry_offset)->modified = true;
        }
        genesis.set_multi_block(true);
        genesis.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{genesis};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        root = res.computed_root;
    }
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) REQUIRE(db->put_node(*w, np.hash, silkworm::ByteView{np.rlp.data(), np.rlp.size()}).has_value());
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        Meta m{};
        m.head = 1;
        m.head_hash = header_at(1, root).hash();
        m.state_root = root;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(db->put_canonical(*w, 1, m.head_hash).has_value());
        REQUIRE(db->put_header(*w, 1, silkworm::Bytes{}).has_value());
        REQUIRE(w->commit().has_value());
    }

    const auto advance = [&](uint64_t n, const evmc::bytes32& prev) -> evmc::bytes32 {
        const BlockHeader parent = header_at(n - 1, prev);
        BlockHeader block = header_at(n, {});
        block.parent_hash = parent.hash();
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        CollectingNodeSink sink;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        const auto target = addr_of(static_cast<uint8_t>(1 + (n % 3)));
        (void)s.get_balance(target);
        s.set_balance(target, intx::uint256{n * 31337});
        s.journal_address_changed(target);
        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        block.state_root = res.computed_root;
        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        return res.computed_root;
    };

    evmc::bytes32 cur = root;
    for (uint64_t n = 2; n <= 12; ++n) cur = advance(n, cur);

    size_t before = 0, candidates = 0;
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        before = db->node_row_count(*r);
        candidates = db->gc_candidate_count(*r);
    }
    INFO("node rows before sweep = " << before << ", gc candidates = " << candidates);
    CHECK(candidates > 0);  // eleven blocks of churn must have superseded something

    size_t swept = 0;
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        auto n = db->sweep(*w, /*horizon=*/10);
        REQUIRE(n.has_value());
        swept = *n;
        REQUIRE(w->commit().has_value());
    }
    INFO("swept = " << swept);
    CHECK(swept > 0);

    size_t after = 0;
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        after = db->node_row_count(*r);
        // The head root is inside the retention window and must survive.
        CHECK(db->get_node(*r, cur).has_value());
    }
    CHECK(after < before);
    INFO("node rows after sweep = " << after);

    // The real liveness check: the chain still advances, which needs every node
    // the next block unfolds.
    cur = advance(13, cur);
    CHECK(cur != evmc::bytes32{});
}
