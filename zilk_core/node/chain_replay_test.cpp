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

#include <bit>

#include <span>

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
    std::unique_ptr<HostDb> open() const { return open_with(true); }
    //! No hash-keyed table at all, so a position the path store is missing is a
    //! failed block rather than a slower read. Unit 17 §17.12.
    std::unique_ptr<HostDb> open_without_hash_nodes() const { return open_with(false); }
    std::unique_ptr<HostDb> open_with(bool hash_nodes) const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 64;
        o.write_hash_nodes = hash_nodes;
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
            {
                const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
                REQUIRE(db->put_node(*w, np.hash, r).has_value());
                // Also by position, or the path store starts empty and
                // every read falls back to the hash table.
                REQUIRE(db->put_node_at(
                            *w, np.owner,
                            std::span<const uint8_t>{np.path.data(), np.path_len},
                            np.hash, r)
                            .has_value());
            }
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

        // Every node this block read must have come from the path-keyed store.
        //
        // The hash-keyed table is still written, so a gap in the path store does
        // not fail a block -- find_node_at silently falls through and gets the
        // right answer by a slower route. That is exactly how a cross-block
        // staleness stayed invisible through 49,400 mainnet blocks (unit 17
        // §17.9). Asserting the fallback count is what makes the path store
        // prove it is self-sufficient.
        {
            const auto& ns = s.node_source_stats();
            INFO("block " << n << " node sources: path=" << ns.path_hits
                          << " stale=" << ns.path_hash_bad
                          << " hash_fallback=" << ns.hash_fallbacks);
            CHECK(ns.path_hash_bad == 0);
            CHECK(ns.hash_fallbacks == 0);
        }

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
        // by POSITION -- that is how the trie walk reads it, and the hash-keyed
        // row is no longer written per block (unit 17 §17.8). What an unwind
        // needs now lives in the node undo journal, covered by the unwind test.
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
// The sweeper test that lived here is gone, and this time for a reason that
// holds: blocks no longer write the hash-keyed node row at all, so nothing
// supersedes anything and there are no GC candidates to reclaim.
//
// It was removed once before on the same reasoning and had to be restored,
// because that table was quietly serving as the reorg history -- an in-place
// path-keyed update leaves no trace of what it replaced. That job now belongs to
// the node undo journal (UndoRecord::nodes), which "unwind restores
// byte-identical state, twice" covers directly. HostDb::node_link, node_unlink,
// sweep and the gc table are unreferenced by the block path and can be deleted;
// that is its own change.

// Does the path-keyed store stay self-sufficient across a chain that actually
// restructures the trie?
//
// Unit 17 §17.9: on mainnet, chained execution asked for storage nodes the path
// store did not hold, at trie depths 6 and 11. It never failed a block, because
// find_node_at falls through to the hash-keyed table and gets the right answer
// by a slower route -- so the symptom is a nonzero fallback count, not a wrong
// root, and nothing surfaced it.
//
// The existing chain test does not reproduce it: three slots and a single
// deletion never restructure anything. This one churns a wide storage trie hard
// enough to force branch collapses, extension merges and leaves moving between
// depths, and asserts after every block that every node read came from its
// position.
TEST_CASE("a churning storage trie keeps the path store self-sufficient",
          "[node][chain][unit17]") {
    TempDb tmp{"churn"};
    auto db = tmp.open();

    // Slots spread by keccak, so a few hundred give a trie with real branching.
    auto slot_n = [](uint32_t i) {
        evmc::bytes32 s{};
        for (int b = 0; b < 4; ++b) s.bytes[31 - static_cast<size_t>(b)] =
            static_cast<uint8_t>(i >> (8 * b));
        return s;
    };
    constexpr uint32_t kSlots = 400;
    const auto owner = addr_of(2);

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 3; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{1000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }

    evmc::bytes32 root{};
    {
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(genesis.sanitize());
        CollectingNodeSink gsink;
        Account* pb = genesis.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (uint32_t i = 0; i < kSlots; ++i) {
            genesis.set_storage_slot(owner, *pb, slot_n(i), word(1000 + i));
            genesis.journal_slot_changed(owner, slot_n(i));
        }
        for (uint8_t i = 1; i <= 3; ++i) genesis.journal_address_changed(addr_of(i));
        genesis.insert_header(header_at(0, silkworm::kEmptyRoot));

        BlockHeader g = header_at(1, {});
        g.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{genesis};
        rc.set_node_sink(&gsink);
        rc.retain_journal(true);
        const auto res = rc.check(g, EVMC_PRAGUE);
        REQUIRE(res.computed_root != evmc::bytes32{});
        root = res.computed_root;

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner,
                                    std::span<const uint8_t>{np.path.data(), np.path_len},
                                    np.hash, r)
                        .has_value());
        }
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            if (info.addr == owner) row.storage_root = rc.computed_storage_roots().at(owner);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint32_t i = 0; i < kSlots; ++i) {
            REQUIRE(db->put_storage(*w, owner, slot_n(i), word(1000 + i)).has_value());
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

    std::vector<evmc::bytes32> roots{root};
    for (uint64_t n = 2; n <= 12; ++n) {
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

        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        // Delete a strided run and insert a shifted one: deletions collapse
        // branches and merge extensions, insertions split leaves back apart, so
        // the shape changes rather than just the values.
        for (uint32_t i = static_cast<uint32_t>(n); i < kSlots; i += 7) {
            (void)s.read_storage(owner, slot_n(i));
            s.set_storage_slot(owner, *pb, slot_n(i), evmc::bytes32{});
            s.journal_slot_changed(owner, slot_n(i));
        }
        for (uint32_t i = 0; i < 40; ++i) {
            const uint32_t k = kSlots + static_cast<uint32_t>(n) * 40 + i;
            (void)s.read_storage(owner, slot_n(k));
            s.set_storage_slot(owner, *pb, slot_n(k), word(7000 + k));
            s.journal_slot_changed(owner, slot_n(k));
        }
        s.journal_address_changed(owner);

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        INFO("block " << n);
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        block.state_root = res.computed_root;

        {
            const auto& ns = s.node_source_stats();
            INFO("block " << n << " sources: path=" << ns.path_hits
                          << " stale=" << ns.path_hash_bad
                          << " fallback=" << ns.hash_fallbacks);
            CHECK(ns.path_hash_bad == 0);
            CHECK(ns.hash_fallbacks == 0);
        }

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        roots.push_back(res.computed_root);

        // Seam D as an invariant: the storage_root the flat account row carries
        // must be the root of the trie actually stored under that owner. If
        // these drift, the next block descends a trie the store no longer holds
        // and reads land on positions occupied by a different version -- which
        // is precisely the "stale" symptom of unit 17 §17.9.
        {
            auto rr = db->begin_read();
            REQUIRE(rr.has_value());
            const auto row = db->get_account(*rr, owner);
            REQUIRE(row.has_value());
            const auto oh = std::bit_cast<evmc::bytes32>(
                silkworm::keccak256(silkworm::ByteView{owner.bytes, 20}));
            const auto root_row = db->get_node_at(*rr, oh, {});
            INFO("block " << n << " flat storage_root "
                          << silkworm::to_hex(row->storage_root));
            REQUIRE(root_row.has_value());
            CHECK(root_row->first == row->storage_root);
        }
    }
}

// Does an account's storage survive its own death?
//
// The remaining untested dimension for unit 17 §17.9. A storage trie is keyed by
// owner = keccak(address), which does not change when an account is destroyed
// and recreated at the same address -- CREATE2 makes that ordinary. Nothing
// deletes a dead account's subtree, so the recreated account's trie shares a
// namespace with rows from its predecessor, and any position the new trie does
// not happen to overwrite still holds the old node.
//
// If that is the mainnet gap, this fails on the block after the recreation with
// a stale position rather than an absent one.
TEST_CASE("a destroyed and recreated account does not inherit stale storage rows",
          "[node][chain][unit17]") {
    TempDb tmp{"rebirth"};
    auto db = tmp.open();

    auto slot_n = [](uint32_t i) {
        evmc::bytes32 s{};
        for (int b = 0; b < 4; ++b)
            s.bytes[31 - static_cast<size_t>(b)] = static_cast<uint8_t>(i >> (8 * b));
        return s;
    };
    const auto victim = addr_of(2);
    const auto bystander = addr_of(3);
    constexpr uint32_t kSlots = 300;

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 3; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{1000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }

    evmc::bytes32 root{};
    {
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        DirectState g{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(g.sanitize());
        CollectingNodeSink gs;
        Account* pv = g.find_or_create_account(victim);
        REQUIRE(pv != nullptr);
        for (uint32_t i = 0; i < kSlots; ++i) {
            g.set_storage_slot(victim, *pv, slot_n(i), word(2000 + i));
            g.journal_slot_changed(victim, slot_n(i));
        }
        for (uint8_t i = 1; i <= 3; ++i) g.journal_address_changed(addr_of(i));
        g.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{g};
        rc.set_node_sink(&gs);
        rc.retain_journal(true);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.computed_root != evmc::bytes32{});
        root = res.computed_root;

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gs.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner,
                                    std::span<const uint8_t>{np.path.data(), np.path_len},
                                    np.hash, r)
                        .has_value());
        }
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            if (info.addr == victim) row.storage_root = rc.computed_storage_roots().at(victim);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint32_t i = 0; i < kSlots; ++i) {
            REQUIRE(db->put_storage(*w, victim, slot_n(i), word(2000 + i)).has_value());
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

    std::vector<evmc::bytes32> roots{root};
    for (uint64_t n = 2; n <= 5; ++n) {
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

        if (n == 2) {
            // Destroy it. Every slot must be read first, or the undo journal and
            // the trie update set are incomplete.
            for (uint32_t i = 0; i < kSlots; ++i) (void)s.read_storage(victim, slot_n(i));
            (void)s.get_balance(victim);
            s.destruct(victim);
            s.journal_address_changed(victim);
            for (uint32_t i = 0; i < kSlots; ++i) s.journal_slot_changed(victim, slot_n(i));
        } else if (n == 3) {
            // Recreate at the same address with a different, smaller storage
            // set. Same owner, so the predecessor's rows are still in place.
            (void)s.get_balance(victim);
            Account* pv = s.find_or_create_account(victim);
            REQUIRE(pv != nullptr);
            for (uint32_t i = 0; i < 20; ++i) {
                const uint32_t k = 9000 + i;
                (void)s.read_storage(victim, slot_n(k));
                s.set_storage_slot(victim, *pv, slot_n(k), word(5000 + k));
                s.journal_slot_changed(victim, slot_n(k));
            }
            s.journal_address_changed(victim);
        } else {
            // Keep touching the reborn account so later blocks descend its trie.
            (void)s.get_balance(victim);
            Account* pv = s.find_or_create_account(victim);
            REQUIRE(pv != nullptr);
            const uint32_t k = 9000 + static_cast<uint32_t>(n);
            (void)s.read_storage(victim, slot_n(k));
            s.set_storage_slot(victim, *pv, slot_n(k), word(6000 + n));
            s.journal_slot_changed(victim, slot_n(k));
            s.journal_address_changed(victim);
        }
        (void)s.get_balance(bystander);
        s.set_balance(bystander, intx::uint256{n * 31});
        s.journal_address_changed(bystander);

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        INFO("block " << n);
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        block.state_root = res.computed_root;

        {
            const auto& ns = s.node_source_stats();
            INFO("block " << n << " sources: path=" << ns.path_hits
                          << " stale=" << ns.path_hash_bad
                          << " fallback=" << ns.hash_fallbacks);
            CHECK(ns.path_hash_bad == 0);
            CHECK(ns.hash_fallbacks == 0);
        }

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        roots.push_back(res.computed_root);
    }
}

// Many small storage tries, churned -- the shape unit 17 §17.9 actually shows.
//
// The stale positions on mainnet were all depth 1-4 holding 39 to 66 byte nodes.
// At depth 3 a storage leaf still has 61 nibbles of remaining path, which
// HP-encodes to 31 bytes, so a 39-byte node there is a LEAF: these are tries
// with a handful of slots, not the 400-slot trie the churn test above uses. And
// the same paths recurred across unrelated owners, which is what many accounts
// sharing a storage layout looks like.
//
// So: dozens of accounts with two to five slots each, churned so their leaves
// move between depths every block.
TEST_CASE("many small storage tries keep the path store self-sufficient",
          "[node][chain][unit17]") {
    TempDb tmp{"smalltries"};
    auto db = tmp.open();

    constexpr uint8_t kAccts = 24;
    auto slot_n = [](uint32_t i) {
        evmc::bytes32 s{};
        for (int b = 0; b < 4; ++b)
            s.bytes[31 - static_cast<size_t>(b)] = static_cast<uint8_t>(i >> (8 * b));
        return s;
    };

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= kAccts; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{500u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }

    evmc::bytes32 root{};
    {
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        DirectState g{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(g.sanitize());
        CollectingNodeSink gs;
        // Every account gets the SAME few slot keys, like contracts sharing a
        // storage layout, so their tries share shape and paths recur.
        for (uint8_t i = 1; i <= kAccts; ++i) {
            Account* p = g.find_or_create_account(addr_of(i));
            REQUIRE(p != nullptr);
            for (uint32_t s = 0; s < 3; ++s) {
                g.set_storage_slot(addr_of(i), *p, slot_n(s), word(100u * i + s));
                g.journal_slot_changed(addr_of(i), slot_n(s));
            }
            g.journal_address_changed(addr_of(i));
        }
        g.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{g};
        rc.set_node_sink(&gs);
        rc.retain_journal(true);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.computed_root != evmc::bytes32{});
        root = res.computed_root;

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gs.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner,
                                    std::span<const uint8_t>{np.path.data(), np.path_len},
                                    np.hash, r)
                        .has_value());
        }
        const auto& sroots = rc.computed_storage_roots();
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            auto it = sroots.find(info.addr);
            if (it != sroots.end()) row.storage_root = it->second;
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint8_t i = 1; i <= kAccts; ++i) {
            for (uint32_t s = 0; s < 3; ++s) {
                REQUIRE(db->put_storage(*w, addr_of(i), slot_n(s), word(100u * i + s))
                            .has_value());
            }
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

    std::vector<evmc::bytes32> roots{root};
    for (uint64_t n = 2; n <= 14; ++n) {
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

        for (uint8_t i = 1; i <= kAccts; ++i) {
            const auto addr = addr_of(i);
            Account* p = s.find_or_create_account(addr);
            REQUIRE(p != nullptr);
            // Add one slot and delete another each block, so every one of these
            // tiny tries changes shape rather than only changing values.
            const uint32_t add = 3 + static_cast<uint32_t>(n) + i;
            (void)s.read_storage(addr, slot_n(add));
            s.set_storage_slot(addr, *p, slot_n(add), word(900u * i + n));
            s.journal_slot_changed(addr, slot_n(add));

            const uint32_t del = static_cast<uint32_t>(n) % 3;
            (void)s.read_storage(addr, slot_n(del));
            s.set_storage_slot(addr, *p, slot_n(del), evmc::bytes32{});
            s.journal_slot_changed(addr, slot_n(del));
            s.journal_address_changed(addr);
        }

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        INFO("block " << n);
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        block.state_root = res.computed_root;

        {
            const auto& ns = s.node_source_stats();
            INFO("block " << n << " sources: path=" << ns.path_hits
                          << " stale=" << ns.path_hash_bad
                          << " fallback=" << ns.hash_fallbacks);
            CHECK(ns.path_hash_bad == 0);
            CHECK(ns.hash_fallbacks == 0);
        }

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        roots.push_back(res.computed_root);
    }
}

TEST_CASE("accounts with byte-identical storage each keep their own rows",
          "[node][chain][unit17]") {
    // The test above shares slot KEYS across accounts but gives each a different
    // VALUE, so no two accounts ever produce the same node and the sink's dedup
    // never has to choose. That is the gap §17.12 lived in: identical values as
    // well as identical keys -- the same token, the same proxy, anything
    // deployed twice with the same state -- make the nodes byte-identical, and a
    // sink that dedups by hash keeps one row for what are two positions.
    //
    // Run with no hash-keyed table, so a dropped position is a failed block
    // rather than a slower read.
    TempDb tmp{"identicaltries"};
    auto db = tmp.open_without_hash_nodes();

    constexpr uint8_t kAccts = 24;
    auto slot_n = [](uint32_t i) {
        evmc::bytes32 s{};
        for (int b = 0; b < 4; ++b)
            s.bytes[31 - static_cast<size_t>(b)] = static_cast<uint8_t>(i >> (8 * b));
        return s;
    };

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= kAccts; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{500u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }

    evmc::bytes32 root{};
    {
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        DirectState g{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(g.sanitize());
        CollectingNodeSink gs;
        // Every account gets the SAME few slot keys, like contracts sharing a
        // storage layout, so their tries share shape and paths recur.
        for (uint8_t i = 1; i <= kAccts; ++i) {
            Account* p = g.find_or_create_account(addr_of(i));
            REQUIRE(p != nullptr);
            for (uint32_t s = 0; s < 3; ++s) {
                g.set_storage_slot(addr_of(i), *p, slot_n(s), word(100u + s));
                g.journal_slot_changed(addr_of(i), slot_n(s));
            }
            g.journal_address_changed(addr_of(i));
        }
        g.insert_header(header_at(0, silkworm::kEmptyRoot));
        BlockHeader h = header_at(1, {});
        h.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{g};
        rc.set_node_sink(&gs);
        rc.retain_journal(true);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.computed_root != evmc::bytes32{});
        root = res.computed_root;

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gs.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node_at(*w, np.owner,
                                    std::span<const uint8_t>{np.path.data(), np.path_len},
                                    np.hash, r)
                        .has_value());
        }
        const auto& sroots = rc.computed_storage_roots();
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            auto it = sroots.find(info.addr);
            if (it != sroots.end()) row.storage_root = it->second;
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint8_t i = 1; i <= kAccts; ++i) {
            for (uint32_t s = 0; s < 3; ++s) {
                REQUIRE(db->put_storage(*w, addr_of(i), slot_n(s), word(100u + s))
                            .has_value());
            }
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

    std::vector<evmc::bytes32> roots{root};
    for (uint64_t n = 2; n <= 14; ++n) {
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

        for (uint8_t i = 1; i <= kAccts; ++i) {
            const auto addr = addr_of(i);
            Account* p = s.find_or_create_account(addr);
            REQUIRE(p != nullptr);
            // Add one slot and delete another each block, so every one of these
            // tiny tries changes shape rather than only changing values.
            const uint32_t add = 3 + static_cast<uint32_t>(n);
            (void)s.read_storage(addr, slot_n(add));
            s.set_storage_slot(addr, *p, slot_n(add), word(900u + n));
            s.journal_slot_changed(addr, slot_n(add));

            const uint32_t del = static_cast<uint32_t>(n) % 3;
            (void)s.read_storage(addr, slot_n(del));
            s.set_storage_slot(addr, *p, slot_n(del), evmc::bytes32{});
            s.journal_slot_changed(addr, slot_n(del));
            s.journal_address_changed(addr);
        }

        RootChecker rc{s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        const auto res = rc.check(block, EVMC_PRAGUE);
        INFO("block " << n);
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        block.state_root = res.computed_root;

        {
            const auto& ns = s.node_source_stats();
            INFO("block " << n << " sources: path=" << ns.path_hits
                          << " stale=" << ns.path_hash_bad
                          << " fallback=" << ns.hash_fallbacks);
            CHECK(ns.path_hash_bad == 0);
            CHECK(ns.hash_fallbacks == 0);
        }

        auto ws = collect_write_set(s, sink, rc.computed_storage_roots(), block, EVMC_PRAGUE);
        ws.undo = project_undo(rec, ws);
        r->abort();
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        roots.push_back(res.computed_root);
    }
}
