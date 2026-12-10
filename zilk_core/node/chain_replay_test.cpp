// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Seam D (docs/host-exec/impl/15-integration.md §15.2): the flat state and the trie must agree about storage roots and empty accounts.
// A wrong storage_root in the accounts table fails the NEXT block (its account leaf is rebuilt from that row: GridMPT rejects "Pre value
// mismatch in existing leaf", or computes a plausible wrong root), so the test runs several blocks in sequence and compares the whole flat
// state against an independently maintained reference after every one.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <bit>

#include <span>

#include <atomic>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/thread_pool.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/write_set.hpp>

using namespace zilkworm::host;
using zilkworm::Account;
using zilkworm::DirectState;
using silkworm::BlockHeader;
using silkworm::cmd::state_transition::RootChecker;
using silkworm::cmd::state_transition::Stamp;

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
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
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
        CHECK(node_hash_matches(root_row->first, res.computed_root));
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
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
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

// No sweeper test: blocks no longer write the hash-keyed node row, so nothing supersedes anything and there are no GC candidates.
// The hash-keyed table's old job as reorg history belongs to the node undo journal (UndoRecord::nodes), covered by "unwind restores
// byte-identical state, twice". HostDb::node_link, node_unlink, sweep and the gc table are unreferenced by the block path and can be
// deleted in their own change.

// Does the path-keyed store stay self-sufficient across a chain that restructures the trie? On mainnet, chained execution asked for storage
// nodes the path store did not hold (depths 6 and 11); find_node_at falls through to the hash-keyed table and answers right by a slower
// route, so the symptom is a nonzero fallback count, not a wrong root. This test churns a wide storage trie hard enough to force branch
// collapses, extension merges and leaves moving between depths, and asserts after every block that every node read came from its position.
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
        for (const auto& e : genesis.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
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
            CHECK(node_hash_matches(root_row->first, row->storage_root));
        }
    }
}

// Does an account's storage survive its own death? A storage trie is keyed by owner = keccak(address), unchanged when an account is
// destroyed and recreated at the same address (CREATE2 makes that ordinary), and nothing deletes a dead account's subtree, so any position
// the new trie does not overwrite still holds the old node. If that is the mainnet gap, this fails on the block after the recreation with a
// stale position rather than an absent one.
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
        for (const auto& e : g.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = g.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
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

// Many small storage tries, churned. The stale mainnet positions were depth 1-4 holding 39 to 66 byte nodes: at depth 3 a leaf has 61
// nibbles left (31 bytes HP-encoded), so a 39-byte node there is a LEAF, i.e. tries with a handful of slots, recurring across unrelated
// owners. So: dozens of accounts with two to five slots each, churned so their leaves move between depths every block.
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
        for (const auto& e : g.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = g.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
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
        for (const auto& e : g.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = g.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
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

// =====================================================================================
// --parallel-folds: folding the storage tries on other threads must change nothing.
//
// check() folds each modified account's storage trie one after another. Given a
// ParallelFolds it folds them together on a thread pool and merges the results in the
// order its walk met the accounts (dev/parallel_folds.hpp). The claim is that nothing
// observable differs: not the root, not the storage roots, not one row of the write set
// nor its order, not one node the recorder saw (so not one byte of the witness), not a
// counter the pipeline decides on. These tests fold random blocks both ways, from the
// same database snapshot, and compare all of it.
//
// A result that is merely right is not enough: a worker that fails (an mdbx
// transaction used from the wrong thread, say) is covered for by the serial re-run, so
// the clean runs also assert that no fold was re-run and that workers did the folds.
// =====================================================================================

namespace {

using silkworm::cmd::state_transition::ParallelFolds;
using silkworm::cmd::state_transition::RootCheckResult;
using zilkworm::host::PoolFoldBackend;
using zilkworm::host::ThreadPool;

struct PfAddrLess {
    bool operator()(const evmc::address& a, const evmc::address& b) const {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    }
};
struct PfWordLess {
    bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};

//! splitmix64: deterministic and the same everywhere, so a failing seed replays.
struct PfRng {
    uint64_t s;
    explicit PfRng(uint64_t seed) : s{seed} {}
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint32_t below(uint32_t n) { return static_cast<uint32_t>(next() % n); }
    bool pct(uint32_t p) { return below(100) < p; }
    //! 1..max, heavy-tailed: most draws small, a few near the top, as a block's accounts are.
    uint32_t heavy(uint32_t max) {
        const uint32_t r = below(1000);
        if (r < 700) return 1 + below(std::max(1u, max / 40));
        if (r < 950) return 1 + below(std::max(1u, max / 8));
        return 1 + below(std::max(1u, max));
    }
};

evmc::address pf_addr(uint32_t i) {
    evmc::address a{};
    const uint64_t x = (uint64_t{i} + 1) * 0x9E3779B97F4A7C15ull;
    for (size_t b = 0; b < 8; ++b) a.bytes[b] = static_cast<uint8_t>(x >> (8 * b));
    a.bytes[18] = static_cast<uint8_t>(i >> 8);
    a.bytes[19] = static_cast<uint8_t>(i);
    return a;
}
evmc::bytes32 pf_slot(uint32_t i) {
    evmc::bytes32 s{};
    for (size_t b = 0; b < 4; ++b) s.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
    return s;
}

//! One thing a block does to the state, as the EVM adaptor would do it through DirectState.
struct PfOp {
    enum Kind : uint8_t { kTouch, kBalance, kCreate, kSlotRead, kWrite, kWriteBlind, kDestruct, kJournalSlot };
    Kind kind;
    evmc::address a{};
    evmc::bytes32 key{}, val{};
    uint64_t n{0};
};

void pf_apply(DirectState& s, const std::vector<PfOp>& ops) {
    for (const auto& op : ops) {
        switch (op.kind) {
            case PfOp::kTouch:
                (void)s.get_balance(op.a);
                break;
            case PfOp::kBalance:
                (void)s.get_balance(op.a);
                s.set_balance(op.a, intx::uint256{op.n});
                s.journal_address_changed(op.a);
                break;
            case PfOp::kCreate:
                (void)s.get_balance(op.a);
                s.set_nonce(op.a, 1);
                s.set_balance(op.a, intx::uint256{op.n});
                s.journal_address_changed(op.a);
                break;
            case PfOp::kSlotRead:
                (void)s.read_storage(op.a, op.key);
                break;
            case PfOp::kWrite:
            case PfOp::kWriteBlind: {
                // An SSTORE reads the slot first; the blind kind is a pure insertion
                // that was never read (unit 05 §5.3b).
                if (op.kind == PfOp::kWrite) (void)s.read_storage(op.a, op.key);
                Account* pa = s.find_or_create_account(op.a);
                REQUIRE(pa != nullptr);
                s.set_storage_slot(op.a, *pa, op.key, op.val);
                s.journal_address_changed(op.a);
                s.journal_slot_changed(op.a, op.key);
                break;
            }
            case PfOp::kDestruct:
                s.destruct(op.a);
                s.journal_address_changed(op.a);
                break;
            case PfOp::kJournalSlot:
                s.journal_slot_changed(op.a, op.key);
                break;
        }
    }
}

//! What the database holds, as far as the generator needs to know it.
struct PfModel {
    std::map<evmc::address, std::map<evmc::bytes32, evmc::bytes32, PfWordLess>, PfAddrLess> accts;
    uint32_t next_new{0};
};

struct PfShape {
    uint32_t create{4}, write{14}, read_only{6}, balance{8}, touch{20}, destruct{1}, ephemeral{1};
    uint32_t max_slots{60};
};

std::vector<PfOp> pf_gen_block(PfRng& rng, PfModel& m, const PfShape& sh) {
    std::vector<PfOp> ops;
    std::set<std::pair<std::string, std::string>> touched;  // (addr, key) already used this block
    const auto tk = [](const evmc::address& a, const evmc::bytes32& k) {
        return std::make_pair(std::string{reinterpret_cast<const char*>(a.bytes), 20},
                              std::string{reinterpret_cast<const char*>(k.bytes), 32});
    };
    const auto nth = [](auto& map, uint32_t i) {
        auto it = map.begin();
        std::advance(it, static_cast<std::ptrdiff_t>(i));
        return it;
    };
    const auto fresh_key = [&](const evmc::address& a, const auto& slots) {
        for (;;) {
            const auto k = pf_slot(100000 + rng.below(1u << 20));
            if (slots.count(k) == 0 && touched.count(tk(a, k)) == 0) return k;
        }
    };

    // New accounts, some with storage of their own.
    for (uint32_t i = 0; i < sh.create; ++i) {
        const auto a = pf_addr(m.next_new++);
        ops.push_back({PfOp::kCreate, a, {}, {}, 1 + rng.below(1000000)});
        auto& slots = m.accts[a];
        const uint32_t k = rng.pct(65) ? rng.heavy(sh.max_slots) : 0;
        for (uint32_t j = 0; j < k; ++j) {
            const auto key = fresh_key(a, slots);
            const auto val = word(rng.next() | 1u);
            ops.push_back({PfOp::kWrite, a, key, val, 0});
            touched.insert(tk(a, key));
            slots[key] = val;
        }
    }
    // Existing accounts: every way a slot can change, and some that do not change it.
    for (uint32_t i = 0; i < sh.write && !m.accts.empty(); ++i) {
        auto it = nth(m.accts, rng.below(static_cast<uint32_t>(m.accts.size())));
        const auto a = it->first;
        auto& slots = it->second;
        const uint32_t k = rng.heavy(sh.max_slots);
        for (uint32_t j = 0; j < k; ++j) {
            const uint32_t roll = rng.below(100);
            if (!slots.empty() && roll < 55) {  // changed
                auto sit = nth(slots, rng.below(static_cast<uint32_t>(slots.size())));
                if (touched.count(tk(a, sit->first)) != 0) continue;
                const auto val = word(rng.next() | 1u);
                ops.push_back({PfOp::kWrite, a, sit->first, val, 0});
                touched.insert(tk(a, sit->first));
                sit->second = val;
            } else if (!slots.empty() && roll < 70) {  // zeroed
                auto sit = nth(slots, rng.below(static_cast<uint32_t>(slots.size())));
                if (touched.count(tk(a, sit->first)) != 0) continue;
                ops.push_back({PfOp::kWrite, a, sit->first, evmc::bytes32{}, 0});
                touched.insert(tk(a, sit->first));
                slots.erase(sit);
            } else if (roll < 84) {  // read absent, then written
                const auto key = fresh_key(a, slots);
                const auto val = word(rng.next() | 1u);
                ops.push_back({PfOp::kWrite, a, key, val, 0});
                touched.insert(tk(a, key));
                slots[key] = val;
            } else if (roll < 89) {  // never read, written
                const auto key = fresh_key(a, slots);
                const auto val = word(rng.next() | 1u);
                ops.push_back({PfOp::kWriteBlind, a, key, val, 0});
                touched.insert(tk(a, key));
                slots[key] = val;
            } else if (!slots.empty() && roll < 94) {  // written with the value it has
                auto sit = nth(slots, rng.below(static_cast<uint32_t>(slots.size())));
                if (touched.count(tk(a, sit->first)) != 0) continue;
                ops.push_back({PfOp::kWrite, a, sit->first, sit->second, 0});
                touched.insert(tk(a, sit->first));
            } else if (roll < 97) {  // read absent, written zero
                const auto key = fresh_key(a, slots);
                ops.push_back({PfOp::kWrite, a, key, evmc::bytes32{}, 0});
                touched.insert(tk(a, key));
            } else if (!slots.empty()) {  // only read
                auto sit = nth(slots, rng.below(static_cast<uint32_t>(slots.size())));
                if (touched.count(tk(a, sit->first)) != 0) continue;
                ops.push_back({PfOp::kSlotRead, a, sit->first, {}, 0});
                touched.insert(tk(a, sit->first));
            }
        }
        if (rng.pct(30)) ops.push_back({PfOp::kBalance, a, {}, {}, 1 + rng.below(1000000)});
    }
    // Accounts whose storage is only read.
    for (uint32_t i = 0; i < sh.read_only && !m.accts.empty(); ++i) {
        auto it = nth(m.accts, rng.below(static_cast<uint32_t>(m.accts.size())));
        if (it->second.empty()) continue;
        const uint32_t k = std::min<uint32_t>(rng.heavy(sh.max_slots), static_cast<uint32_t>(it->second.size()));
        for (uint32_t j = 0; j < k; ++j) {
            auto sit = nth(it->second, rng.below(static_cast<uint32_t>(it->second.size())));
            if (touched.count(tk(it->first, sit->first)) != 0) continue;
            ops.push_back({PfOp::kSlotRead, it->first, sit->first, {}, 0});
            touched.insert(tk(it->first, sit->first));
        }
    }
    // Balance changes and bare touches: accounts that fold nothing.
    for (uint32_t i = 0; i < sh.balance && !m.accts.empty(); ++i) {
        auto it = nth(m.accts, rng.below(static_cast<uint32_t>(m.accts.size())));
        ops.push_back({PfOp::kBalance, it->first, {}, {}, 1 + rng.below(1000000)});
    }
    for (uint32_t i = 0; i < sh.touch && !m.accts.empty(); ++i) {
        auto it = nth(m.accts, rng.below(static_cast<uint32_t>(m.accts.size())));
        ops.push_back({PfOp::kTouch, it->first, {}, {}, 0});
    }
    for (uint32_t i = 0; i < 3; ++i) {  // accounts that do not exist
        ops.push_back({PfOp::kTouch, pf_addr(5000000 + rng.below(1000)), {}, {}, 0});
    }
    // An account that is destroyed, every slot read first and journaled after.
    for (uint32_t i = 0; i < sh.destruct && m.accts.size() > 8; ++i) {
        auto it = nth(m.accts, rng.below(static_cast<uint32_t>(m.accts.size())));
        if (it->second.size() > 80) continue;
        bool busy = false;
        for (const auto& [k, v] : it->second) busy = busy || touched.count(tk(it->first, k)) != 0;
        if (busy) continue;
        for (const auto& [k, v] : it->second) ops.push_back({PfOp::kSlotRead, it->first, k, {}, 0});
        ops.push_back({PfOp::kTouch, it->first, {}, {}, 0});
        ops.push_back({PfOp::kDestruct, it->first, {}, {}, 0});
        for (const auto& [k, v] : it->second) ops.push_back({PfOp::kJournalSlot, it->first, k, {}, 0});
        m.accts.erase(it);
    }
    // Created and destroyed in the same block: nothing of it reaches the trie.
    for (uint32_t i = 0; i < sh.ephemeral; ++i) {
        const auto a = pf_addr(m.next_new++);
        ops.push_back({PfOp::kCreate, a, {}, {}, 5});
        for (uint32_t j = 0; j < 3; ++j) ops.push_back({PfOp::kWrite, a, pf_slot(j), word(7 + j), 0});
        ops.push_back({PfOp::kDestruct, a, {}, {}, 0});
    }
    return ops;
}

//! One block folded one way, with everything the other way's run is compared against.
struct PfRun {
    std::vector<uint8_t> blob;
    std::unique_ptr<DirectState> s;
    WitnessRecorder rec;
    CollectingNodeSink sink;
    RootCheckResult res;
    BlockHeader block;
    ::silkworm::FlatHashMap<evmc::address, evmc::bytes32> roots;
    std::vector<BlockWriteSet::NodePut> puts;
    std::vector<evmc::bytes32> unlinks;
    size_t put_calls{0}, distinct{0};
    DirectState::NodeSourceStats stats{};
    std::vector<evmc::bytes32> missing;
    ::silkworm::FlatHashMap<evmc::bytes32, Bytes> nodes;
    BlockWriteSet ws;
    Bytes witness;
    //! --root-writes-only: what the pre-reply fold and the after-reply one each did.
    RootCheckResult pre_res;
    size_t pre_nodes_before{0}, late_nodes_after{0};
    size_t late_wit_nodes{0};
    //! The journaled accounts' cached leaf RLPs (buffer, length, storage-root offset) before the first check and after the last.
    std::vector<std::string> leaves_before, leaves_after;
};

//! Early folds (--early-storage-fold) of every account FoldSlots can copy, made from the state as it stands.
struct PfEarly final : silkworm::cmd::state_transition::EarlyFoldSource {
    std::map<evmc::address, std::unique_ptr<silkworm::cmd::state_transition::EarlyResult>, PfAddrLess> done;
    uint32_t made{0};
    Claim claim(const evmc::address& a) noexcept override { return done.count(a) != 0 ? kReady : kNone; }
    std::unique_ptr<silkworm::cmd::state_transition::EarlyResult> take(const evmc::address& a) noexcept override {
        const auto it = done.find(a);
        if (it == done.end()) return nullptr;
        auto r = std::move(it->second);
        done.erase(it);
        return r;
    }
    void make(const DirectState& s, const HostDb& db, ::zilkworm::NodeSink* sink) {
        std::thread th([&] {
            std::atomic<size_t> hits{0}, misses{0};
            const prefetch::NodeCache empty;
            auto be = PoolFoldBackend::open(db, empty, hits, misses);
            if (!be) return;
            silkworm::cmd::state_transition::EarlyFoldWorker w{std::move(be)};
            for (const auto& [a, keys] : s.changed_storage_journal()) {
                (void)keys;
                silkworm::cmd::state_transition::FoldSlots slots;
                if (!silkworm::cmd::state_transition::FoldSlots::capture(s, a, slots)) continue;
                auto r = std::make_unique<silkworm::cmd::state_transition::EarlyResult>();
                if (!w.run(slots, sink, *r)) continue;
                done.emplace(a, std::move(r));
                ++made;
            }
        });
        th.join();
    }
};

//! Folds `ops` on the database as `parent` left it, serially or with `pf`, through
//! everything the pipeline does after the check: the write set, the undo record, and the
//! witness the recorder yields. The read transaction is gone when it returns, so another
//! run can open its own.
//! `writes_only` runs it as --root-writes-only does: the first check takes the written keys'
//! updates only (journal-filtered, no read-only proofs) and notes no nodes, and the second
//! check -- the same one with the flag off, serial, on a fresh read of its own over the same
//! node cache -- runs where the commit thread would, keeping its notes for the witness. The
//! write set is the first check's sink's, its root the first check's: the comparison against
//! the normal run says whether the split changed anything a byte saw.
//! `known_root`: the block's state root as the payload carries it, which the header names when it is checked (the account fold
//! is used only for a block that names the root it finds). Without it the header names none, as for a block whose root is not
//! known yet: the check says what it found.
void pf_run_block(const HostDb& db, const BlockHeader& parent, uint64_t n, const std::vector<PfOp>& ops,
                  const ParallelFolds* pf, const prefetch::NodeCache* cache, PfRun& r,
                  const evmc::bytes32* known_root = nullptr, bool writes_only = false, bool last_check = true,
                  bool early = false) {
    r.blob = DirectState::build_blob_from_accounts({}, {}, {});
    r.s = std::make_unique<DirectState>(std::span<uint8_t>{r.blob.data(), r.blob.size()});
    REQUIRE(r.s->sanitize());
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend backend{db, *rt};
    if (cache != nullptr) backend.set_node_cache(cache);
    r.s->attach_host(backend, r.rec);
    r.s->insert_header(parent);
    pf_apply(*r.s, ops);

    r.block = header_at(n, {});
    r.block.parent_hash = parent.hash();
    if (known_root != nullptr) r.block.state_root = *known_root;
    silkworm::Block blk{};
    const std::vector<BlockHeader> ancestors{parent};
    RootChecker rc{*r.s};
    rc.set_node_sink(&r.sink);
    rc.retain_journal(true);
    const auto leaf_rlps = [&] {
        std::vector<std::string> v;
        for (const auto& a : r.s->changed_addresses_journal()) {
            const Account* pa = r.s->read_account(a);
            if (pa == nullptr) continue;
            v.emplace_back(reinterpret_cast<const char*>(pa->acc_rlp_buf), sizeof pa->acc_rlp_buf);
            v.back() += static_cast<char>(pa->acc_rlp_len);
            v.back() += static_cast<char>(pa->acc_rlp_sroot_off);
        }
        return v;
    };
    r.leaves_before = leaf_rlps();
    const auto& leaves_before = r.leaves_before;
    rc.set_stamp(writes_only ? Stamp::none_reread : last_check ? Stamp::none_last : Stamp::stamp);
    if (pf != nullptr) rc.set_parallel_folds(pf);
    if (writes_only) {
        // The pre-reply check: the written keys' updates, no node notes.
        ParallelFolds none{};  // serial either way; the caller's `pf` stays out of it
        if (pf != nullptr) {
            none = *pf;
            none.notes = false;
        }
        PfEarly early_folds;
        if (early && pf != nullptr) {
            early_folds.make(*r.s, db, &r.sink);
            REQUIRE(early_folds.made > 0);
            none.early = &early_folds;
        }
        if (pf != nullptr) rc.set_parallel_folds(&none);
        r.s->note_nodes(false);
        const auto ns0 = r.s->node_source_stats();
        r.pre_res = rc.check(r.block, EVMC_PRAGUE);
        CHECK(leaf_rlps() == leaves_before);  // a writes-only check leaves the cached leaf RLPs pre-block
        const auto& ns1 = r.s->node_source_stats();
        r.pre_nodes_before = ns1.path_hits - ns0.path_hits + r.pre_res.folds.path_hits;
        r.s->note_nodes(false);  // nothing between; the late check turns it on
        rc.set_stamp(last_check ? Stamp::none_last : Stamp::stamp);
        rc.set_node_sink(nullptr);  // the rows are the pre-reply sink's; a second check must not add to them
        rc.set_parallel_folds(nullptr);  // serial, as the pipeline's after-reply check is
        // The after-reply check, where the commit thread would run it: serial, on a read of
        // its own over the same node cache, notes on. This thread holds the run's read
        // transaction until now -- a thread may hold only one -- so it goes first.
        rt->abort();
        std::atomic<size_t> hits{0}, misses{0};
        std::optional<prefetch::NodeCache> own_cache;
        const prefetch::NodeCache* late_cache = cache;
        if (late_cache == nullptr) {
            own_cache.emplace();
            late_cache = &*own_cache;
        }
        auto fb = PoolFoldBackend::open(db, *late_cache, hits, misses);
        REQUIRE(fb != nullptr);
        r.s->note_nodes(true);
        r.s->attach_host(*fb, r.rec);
        const auto ns2 = r.s->node_source_stats();
        r.res = rc.check(r.block, EVMC_PRAGUE);
        const auto& ns3 = r.s->node_source_stats();
        r.late_nodes_after = ns3.path_hits - ns2.path_hits;
        r.late_wit_nodes = r.rec.node_count();
        r.s->note_nodes(false);
        r.s->attach_host(backend, r.rec);
    } else {
        r.res = rc.check(r.block, EVMC_PRAGUE);
    }
    r.leaves_after = leaf_rlps();
    r.block.state_root = r.res.computed_root;
    r.roots = rc.computed_storage_roots();
    // Before the write set takes the sink's rows and the witness the recorder's nodes.
    r.puts = r.sink.puts();
    r.unlinks = r.sink.unlinks();
    r.put_calls = r.sink.put_calls();
    r.distinct = r.sink.distinct_positions();
    r.stats = r.s->node_source_stats();
    r.missing = r.s->missing_node_hashes();
    r.nodes = r.rec.nodes();
    r.ws = collect_write_set(*r.s, r.sink, rc.computed_storage_roots(), r.block, EVMC_PRAGUE);
    r.ws.undo = project_undo(r.rec, r.ws);

    Result<Bytes> built = std::unexpected(Error::kBadPayload);
    blk.header = r.block;
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, blk);
    silkworm::Block gen{};
    gen.header = header_at(0, silkworm::kEmptyRoot);
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, gen);
    built = assemble_from_recorder(r.rec, silkworm::ByteView{block_rlp}, silkworm::ByteView{genesis_rlp},
                                   ancestors, "Mainnet");
    REQUIRE(built.has_value());
    r.witness = std::move(*built);
    rt->abort();
}

//! What the warming threads would have left in the per-block cache for this block's reads: a
//! `percent` share of the trie paths of the accounts and slots the recorder saw.
void pf_warm(const HostDb& db, const WitnessRecorder& rec, PfRng& rng, uint32_t percent,
             prefetch::NodeCache& cache) {
    if (percent == 0) return;
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    for (const auto& [addr, ar] : rec.accounts()) {
        const auto owner = std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::ByteView{addr.bytes, 20}));
        if (rng.pct(percent)) prefetch::warm_path(db, *rt, evmc::bytes32{}, owner, nullptr, &cache, nullptr);
        for (const auto& [k, v] : ar.slots) {
            if (!rng.pct(percent)) continue;
            const auto hk = std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::ByteView{k.bytes, 32}));
            prefetch::warm_path(db, *rt, owner, hk, nullptr, &cache, nullptr);
        }
    }
    rt->abort();
}

//! The writes-only prefetch: every written key's path (the change journal's), as the
//! pipeline builds its job list with --root-writes-only on.
void pf_warm_written(const HostDb& db, const PfModel& model, const std::vector<PfOp>& ops, PfRng&,
                     prefetch::NodeCache& cache) {
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    for (const auto& op : ops) {
        if (op.kind != PfOp::kBalance && op.kind != PfOp::kCreate && op.kind != PfOp::kWrite &&
            op.kind != PfOp::kWriteBlind && op.kind != PfOp::kDestruct)
            continue;
        const auto owner = std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::ByteView{op.a.bytes, 20}));
        prefetch::warm_path(db, *rt, evmc::bytes32{}, owner, nullptr, &cache, nullptr);
        if (op.kind == PfOp::kWrite || op.kind == PfOp::kWriteBlind) {
            const auto hk =
                std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::ByteView{op.key.bytes, 32}));
            prefetch::warm_path(db, *rt, owner, hk, nullptr, &cache, nullptr);
        }
    }
    (void)model;
    rt->abort();
}

//! Everything the two runs must agree on.
void pf_expect_same(const PfRun& a, const PfRun& b) {
    CHECK(a.res.computed_root == b.res.computed_root);
    CHECK(a.res.prev_root == b.res.prev_root);
    CHECK(a.res.prev_root_valid == b.res.prev_root_valid);
    CHECK(a.res.missing_nodes == b.res.missing_nodes);
    CHECK(a.res.path_checks == b.res.path_checks);
    CHECK(a.res.path_walk_bad == b.res.path_walk_bad);
    CHECK(a.res.path_consumed_drift == b.res.path_consumed_drift);
    {
        const bool same = a.roots == b.roots;
        CHECK(same);
    }
    // The sink, row by row and in order.
    REQUIRE(a.puts.size() == b.puts.size());
    bool same_puts = true;
    for (size_t i = 0; i < a.puts.size(); ++i) {
        const auto& x = a.puts[i];
        const auto& y = b.puts[i];
        same_puts = same_puts && x.owner == y.owner && x.hash == y.hash && x.rlp == y.rlp &&
                    x.path_len == y.path_len && x.path == y.path;
    }
    CHECK(same_puts);
    CHECK(a.unlinks == b.unlinks);
    CHECK(a.put_calls == b.put_calls);
    CHECK(a.distinct == b.distinct);
    // The recorder: every node, so every byte of the witness.
    {
        const bool same = a.nodes == b.nodes;
        CHECK(same);
    }
    CHECK(a.rec.account_count() == b.rec.account_count());
    CHECK(a.rec.node_count() == b.rec.node_count());
    // What the pipeline decides on and reports.
    CHECK(a.stats.path_hash_bad == b.stats.path_hash_bad);
    CHECK(a.stats.hash_fallbacks == b.stats.hash_fallbacks);
    CHECK(a.stats.path_hits == b.stats.path_hits + b.res.folds.path_hits);
    CHECK(a.missing == b.missing);
    // The write set and the undo record built from them.
    CHECK(a.ws.accounts == b.ws.accounts);
    CHECK(a.ws.storage == b.ws.storage);
    CHECK(a.ws.code == b.ws.code);
    CHECK(a.ws.nodes_unlink == b.ws.nodes_unlink);
    CHECK(a.ws.undo.accounts == b.ws.undo.accounts);
    CHECK(a.ws.undo.storage == b.ws.undo.storage);
    // What commit_block is handed, the rows of the trie as the write set carries them (the sink's, in the sink's order) and
    // the block's identity.
    REQUIRE(a.ws.nodes_put.size() == b.ws.nodes_put.size());
    {
        bool same = true;
        for (size_t i = 0; i < a.ws.nodes_put.size(); ++i) {
            const auto& x = a.ws.nodes_put[i];
            const auto& y = b.ws.nodes_put[i];
            same = same && x.owner == y.owner && x.hash == y.hash && x.rlp == y.rlp && x.path_len == y.path_len &&
                   x.path == y.path;
        }
        CHECK(same);
    }
    CHECK(a.ws.number == b.ws.number);
    CHECK(a.ws.block_hash == b.ws.block_hash);
    CHECK(a.ws.state_root == b.ws.state_root);
    // The witness, byte for byte.
    {
        const bool same = a.witness == b.witness;
        CHECK(same);
    }
}

//! A worker's backend that answers some reads wrongly, to show that the serial re-run
//! covers for it: the result must still be the serial one, and some fold must have been
//! re-run.
class PfFaulty final : public ::zilkworm::HostBackend {
  public:
    enum class Mode {
        kMissing,   //!< a position and the hash table both fail to answer: a node that is not there
        kFallback,  //!< the position does not answer, the hash table does: right, but by the slow route
        kStale,     //!< the position holds another node than its parent named
    };
    PfFaulty(std::unique_ptr<::zilkworm::HostBackend> inner, Mode mode, uint32_t every)
        : inner_{std::move(inner)}, mode_{mode}, every_{every} {}

    bool get_account(const evmc::address& a, Account& out) const noexcept override {
        return inner_->get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& out) const noexcept override {
        return inner_->get_storage(a, k, out);
    }
    silkworm::ByteView get_code(const evmc::bytes32& h,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override { return inner_->get_code(h, held); }
    std::optional<silkworm::ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        if (mode_ == Mode::kMissing) return std::nullopt;  // no hash table to fall back on
        return inner_->get_node(h);
    }
    std::optional<std::pair<evmc::bytes32, silkworm::ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        auto r = inner_->get_node_at(owner, path);
        if (!r) return r;
        uint32_t h = 2166136261u;
        for (const uint8_t b : path) h = (h ^ b) * 16777619u;
        h = (h ^ owner.bytes[0]) * 16777619u;
        h = (h ^ owner.bytes[7]) * 16777619u;
        if (h % every_ != 0) return r;
        if (mode_ == Mode::kStale) {
            r->first.bytes[0] ^= 0xFF;
            return r;
        }
        return std::nullopt;
    }

  private:
    std::unique_ptr<::zilkworm::HostBackend> inner_;
    Mode mode_;
    uint32_t every_;
};

//! The chain under test: random blocks on a real database, each folded serially and in
//! parallel from the same snapshot, the serial result committed.
struct PfTotals {
    uint32_t parallel{0}, redo{0}, inlined{0}, tasks{0}, blocks_parallel{0}, workers_max{0};
    size_t puts{0}, nodes{0}, wit_bytes{0};
    //! The account fold (--parallel-account-fold): blocks it was split in, the parts of them, and blocks it ran serially.
    uint32_t acct_split{0}, acct_parts{0}, acct_declined{0};
};

struct PfCfg {
    uint64_t seed{1};
    unsigned threads{2};
    uint32_t cache_pct{100};
    size_t min_updates{0};
    uint64_t blocks{10};
    PfShape first{}, shape{};
    //! Wraps each worker's backend (null = as it is).
    std::function<std::unique_ptr<::zilkworm::HostBackend>(std::unique_ptr<::zilkworm::HostBackend>)> wrap;
    //! A database with no hash-keyed node table, as the node runs: a position that does not answer is a
    //! missing node, with nothing to fall back on.
    bool no_hash_nodes{false};
    bool expect_clean{true};    //! compare everything, counters too
    bool expect_workers{true};  //! every fold was done by a worker
    //! Also fold the account trie on the workers (ParallelFolds::account_fold), from this many updates on.
    bool account_fold{false};
    size_t acct_min_updates{0};
    //! With it on, every block after the first (which meets an empty trie) has the updates and the root to be split, and
    //! must have been: a decline would pass every comparison, being the serial fold.
    bool expect_acct_split{false};
    //! Keep a second database: the parallel runs read it and commit THEIR write sets to it, where the serial runs read and commit to
    //! the first, block after block; at the end the two are compared row for row (pf_expect_same_db).
    bool two_dbs{false};
    //! The parallel runs are told the block's state root is NOT the one the serial run found (one bit off): the account fold,
    //! which is used only for a block that names the root it finds, must decline every block that would have split, say why
    //! (kMismatch), and everything else must be the serial run's (the check fails, as it does for a block that is INVALID).
    bool wrong_root{false};
};

//! What the blocks of a chain wrote: the positions of the trie rows, and the hashes of the rows put and of those unlinked.
struct PfWritten {
    std::set<std::pair<std::string, std::string>> positions;  //!< (owner, the path's nibbles)
    std::set<std::string> hashes;
    void add(const PfRun& r) {
        for (const auto& p : r.puts) {
            positions.emplace(std::string{reinterpret_cast<const char*>(p.owner.bytes), 32},
                              std::string{reinterpret_cast<const char*>(p.path.data()), p.path_len});
            hashes.emplace(reinterpret_cast<const char*>(p.hash.bytes), 32);
        }
        for (const auto& h : r.unlinks) hashes.emplace(reinterpret_cast<const char*>(h.bytes), 32);
    }
};

//! Two databases that were fed the same blocks, the first the serial runs' write sets and the second the parallel runs', held to
//! each other row for row. The trie rows at every position any block wrote (the hash and the RLP stored there), the hash-keyed rows
//! and their reference counts, the flat accounts and slots, per block the undo record, the header, the witness and the canonical
//! hash, the chain pointers, and the number of rows of every table: a row that one has and the other does not is in no position
//! above and shows in the counts, and a table that grew differently shows there too. (Not the pages: a reader that is open while a
//! block commits decides which pages the writer may reuse, and the workers' readers are not the serial run's.)
void pf_expect_same_db(const HostDb& a, const HostDb& b, const PfWritten& w, uint64_t blocks) {
    auto ra = a.begin_read();
    auto rb = b.begin_read();
    REQUIRE(ra.has_value());
    REQUIRE(rb.has_value());
    size_t rows = 0, bad = 0;
    for (const auto& [owner_s, path_s] : w.positions) {
        evmc::bytes32 owner{};
        std::memcpy(owner.bytes, owner_s.data(), 32);
        const std::span<const uint8_t> path{reinterpret_cast<const uint8_t*>(path_s.data()), path_s.size()};
        const auto x = a.get_node_at(*ra, owner, path);
        const auto y = b.get_node_at(*rb, owner, path);
        if (x.has_value() != y.has_value()) {
            ++bad;
            continue;
        }
        if (!x) continue;
        ++rows;
        if (!(x->first == y->first && x->second == y->second)) ++bad;
    }
    CHECK(bad == 0);
    CHECK(rows > 0);
    size_t hbad = 0;
    for (const auto& h_s : w.hashes) {
        evmc::bytes32 h{};
        std::memcpy(h.bytes, h_s.data(), 32);
        const auto x = a.get_node(*ra, h);
        const auto y = b.get_node(*rb, h);
        if (x.has_value() != y.has_value() || (x && !(*x == *y))) ++hbad;
        const auto cx = a.node_refcount(*ra, h);
        const auto cy = b.node_refcount(*rb, h);
        if (cx.has_value() != cy.has_value() || (cx && *cx != *cy)) ++hbad;
    }
    CHECK(hbad == 0);
    {
        std::vector<std::pair<evmc::address, AccountRow>> xa, ya;
        REQUIRE(a.for_each_account(*ra, [&](const evmc::address& ad, const AccountRow& r) {
                     xa.emplace_back(ad, r);
                     return true;
                 }).has_value());
        REQUIRE(b.for_each_account(*rb, [&](const evmc::address& ad, const AccountRow& r) {
                     ya.emplace_back(ad, r);
                     return true;
                 }).has_value());
        const bool same_accounts = xa == ya;
        CHECK(same_accounts);
        CHECK(!xa.empty());
        std::vector<std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>> xs, ys;
        REQUIRE(a.for_each_storage(*ra, [&](const evmc::address& ad, const evmc::bytes32& k, const evmc::bytes32& v) {
                     xs.emplace_back(ad, k, v);
                     return true;
                 }).has_value());
        REQUIRE(b.for_each_storage(*rb, [&](const evmc::address& ad, const evmc::bytes32& k, const evmc::bytes32& v) {
                     ys.emplace_back(ad, k, v);
                     return true;
                 }).has_value());
        const bool same_slots = xs == ys;
        CHECK(same_slots);
    }
    for (uint64_t n = 1; n <= blocks; ++n) {
        INFO("block " << n);
        const auto ua = a.get_undo_raw(*ra, n);
        const auto ub = b.get_undo_raw(*rb, n);
        CHECK(ua.has_value());
        const bool same_undo = ua == ub;
        CHECK(same_undo);
        const auto ha = a.get_header_rlp(*ra, n);
        const auto hb = b.get_header_rlp(*rb, n);
        CHECK(ha.has_value());
        const bool same_header = ha == hb;
        CHECK(same_header);
        const auto wa = a.get_witness(*ra, n);
        const auto wb = b.get_witness(*rb, n);
        CHECK(wa.has_value());
        const bool same_witness = wa == wb;
        CHECK(same_witness);
        CHECK(a.get_canonical(*ra, n) == b.get_canonical(*rb, n));
    }
    const auto ma = a.get_meta(*ra);
    const auto mb = b.get_meta(*rb);
    CHECK(ma.head == mb.head);
    CHECK(ma.head == blocks);
    CHECK(ma.head_hash == mb.head_hash);
    CHECK(ma.state_root == mb.state_root);
    CHECK(a.node_row_count(*ra) == b.node_row_count(*rb));
    CHECK(a.gc_candidate_count(*ra) == b.gc_candidate_count(*rb));
    const auto ta = a.table_stats(*ra);
    const auto tb = b.table_stats(*rb);
    REQUIRE(ta.size() == tb.size());
    for (size_t i = 0; i < ta.size(); ++i) {
        INFO("table " << ta[i].first);
        CHECK(ta[i].first == tb[i].first);
        CHECK(ta[i].second.entries == tb[i].second.entries);
    }
    ra->abort();
    rb->abort();
}

PfTotals pf_chain(const PfCfg& cfg) {
    TempDb tmp{"pfold"};
    auto db = cfg.no_hash_nodes ? tmp.open_without_hash_nodes() : tmp.open();
    // With `two_dbs`, the parallel runs have a database of their own.
    std::optional<TempDb> tmp_b;
    std::unique_ptr<HostDb> db_b;
    if (cfg.two_dbs) {
        tmp_b.emplace("pfold_b");
        db_b = cfg.no_hash_nodes ? tmp_b->open_without_hash_nodes() : tmp_b->open();
    }
    const HostDb& pdb = db_b ? *db_b : *db;
    PfWritten written;
    ThreadPool pool{cfg.threads};
    PfRng rng{cfg.seed};
    PfModel model;
    PfTotals tot;
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    for (uint64_t n = 1; n <= cfg.blocks; ++n) {
        INFO("seed " << cfg.seed << " threads " << cfg.threads << " cache " << cfg.cache_pct << "% block " << n);
        const auto ops = pf_gen_block(rng, model, n == 1 ? cfg.first : cfg.shape);

        PfRun ser;
        pf_run_block(*db, parent, n, ops, nullptr, nullptr, ser);
        REQUIRE(ser.res.missing_nodes == 0);
        REQUIRE(ser.res.computed_root != evmc::bytes32{});
        CHECK(ser.stats.path_hash_bad == 0);
        CHECK(ser.stats.hash_fallbacks == 0);
        // What the parallel runs are told the block's root is: the one the serial run found, as the payload's is, or one that is not.
        evmc::bytes32 named = ser.res.computed_root;
        if (cfg.wrong_root) named.bytes[7] ^= 0x10;

        prefetch::NodeCache cache;
        pf_warm(pdb, ser.rec, rng, cfg.cache_pct, cache);
        std::atomic<size_t> hits{0}, misses{0};
        PfRun par;
        auto pf = zilkworm::host::make_parallel_folds(pool, pdb, cache, par.rec, cfg.threads, hits, misses);
        pf.min_updates = cfg.min_updates;
        pf.account_fold = cfg.account_fold;
        pf.account_min_updates = cfg.acct_min_updates;
        if (cfg.wrap) {
            pf.open_backend = [&] {
                return cfg.wrap(PoolFoldBackend::open(pdb, cache, hits, misses));
            };
        }
        pf_run_block(pdb, parent, n, ops, &pf, &cache, par, &named);
        CHECK(par.res.ok == !cfg.wrong_root);

        if (cfg.expect_clean) {
            pf_expect_same(ser, par);
        } else {
            // A worker's stale or fallback reads are counted where the serial pass counts
            // them -- the re-run is the serial pass -- so everything but those counters is
            // the same, and those are checked below.
            CHECK(ser.res.computed_root == par.res.computed_root);
            CHECK(ser.res.missing_nodes == par.res.missing_nodes);
            const bool same_roots = ser.roots == par.roots;
            CHECK(same_roots);
            const bool same_nodes = ser.nodes == par.nodes;
            CHECK(same_nodes);
            CHECK(ser.unlinks == par.unlinks);
            CHECK(ser.puts.size() == par.puts.size());
            CHECK(ser.witness == par.witness);
        }
        const auto& f = par.res.folds;
        CHECK(f.parallel + f.inlined + f.redo == f.tasks);
        if (cfg.expect_clean) CHECK(f.redo == 0);
        // Workers did the folds, and none had to be done again: a broken worker would be
        // covered for by the serial re-run, and the comparison above would not see it.
        if (cfg.expect_clean && cfg.expect_workers && cfg.min_updates == 0 && f.tasks >= 2) {
            CHECK(f.parallel == f.tasks);
        }
        if (f.parallel > 0) CHECK(f.workers > 0);
        CHECK(f.workers <= cfg.threads);
        // The account fold: split into at most 16 parts by at most `threads` workers, or declined and said why.
        CHECK(f.acct_parts <= 16);
        CHECK(f.acct_workers <= cfg.threads);
        if (f.acct_parts > 0) {
            CHECK(f.acct_workers > 0);
            CHECK(cfg.account_fold);
            CHECK_FALSE(cfg.wrong_root);
            CHECK(f.acct_why == 0);
            ++tot.acct_split;
            tot.acct_parts += f.acct_parts;
        } else if (cfg.account_fold) {
            ++tot.acct_declined;
        }
        if (cfg.account_fold && cfg.expect_acct_split && n >= 2) {
            if (cfg.wrong_root) {
                CHECK(f.acct_parts == 0);
                CHECK(f.acct_why == static_cast<uint8_t>(silkworm::cmd::state_transition::AccountFoldWhy::kMismatch));
            } else {
                CHECK(f.acct_parts > 0);
                CHECK(f.acct_why == 0);
            }
        }
        tot.parallel += f.parallel;
        tot.redo += f.redo;
        tot.inlined += f.inlined;
        tot.tasks += f.tasks;
        if (f.parallel > 0) ++tot.blocks_parallel;
        tot.workers_max = std::max(tot.workers_max, f.workers);

        if (db_b) {
            // The witness goes in with the write set, as the pipeline commits it.
            ser.ws.witness = ser.witness;
            par.ws.witness = par.witness;
        }
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ser.ws).has_value());
        REQUIRE(w->commit().has_value());
        if (db_b) {
            auto wb = db_b->begin_write();
            REQUIRE(wb.has_value());
            REQUIRE(db_b->commit_block(*wb, par.ws).has_value());
            REQUIRE(wb->commit().has_value());
            written.add(ser);
        }
        parent = header_at(n, ser.res.computed_root);
        tot.puts += ser.puts.size();
        tot.nodes += ser.nodes.size();
        tot.wit_bytes += ser.witness.size();
    }
    if (db_b) pf_expect_same_db(*db, *db_b, written, cfg.blocks);
    return tot;
}

PfShape pf_first_shape() {
    PfShape f;
    f.create = 160;
    f.write = 0;
    f.max_slots = 600;
    return f;
}

void pf_show(const char* what, const PfTotals& t) {
    std::printf("parallel folds, %s: folds %u (parallel %u, inlined %u, redone %u) in %u blocks, at most %u workers; "
                "%zu rows put, %zu nodes read, %zu witness bytes",
                what, t.tasks, t.parallel, t.inlined, t.redo, t.blocks_parallel, t.workers_max, t.puts, t.nodes,
                t.wit_bytes);
    if (t.acct_split + t.acct_declined > 0) {
        std::printf("; account fold split in %u blocks (%u parts), serial in %u", t.acct_split, t.acct_parts, t.acct_declined);
    }
    std::printf("\n");
}

}  // namespace

TEST_CASE("parallel storage folds change nothing: random blocks", "[node][chain][parallel-folds]") {
    PfCfg c;
    c.two_dbs = true;  // the parallel runs commit to a database of their own, compared row for row with the serial runs' at the end
    c.first = pf_first_shape();
    c.shape.write = 30;
    c.shape.max_slots = 120;
    // Two workers, the whole cache: every node a worker reads is the cache's.
    c.seed = 1; c.threads = 2; c.cache_pct = 100; c.blocks = 16;
    {
        const auto t = pf_chain(c);
        pf_show("2 workers, full cache", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    // Eight workers, half the cache: the rest is read from mdbx by the workers' own transactions.
    c.seed = 2; c.threads = 8; c.cache_pct = 50; c.blocks = 16;
    {
        const auto t = pf_chain(c);
        pf_show("8 workers, half the cache", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
        CHECK(t.workers_max >= 2);
    }
    // No cache at all: every node read is the worker's own mdbx read.
    c.seed = 3; c.threads = 4; c.cache_pct = 0; c.blocks = 12;
    {
        const auto t = pf_chain(c);
        pf_show("4 workers, no cache", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    // One worker: the machinery with no concurrency.
    c.seed = 4; c.threads = 1; c.cache_pct = 100; c.blocks = 10;
    {
        const auto t = pf_chain(c);
        pf_show("1 worker", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    // Four workers on the whole cache: every node a worker reads is the cache's.
    c.seed = 8; c.threads = 4; c.cache_pct = 100; c.blocks = 10;
    {
        const auto t = pf_chain(c);
        pf_show("4 workers, full cache", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    // More workers than a block has folds.
    c.seed = 5; c.threads = 16; c.cache_pct = 70; c.blocks = 10; c.shape.write = 3; c.shape.create = 1;
    {
        const auto t = pf_chain(c);
        pf_show("16 workers, small blocks", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    // The node's database: no hash-keyed table, so every node comes by its position.
    c.seed = 7; c.threads = 6; c.cache_pct = 80; c.blocks = 12; c.min_updates = 0; c.no_hash_nodes = true;
    c.shape.write = 30; c.shape.create = 4; c.shape.read_only = 6; c.shape.max_slots = 120;
    {
        const auto t = pf_chain(c);
        pf_show("6 workers, no hash table", t);
        CHECK(t.parallel > 0);
        CHECK(t.redo == 0);
    }
    c.no_hash_nodes = false;
    // The default threshold: small blocks fold on the calling thread through the same
    // code, large ones go to the pool.
    c.seed = 6; c.threads = 3; c.cache_pct = 100; c.blocks = 14;
    c.min_updates = silkworm::cmd::state_transition::kParallelFoldMinUpdates;
    c.shape.write = 4; c.shape.create = 1; c.shape.read_only = 1; c.shape.max_slots = 16;
    {
        const auto t = pf_chain(c);
        pf_show("3 workers, default threshold, small blocks", t);
        CHECK(t.inlined > 0);
        CHECK(t.redo == 0);
    }
}

// --root-writes-only: the block folded on its written keys' paths only (the read-only
// proofs and the notes left for the after-reply check) against the same block folded as
// always. The root, every row the fold puts and the write set must be the same byte for
// byte; the after-reply check -- the same check with the flag off, run where the commit
// thread would -- must note exactly the nodes the always-fold noted, so the witness from
// its recorder is the witness from the other's. One chain of random blocks, then some
// shapes that stress the split: reads that change nothing, a destructed account, slots
// written blind and to zero.
TEST_CASE("root writes-only changes nothing: random blocks", "[node][chain][root-writes-only]") {
    // `early`: the check takes folds made before it (--early-storage-fold).
    const bool early = GENERATE(false, true);
    CAPTURE(early);
    uint32_t early_taken = 0;
    PfCfg c;
    c.seed = 1;
    c.shape.write = 30;
    c.shape.max_slots = 120;
    c.blocks = 12;
    const auto shape = c.shape;

    TempDb tmp{"rwo"};
    auto db = tmp.open();
    ThreadPool pool{4};
    PfRng rng{c.seed};
    PfModel model;
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    for (uint64_t n = 1; n <= c.blocks; ++n) {
        INFO("block " << n);
        const auto ops = pf_gen_block(rng, model, n == 1 ? pf_first_shape() : shape);

        PfRun ser;
        pf_run_block(*db, parent, n, ops, nullptr, nullptr, ser);
        REQUIRE(ser.res.missing_nodes == 0);
        REQUIRE(ser.res.computed_root != evmc::bytes32{});
        CHECK(ser.stats.path_hash_bad == 0);
        CHECK(ser.stats.hash_fallbacks == 0);

        // The writes-only run, on its own state from the same parent, with the parallel
        // folds as the node runs them (their notes off) and the block's node cache warm
        // for the written paths only, as the writes-only prefetch leaves it.
        PfRun rwo;
        prefetch::NodeCache cache;
        pf_warm_written(*db, model, ops, rng, cache);
        std::atomic<size_t> hits{0}, misses{0};
        auto pf = make_parallel_folds(pool, *db, cache, rwo.rec, 4, hits, misses);
        pf_run_block(*db, parent, n, ops, &pf, &cache, rwo, nullptr, /*writes_only=*/true, /*last_check=*/true, early);
        {
            const auto& f = rwo.pre_res.folds;
            CHECK(f.parallel + f.inlined + f.redo + f.early == f.tasks);
            CHECK(f.redo == 0);
            if (!early) CHECK(f.early == 0);
            else CHECK(f.early == f.tasks);  // every deferred account has a copy to fold from
            early_taken += f.early;
        }
        INFO("ser root " << silkworm::to_hex(ser.res.computed_root) << " rwo pre "
                         << silkworm::to_hex(rwo.pre_res.computed_root) << " rwo late "
                         << silkworm::to_hex(rwo.res.computed_root) << " ser missing "
                         << ser.res.missing_nodes << " rwo pre missing " << rwo.pre_res.missing_nodes
                         << " ser hash_fb " << ser.stats.hash_fallbacks << " rwo hash_fb "
                         << rwo.stats.hash_fallbacks);
        // The checks are not told the block's root (the payload's root is what names a
        // block), so ok is not the thing to compare: the computed roots are.
        CHECK(rwo.pre_res.computed_root == ser.res.computed_root);
        CHECK(rwo.res.computed_root == ser.res.computed_root);
        CHECK(rwo.pre_res.missing_nodes == 0);
        CHECK(rwo.res.missing_nodes == 0);
        // The state's last check does not stamp; a check not told so does (the guest's incremental check reads the stamp).
#ifdef NDEBUG
        CHECK(ser.leaves_after == ser.leaves_before);
        CHECK(rwo.leaves_after == rwo.leaves_before);
#else  // assert builds also empty the cached length, so a reader of the pre-block RLP after the last check trips
        for (const auto* run : {&ser, &rwo}) {
            CHECK(!run->leaves_after.empty());
            for (const auto& l : run->leaves_after) CHECK(l[sizeof(Account::acc_rlp_buf)] == 0);
        }
#endif
        {
            PfRun stamped;
            pf_run_block(*db, parent, n, ops, nullptr, nullptr, stamped, nullptr, false, /*last_check=*/false);
            CHECK(stamped.res.computed_root == ser.res.computed_root);
            CHECK(stamped.leaves_after != stamped.leaves_before);
        }
        // The rows the pre-reply fold put: the serial fold's, less the root rows of the
        // accounts it did not fold (a read-only account's serial fold re-emits its
        // unchanged root row, which the database holds already; the writes-only run
        // leaves the account alone). Same values per position otherwise: the commit
        // sorts the rows by position, so the order the folds emitted them in, which the
        // removed proofs move, does not reach the database.
        {
            auto key_of = [](const BlockWriteSet::NodePut& p) {
                return std::make_pair(std::string{reinterpret_cast<const char*>(p.owner.bytes), 32},
                                      std::string{reinterpret_cast<const char*>(p.path.data()), p.path_len});
            };
            auto val_of = [](const BlockWriteSet::NodePut& p) {
                return std::make_pair(std::string{reinterpret_cast<const char*>(p.hash.bytes), 32},
                                      std::string{reinterpret_cast<const char*>(p.rlp.data()), p.rlp.size()});
            };
            std::map<std::pair<std::string, std::string>, std::pair<std::string, std::string>> a, b;
            for (const auto& p : ser.puts) a.emplace(key_of(p), val_of(p));
            for (const auto& p : rwo.puts) b.emplace(key_of(p), val_of(p));
            bool subset_same = true, extra_are_roots = true;
            for (const auto& [k, v] : a) {
                const auto it = b.find(k);
                if (it == b.end()) {
                    extra_are_roots = extra_are_roots && k.second.empty();
                } else {
                    subset_same = subset_same && it->second == v;
                }
            }
            INFO("sink rows: ser " << ser.puts.size() << " rwo " << rwo.puts.size());
            CHECK(subset_same);
            CHECK(extra_are_roots);
        }
        {
            // The same unlinks, in whatever order: the commit applies each as a refcount decrement after the
            // block's rows (HostDb::commit_block), so their order never reaches the database. The serial fold's
            // claims of absence, which the writes-only fold leaves to the second check, unfold nodes beside the
            // written paths, and a collapse that finds its sibling already unfolded folds it at another moment.
            auto a = rwo.unlinks, b = ser.unlinks;
            const auto lt = [](const evmc::bytes32& x, const evmc::bytes32& y) {
                return std::memcmp(x.bytes, y.bytes, 32) < 0;
            };
            std::sort(a.begin(), a.end(), lt);
            std::sort(b.begin(), b.end(), lt);
            CHECK(a == b);
        }
        CHECK(rwo.distinct <= ser.distinct);  // fewer: the root rows of the accounts not folded
        // The roots per account, and the write set built from them.
        {
            const bool same = rwo.roots == ser.roots;
            CHECK(same);
        }
        CHECK(rwo.ws.accounts == ser.ws.accounts);
        CHECK(rwo.ws.storage == ser.ws.storage);
        CHECK(rwo.ws.nodes_put.size() <= ser.ws.nodes_put.size());
        // The committed result of the two write sets is the same: every position the
        // writes-only set lacks is a root row (the empty path) the database holds with
        // that value already.
        {
            std::map<std::pair<std::string, std::string>, std::pair<std::string, std::string>> a, b;
            const auto key_of = [](const BlockWriteSet::NodePut& p) {
                return std::make_pair(std::string{reinterpret_cast<const char*>(p.owner.bytes), 32},
                                      std::string{reinterpret_cast<const char*>(p.path.data()), p.path_len});
            };
            const auto val_of = [](const BlockWriteSet::NodePut& p) {
                return std::make_pair(std::string{reinterpret_cast<const char*>(p.hash.bytes), 32},
                                      std::string{reinterpret_cast<const char*>(p.rlp.data()), p.rlp.size()});
            };
            for (const auto& p : ser.ws.nodes_put) a.emplace(key_of(p), val_of(p));
            for (const auto& p : rwo.ws.nodes_put) b.emplace(key_of(p), val_of(p));
            bool subset_same = true, extra_are_roots = true;
            for (const auto& [k, v] : a) {
                const auto it = b.find(k);
                if (it == b.end()) {
                    extra_are_roots = extra_are_roots && k.second.empty();
                } else {
                    subset_same = subset_same && it->second == v;
                }
            }
            CHECK(subset_same);
            CHECK(extra_are_roots);
            CHECK(a.size() >= b.size());
        }
        // The after-reply check noted what the always-fold noted -- the witness's nodes --
        // and the witness from them is byte for byte the other's.
        {
            size_t only_ser = 0, only_rwo = 0, diff_val = 0;
            const evmc::bytes32* first_bad = nullptr;
            const char* why = "";
            for (const auto& [h, b] : ser.nodes) {
                const auto it = rwo.nodes.find(h);
                if (it == rwo.nodes.end()) {
                    ++only_ser;
                    if (first_bad == nullptr) { first_bad = &h; why = "only in the serial run"; }
                } else if (it->second != b) {
                    ++diff_val;
                    if (first_bad == nullptr) { first_bad = &h; why = "same hash, other bytes"; }
                }
            }
            for (const auto& [h, b] : rwo.nodes) {
                if (!ser.nodes.contains(h)) {
                    ++only_rwo;
                    if (first_bad == nullptr) { first_bad = &h; why = "only in the writes-only run"; }
                }
            }
            INFO("node sets: ser " << ser.nodes.size() << " rwo " << rwo.nodes.size()
                                   << " only_ser " << only_ser << " only_rwo " << only_rwo
                                   << " diff_val " << diff_val
                                   << (first_bad != nullptr
                                           ? std::string{" first: "} + why + " " +
                                                 silkworm::to_hex(*first_bad)
                                           : std::string{}));
            CHECK(only_ser == 0);
            CHECK(only_rwo == 0);
            CHECK(diff_val == 0);
            CHECK(rwo.late_wit_nodes == ser.nodes.size());
        }
        {
            const bool same = rwo.witness == ser.witness;
            INFO("witness bytes ser " << ser.witness.size() << " rwo " << rwo.witness.size());
            CHECK(same);
        }
        CHECK(rwo.ws.undo.accounts == ser.ws.undo.accounts);
        CHECK(rwo.ws.undo.storage == ser.ws.undo.storage);
        // The pre-reply fold read less than the serial one: the written keys' paths
        // against all of them. (Not an equality to keep: it is what the flag buys.)
        CHECK(rwo.pre_nodes_before <= ser.stats.path_hits + ser.res.folds.path_hits);
        CHECK(rwo.late_nodes_after + rwo.pre_nodes_before >= rwo.pre_nodes_before);

        // What the serial run committed, the writes-only run commits too: the same
        // write set (the sink's rows carry the same positions), so the chain continues
        // on the same state either way.
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ser.ws).has_value());
        REQUIRE(w->commit().has_value());
        parent = header_at(n, ser.res.computed_root);
    }
    if (early) CHECK(early_taken > 0);
}

// --root-writes-only leaves a read-only DB-resident account to the second check: the pre-reply
// check hashes no address of it (s_ncreated drops by one) and both checks get the same root.
TEST_CASE("root writes-only skips an untouched DB-resident account", "[node][chain][root-writes-only]") {
    TempDb tmp{"rwoskip"};
    auto db = tmp.open();
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    const evmc::address a = pf_addr(4242);
    const evmc::address b = pf_addr(4243);
    {  // block 1 puts a in the database for block 2 to only read
        const std::vector<PfOp> ops{{PfOp::kCreate, a, {}, {}, 1000}};
        PfRun r;
        pf_run_block(*db, parent, 1, ops, nullptr, nullptr, r);
        REQUIRE(r.res.missing_nodes == 0);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, r.ws).has_value());
        REQUIRE(w->commit().has_value());
        parent = header_at(1, r.res.computed_root);
    }
    // a is read and not written; b is created, so it hashes either way
    const std::vector<PfOp> ops{{PfOp::kTouch, a, {}, {}, 0}, {PfOp::kCreate, b, {}, {}, 7}};
    PfRun ser;
    pf_run_block(*db, parent, 2, ops, nullptr, nullptr, ser);
    REQUIRE(ser.res.missing_nodes == 0);
    CHECK(ser.res.us.s_ncreated == 2);  // a and b
    PfRun rwo;
    pf_run_block(*db, parent, 2, ops, nullptr, nullptr, rwo, nullptr, /*writes_only=*/true);
    REQUIRE(rwo.pre_res.missing_nodes == 0);
    REQUIRE(rwo.res.missing_nodes == 0);
    CHECK(rwo.pre_res.us.s_ncreated == 1);  // a: no hash, no sort
    CHECK(rwo.res.us.s_ncreated == 2);      // the after-reply check has the flag off
    CHECK(rwo.pre_res.computed_root == ser.res.computed_root);
    CHECK(rwo.res.computed_root == ser.res.computed_root);
}

// The same comparison over many more chains: different seeds, worker counts, cache coverage, shapes
// and database kinds. Hidden by default (it runs for tens of seconds); run it by name or with "[.parallel-folds-long]".
TEST_CASE("parallel storage folds change nothing: many chains", "[.][parallel-folds-long]") {
    const unsigned threads[] = {1, 2, 3, 4, 6, 8, 13, 16, 32, 64};
    const uint32_t caches[] = {0, 30, 60, 100};
    for (uint64_t seed = 100; seed < 160; ++seed) {
        PfCfg c;
        c.seed = seed;
        c.threads = threads[seed % 10];
        c.cache_pct = caches[(seed / 10) % 4];
        c.no_hash_nodes = seed % 3 == 0;
        c.blocks = 8;
        c.min_updates = seed % 5 == 0 ? silkworm::cmd::state_transition::kParallelFoldMinUpdates : 0;
        PfRng shape_rng{seed * 7919};
        c.first = pf_first_shape();
        c.first.create = 40 + shape_rng.below(160);
        c.first.max_slots = 50 + shape_rng.below(900);
        c.shape.create = shape_rng.below(8);
        c.shape.write = 2 + shape_rng.below(50);
        c.shape.read_only = shape_rng.below(12);
        c.shape.balance = shape_rng.below(20);
        c.shape.touch = shape_rng.below(40);
        c.shape.destruct = shape_rng.below(3);
        c.shape.ephemeral = shape_rng.below(3);
        c.shape.max_slots = 10 + shape_rng.below(300);
        // Half of them also fold the account trie on the workers: from every update on, or from the default threshold.
        c.account_fold = seed % 2 == 0;
        c.acct_min_updates = seed % 4 == 0 ? silkworm::cmd::state_transition::kParallelAccountFoldMinUpdates : 0;
        c.two_dbs = seed % 4 != 3;
        const auto t = pf_chain(c);
        CHECK(t.redo == 0);
        if (seed % 10 == 0) pf_show("one of many", t);
    }
}

TEST_CASE("parallel storage folds: a worker that cannot fold is covered by the serial pass",
          "[node][chain][parallel-folds]") {
    PfCfg c;
    c.two_dbs = true;  // what is committed is the serial pass's whichever way the workers failed
    c.first = pf_first_shape();
    c.shape.write = 30;
    c.shape.max_slots = 100;
    c.threads = 4;
    c.cache_pct = 60;
    c.blocks = 8;
    c.expect_clean = false;
    uint64_t seed = 20;
    for (const auto mode : {PfFaulty::Mode::kMissing, PfFaulty::Mode::kFallback, PfFaulty::Mode::kStale}) {
        c.seed = seed++;
        c.wrap = [mode](std::unique_ptr<::zilkworm::HostBackend> inner) -> std::unique_ptr<::zilkworm::HostBackend> {
            if (!inner) return nullptr;
            return std::make_unique<PfFaulty>(std::move(inner), mode, 7);
        };
        const auto t = pf_chain(c);
        pf_show(mode == PfFaulty::Mode::kMissing    ? "missing nodes"
                : mode == PfFaulty::Mode::kFallback ? "hash fallbacks"
                                                    : "stale positions",
                t);
        CHECK(t.redo > 0);
        CHECK(t.parallel > 0);  // the folds that read no faulty position were still used
    }
    // The same on the node's database, which has no hash table to answer a stale or absent position:
    // there each of them is a missing node, and it is the serial pass that finds the right one.
    c.no_hash_nodes = true;
    for (const auto mode : {PfFaulty::Mode::kFallback, PfFaulty::Mode::kStale}) {
        c.seed = seed++;
        c.wrap = [mode](std::unique_ptr<::zilkworm::HostBackend> inner) -> std::unique_ptr<::zilkworm::HostBackend> {
            if (!inner) return nullptr;
            return std::make_unique<PfFaulty>(std::move(inner), mode, 7);
        };
        const auto t = pf_chain(c);
        pf_show(mode == PfFaulty::Mode::kFallback ? "absent positions, no hash table"
                                                  : "stale positions, no hash table",
                t);
        CHECK(t.redo > 0);
        CHECK(t.parallel > 0);
    }
    c.no_hash_nodes = false;
    // No worker can open a backend at all (no reader slot): every fold runs on the
    // calling thread, and nothing else changes.
    {
        c.seed = seed++;
        c.expect_clean = true;
        c.expect_workers = false;
        c.wrap = [](std::unique_ptr<::zilkworm::HostBackend>) -> std::unique_ptr<::zilkworm::HostBackend> {
            return nullptr;
        };
        const auto t = pf_chain(c);
        pf_show("no worker has a backend", t);
        CHECK(t.parallel == 0);
        CHECK(t.redo == 0);
        CHECK(t.inlined == t.tasks);
        CHECK(t.tasks > 0);
        CHECK(t.workers_max == 0);
    }
    // ...or opening one throws.
    {
        c.seed = seed++;
        c.wrap = [](std::unique_ptr<::zilkworm::HostBackend>) -> std::unique_ptr<::zilkworm::HostBackend> {
            throw std::runtime_error{"no backend"};
        };
        const auto t = pf_chain(c);
        pf_show("opening a backend throws", t);
        CHECK(t.parallel == 0);
        CHECK(t.inlined == t.tasks);
    }
}

// --parallel-account-fold on the same chains: the account trie's fold split over the root's children, on the
// workers of --parallel-folds. pf_expect_same holds every observable of the check to the serial one's -- the root, the
// rows of the sink and their order, the unlinks, the nodes the recorder saw, the witness, the counters -- and with
// `expect_acct_split` every block after the first, which meets an empty trie, must have been split: a decline would pass
// all of that, being the serial fold. (account_fold_test.cpp does the same over in-memory tries of every shape of root.)
TEST_CASE("parallel account fold changes nothing: random blocks", "[node][chain][parallel-folds][account-fold]") {
    PfCfg c;
    c.two_dbs = true;  // the split blocks' write sets are committed to a database of their own, compared row for row at the end
    c.first = pf_first_shape();
    c.account_fold = true;
    c.expect_acct_split = true;
    c.shape.create = 40;
    c.shape.write = 30;
    c.shape.read_only = 10;
    c.shape.balance = 120;
    c.shape.touch = 250;
    c.shape.destruct = 0;
    c.shape.ephemeral = 2;
    c.shape.max_slots = 100;
    c.blocks = 10;
    // Two workers, the whole cache: every node a worker reads is the cache's.
    c.seed = 41; c.threads = 2; c.cache_pct = 100;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 2 workers, full cache", t);
        CHECK(t.acct_split >= 9);
        CHECK(t.acct_parts >= 9 * 12);
        CHECK(t.redo == 0);
    }
    // Eight workers, half the cache: the rest is read from mdbx by the workers' own transactions.
    c.seed = 42; c.threads = 8; c.cache_pct = 50;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 8 workers, half the cache", t);
        CHECK(t.acct_split >= 9);
    }
    // No cache at all.
    c.seed = 43; c.threads = 4; c.cache_pct = 0;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 4 workers, no cache", t);
        CHECK(t.acct_split >= 9);
    }
    // One worker: the machinery with no concurrency.
    c.seed = 44; c.threads = 1; c.cache_pct = 100;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 1 worker", t);
        CHECK(t.acct_split >= 9);
    }
    // More workers than a block has parts.
    c.seed = 45; c.threads = 32; c.cache_pct = 70;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 32 workers", t);
        CHECK(t.acct_split >= 9);
    }
    // The node's database: no hash-keyed table, so every node comes by its position.
    c.seed = 46; c.threads = 6; c.cache_pct = 80; c.no_hash_nodes = true;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, 6 workers, no hash table", t);
        CHECK(t.acct_split >= 9);
    }
    c.no_hash_nodes = false;
    // The account fold alone: the storage folds stay where they were (a threshold that no block reaches).
    c.seed = 47; c.threads = 4; c.cache_pct = 100; c.min_updates = SIZE_MAX;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, storage folds on the engine thread", t);
        CHECK(t.acct_split >= 9);
        CHECK(t.parallel == 0);
    }
    c.min_updates = 0;
    // The default threshold: a block with few account updates is folded on the engine thread, a large one is split.
    c.seed = 48; c.threads = 3; c.acct_min_updates = silkworm::cmd::state_transition::kParallelAccountFoldMinUpdates;
    c.expect_acct_split = false;
    c.shape.create = 1;
    c.shape.write = 3;
    c.shape.read_only = 1;
    c.shape.balance = 4;
    c.shape.touch = 40;
    {
        const auto t = pf_chain(c);
        pf_show("account fold, default threshold, small blocks", t);
        CHECK(t.acct_declined > 0);
    }
}

TEST_CASE("parallel account fold: blocks that delete an account are folded on the engine thread",
          "[node][chain][parallel-folds][account-fold]") {
    PfCfg c;
    c.two_dbs = true;
    c.first = pf_first_shape();
    c.account_fold = true;
    c.shape.create = 20;
    c.shape.write = 20;
    c.shape.read_only = 5;
    c.shape.balance = 100;
    c.shape.touch = 200;
    c.shape.destruct = 2;
    c.shape.ephemeral = 1;
    c.shape.max_slots = 60;
    c.blocks = 14;
    c.threads = 4;
    c.cache_pct = 80;
    PfTotals all;
    for (uint64_t seed = 51; seed <= 54; ++seed) {
        c.seed = seed;
        const auto t = pf_chain(c);
        pf_show("account fold with destructs", t);
        all.acct_split += t.acct_split;
        all.acct_declined += t.acct_declined;
    }
    // Both kinds of block are in the chains (a destruct needs an account without too much storage and not busy), and the
    // comparison held for each: the ones that delete an account were folded on the engine thread, the rest split.
    CHECK(all.acct_declined > 0);
    CHECK(all.acct_split > 0);
}

TEST_CASE("parallel account fold: a block that names another root is folded on the engine thread, and nothing else changes",
          "[node][chain][parallel-folds][account-fold]") {
    // The split's root is compared with the root the header names before any of it is applied: a block that names another (it
    // would be answered INVALID) gets the serial fold, which decides, and everything it leaves -- rows, unlinks, recorder, write
    // set, witness, the database it is committed to -- is what the serial run's is. The check fails, as it does for such a block.
    PfCfg c;
    c.two_dbs = true;
    c.first = pf_first_shape();
    c.account_fold = true;
    c.expect_acct_split = true;
    c.wrong_root = true;
    c.shape.create = 30;
    c.shape.write = 25;
    c.shape.balance = 100;
    c.shape.touch = 150;
    c.shape.destruct = 0;
    c.shape.ephemeral = 1;
    c.shape.max_slots = 60;
    c.blocks = 8;
    uint64_t seed = 70;
    for (const unsigned threads : {1u, 4u, 8u}) {
        c.seed = seed++;
        c.threads = threads;
        c.cache_pct = 70;
        const auto t = pf_chain(c);
        pf_show("account fold, the block names another root", t);
        CHECK(t.acct_split == 0);
        CHECK(t.acct_declined == c.blocks);
    }
}

TEST_CASE("parallel account fold: a worker that cannot fold is covered by the serial pass",
          "[node][chain][parallel-folds][account-fold]") {
    PfCfg c;
    c.two_dbs = true;
    c.first = pf_first_shape();
    c.account_fold = true;
    c.shape.create = 30;
    c.shape.write = 20;
    c.shape.balance = 80;
    c.shape.touch = 150;
    c.shape.destruct = 0;
    c.shape.max_slots = 60;
    c.threads = 4;
    c.cache_pct = 60;
    c.blocks = 6;
    c.expect_clean = false;
    uint64_t seed = 60;
    for (const auto mode : {PfFaulty::Mode::kMissing, PfFaulty::Mode::kFallback, PfFaulty::Mode::kStale}) {
        c.seed = seed++;
        c.wrap = [mode](std::unique_ptr<::zilkworm::HostBackend> inner) -> std::unique_ptr<::zilkworm::HostBackend> {
            if (!inner) return nullptr;
            return std::make_unique<PfFaulty>(std::move(inner), mode, 7);
        };
        const auto t = pf_chain(c);
        pf_show(mode == PfFaulty::Mode::kMissing    ? "account fold, missing nodes"
                : mode == PfFaulty::Mode::kFallback ? "account fold, hash fallbacks"
                                                    : "account fold, stale positions",
                t);
        // A part that reads a faulty position throws all the parts away: the serial fold ran.
        CHECK(t.acct_declined > 0);
    }
    // No worker can open a backend, or opening one throws: the account fold is serial, everything else as ever.
    c.expect_clean = true;
    c.expect_workers = false;
    for (const bool throws : {false, true}) {
        c.seed = seed++;
        c.wrap = [throws](std::unique_ptr<::zilkworm::HostBackend>) -> std::unique_ptr<::zilkworm::HostBackend> {
            if (throws) throw std::runtime_error{"no backend"};
            return nullptr;
        };
        const auto t = pf_chain(c);
        pf_show(throws ? "account fold, opening a backend throws" : "account fold, no worker has a backend", t);
        CHECK(t.acct_split == 0);
        CHECK(t.acct_declined > 0);
    }
}

// ---- what the account fold buys, end to end (hidden: "[.account-fold-bench]") ------------------------------------------
//
// A real database (on tmpfs) holding a few thousand accounts with storage, a block shaped like mainnet's (some 650 accounts
// changed or proved, ~2,000 slots), its per-block node cache warmed as the prefetch leaves it, and the part of execute() that
// the flag changes: the root check -- the walk, the storage folds, the account fold -- and then the witness stage, run the
// ways the flag makes: none, the storage folds on workers (what the node runs today), and the account fold on workers as
// well.
namespace {

struct BenchTimes {
    double check_ms{0}, rest_ms{0}, wit_ms{0};
    double total() const { return check_ms + rest_ms + wit_ms; }
};

BenchTimes pf_time_block(const HostDb& db, ThreadPool& pool, const BlockHeader& parent, uint64_t n, const std::vector<PfOp>& ops,
                         unsigned threads, bool account_fold, const prefetch::NodeCache& cache,
                         const evmc::bytes32& known_root) {
    using Clock = std::chrono::steady_clock;
    const auto ms = [](Clock::time_point a, Clock::time_point b) {
        return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count()) / 1e6;
    };
    PfRun r;
    r.blob = DirectState::build_blob_from_accounts({}, {}, {});
    r.s = std::make_unique<DirectState>(std::span<uint8_t>{r.blob.data(), r.blob.size()});
    REQUIRE(r.s->sanitize());
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend backend{db, *rt};
    backend.set_node_cache(&cache);
    r.s->attach_host(backend, r.rec);
    r.s->insert_header(parent);
    pf_apply(*r.s, ops);  // the serial pass: not timed
    r.block = header_at(n, {});
    r.block.parent_hash = parent.hash();
    r.block.state_root = known_root;
    silkworm::Block blk{};
    blk.header = r.block;
    // a block of the size mainnet's is: 600 transactions of ~150 bytes
    for (uint64_t i = 0; i < 600; ++i) {
        silkworm::Transaction tx;
        tx.type = silkworm::TransactionType::kLegacy;
        tx.nonce = i;
        tx.max_priority_fee_per_gas = tx.max_fee_per_gas = 1'000'000'000;
        tx.gas_limit = 50'000;
        tx.to = evmc::address{};
        tx.value = 1;
        tx.set_data(Bytes(120, static_cast<uint8_t>(i)));
        tx.r = intx::uint256{i + 1};
        tx.s = intx::uint256{i + 2};
        blk.transactions.push_back(std::move(tx));
    }
    const std::vector<BlockHeader> ancestors{parent};
    std::atomic<size_t> hits{0}, misses{0};
    std::optional<ParallelFolds> pf;
    if (threads > 0) {
        pf = zilkworm::host::make_parallel_folds(pool, db, cache, r.rec, threads, hits, misses);
        pf->account_fold = account_fold;
        pf->account_min_updates = 0;
    }
    BenchTimes t;
    const auto t0 = Clock::now();
    RootChecker rc{*r.s};
    rc.set_node_sink(&r.sink);
    rc.retain_journal(true);
    if (pf) rc.set_parallel_folds(&*pf);
    r.res = rc.check(r.block, EVMC_PRAGUE);
    const auto t1 = Clock::now();
    CHECK(r.res.ok);
    r.ws = collect_write_set(*r.s, r.sink, rc.computed_storage_roots(), r.block, EVMC_PRAGUE);
    r.ws.undo = project_undo(r.rec, r.ws);
    const auto t2 = Clock::now();
    Result<Bytes> built = std::unexpected(Error::kBadPayload);
    Bytes genesis_rlp, block_rlp;
    silkworm::Block gen{};
    gen.header = header_at(0, silkworm::kEmptyRoot);
    silkworm::rlp::encode(genesis_rlp, gen);
    silkworm::rlp::encode(block_rlp, blk);
    built = assemble_from_recorder(r.rec, silkworm::ByteView{block_rlp}, silkworm::ByteView{genesis_rlp}, ancestors, "Mainnet");
    const auto t3 = Clock::now();
    REQUIRE(built.has_value());
    t.check_ms = ms(t0, t1);
    t.rest_ms = ms(t1, t2);
    t.wit_ms = ms(t2, t3);
    rt->abort();
    return t;
}

}  // namespace

TEST_CASE("account fold: the root check and the witness of a block of mainnet's shape", "[.account-fold-bench]") {
    const unsigned reps = [] {
        const char* e = std::getenv("Z6M_BENCH_REPS");
        return e != nullptr ? static_cast<unsigned>(std::strtoul(e, nullptr, 10)) : 15u;
    }();
    const uint32_t accounts = [] {
        const char* e = std::getenv("Z6M_BENCH_ACCOUNTS");
        return e != nullptr ? static_cast<uint32_t>(std::strtoul(e, nullptr, 10)) : 6000u;
    }();
    TempDb tmp{"acctbench"};
    auto db = tmp.open_without_hash_nodes();
    ThreadPool pool{16};
    PfRng rng{2026};
    PfModel model;
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    {
        PfShape first;
        first.create = accounts;
        first.write = 0;
        first.read_only = 0;
        first.balance = 0;
        first.touch = 0;
        first.destruct = 0;
        first.ephemeral = 0;
        first.max_slots = 60;
        const auto ops = pf_gen_block(rng, model, first);
        PfRun r;
        pf_run_block(*db, parent, 1, ops, nullptr, nullptr, r);
        REQUIRE(r.res.missing_nodes == 0);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, r.ws).has_value());
        REQUIRE(w->commit().has_value());
        parent = header_at(1, r.res.computed_root);
        std::printf("pre-state: %u accounts, %zu rows, %zu witness bytes\n", accounts, r.puts.size(), r.witness.size());
    }
    PfShape shape;
    shape.create = 20;
    shape.write = 220;
    shape.read_only = 40;
    shape.balance = 450;
    shape.touch = 200;
    shape.destruct = 0;
    shape.ephemeral = 1;
    shape.max_slots = 90;
    const auto ops = pf_gen_block(rng, model, shape);
    PfRun ref;
    pf_run_block(*db, parent, 2, ops, nullptr, nullptr, ref);
    REQUIRE(ref.res.missing_nodes == 0);
    size_t slots_read = 0;
    for (const auto& [a, ar] : ref.rec.accounts()) slots_read += ar.slots.size();
    std::printf("block: %zu accounts and %zu slots in the read set, %zu nodes read, %zu rows put, %zu witness bytes\n",
                ref.rec.account_count(), slots_read, ref.nodes.size(), ref.puts.size(), ref.witness.size());
    prefetch::NodeCache cache;
    pf_warm(*db, ref.rec, rng, 100, cache);
    const evmc::bytes32 root = ref.res.computed_root;
    struct Variant {
        const char* name;
        unsigned threads;
        bool account_fold;
        std::vector<BenchTimes> t;
    };
    std::vector<Variant> variants{
        {"serial folds", 0, false, {}},
        {"storage folds on 8 workers (today's --parallel-folds 8)", 8, false, {}},
        {"  + account fold on 8 workers", 8, true, {}},
    };
    // With Z6M_BENCH_SLEEP_MS the thread sleeps that long before every run, so that the pool's threads have gone back to sleep
    // and the caches are cold (a node runs one block in twelve seconds).
    const unsigned sleep_ms = [] {
        const char* e = std::getenv("Z6M_BENCH_SLEEP_MS");
        return e != nullptr ? static_cast<unsigned>(std::strtoul(e, nullptr, 10)) : 0u;
    }();
    for (unsigned r = 0; r < reps + 3; ++r) {
        for (auto& v : variants) {
            if (sleep_ms != 0) std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
            const BenchTimes t = pf_time_block(*db, pool, parent, 2, ops, v.threads, v.account_fold, cache, root);
            if (r >= 3) v.t.push_back(t);
        }
    }
    const auto med = [](std::vector<double> x) {
        std::sort(x.begin(), x.end());
        return x.empty() ? 0.0 : x[x.size() / 2];
    };
    for (const auto& v : variants) {
        std::vector<double> chk, rest, wit, tot;
        for (const auto& t : v.t) {
            chk.push_back(t.check_ms);
            rest.push_back(t.rest_ms);
            wit.push_back(t.wit_ms);
            tot.push_back(t.total());
        }
        std::printf("%-72s root check %.2f ms | write set, undo %.2f | witness stage %.2f | sum %.2f ms (median of %zu)\n",
                    v.name, med(chk), med(rest), med(wit), med(tot), v.t.size());
    }
}

namespace {

//! A sink that records and cannot fork: what a test or a tool might pass to RootChecker.
struct PfPlainSink final : zilkworm::NodeSink {
    std::vector<std::pair<std::string, evmc::bytes32>> puts;  // path ++ owner, hash
    std::vector<silkworm::Bytes> rlps;
    std::vector<evmc::bytes32> unlinks;
    void put(const evmc::bytes32& owner, std::span<const uint8_t> path, const evmc::bytes32& hash,
             silkworm::ByteView rlp) override {
        std::string k{reinterpret_cast<const char*>(path.data()), path.size()};
        k.append(reinterpret_cast<const char*>(owner.bytes), 32);
        puts.emplace_back(std::move(k), hash);
        rlps.emplace_back(rlp.data(), rlp.size());
    }
    void unlink(const evmc::bytes32& h) override { unlinks.push_back(h); }
};

//! A check on the database as `parent` left it, into whatever sink the caller gives (or none),
//! with nothing committed: the parts of the result that do not depend on the sink's kind.
struct PfCheck {
    std::vector<uint8_t> blob;
    std::unique_ptr<DirectState> s;
    WitnessRecorder rec;
    RootCheckResult res;
    ::silkworm::FlatHashMap<evmc::address, evmc::bytes32> roots;
    ::silkworm::FlatHashMap<evmc::bytes32, Bytes> nodes;
    DirectState::NodeSourceStats stats{};
};

void pf_check(const HostDb& db, const BlockHeader& parent, uint64_t n, const std::vector<PfOp>& ops,
              zilkworm::NodeSink* sink, const ParallelFolds* pf, const prefetch::NodeCache* cache, PfCheck& r) {
    r.blob = DirectState::build_blob_from_accounts({}, {}, {});
    r.s = std::make_unique<DirectState>(std::span<uint8_t>{r.blob.data(), r.blob.size()});
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend backend{db, *rt};
    if (cache != nullptr) backend.set_node_cache(cache);
    r.s->attach_host(backend, r.rec);
    r.s->insert_header(parent);
    pf_apply(*r.s, ops);
    BlockHeader block = header_at(n, {});
    block.parent_hash = parent.hash();
    RootChecker rc{*r.s};
    rc.set_node_sink(sink);
    rc.retain_journal(true);
    if (pf != nullptr) rc.set_parallel_folds(pf);
    r.res = rc.check(block, EVMC_PRAGUE);
    r.roots = rc.computed_storage_roots();
    r.nodes = r.rec.nodes();
    r.stats = r.s->node_source_stats();
    rt->abort();
}

}  // namespace

TEST_CASE("parallel storage folds: configurations that must not defer", "[node][chain][parallel-folds]") {
    TempDb tmp{"pfcfg"};
    auto db = tmp.open();
    ThreadPool pool{4};
    PfRng rng{77};
    PfModel model;
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    // A few serial blocks to have a state with storage tries in the database.
    PfShape shape;
    shape.write = 25;
    shape.max_slots = 80;
    for (uint64_t n = 1; n <= 3; ++n) {
        const auto ops = pf_gen_block(rng, model, n == 1 ? pf_first_shape() : shape);
        PfRun ser;
        pf_run_block(*db, parent, n, ops, nullptr, nullptr, ser);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ser.ws).has_value());
        REQUIRE(w->commit().has_value());
        parent = header_at(n, ser.res.computed_root);
    }
    const auto ops = pf_gen_block(rng, model, shape);
    const uint64_t n = 4;

    prefetch::NodeCache cache;
    std::atomic<size_t> hits{0}, misses{0};

    PfCheck ref;  // the serial check, with a sink that cannot fork
    PfPlainSink ref_sink;
    pf_check(*db, parent, n, ops, &ref_sink, nullptr, &cache, ref);
    REQUIRE(ref.res.missing_nodes == 0);
    REQUIRE_FALSE(ref.roots.empty());
    REQUIRE(ref.res.computed_root != evmc::bytes32{});

    const auto same = [&](const PfCheck& x) {
        CHECK(x.res.computed_root == ref.res.computed_root);
        CHECK(x.res.missing_nodes == ref.res.missing_nodes);
        const bool r = x.roots == ref.roots;
        CHECK(r);
        const bool nd = x.nodes == ref.nodes;
        CHECK(nd);
    };

    {  // The sink cannot fork: the folds stay where they are, and nothing is deferred.
        PfCheck c;
        PfPlainSink sink;
        auto pf = zilkworm::host::make_parallel_folds(pool, *db, cache, c.rec, 4, hits, misses);
        pf.min_updates = 0;
        pf_check(*db, parent, n, ops, &sink, &pf, &cache, c);
        same(c);
        CHECK(c.res.folds.tasks == 0);
        CHECK(sink.puts == ref_sink.puts);
        CHECK(sink.rlps == ref_sink.rlps);
        CHECK(sink.unlinks == ref_sink.unlinks);
    }
    {  // No sink at all (a read-only root check): the workers fold, with nothing to put into.
        PfCheck c;
        auto pf = zilkworm::host::make_parallel_folds(pool, *db, cache, c.rec, 4, hits, misses);
        pf.min_updates = 0;
        pf_check(*db, parent, n, ops, nullptr, &pf, &cache, c);
        same(c);
        CHECK(c.res.folds.tasks > 0);
        CHECK(c.res.folds.parallel == c.res.folds.tasks);
        CHECK(c.res.folds.redo == 0);
    }
    {  // Nothing asked for: threads 0, no pool function, no backend, no recorder.
        PfCheck c0, c1, c2, c3;
        PfPlainSink s0, s1, s2, s3;
        ParallelFolds off;
        pf_check(*db, parent, n, ops, &s0, &off, &cache, c0);
        same(c0);
        CHECK(c0.res.folds.tasks == 0);
        auto pf = zilkworm::host::make_parallel_folds(pool, *db, cache, c1.rec, 4, hits, misses);
        pf.threads = 0;
        pf_check(*db, parent, n, ops, &s1, &pf, &cache, c1);
        CHECK(c1.res.folds.tasks == 0);
        pf = zilkworm::host::make_parallel_folds(pool, *db, cache, c2.rec, 4, hits, misses);
        pf.recorder = nullptr;  // a recorder it could not replay into is a config it must refuse
        pf_check(*db, parent, n, ops, &s2, &pf, &cache, c2);
        CHECK(c2.res.folds.tasks == 0);
        same(c2);
        pf = zilkworm::host::make_parallel_folds(pool, *db, cache, c3.rec, 4, hits, misses);
        pf.open_backend = nullptr;
        pf_check(*db, parent, n, ops, &s3, &pf, &cache, c3);
        CHECK(c3.res.folds.tasks == 0);
        same(c3);
    }
    {  // A state with no database behind it (the witness path) has nothing for a worker to read through.
        std::vector<DirectState::AccountInfo> none;
        auto blob = DirectState::build_blob_from_accounts(none, {}, {});
        DirectState bs{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(bs.sanitize());
        bs.insert_header(header_at(0, silkworm::kEmptyRoot));
        WitnessRecorder rec;
        ParallelFolds pf;
        pf.threads = 2;
        pf.run = [&](unsigned k, const std::function<void(unsigned)>& fn) { pool.parallel_for(k, fn); };
        pf.open_backend = [] { return std::unique_ptr<zilkworm::HostBackend>{}; };
        pf.recorder = &rec;
        BlockHeader b = header_at(1, {});
        b.parent_hash = header_at(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{bs};
        rc.set_parallel_folds(&pf);
        const auto res = rc.check(b, EVMC_PRAGUE);
        CHECK(res.folds.tasks == 0);
        CHECK(res.computed_root == silkworm::kEmptyRoot);
    }
}

TEST_CASE("CollectingNodeSink forks join into the sink the calls would have made", "[node][sink][parallel-folds]") {
    PfRng rng{9};
    for (int round = 0; round < 40; ++round) {
        // A call sequence over a few owners, with repeated positions inside one owner (a restructure
        // writes a position more than once) and unlinks between. Account 0's calls stay on the
        // main sink; the others go through forks, one per owner, joined in the order of first call.
        struct Call {
            bool put;
            uint32_t owner;
            std::vector<uint8_t> path;
            evmc::bytes32 hash;
            silkworm::Bytes rlp;
        };
        std::vector<Call> calls;
        const uint32_t owners = 2 + rng.below(6);
        const uint32_t n = 10 + rng.below(200);
        for (uint32_t i = 0; i < n; ++i) {
            Call c;
            c.put = rng.pct(75);
            c.owner = rng.below(owners);
            const uint32_t len = rng.below(5);
            // Few distinct positions, so that they repeat.
            for (uint32_t k = 0; k < len; ++k) c.path.push_back(static_cast<uint8_t>(rng.below(3)));
            c.hash = word(rng.next());
            const uint32_t rl = 33 + rng.below(60);
            for (uint32_t k = 0; k < rl; ++k) c.rlp.push_back(static_cast<uint8_t>(rng.next()));
            calls.push_back(std::move(c));
        }
        const auto owner_id = [](uint32_t o) {
            evmc::bytes32 b{};
            if (o != 0) b.bytes[0] = static_cast<uint8_t>(o);  // owner 0 is the account trie's
            return b;
        };
        CollectingNodeSink direct;
        for (const auto& c : calls) {
            if (c.put) direct.put(owner_id(c.owner), c.path, c.hash, silkworm::ByteView{c.rlp});
            else direct.unlink(c.hash);
        }
        // Through forks: every storage owner's calls (and the unlinks that fall between them, which
        // belong to whichever fold made them -- here, the owner of the call) in a fork of its own.
        CollectingNodeSink main;
        std::map<uint32_t, std::unique_ptr<zilkworm::NodeSink>> forks;
        std::vector<uint32_t> order;
        for (const auto& c : calls) {
            if (c.owner == 0) continue;
            if (forks.count(c.owner) == 0) {
                forks[c.owner] = main.fork();
                REQUIRE(forks[c.owner] != nullptr);
                order.push_back(c.owner);
            }
        }
        // Per owner the fork sees that owner's calls in order; the unlinks of owner 0 stay on main.
        for (const auto& c : calls) {
            if (c.owner == 0) {
                if (c.put) main.put(owner_id(0), c.path, c.hash, silkworm::ByteView{c.rlp});
                else main.unlink(c.hash);
            } else if (c.put) {
                forks[c.owner]->put(owner_id(c.owner), c.path, c.hash, silkworm::ByteView{c.rlp});
            } else {
                forks[c.owner]->unlink(c.hash);
            }
        }
        for (const auto o : order) forks[o]->seal();
        for (const auto o : order) {
            main.join(*forks[o]);
            auto& f = static_cast<CollectingNodeSink&>(*forks[o]);
            CHECK(f.puts().empty());
            CHECK(f.unlinks().empty());
            CHECK(f.put_calls() == 0);
        }
        // What was collected is the same set of rows and of unlinks; owner 0 first-seen order interleaves
        // differently between the two, so compare per owner, in order.
        const auto rows_of = [](CollectingNodeSink& s, uint32_t o) {
            std::vector<const BlockWriteSet::NodePut*> out;
            for (const auto& p : s.puts()) {
                const bool account_trie = p.owner == evmc::bytes32{};
                if ((o == 0 && account_trie) || (o != 0 && !account_trie && p.owner.bytes[0] == o)) {
                    out.push_back(&p);
                }
            }
            return out;
        };
        CHECK(main.put_calls() == direct.put_calls());
        CHECK(main.distinct_positions() == direct.distinct_positions());
        for (uint32_t o = 0; o < owners; ++o) {
            const auto a = rows_of(direct, o);
            const auto b = rows_of(main, o);
            REQUIRE(a.size() == b.size());
            bool same = true;
            for (size_t i = 0; i < a.size(); ++i) {
                same = same && a[i]->hash == b[i]->hash && a[i]->rlp == b[i]->rlp && a[i]->path_len == b[i]->path_len &&
                       a[i]->path == b[i]->path;
            }
            CHECK(same);
        }
        // Unlinks: owner 0's on main first, then each fork's in join order.
        std::vector<evmc::bytes32> want;
        for (const auto& c : calls) if (!c.put && c.owner == 0) want.push_back(c.hash);
        for (const auto o : order) for (const auto& c : calls) if (!c.put && c.owner == o) want.push_back(c.hash);
        CHECK(main.unlinks() == want);
    }
}

// A state can carry accounts in its pre-state blob and still read the rest from the
// database. The node's never does (its blob is empty), but check() handles it, and so must
// the folds on other threads: the blob's slots are read-only proofs or changes the walk
// finds through the Account record, not through the database.
TEST_CASE("parallel storage folds: accounts that came with a pre-state blob", "[node][chain][parallel-folds]") {
    TempDb tmp{"pfblob"};
    auto db = tmp.open();
    ThreadPool pool{4};
    PfRng rng{91};
    PfModel model;
    BlockHeader parent = header_at(0, silkworm::kEmptyRoot);
    PfShape shape;
    shape.write = 25;
    shape.max_slots = 80;
    for (uint64_t n = 1; n <= 3; ++n) {
        const auto ops = pf_gen_block(rng, model, n == 1 ? pf_first_shape() : shape);
        PfRun ser;
        pf_run_block(*db, parent, n, ops, nullptr, nullptr, ser);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ser.ws).has_value());
        REQUIRE(w->commit().has_value());
        parent = header_at(n, ser.res.computed_root);
    }

    // The accounts the blob carries, with half their slots; the rest of their storage is the database's.
    std::vector<DirectState::AccountInfo> infos;
    std::vector<evmc::address> addrs;
    std::vector<std::vector<evmc::bytes32>> blob_slots, db_slots;
    {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        for (const auto& [addr, slots] : model.accts) {
            if (slots.size() < 8 || infos.size() >= 4) continue;
            const auto row = db->get_account(*rt, addr);
            REQUIRE(row.has_value());
            DirectState::AccountInfo info{};
            info.addr = addr;
            info.account = row->to_pod(addr);
            std::vector<evmc::bytes32> in_blob, in_db;
            size_t k = 0;
            for (const auto& [key, val] : slots) {
                if (k++ % 2 == 0 && in_blob.size() < 5) {
                    info.storage.emplace_back(key, val);
                    in_blob.push_back(key);
                } else {
                    in_db.push_back(key);
                }
            }
            addrs.push_back(addr);
            blob_slots.push_back(in_blob);
            db_slots.push_back(in_db);
            infos.push_back(std::move(info));
        }
        rt->abort();
    }
    REQUIRE(infos.size() >= 3);

    // One logical block. Run with a blob, it must give the root the same block gives with
    // none; run serially and in parallel with the blob, the two must agree on everything.
    std::vector<PfOp> logical;
    logical.push_back({PfOp::kWrite, addrs[0], blob_slots[0][0], word(424242), 0});      // a blob slot, changed
    logical.push_back({PfOp::kWrite, addrs[0], db_slots[0][0], word(515151), 0});        // a database slot, changed
    logical.push_back({PfOp::kWrite, addrs[0], pf_slot(9000001), word(616161), 0});      // a new one
    logical.push_back({PfOp::kBalance, addrs[1], {}, {}, 31337});  // balance only: its blob slots are proofs
    logical.push_back({PfOp::kWrite, addrs[2], db_slots[2][1], evmc::bytes32{}, 0});     // a database slot, deleted
    logical.push_back({PfOp::kWrite, addrs[2], blob_slots[2][1], word(717171), 0});      // a blob slot, changed

    const auto run = [&](bool with_blob, const ParallelFolds* pf, PfCheck& r,
                         zilkworm::host::CollectingNodeSink& sink) {
        std::vector<DirectState::AccountInfo> copy = infos;  // build_blob moves the slots out
        if (!with_blob) copy.clear();
        r.blob = DirectState::build_blob_from_accounts(std::move(copy), {}, {});
        r.s = std::make_unique<DirectState>(std::span<uint8_t>{r.blob.data(), r.blob.size()});
        REQUIRE(r.s->sanitize());
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        DbHostBackend backend{*db, *rt};
        r.s->attach_host(backend, r.rec);
        r.s->insert_header(parent);
        pf_apply(*r.s, logical);
        BlockHeader block = header_at(4, {});
        block.parent_hash = parent.hash();
        RootChecker rc{*r.s};
        rc.set_node_sink(&sink);
        rc.retain_journal(true);
        if (pf != nullptr) rc.set_parallel_folds(pf);
        r.res = rc.check(block, EVMC_PRAGUE);
        r.roots = rc.computed_storage_roots();
        r.nodes = r.rec.nodes();
        r.stats = r.s->node_source_stats();
        rt->abort();
    };

    PfCheck host_only, blob_serial, blob_parallel;
    zilkworm::host::CollectingNodeSink s0, s1, s2;
    run(false, nullptr, host_only, s0);
    run(true, nullptr, blob_serial, s1);
    REQUIRE(host_only.res.missing_nodes == 0);
    REQUIRE(blob_serial.res.missing_nodes == 0);
    CHECK(blob_serial.res.computed_root == host_only.res.computed_root);

    prefetch::NodeCache cache;
    std::atomic<size_t> hits{0}, misses{0};
    auto pf = zilkworm::host::make_parallel_folds(pool, *db, cache, blob_parallel.rec, 3, hits, misses);
    pf.min_updates = 0;
    run(true, &pf, blob_parallel, s2);
    CHECK(blob_parallel.res.computed_root == blob_serial.res.computed_root);
    CHECK(blob_parallel.res.missing_nodes == 0);
    CHECK(blob_parallel.res.folds.tasks >= 3);
    CHECK(blob_parallel.res.folds.parallel == blob_parallel.res.folds.tasks);
    CHECK(blob_parallel.res.folds.redo == 0);
    {
        const bool r = blob_parallel.roots == blob_serial.roots;
        CHECK(r);
        const bool nd = blob_parallel.nodes == blob_serial.nodes;
        CHECK(nd);
    }
    REQUIRE(s1.puts().size() == s2.puts().size());
    bool same_puts = true;
    for (size_t i = 0; i < s1.puts().size(); ++i) {
        const auto& x = s1.puts()[i];
        const auto& y = s2.puts()[i];
        same_puts = same_puts && x.owner == y.owner && x.hash == y.hash && x.rlp == y.rlp && x.path_len == y.path_len &&
                    x.path == y.path;
    }
    CHECK(same_puts);
    CHECK(s1.unlinks() == s2.unlinks());
    CHECK(s1.put_calls() == s2.put_calls());
}
