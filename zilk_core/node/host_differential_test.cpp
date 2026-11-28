// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The test that proves the HOST_EXEC path. See docs/host-exec/impl/15-integration.md §15.5.
//
// Shape:
//   phase 1  build a trie from scratch, capturing every node the fold produced
//   phase 2  load those nodes + accounts into a HostDb, then apply the SAME
//            mutation twice -- once against a witness blob, once against the DB --
//            and require the two roots to agree.
//
// Phase 2 is where the initial-aware branch (unit 05 §5.3) earns its keep: on
// the DB path every account arrives through the created set, so without
// ext_initial GridMPT rejects the update with "Pre value mismatch in existing
// leaf" and the roots diverge.

#include <catch2/catch_test_macros.hpp>

#include <span>

#include <atomic>
#include <filesystem>
#include <string>
#include <vector>

#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using zilkworm::Account;
using zilkworm::DirectState;
using silkworm::BlockHeader;
using silkworm::ByteView;
using silkworm::Bytes;
using silkworm::cmd::state_transition::RootChecker;

namespace {

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_diff_" + std::string{tag} + "_" + std::to_string(seq++) + ".mdbx");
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
    a.bytes[0] = static_cast<uint8_t>(0x10 + n);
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

//! A parent header whose state root is `root`, wired so check_root's
//! read_header(number-1, parent_hash) resolves.
BlockHeader parent_header(uint64_t number, const evmc::bytes32& root) {
    BlockHeader h{};
    h.number = number;
    h.state_root = root;
    h.gas_limit = 30'000'000;
    return h;
}

struct Fixture {
    std::vector<uint8_t> blob;
    std::unique_ptr<DirectState> state;
    void build(std::vector<DirectState::AccountInfo> accounts) {
        blob = DirectState::build_blob_from_accounts(std::move(accounts), {}, {});
        REQUIRE_FALSE(blob.empty());
        state = std::make_unique<DirectState>(std::span<uint8_t>{blob.data(), blob.size()});
        REQUIRE(state->sanitize());
    }
};

}  // namespace

TEST_CASE("DB-backed check_root agrees with the witness-blob path, with storage",
          "[node][differential][seam-a]") {
    // Accounts carry NO inline storage in the genesis blob on purpose.
    // build_blob_from_accounts sets slot.initial == slot.current, which
    // check_root reads as a read-only proof -- so pre-loaded slots never build a
    // storage trie and the account's storage_root stays empty. The slots have to
    // be *written* here for a genesis storage trie to exist at all.
    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 2; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{1000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    // ---- phase 1: build the pre-trie, writing account 2's storage ----------
    Fixture genesis;
    genesis.build(initial);

    CollectingNodeSink genesis_sink;
    evmc::bytes32 pre_root{};
    evmc::bytes32 owner_storage_root{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        genesis.state->set_storage_slot(owner, *pb, slot_of(1), word(111));
        genesis.state->set_storage_slot(owner, *pb, slot_of(2), word(222));
        genesis.state->journal_address_changed(owner);
        genesis.state->journal_slot_changed(owner, slot_of(1));
        genesis.state->journal_slot_changed(owner, slot_of(2));

        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&genesis_sink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        owner_storage_root = genesis.state->account_storage_root(owner);
    }
    REQUIRE(pre_root != silkworm::kEmptyRoot);
    REQUIRE(owner_storage_root != silkworm::kEmptyRoot);
    INFO("pre-trie nodes captured: " << genesis_sink.puts().size());

    // The pre-state now has account 2 with a real storage root and its slots.
    std::vector<DirectState::AccountInfo> pre_state = initial;
    std::memcpy(pre_state[1].account.storage_root, owner_storage_root.bytes, 32);
    pre_state[1].storage.emplace_back(slot_of(1), word(111));
    pre_state[1].storage.emplace_back(slot_of(2), word(222));

    // ---- the mutation both paths apply ------------------------------------
    // Change one slot, delete another. The deletion is the case that needs a
    // non-zero `initial` on the DB path (unit 05 §5.3b).
    const auto mutate = [&](DirectState& s) {
        s.set_balance(addr_of(1), intx::uint256{4242});
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        s.set_storage_slot(owner, *pb, slot_of(1), word(999));
        s.set_storage_slot(owner, *pb, slot_of(2), evmc::bytes32{});
        s.journal_address_changed(addr_of(1));
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, slot_of(1));
        s.journal_slot_changed(owner, slot_of(2));
    };

    BlockHeader block = parent_header(2, {});
    block.parent_hash = parent_header(1, pre_root).hash();

    // One HostDb holds the pre-trie nodes for BOTH paths: only the account/slot
    // source differs between them, not the node source.
    TempDb tmp{"stor"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : genesis_sink.puts()) {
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
        for (const auto& info : pre_state) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            std::memcpy(row.storage_root.bytes, info.account.storage_root, 32);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
            for (const auto& [k, v] : info.storage) {
                REQUIRE(db->put_storage(*w, info.addr, k, v).has_value());
            }
        }
        REQUIRE(w->commit().has_value());
    }

    // ---- path A: witness blob ---------------------------------------------
    evmc::bytes32 blob_root{};
    {
        Fixture f;
        f.build(pre_state);
        f.state->insert_header(parent_header(1, pre_root));
        f.state->set_multi_block(true);
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        f.state->attach_host(backend, rec);  // node source only: accounts are in the blob
        mutate(*f.state);
        RootChecker rc{*f.state};
        const auto res = rc.check(block, EVMC_PRAGUE);
        CHECK(res.missing_nodes == 0);
        blob_root = res.computed_root;
    }
    REQUIRE(blob_root != evmc::bytes32{});
    REQUIRE(blob_root != pre_root);

    // ---- path B: empty blob, everything through the DB --------------------
    evmc::bytes32 db_root{};
    unsigned db_missing = 0;
    size_t recorded_nodes = 0;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent_header(1, pre_root));

        // Reads first, as a real execution would: this is what populates
        // db_resident_ and db_initial_slots_.
        (void)s.get_balance(addr_of(1));
        CHECK(s.read_storage(owner, slot_of(1)) == word(111));
        CHECK(s.read_storage(owner, slot_of(2)) == word(222));
        mutate(s);

        CollectingNodeSink sink;
        RootChecker rc{s};
        rc.set_node_sink(&sink);
        const auto res = rc.check(block, EVMC_PRAGUE);
        db_missing = res.missing_nodes;
        db_root = res.computed_root;
        recorded_nodes = rec.node_count();

        CHECK(s.is_db_resident(addr_of(1)));
        CHECK(s.is_db_resident(owner));
        const auto* init_slots = s.db_initial_slots_for(owner);
        REQUIRE(init_slots != nullptr);
        CHECK(init_slots->size() == 2);
    }

    INFO("pre_root  = " << silkworm::to_hex(pre_root));
    INFO("blob_root = " << silkworm::to_hex(blob_root));
    INFO("db_root   = " << silkworm::to_hex(db_root));
    CHECK(db_missing == 0);
    CHECK(db_root == blob_root);
    CHECK(recorded_nodes > 0);
}

// A deliberately minimal version of the case above: two EOAs, no storage, one
// balance change. If this passes and the storage variant does not, the fault is
// in the storage-trie half of the initial-aware branch rather than the account
// half.
TEST_CASE("DB-backed check_root agrees for accounts without storage",
          "[node][differential][seam-a]") {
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

    // phase 1
    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink sink;
    evmc::bytes32 pre_root{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&sink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
    }
    INFO("nodes captured = " << sink.puts().size());
    bool root_present = false;
    for (const auto& np : sink.puts()) {
        if (np.hash == pre_root) root_present = true;
    }
    // The account-trie root has no parent to fold into, so grid_mpt.cpp emits it
    // explicitly. If this ever regresses, every DB-path check fails at
    // init_from_root with {"err":"no_rlp"}.
    CHECK(root_present);

    // load into a HostDb
    TempDb tmp{"acct-only"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (const auto& np : sink.puts()) {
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
        REQUIRE(w->commit().has_value());
    }
    {
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        CHECK(db->get_node(*r, pre_root).has_value());  // the lookup that was failing
    }

    BlockHeader block = parent_header(2, {});
    block.parent_hash = parent_header(1, pre_root).hash();

    // path A: blob
    evmc::bytes32 blob_root{};
    {
        Fixture f;
        f.build(initial);
        f.state->insert_header(parent_header(1, pre_root));
        f.state->set_multi_block(true);
        TempDb t2{"acct-only-blob"};
        auto db2 = t2.open();
        {
            auto w = db2->begin_write();
            REQUIRE(w.has_value());
            for (const auto& np : sink.puts()) {
                {
                const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
                REQUIRE(db2->put_node(*w, np.hash, r).has_value());
                // Also by position, or the path store starts empty and
                // every read falls back to the hash table.
                REQUIRE(db2->put_node_at(
                            *w, np.owner,
                            std::span<const uint8_t>{np.path.data(), np.path_len},
                            np.hash, r)
                            .has_value());
            }
            }
            REQUIRE(w->commit().has_value());
        }
        auto r = db2->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db2, *r};
        WitnessRecorder rec;
        f.state->attach_host(backend, rec);
        f.state->set_balance(addr_of(1), intx::uint256{4242});
        RootChecker rc{*f.state};
        const auto res = rc.check(block, EVMC_PRAGUE);
        CHECK(res.missing_nodes == 0);
        blob_root = res.computed_root;
    }

    // path B: DB
    evmc::bytes32 db_root{};
    unsigned db_missing = 0;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent_header(1, pre_root));
        for (uint8_t i = 1; i <= 3; ++i) (void)s.get_balance(addr_of(i));
        s.set_balance(addr_of(1), intx::uint256{4242});
        RootChecker rc{s};
        const auto res = rc.check(block, EVMC_PRAGUE);
        db_missing = res.missing_nodes;
        db_root = res.computed_root;
    }
    INFO("pre_root  = " << silkworm::to_hex(pre_root));
    INFO("blob_root = " << silkworm::to_hex(blob_root));
    INFO("db_root   = " << silkworm::to_hex(db_root));
    CHECK(db_missing == 0);
    CHECK(db_root == blob_root);
}


// The witness the DB path produced must be usable by the code that consumes
// witnesses. This is the round trip of design §5.2, one step short of a full
// guest replay: it does not re-execute the EVM, but it does drive the recorded
// read set through the real MFBD format -- MPHF address map, addr_hashes,
// code store, node store, and sanitize()'s identity<->hash binding -- and then
// requires the SAME root out of the same RootChecker.
TEST_CASE("a witness assembled from the recorder reproduces the root",
          "[node][differential][witness]") {
    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 3; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{7000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    // phase 1: genesis trie, writing owner's storage so a storage trie exists
    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink gsink;
    evmc::bytes32 pre_root{};
    evmc::bytes32 owner_sroot{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        genesis.state->set_storage_slot(owner, *pb, slot_of(1), word(111));
        genesis.state->set_storage_slot(owner, *pb, slot_of(3), word(333));
        genesis.state->journal_address_changed(owner);
        genesis.state->journal_slot_changed(owner, slot_of(1));
        genesis.state->journal_slot_changed(owner, slot_of(3));
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        owner_sroot = genesis.state->account_storage_root(owner);
    }

    // The block under test, and the parent it hangs from.
    const BlockHeader parent = parent_header(1, pre_root);
    silkworm::Block block_obj{};
    block_obj.header = parent_header(2, {});
    block_obj.header.parent_hash = parent.hash();
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, block_obj);
    silkworm::Block genesis_obj{};
    genesis_obj.header = parent_header(0, silkworm::kEmptyRoot);
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, genesis_obj);

    const auto mutate = [&](DirectState& s) {
        s.set_balance(addr_of(1), intx::uint256{123});
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        s.set_storage_slot(owner, *pb, slot_of(1), word(555));
        s.journal_address_changed(addr_of(1));
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, slot_of(1));
    };

    // Load the pre-state into a HostDb.
    TempDb tmp{"witness"};
    auto db = tmp.open();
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
            if (info.addr == owner) row.storage_root = owner_sroot;
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        REQUIRE(db->put_storage(*w, owner, slot_of(1), word(111)).has_value());
        REQUIRE(db->put_storage(*w, owner, slot_of(3), word(333)).has_value());
        REQUIRE(w->commit().has_value());
    }

    // ---- DB path: compute the root AND capture the witness -----------------
    evmc::bytes32 db_root{};
    Bytes envelope;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);

        for (uint8_t i = 1; i <= 3; ++i) (void)s.get_balance(addr_of(i));
        CHECK(s.read_storage(owner, slot_of(1)) == word(111));
        CHECK(s.read_storage(owner, slot_of(3)) == word(333));
        mutate(s);

        RootChecker rc{s};
        const auto res = rc.check(block_obj.header, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        db_root = res.computed_root;

        auto built = assemble_from_recorder(rec, ByteView{block_rlp}, ByteView{genesis_rlp},
                                            {parent}, "Mainnet");
        REQUIRE(built.has_value());
        envelope = std::move(*built);
    }
    REQUIRE(envelope.size() > zilkworm::kInputHeaderSizeMFBD);

    // ---- replay the witness through the guest-shaped path ------------------
    {
        std::span<uint8_t> bundle_bytes{envelope.data() + zilkworm::kInputHeaderSizeMFBD,
                                        envelope.size() - zilkworm::kInputHeaderSizeMFBD};
        auto loaded = zilkworm::load_flat_bundle(bundle_bytes);
        REQUIRE(loaded.has_value());
        // sanitize() is the witness's own consistency proof: keccak(addr) ==
        // addr_hash for every account, keccak(rlp) == hash for every node.
        REQUIRE(loaded->direct.sanitize());

        loaded->direct.set_multi_block(true);
        loaded->direct.insert_header(parent);
        mutate(loaded->direct);

        RootChecker rc{loaded->direct};
        const auto res = rc.check(block_obj.header, EVMC_PRAGUE);
        INFO("db_root      = " << silkworm::to_hex(db_root));
        INFO("witness_root = " << silkworm::to_hex(res.computed_root));
        CHECK(res.missing_nodes == 0);
        CHECK(res.computed_root == db_root);
    }
}

// EIP-7610's create-collision check, host against guest. A codeless account at
// nonce 0 whose pre-block storage the block never slot-reads: the host record
// answers from the database row's storage root, and the guest record -- the
// blob carries inline slots for what the block read non-zero only -- must
// answer from the same root, or the two builds disagree on whether a CREATE2
// onto it collides. The guest build answers false without the root, which is
// exactly the hole this pins.
TEST_CASE("has_storage: a storage-only account collides on both paths",
          "[node][differential][eip7610]") {
    // The prestate: the target (codeless, nonce 0, balance 0, two storage
    // slots) and a funded sender the block touches instead.
    std::vector<DirectState::AccountInfo> initial;
    {
        DirectState::AccountInfo t{};
        t.addr = addr_of(2);
        std::memcpy(t.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(t.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(t);
        DirectState::AccountInfo s{};
        s.addr = addr_of(1);
        s.account.nonce = 1;
        set_pod_balance(s.account, intx::uint256{1'000'000});
        std::memcpy(s.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(s.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(s);
    }
    const auto target = addr_of(2);

    // phase 1: the pre-trie, writing the target's storage so a storage trie
    // and its root exist at all.
    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink gsink;
    evmc::bytes32 pre_root{};
    evmc::bytes32 target_sroot{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(target);
        REQUIRE(pb != nullptr);
        genesis.state->set_storage_slot(target, *pb, slot_of(1), word(111));
        genesis.state->set_storage_slot(target, *pb, slot_of(2), word(222));
        genesis.state->journal_address_changed(target);
        genesis.state->journal_slot_changed(target, slot_of(1));
        genesis.state->journal_slot_changed(target, slot_of(2));
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        target_sroot = genesis.state->account_storage_root(target);
    }
    REQUIRE(target_sroot != silkworm::kEmptyRoot);

    std::vector<DirectState::AccountInfo> pre_state = initial;
    std::memcpy(pre_state[0].account.storage_root, target_sroot.bytes, 32);

    // The block under test touches the sender only -- the target's SLOTS are
    // never read, which is the shape the collision check arrives in.
    const BlockHeader parent = parent_header(1, pre_root);
    silkworm::Block block_obj{};
    block_obj.header = parent_header(2, {});
    block_obj.header.parent_hash = parent.hash();
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, block_obj);
    silkworm::Block genesis_obj{};
    genesis_obj.header = parent_header(0, silkworm::kEmptyRoot);
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, genesis_obj);

    // The prestate into a HostDb: the target's row carries its storage root.
    TempDb tmp{"eip7610"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner,
                                    std::span<const uint8_t>{np.path.data(), np.path_len}, np.hash, r)
                        .has_value());
        }
        for (const auto& info : pre_state) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            std::memcpy(row.storage_root.bytes, info.account.storage_root, 32);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        REQUIRE(db->put_storage(*w, target, slot_of(1), word(111)).has_value());
        REQUIRE(db->put_storage(*w, target, slot_of(2), word(222)).has_value());
        REQUIRE(w->commit().has_value());
    }

    // ---- host path: the record answers from the row's root -----------------
    // The touch is exactly the create's: one account read, no slot read, and
    // the recorder keeps the account (root included) while inlining no slots.
    Bytes envelope;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        (void)s.get_balance(addr_of(1));  // the block's own work
        CHECK(s.has_storage(target));     // the create's collision read
        CHECK_FALSE(s.has_storage(addr_of(1)));
        CHECK_FALSE(s.has_storage(addr_of(9)));  // an account that is not there

        RootChecker rc{s};
        const auto res = rc.check(block_obj.header, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);

        auto built = assemble_from_recorder(rec, ByteView{block_rlp}, ByteView{genesis_rlp},
                                            {parent}, "Mainnet");
        REQUIRE(built.has_value());
        envelope = std::move(*built);
    }
    REQUIRE(envelope.size() > zilkworm::kInputHeaderSizeMFBD);

    // ---- guest path: the same answer from the witness blob -----------------
    {
        std::span<uint8_t> bundle_bytes{envelope.data() + zilkworm::kInputHeaderSizeMFBD,
                                        envelope.size() - zilkworm::kInputHeaderSizeMFBD};
        auto loaded = zilkworm::load_flat_bundle(bundle_bytes);
        REQUIRE(loaded.has_value());
        REQUIRE(loaded->direct.sanitize());

        const Account* rec = loaded->direct.read_account(target);
        REQUIRE(rec != nullptr);
        CHECK(rec->slot_count == 0);  // no slot of the target was read non-zero
        CHECK(loaded->direct.has_storage(target));  // the verdict the host gave
        CHECK_FALSE(loaded->direct.has_storage(addr_of(1)));
    }
}

// Absent-slot handling: a slot READ but not present, and one read-then-written.
//
// This is NOT a regression test for the bug block 25773447 exposed: it passes
// with the fix reverted. No synthetic test with a complete node store can fail
// on that bug, because the spurious empty leaf is self-correcting when every
// node is available (see the deep test below). The check with teeth is
// `make replay-fixture`.
//
// Kept because it pins what it can: blob and DB paths agree on absent reads,
// and a read-then-written absent slot still inserts correctly.
TEST_CASE("blob and DB paths agree on absent slot reads",
          "[node][differential][absent-slot]") {
    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 2; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{5000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    // phase 1: a storage trie with slots 1..4, so an absent probe has real
    // siblings to diverge against rather than hitting an empty trie.
    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink gsink;
    evmc::bytes32 pre_root{}, owner_sroot{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (uint8_t sl = 1; sl <= 4; ++sl) {
            genesis.state->set_storage_slot(owner, *pb, slot_of(sl), word(700u + sl));
            genesis.state->journal_slot_changed(owner, slot_of(sl));
        }
        genesis.state->journal_address_changed(owner);
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        owner_sroot = genesis.state->account_storage_root(owner);
    }

    std::vector<DirectState::AccountInfo> pre_state = initial;
    std::memcpy(pre_state[1].account.storage_root, owner_sroot.bytes, 32);
    for (uint8_t sl = 1; sl <= 4; ++sl) {
        pre_state[1].storage.emplace_back(slot_of(sl), word(700u + sl));
    }

    // Slots 200 and 201 do not exist in the pre-state.
    const auto absent_ro = slot_of(200);   // read only
    const auto absent_rw = slot_of(201);   // read, then written

    BlockHeader block = parent_header(2, {});
    block.parent_hash = parent_header(1, pre_root).hash();

    TempDb tmp{"absent"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) REQUIRE(db->put_node(*w, np.hash, silkworm::ByteView{np.rlp.data(), np.rlp.size()}).has_value());
        for (const auto& info : pre_state) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            std::memcpy(row.storage_root.bytes, info.account.storage_root, 32);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
            for (const auto& [k, v] : info.storage) {
                REQUIRE(db->put_storage(*w, info.addr, k, v).has_value());
            }
        }
        REQUIRE(w->commit().has_value());
    }

    // The blob path never sees the absent slots at all -- they are not in the
    // blob, so there is nothing to read and nothing to emit.
    evmc::bytes32 blob_root{};
    {
        Fixture f;
        f.build(pre_state);
        f.state->insert_header(parent_header(1, pre_root));
        f.state->set_multi_block(true);
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        f.state->attach_host(backend, rec);
        Account* pb = f.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        f.state->set_storage_slot(owner, *pb, slot_of(1), word(4242));
        f.state->set_storage_slot(owner, *pb, absent_rw, word(555));
        f.state->journal_address_changed(owner);
        f.state->journal_slot_changed(owner, slot_of(1));
        f.state->journal_slot_changed(owner, absent_rw);
        RootChecker rc{*f.state};
        const auto res = rc.check(block, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        blob_root = res.computed_root;
    }

    // The host path reads both absent slots first, exactly as an EVM would.
    evmc::bytes32 db_root{};
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent_header(1, pre_root));

        CHECK(s.read_storage(owner, slot_of(1)) == word(701));
        CHECK(s.read_storage(owner, absent_ro) == evmc::bytes32{});  // absent
        CHECK(s.read_storage(owner, absent_rw) == evmc::bytes32{});  // absent

        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        s.set_storage_slot(owner, *pb, slot_of(1), word(4242));
        s.set_storage_slot(owner, *pb, absent_rw, word(555));
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, slot_of(1));
        s.journal_slot_changed(owner, absent_rw);

        // The read-only absent slot IS recorded -- the recorder must see every
        // read -- so the skip has to happen in check_root, not by not recording.
        const auto* init = s.db_initial_slots_for(owner);
        REQUIRE(init != nullptr);
        CHECK(init->contains(absent_ro));

        RootChecker rc{s};
        const auto res = rc.check(block, EVMC_PRAGUE);
        CHECK(res.missing_nodes == 0);
        db_root = res.computed_root;
    }

    INFO("blob_root = " << silkworm::to_hex(blob_root));
    INFO("db_root   = " << silkworm::to_hex(db_root));
    CHECK(db_root == blob_root);
}

namespace {

//! Slot keys whose keccak shares a `prefix_nibbles`-long prefix, so the storage
//! trie they build is deep rather than a flat root branch. Found by search --
//! the trie is keyed by keccak(slot), so shape cannot be chosen directly.
std::vector<evmc::bytes32> deep_slots(size_t count, unsigned prefix_nibbles,
                                      uint64_t start = 1) {
    std::vector<evmc::bytes32> out;
    evmc::bytes32 target{};
    bool have_target = false;
    for (uint64_t i = start; out.size() < count && i < 4'000'000; ++i) {
        const auto key = word(i);
        const auto h = std::bit_cast<evmc::bytes32>(
            silkworm::keccak256(ByteView{key.bytes, 32}).bytes);
        if (!have_target) {
            target = h;
            have_target = true;
            out.push_back(key);
            continue;
        }
        bool match = true;
        for (unsigned n = 0; n < prefix_nibbles; ++n) {
            const uint8_t a = (h.bytes[n / 2] >> (n % 2 ? 0 : 4)) & 0x0F;
            const uint8_t b = (target.bytes[n / 2] >> (n % 2 ? 0 : 4)) & 0x0F;
            if (a != b) { match = false; break; }
        }
        if (match) out.push_back(key);
    }
    return out;
}

}  // namespace

// A deep storage subtrie (slots whose keccak shares a 3-nibble prefix), several
// of them deleted in the block, and an absent slot read descending into the
// same subtree.
//
// This test DOES exercise the bug's code path -- instrumenting the two insert
// sites shows it triggering spurious empty-leaf inserts -- but it cannot fail,
// and that is the point worth recording. With a COMPLETE node store the damage
// is self-correcting: the empty-valued leaf is inserted, `is_empty()` is true
// for it (`rlp_sw.hpp:377` -- a leaf is empty iff its value is), fold_line
// cascade-deletes it, the branch collapses back, and the root comes out right.
//
// The failure needs an INCOMPLETE store: the collapse must unfold a sibling,
// and a minimal witness has no reason to carry it. So no synthetic test with a
// full store can catch this, and the check with teeth is `make replay-fixture`.
// See impl/STATUS.md for the full mechanism.
TEST_CASE("an absent slot read in a deep subtrie does not reshape it",
          "[node][differential][absent-slot][deep]") {
    const auto deep = deep_slots(9, 3);
    REQUIRE(deep.size() == 9);
    // The last one is never written to the trie: it is the absent probe, and it
    // shares the prefix so its path goes into the same subtree.
    const auto absent_probe = deep.back();

    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= 2; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{3000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);

    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink gsink;
    evmc::bytes32 pre_root{}, owner_sroot{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (size_t i = 0; i + 1 < deep.size(); ++i) {  // all but the probe
            genesis.state->set_storage_slot(owner, *pb, deep[i], word(900 + i));
            genesis.state->journal_slot_changed(owner, deep[i]);
        }
        genesis.state->journal_address_changed(owner);
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        owner_sroot = genesis.state->account_storage_root(owner);
    }
    REQUIRE(owner_sroot != silkworm::kEmptyRoot);

    std::vector<DirectState::AccountInfo> pre_state = initial;
    std::memcpy(pre_state[1].account.storage_root, owner_sroot.bytes, 32);
    for (size_t i = 0; i + 1 < deep.size(); ++i) {
        pre_state[1].storage.emplace_back(deep[i], word(900 + i));
    }

    BlockHeader block = parent_header(2, {});
    block.parent_hash = parent_header(1, pre_root).hash();

    TempDb tmp{"deep"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) REQUIRE(db->put_node(*w, np.hash, silkworm::ByteView{np.rlp.data(), np.rlp.size()}).has_value());
        for (const auto& info : pre_state) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            std::memcpy(row.storage_root.bytes, info.account.storage_root, 32);
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
            for (const auto& [k, v] : info.storage) {
                REQUIRE(db->put_storage(*w, info.addr, k, v).has_value());
            }
        }
        REQUIRE(w->commit().has_value());
    }

    // Delete most of the subtrie, forcing collapses.
    const auto mutate = [&](DirectState& s) {
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (size_t i = 0; i + 1 < deep.size(); ++i) {
            if (i % 3 == 0) continue;  // keep a few
            s.set_storage_slot(owner, *pb, deep[i], evmc::bytes32{});
            s.journal_slot_changed(owner, deep[i]);
        }
        s.journal_address_changed(owner);
    };

    evmc::bytes32 blob_root{};
    {
        Fixture f;
        f.build(pre_state);
        f.state->insert_header(parent_header(1, pre_root));
        f.state->set_multi_block(true);
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        f.state->attach_host(backend, rec);
        mutate(*f.state);
        RootChecker rc{*f.state};
        const auto res = rc.check(block, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        blob_root = res.computed_root;
    }

    evmc::bytes32 db_root{};
    unsigned db_missing = 0;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent_header(1, pre_root));

        for (size_t i = 0; i + 1 < deep.size(); ++i) (void)s.read_storage(owner, deep[i]);
        // The probe: absent, read, never written -- must not enter the update set.
        CHECK(s.read_storage(owner, absent_probe) == evmc::bytes32{});
        mutate(s);

        RootChecker rc{s};
        const auto res = rc.check(block, EVMC_PRAGUE);
        db_missing = res.missing_nodes;
        db_root = res.computed_root;
    }

    INFO("blob_root = " << silkworm::to_hex(blob_root));
    INFO("db_root   = " << silkworm::to_hex(db_root));
    CHECK(db_missing == 0);
    CHECK(db_root == blob_root);
}

// zilkworm #69: the guest walks every claim that a key is absent -- an address its witness does not carry, a slot it
// reads as zero -- to where the key leaves the trie, and rejects a witness that leaves out a node of that path. The
// host makes the same claims in its own fold, which notes those nodes into the witness. Tries large enough that
// neither path is read for anything else: an absent address and an absent slot, beside reads and writes that are
// present, and the witness the recorder assembles must replay through the guest-shaped path with every node there.
TEST_CASE("a witness assembled from the recorder carries the nodes of the guest's claims of absence",
          "[node][differential][witness][absence]") {
    constexpr uint8_t kAccounts = 48;
    constexpr uint8_t kSlots = 40;
    std::vector<DirectState::AccountInfo> initial;
    for (uint8_t i = 1; i <= kAccounts; ++i) {
        DirectState::AccountInfo a{};
        a.addr = addr_of(i);
        a.account.nonce = i;
        set_pod_balance(a.account, intx::uint256{7000u * i});
        std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
        std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
        initial.push_back(a);
    }
    const auto owner = addr_of(2);
    const auto absent = addr_of(99);         // in no trie
    const evmc::bytes32 absent_slot = slot_of(200);  // not among the owner's slots

    Fixture genesis;
    genesis.build(initial);
    CollectingNodeSink gsink;
    evmc::bytes32 pre_root{};
    evmc::bytes32 owner_sroot{};
    {
        for (const auto& e : genesis.state->addr_hashes()) {
            Account* const acc = genesis.state->account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;  // created: no pre-value over the empty trie
        }
        genesis.state->set_multi_block(true);
        Account* pb = genesis.state->find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        for (uint8_t k = 1; k <= kSlots; ++k) {
            genesis.state->set_storage_slot(owner, *pb, slot_of(k), word(100u + k));
            genesis.state->journal_slot_changed(owner, slot_of(k));
        }
        genesis.state->journal_address_changed(owner);
        genesis.state->insert_header(parent_header(0, silkworm::kEmptyRoot));
        BlockHeader h = parent_header(1, {});
        h.parent_hash = parent_header(0, silkworm::kEmptyRoot).hash();
        RootChecker rc{*genesis.state};
        rc.set_node_sink(&gsink);
        const auto res = rc.check(h, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        pre_root = res.computed_root;
        owner_sroot = genesis.state->account_storage_root(owner);
    }

    const BlockHeader parent = parent_header(1, pre_root);
    silkworm::Block block_obj{};
    block_obj.header = parent_header(2, {});
    block_obj.header.parent_hash = parent.hash();
    Bytes block_rlp;
    silkworm::rlp::encode(block_rlp, block_obj);
    silkworm::Block genesis_obj{};
    genesis_obj.header = parent_header(0, silkworm::kEmptyRoot);
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, genesis_obj);

    // What the block does, on either path: reads (one of them of an absent address, one of an absent slot) and writes.
    const auto run = [&](DirectState& s) {
        CHECK(s.find_or_create_account(absent)->deleted);  // the view's read of an address no trie holds
        CHECK(s.read_storage(owner, absent_slot) == evmc::bytes32{});
        CHECK(s.read_storage(owner, slot_of(7)) == word(107));
        (void)s.get_balance(addr_of(1));
        s.set_balance(addr_of(1), intx::uint256{123});
        Account* pb = s.find_or_create_account(owner);
        REQUIRE(pb != nullptr);
        s.set_storage_slot(owner, *pb, slot_of(7), word(555));
        s.journal_address_changed(addr_of(1));
        s.journal_address_changed(owner);
        s.journal_slot_changed(owner, slot_of(7));
    };

    TempDb tmp{"absence"};
    auto db = tmp.open();
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, np.hash, r)
                        .has_value());
        }
        for (const auto& info : initial) {
            AccountRow row{};
            row.nonce = info.account.nonce;
            row.balance = get_pod_balance(info.account);
            if (info.addr == owner) row.storage_root = owner_sroot;
            REQUIRE(db->put_account(*w, info.addr, row).has_value());
        }
        for (uint8_t k = 1; k <= kSlots; ++k) REQUIRE(db->put_storage(*w, owner, slot_of(k), word(100u + k)).has_value());
        REQUIRE(w->commit().has_value());
    }

    evmc::bytes32 db_root{};
    Bytes envelope;
    {
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        auto r = db->begin_read();
        REQUIRE(r.has_value());
        DbHostBackend backend{*db, *r};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        run(s);
        RootChecker rc{s};
        const auto res = rc.check(block_obj.header, EVMC_PRAGUE);
        REQUIRE(res.missing_nodes == 0);
        db_root = res.computed_root;
        REQUIRE(db_root != evmc::bytes32{});
        auto built = assemble_from_recorder(rec, ByteView{block_rlp}, ByteView{genesis_rlp}, {parent}, "Mainnet");
        REQUIRE(built.has_value());
        envelope = std::move(*built);
    }

    std::span<uint8_t> bundle_bytes{envelope.data() + zilkworm::kInputHeaderSizeMFBD,
                                    envelope.size() - zilkworm::kInputHeaderSizeMFBD};
    auto loaded = zilkworm::load_flat_bundle(bundle_bytes);
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->direct.sanitize());
    loaded->direct.set_multi_block(true);
    loaded->direct.insert_header(parent);
    run(loaded->direct);
    // The guest-shaped state made both claims: the slot is a read the witness does not carry (or a witness slot of
    // value zero), and the address is in no record of the witness.
    RootChecker rc{loaded->direct};
    BlockHeader expected = block_obj.header;
    expected.state_root = db_root;  // ok: the walk did not fail, and it reached the host's root
    const auto res = rc.check(expected, EVMC_PRAGUE);
    INFO("db_root      = " << silkworm::to_hex(db_root));
    INFO("witness_root = " << silkworm::to_hex(res.computed_root));
    CHECK(res.missing_nodes == 0);
    CHECK(res.ok);
    CHECK(res.computed_root == db_root);
}
