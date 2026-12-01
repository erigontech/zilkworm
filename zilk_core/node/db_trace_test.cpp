// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! Round-trip checks of the `.z6t` v1 writer against its reader, on values not sizes.

#include "db_trace.hpp"
#include "db_trace_reader_test_util.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <iterator>
#include <set>
#include <string>
#include <thread>

#include <unistd.h>

#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/fork_test_util.hpp>  // a real block through the real pipeline
#include "leaf_stub.hpp"  // kStubAccount, kStubStorage

namespace {

using namespace zilkworm::host;
using namespace zilkworm::host::dbtrace;

//! Stops tracing when a failed REQUIRE unwinds the test.
struct StopGuard {
    ~StopGuard() { zilkworm::host::dbtrace::stop(); }
};

struct Scratch {
    std::filesystem::path dir;
    Scratch() {  // NOLINT(bugprone-easily-swappable-parameters)
        static std::atomic<uint32_t> n{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6t-test-" + std::to_string(::getpid()) + "-" + std::to_string(n++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~Scratch() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string trace() const { return (dir / ("z6t-" + std::to_string(::getpid()) + ".z6t")).string(); }
};

//! A stored row: fp(8) ‖ payload (node_key.hpp schema 3).
std::vector<uint8_t> row_of(std::initializer_list<int> payload) {
    std::vector<uint8_t> r(8, 0xAB);
    for (int b : payload) r.push_back(static_cast<uint8_t>(b));
    return r;
}

evmc::address addr_of(uint8_t fill) {
    evmc::address a{};
    std::fill(a.bytes, a.bytes + 20, fill);
    return a;
}

evmc::bytes32 hash_of(uint8_t fill) {
    evmc::bytes32 h{};
    std::fill(h.bytes, h.bytes + 32, fill);
    return h;
}

//! Byte equality including length.
template <class A, class B>
bool bytes_eq(const A& got, const B& expected) {
    return std::size(got) == std::size(expected) &&
           std::equal(std::begin(got), std::end(got), std::begin(expected));
}

}  // namespace

TEST_CASE("db_trace: every .z6t v1 record type round-trips through the writer", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11), a2 = addr_of(0x22);
    const evmc::bytes32 slot = hash_of(0x33), owner = hash_of(0x44), code = hash_of(0x55);

    // Order-independent: compare against the role this test started with.
    const uint8_t role_at_start = role();

    REQUIRE(start(s.dir.string(), "{\"test\":\"db_trace\"}", /*full=*/true, /*faults=*/true, 1337, 3, 4));
    const StopGuard stop_guard{};

    // gas is gas USED; txs is noted after the frame opens.
    begin_block(42, hash_of(0x77), 21'000'003);
    note_txs(7);

    // A read that hits, and one that misses: both are events, the flags tell them apart.
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound | kFlagWriteTxn, 1234, 44);
    record(kClsAccount, a2.bytes, 20, nullptr, 0, 0, 2222, 0);
    // S: address + slot.
    record(kClsStorage, a1.bytes, 20, slot.bytes, 32, kFlagFound, 3333, 64);
    // C: code by hash, with a length that saturates the frame's u16.
    record(kClsCode, code.bytes, 32, nullptr, 0, kFlagFound, 4444, 70000);
    // O: the owner table.
    record(kClsOwner, owner.bytes, 32, nullptr, 0, kFlagFound, 555, 26);
    // N, four kinds and both stores: branch, extension, full leaf, both stubs.
    const std::vector<uint8_t> branch = row_of({0xC1, 0x80});
    const std::vector<uint8_t> ext = row_of({0xC2, 0x81, 0x00});
    const std::vector<uint8_t> leaf = row_of({0xC2, 0x81, 0x20});
    std::vector<uint8_t> acct_stub(8, 0xAB);
    acct_stub.push_back(kStubAccount);
    for (int i = 0; i < 20; ++i) acct_stub.push_back(static_cast<uint8_t>(i));
    std::vector<uint8_t> stor_stub(8, 0xAB);
    stor_stub.push_back(kStubStorage);
    for (int i = 0; i < 32; ++i) stor_stub.push_back(static_cast<uint8_t>(i));

    const uint8_t path3[3]{1, 2, 3};  // packs to {0x12, 0x30}
    record_node(kClsNodeTable, owner, path3, 3, kFlagFound, branch.data(), branch.size(), 700);
    record_node(kClsNodeTable, owner, path3, 3, kFlagFound | kFlagRaw, ext.data(), ext.size(), 800);
    record_node(kClsNodeTable, owner, path3, 3, kFlagFound | kFlagDerived, leaf.data(), leaf.size(), 900);
    record_node(kClsNodeExtent, owner, path3, 3, kFlagFound, acct_stub.data(), acct_stub.size(), 1000);
    record_node(kClsNodeTable, evmc::bytes32{}, path3, 3, 0, stor_stub.data(), stor_stub.size(), 1100);

    // A second thread: the frame's streams are per thread, and its role is the thread's.
    const evmc::address a3 = addr_of(0x66);
    const uint32_t main_tid = thread_tid();
    uint32_t worker_tid = 0;
    std::thread worker{[&] {
        const RoleScope rs{kRoleSpecWorker};
        worker_tid = thread_tid();
        CHECK(role() == kRoleSpecWorker);
        record(kClsAccount, a3.bytes, 20, nullptr, 0, kFlagFound, 4242, 30);
    }};
    worker.join();
    CHECK(role() == role_at_start);  // the engine thread's role was not left behind

    for (uint8_t m = 0; m < kMarkCount; ++m) mark(m);

    // The write set: accounts (one delete), slots (one erase), code, nodes, blobs.
    BlockWriteSet ws;
    ws.number = 42;
    ws.block_hash = hash_of(0x77);
    ws.state_root = hash_of(0x88);
    AccountRow row{};
    row.nonce = 7;
    row.balance = 12345;
    ws.accounts.emplace_back(a1, row);
    ws.accounts.emplace_back(a2, std::nullopt);
    evmc::bytes32 v{};
    v.bytes[31] = 9;
    ws.storage.emplace_back(a1, slot, v);
    ws.storage.emplace_back(a2, slot, evmc::bytes32{});  // zero = erase
    ws.code.emplace_back(code, Bytes{1, 2, 3, 4, 5});
    BlockWriteSet::NodePut np{};
    np.owner = owner;
    np.hash = hash_of(0x99);
    np.rlp = Bytes{0xC1, 0x80};
    np.path_len = 3;
    np.path = {1, 2, 3, 0};
    ws.nodes_put.push_back(np);
    BlockWriteSet::NodePut acct_np = np;
    acct_np.owner = evmc::bytes32{};  // the account trie: owner_ix 0xFFFF
    acct_np.path_len = 0;
    ws.nodes_put.push_back(acct_np);
    UndoRecord::NodeUndo un;
    un.owner = owner;
    un.path_len = 3;
    un.present = true;
    un.raw = Bytes{0xDE, 0xAD, 0xBE, 0xEF};
    ws.undo.nodes.push_back(un);
    ws.undo.accounts.emplace_back(a1, row);
    ws.undo.storage.emplace_back(a1, slot, v);
    ws.bal = Bytes(11, 0xBB);
    ws.body_rlp = Bytes(12, 0xCC);
    ws.header.number = 42;
    record_writeset(ws);

    flush_block();
    stop();

    CHECK(events_recorded() >= 11);  // 10 here + 1 on the worker, plus any stray thread's

    // ---- read it back
    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    REQUIRE(why.empty());
    const ReadHeader& h = r.header();
    CHECK(h.version == kFormatVersion);
    CHECK(h.level == 1);  // full
    CHECK(h.chain_id == 1337);
    CHECK(h.first_block == 42);
    CHECK(h.schema == 3);
    CHECK(h.extent_k == 4);
    CHECK(h.json == "{\"test\":\"db_trace\"}");

    ReadBlock b;
    REQUIRE(r.next(b, why));
    REQUIRE(why.empty());
    CHECK(b.number == 42);
    CHECK(b.gas == 21'000'003);  // gas used, as the VALID line prints it
    CHECK(b.txs == 7);           // noted after the frame opened
    CHECK(bytes_eq(b.hash, hash_of(0x77).bytes));
    CHECK(b.t0_mono_ns > 0);
    for (uint8_t m = 1; m < kMarkCount; ++m) CHECK(b.marks[m] >= b.marks[m - 1]);

    // Three addresses (a1 twice) and two owners; the account trie is the reserved 0xFFFF.
    REQUIRE(b.addrs.size() == 3);
    CHECK(bytes_eq(b.addrs[0], std::vector<uint8_t>{a1.bytes, a1.bytes + 20}));
    REQUIRE(b.owners.size() == 1);
    CHECK(bytes_eq(b.owners[0], std::vector<uint8_t>{owner.bytes, owner.bytes + 32}));

    // Streams: the recording thread and the worker, each with its own events.
    REQUIRE(main_tid != worker_tid);
    std::vector<ReadEvent> all;
    size_t main_events = 0, worker_events = 0;
    for (const auto& st : b.streams) {
        CHECK(st.majflt_delta <= 1000000);  // sampled, not garbage
        if (st.tid != main_tid && st.tid != worker_tid) continue;  // a stray thread of an earlier test
        (st.tid == main_tid ? main_events : worker_events) += st.events.size();
        for (const auto& e : st.events) {
            all.push_back(e);
            CHECK((e.role == kRoleSpecWorker) == (st.tid == worker_tid));
        }
    }
    CHECK(main_events == 10);  // exact: a duplicate or a loss fails
    CHECK(worker_events == 1);

    auto first_cls = [&](uint8_t cls) -> const ReadEvent* {
        for (const auto& e : all)
            if (e.cls == cls) return &e;
        return nullptr;
    };

    const ReadEvent* acc = first_cls(kClsAccount);
    REQUIRE(acc != nullptr);
    CHECK(acc->addr.size() == 20);
    CHECK(bytes_eq(acc->addr, std::vector<uint8_t>{a1.bytes, a1.bytes + 20}));
    CHECK(acc->vlen == 44);
    CHECK((acc->flags & kFlagFound) != 0);
    CHECK((acc->flags & kFlagWriteTxn) != 0);
    CHECK(acc->dt_ns == 1234);
    CHECK(acc->t_us < 10u * 1000u * 1000u);  // a real time, not the level-light zero
    bool found_miss = false, found_multi = false;
    for (const auto& e : all) {
        if (e.cls == kClsAccount && (e.flags & kFlagFound) == 0) found_miss = true;
        if ((e.flags & kFlagMultiFault) != 0) found_multi = true;
    }
    CHECK(found_miss);
    (void)found_multi;  // bit7 only fires on a read that took two faults: not assertable here

    const ReadEvent* sto = first_cls(kClsStorage);
    REQUIRE(sto != nullptr);
    CHECK(sto->slot.size() == 32);
    CHECK(bytes_eq(sto->slot, std::vector<uint8_t>{slot.bytes, slot.bytes + 32}));

    const ReadEvent* cod = first_cls(kClsCode);
    REQUIRE(cod != nullptr);
    CHECK(bytes_eq(cod->hash, std::vector<uint8_t>{code.bytes, code.bytes + 32}));
    CHECK(cod->vlen == 65535);  // saturated, as §3.2 says of code

    const ReadEvent* own = first_cls(kClsOwner);
    REQUIRE(own != nullptr);
    CHECK(own->owner_ix == 0);
    CHECK(own->owner == b.owners[0]);

    const ReadEvent* nod = first_cls(kClsNodeTable);
    REQUIRE(nod != nullptr);
    CHECK(nod->owner_ix == 0);
    CHECK(nod->owner == b.owners[0]);
    CHECK(nod->plen == 3);
    CHECK(nod->packed == std::vector<uint8_t>({0x12, 0x30}));  // node_key.hpp's pack
    const ReadEvent* nod_acc = nullptr;
    for (const auto& e : all)
        // Qualified: zilkworm::host has its own kOwnerAccountTrie.
        if (e.cls == kClsNodeTable && e.owner_ix == dbtrace::kOwnerAccountTrie) nod_acc = &e;
    REQUIRE(nod_acc != nullptr);
    CHECK(nod_acc->owner.empty());
    const ReadEvent* nod_ext = first_cls(kClsNodeExtent);
    REQUIRE(nod_ext != nullptr);
    bool found_raw = false, found_derived = false;
    for (const auto& e : all) {
        if ((e.flags & kFlagRaw) != 0) found_raw = true;
        if ((e.flags & kFlagDerived) != 0) found_derived = true;
    }
    CHECK(found_raw);
    CHECK(found_derived);

    // Node kinds, flags bits 4-6.
    auto kind_of = [](const ReadEvent& e) { return (e.flags & kFlagKindMask) >> kFlagKindShift; };
    std::vector<int> kinds;
    for (const auto& e : all)
        if (e.cls == kClsNodeTable || e.cls == kClsNodeExtent) kinds.push_back(kind_of(e));
    REQUIRE(kinds.size() == 5);
    CHECK(std::count(kinds.begin(), kinds.end(), kKindBranch) == 1);
    CHECK(std::count(kinds.begin(), kinds.end(), kKindExtension) == 1);
    CHECK(std::count(kinds.begin(), kinds.end(), kKindFullLeaf) == 1);
    CHECK(std::count(kinds.begin(), kinds.end(), kKindAccountStub) == 1);
    CHECK(std::count(kinds.begin(), kinds.end(), kKindStorageStub) == 1);

    // Write set.
    REQUIRE(b.ws.accounts.size() == 2);
    CHECK(bytes_eq(b.ws.accounts[0].addr, std::vector<uint8_t>{a1.bytes, a1.bytes + 20}));
    uint8_t chk[kAccountRowMaxEncoded];
    const size_t chk_n = ::zilkworm::host::encode(row, chk);
    REQUIRE(b.ws.accounts[0].row.size() == chk_n);
    CHECK(std::equal(b.ws.accounts[0].row.begin(), b.ws.accounts[0].row.end(), chk, chk + chk_n));
    CHECK(b.ws.accounts[1].row.empty());  // the delete
    REQUIRE(b.ws.slots.size() == 2);
    CHECK(b.ws.slots[0].value == std::vector<uint8_t>{9});  // trimmed, as the store keeps it
    CHECK(b.ws.slots[1].value.empty());                     // the erase
    REQUIRE(b.ws.code.size() == 1);
    CHECK(b.ws.code[0].len == 5);
    CHECK(bytes_eq(b.ws.code[0].hash, std::vector<uint8_t>{code.bytes, code.bytes + 32}));
    REQUIRE(b.ws.nodes.size() == 2);
    CHECK(b.ws.nodes[0].owner == b.owners[0]);
    CHECK(b.ws.nodes[0].plen == 3);
    CHECK(b.ws.nodes[0].packed == std::vector<uint8_t>({0x12, 0x30}));
    CHECK(b.ws.nodes[0].kind == kKindBranch);
    CHECK(b.ws.nodes[0].rlp == std::vector<uint8_t>({0xC1, 0x80}));
    // Bind first: a range over two calls returning by value is two temporaries.
    const evmc::bytes32 np_hash = hash_of(0x99);
    CHECK(bytes_eq(b.ws.nodes[0].fp, std::vector<uint8_t>{np_hash.bytes, np_hash.bytes + 8}));
    CHECK(b.ws.nodes[1].owner_ix == dbtrace::kOwnerAccountTrie);
    CHECK(b.ws.nodes[1].plen == 0);
    CHECK(b.ws.undo_bytes == 4 + 32 + 32 + 1 + 20 + chk_n + 20 + 32 + 1);
    CHECK(b.ws.bal_bytes == 11);
    CHECK(b.ws.body_bytes == 12);
    CHECK(b.ws.header_bytes > 0);

    // One frame only, and then a clean end.
    ReadBlock more;
    CHECK_FALSE(r.next(more, why));
    CHECK(why.empty());
    CHECK(r.frame_count() == 1);
}

TEST_CASE("db_trace: level light keeps one event per (thread, key) and drops the times", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0xAA);
    REQUIRE(start(s.dir.string(), "{\"level\":\"light\"}", /*full=*/false, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};
    begin_block(9, hash_of(0x11), 84'000);  // gas used; what follows checks the events
    // Five reads of the same key: level light keeps one per (thread, key).
    for (int i = 0; i < 5; ++i)
        record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, static_cast<uint64_t>(100 + i), 20);
    const evmc::bytes32 owner = hash_of(0x22);
    const uint8_t p[1]{0};
    const std::vector<uint8_t> branch = row_of({0xC1, 0x80});
    record_node(kClsNodeTable, owner, p, 1, kFlagFound, branch.data(), branch.size(), 5);
    record_node(kClsNodeTable, owner, p, 1, kFlagFound, branch.data(), branch.size(), 6);
    record_writeset(BlockWriteSet{});
    flush_block();
    stop();

    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    CHECK(r.header().level == 0);  // light
    ReadBlock b;
    REQUIRE(r.next(b, why));
    REQUIRE(b.streams.size() == 1);
    REQUIRE(b.streams[0].events.size() == 2);  // one address, one node
    for (const auto& e : b.streams[0].events) {
        CHECK(e.t_us == 0);   // level light: no times
        CHECK(e.dt_ns == 0);
    }
    CHECK(b.streams[0].majflt_delta == 0);  // needs --db-trace-faults
    CHECK(b.ws.accounts.empty());
    CHECK(b.ws.undo_bytes == 0);
}

//! The close line's counters equal the file: a tail recorded after the last frame belongs to no block and is named dropped.
TEST_CASE("db_trace: the events it counts are the events the frames hold", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11), a2 = addr_of(0x22);
    const evmc::bytes32 slot = hash_of(0x33);
    REQUIRE(start(s.dir.string(), "{\"test\":\"framed events\"}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};

    begin_block(7, hash_of(0x77), 21'000);
    note_txs(1);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    record(kClsAccount, a2.bytes, 20, nullptr, 0, 0, 200, 0);
    flush_block();  // block 7's frame holds these two

    // And now more reads, with no block begun: no frame will ever hold them.
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 300, 44);
    record(kClsStorage, a1.bytes, 20, slot.bytes, 32, 0, 400, 32);
    stop();

    REQUIRE(events_recorded() == 4);  // every record call, framed or not
    CHECK(events_framed() == 2);      // what the close line prints, and what the file holds

    size_t in_file = 0;
    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    ReadBlock b;
    while (r.next(b, why)) {
        for (const auto& st : b.streams) in_file += st.events.size();
    }
    CHECK(why.empty());  // a clean end, not a truncated frame
    CHECK(r.frame_count() == 1);
    CHECK(in_file == 2);
    CHECK(in_file == events_framed());

    // A re-armed capture does not inherit the previous tail.
    Scratch s2;
    REQUIRE(start(s2.dir.string(), "{\"test\":\"re-armed capture\"}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard2{};
    begin_block(8, hash_of(0x88), 21'000);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    flush_block();
    stop();
    CHECK(events_recorded() == 1);  // the counters restart with the capture
    CHECK(events_framed() == 1);
    Reader r2;
    REQUIRE(r2.open(s2.trace(), why));
    ReadBlock b2;
    REQUIRE(r2.next(b2, why));
    size_t n2 = 0;
    for (const auto& st : b2.streams) n2 += st.events.size();
    CHECK(n2 == 1);  // not 3: the previous capture's tail is not in this frame
    CHECK(r2.frame_count() == 1);
}

//! The frame's gas and txs are the VALID line's, through the real pipeline with --front-overlap on.
TEST_CASE("db_trace: a traced block's frame carries the VALID line's gas and txs", "[dbtrace][node][engine]") {
    using namespace zilkworm::host::fork_test;

    // Built before arming: build_branch runs a pipeline that the process-wide switch would frame.
    const std::vector<Signer> signers{Signer{1}, Signer{2}, Signer{3}};
    std::vector<silkworm::Withdrawal> fund;
    for (size_t i = 0; i < signers.size(); ++i) {
        fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
    }
    const auto funded = build_branch({}, {BlockSpec{fund, {}}});
    const auto with_txs = build_branch(funded, {BlockSpec{
        {}, {transfer(signers[0], 0, addr(11), 1000), transfer(signers[1], 0, addr(12), 2000, /*legacy=*/true),
             transfer(signers[2], 0, addr(13), 3000)}}});
    REQUIRE(with_txs[0].transactions.size() == 3);
    const uint64_t gas_used = with_txs[0].header.gas_used;
    REQUIRE(gas_used == 63'000ull);                           // 3 transfers
    REQUIRE(gas_used != with_txs[0].header.gas_limit);        // else the check below says nothing

    Rig node{"z6t-frame", 8, /*async_commit=*/false, 0, /*with_pool=*/false, 1, 0, false, false, /*front_overlap=*/true};
    feed(node, funded);
    node.settle();

    Scratch s;
    REQUIRE(start(s.dir.string(), "{\"test\":\"frame fields\"}", /*full=*/true, /*faults=*/false, 1337, 3, 0));
    const StopGuard stop_guard{};
    const uint8_t role_before = role();
    CHECK(node.np(with_txs[0])["status"] == "VALID");
    // No engine role outlives execute().
    CHECK(role() == role_before);
    node.settle();
    stop();

    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    ReadBlock b;
    REQUIRE(r.next(b, why));
    REQUIRE(why.empty());
    CHECK(b.number == with_txs[0].header.number);
    CHECK(b.gas == gas_used);  // gas USED: it was the header's gas_limit (30 M) before
    CHECK(b.txs == 3);         // the payload's count: it was 0 while the pass was decoding
    // Roles are recorded, and all are defined ones.
    std::set<uint8_t> roles;
    for (const auto& st : b.streams) {
        for (const auto& e : st.events) roles.insert(e.role);
    }
    CHECK_FALSE(roles.empty());
    CHECK(*roles.rbegin() <= kRoleRpc);
    CHECK(r.frame_count() == 1);
}

//! One frame per number for a block begun twice; a frame open for another number is written.
TEST_CASE("db_trace: a block begun twice has one frame, a block whose commit never ran keeps its own", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11);
    REQUIRE(start(s.dir.string(), "{\"test\":\"same-height reorg\"}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};
    begin_block(10, hash_of(0xA0), 21'000);  // attempt A at height 10: never reaches its commit
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    begin_block(10, hash_of(0xB0), 22'000);  // attempt B, same height
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    begin_block(11, hash_of(0xC0), 23'000);  // a different number: block 10's frame is written
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    flush_block();
    stop();

    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    std::vector<ReadBlock> frames;
    ReadBlock b;
    while (r.next(b, why)) frames.push_back(b);
    CHECK(why.empty());
    REQUIRE(frames.size() == 2);  // was 3: 10/A, 10/B, 11
    CHECK(frames[0].number == 10);
    CHECK(bytes_eq(frames[0].hash, hash_of(0xB0).bytes));  // the attempt that stood, not the one it replaced
    CHECK(frames[0].gas == 22'000);
    size_t n0 = 0;
    for (const auto& st : frames[0].streams) n0 += st.events.size();
    CHECK(n0 == 1);  // A's three reads were dropped with A, not carried into B's frame
    CHECK(frames[1].number == 11);
}

//! The reader refuses a file of another format version.
TEST_CASE("db_trace: the reader refuses a file of another format version", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11);
    REQUIRE(start(s.dir.string(), "{\"test\":\"version\"}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};
    begin_block(5, hash_of(0x05), 1);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 100, 44);
    flush_block();
    stop();

    Reader ok;
    std::string why;
    REQUIRE(ok.open(s.trace(), why));  // the current version reads
    CHECK(ok.header().version == kFormatVersion);

    {
        std::FILE* f = std::fopen(s.trace().c_str(), "r+b");
        REQUIRE(f != nullptr);
        REQUIRE(std::fseek(f, 4, SEEK_SET) == 0);  // "Z6T1" then u16 version
        const uint8_t other[2]{static_cast<uint8_t>(kFormatVersion + 1), 0};
        REQUIRE(std::fwrite(other, 1, 2, f) == 2);
        std::fclose(f);
    }
    Reader bad;
    why.clear();
    CHECK_FALSE(bad.open(s.trace(), why));
    CHECK(why.find("version") != std::string::npos);
}

//! An extent row answered from the transaction's own pending set is not an event.
TEST_CASE("db_trace: an extent row answered from the transaction's own pending set is not an event",
          "[dbtrace][node][extent]") {
    using namespace zilkworm::host::fork_test;
    Scratch s;
    TempDb tmp{"z6t-extent"};
    const auto edir = s.dir / "ext";
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    o.retention = 8;
    o.write_hash_nodes = false;
    o.extent_dir = edir;
    o.extent_k = 1;  // a row with a path of one nibble or more is in the region
    auto d = HostDb::open(tmp.path, o);
    REQUIRE(d.has_value());
    auto& db = *d;

    const uint8_t p_stored[1]{5}, p_pending[1]{9};
    const std::vector<uint8_t> rlp{0xC2, 0x81, 0x20};
    {
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_node_at(*w, evmc::bytes32{}, p_stored, hash_of(0x01), ByteView{rlp.data(), rlp.size()}).has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
    }

    REQUIRE(start(s.dir.string(), "{\"test\":\"extent pending\"}", /*full=*/true, /*faults=*/false, 1, 3, 1));
    const StopGuard stop_guard{};
    begin_block(2, hash_of(0x02), 1);
    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_node_at(*w, evmc::bytes32{}, p_pending, hash_of(0x02), ByteView{rlp.data(), rlp.size()}).has_value());
        // Staged by this transaction: answered from its own pending set, not the region.
        CHECK(db->get_node_row_raw(*w, evmc::bytes32{}, p_pending).has_value());
        // Not staged: the region is read.
        CHECK(db->get_node_row_raw(*w, evmc::bytes32{}, p_stored).has_value());
        w->abort();
    }
    flush_block();
    stop();

    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    ReadBlock b;
    REQUIRE(r.next(b, why));
    std::vector<uint8_t> packed_pending{0x90}, packed_stored{0x50};
    size_t pending_events = 0, stored_events = 0;
    for (const auto& st : b.streams) {
        for (const auto& e : st.events) {
            if (e.cls != kClsNodeExtent) continue;
            if (e.packed == packed_pending) ++pending_events;
            if (e.packed == packed_stored) ++stored_events;
        }
    }
    CHECK(stored_events == 1);   // a read that reached the region is an event
    CHECK(pending_events == 0);  // was 1: the pending hit was recorded as a region read
}

//! TSan: recorders and the drain share no unsynchronized state (values are not asserted).
TEST_CASE("db_trace: recording threads and the drain share no unsynchronized state", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11);
    REQUIRE(start(s.dir.string(), "{\"test\":\"drain race\"}", /*full=*/true, /*faults=*/true, 1, 3, 0));
    const StopGuard stop_guard{};
    std::atomic<bool> go{true};
    std::vector<std::thread> recorders;
    for (int t = 0; t < 2; ++t) {
        recorders.emplace_back([&] {
            const RoleScope rs{kRoleSpecWorker};
            while (go.load(std::memory_order_relaxed)) {
                Probe p{kClsAccount};
                p.record(a1.bytes, 20, nullptr, 0, kFlagFound, 44);
            }
        });
    }
    for (uint64_t n = 1; n <= 200; ++n) {
        begin_block(n, hash_of(static_cast<uint8_t>(n)), 21'000);
        flush_block();
    }
    go.store(false, std::memory_order_relaxed);
    for (auto& th : recorders) th.join();
    stop();
    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    ReadBlock b;
    uint64_t frames = 0;
    while (r.next(b, why)) ++frames;
    CHECK(why.empty());
    CHECK(frames == 200);
}

//! The header json carries build, page sizes, role names, fincore and the cgroup limit.
TEST_CASE("db_trace: the header json carries the build, page sizes, role names and the store's resident pages",
          "[dbtrace]") {
    Scratch s;
    {
        std::FILE* f = std::fopen((s.dir / "store.dat").c_str(), "wb");
        REQUIRE(f != nullptr);
        const std::vector<char> page(4096 * 3, 'x');
        REQUIRE(std::fwrite(page.data(), 1, page.size(), f) == page.size());
        std::fclose(f);
    }
    const std::string ctx = host_context_json({s.dir.string(), ""}, 4096);
    const auto j = nlohmann::json::parse("{" + ctx + "}");  // throws if not valid JSON
    CHECK(j.at("node_sha8").is_string());
    CHECK(j.at("exe_fnv64").get<std::string>().size() == 16);
    CHECK(j.at("os_page_bytes").get<uint64_t>() >= 4096);
    CHECK(j.at("store_page_bytes").get<uint64_t>() == 4096);
    const auto& names = j.at("role_names");
    REQUIRE(names.size() == kRoleRpc + 1u);  // one name per role number, 0..14
    CHECK(names[kRoleOther] == "other");
    CHECK(names[kRoleRespecWorker] == "respec-worker");
    CHECK(names[kRoleWarmQueue] == "warm-queue");
    CHECK(names[kRoleLateWork] == "late-work");
    CHECK(names[kRoleRpc] == "rpc-diff-export");
    REQUIRE(j.at("fincore").is_array());
    bool found = false;
    for (const auto& f : j.at("fincore")) {
        if (f.at("file").get<std::string>().find("store.dat") == std::string::npos) continue;
        found = true;
        CHECK(f.at("bytes").get<uint64_t>() == 4096u * 3);
        const auto os_page = j.at("os_page_bytes").get<uint64_t>();
        CHECK(f.at("pages").get<uint64_t>() == (4096u * 3 + os_page - 1) / os_page);
        CHECK(f.at("resident_pages").get<uint64_t>() <= f.at("pages").get<uint64_t>());
    }
    CHECK(found);
    CHECK(j.contains("cgroup_memory_max"));
    // A hostile argv does not break the JSON the writer embeds.
    const std::string esc = json_escape("a\"b\\c\n");
    CHECK(nlohmann::json::parse("\"" + esc + "\"").get<std::string>() == "a\"b\\c\n");
}

//! Frames follow their blocks when the commit is asynchronous (the node's default): N's commit must not leak into N+1's frame.
TEST_CASE("db_trace: async commits give each block its own frame, number and write set", "[dbtrace][node][engine]") {
    using namespace zilkworm::host::fork_test;
    std::vector<BlockSpec> specs;
    for (uint64_t i = 0; i < 3; ++i) {
        specs.push_back(BlockSpec{{{i, 1000 + i, addr(static_cast<uint8_t>(0x71 + i)), 1'000'000'000}}, {}});
    }
    const auto blocks = build_branch({}, specs);
    REQUIRE(blocks.size() == 3);

    Rig node{"z6t-async", 8, /*async_commit=*/true};
    Scratch s;
    REQUIRE(start(s.dir.string(), "{\"test\":\"async frames\"}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};
    // This thread holds the write lock, so block 0's commit waits on it while block 1 arrives. The lock is released as
    // soon as block 1's frame has opened (the old order, in which the frame opens before the join), or after 2 s
    // (the new order, in which block 1 waits for the commit).
    auto hold = node.db->begin_write();
    REQUIRE(hold.has_value());
    std::vector<json> answers(3);
    std::thread feeder{[&] {
        for (size_t i = 0; i < 3; ++i) answers[i] = node.call(new_payload_request(blocks[i]));
    }};
    const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (blocks_begun() < 2 && std::chrono::steady_clock::now() < give_up) std::this_thread::yield();
    hold->abort();
    feeder.join();
    for (const auto& a : answers) {
        REQUIRE(a.contains("result"));
        CHECK(a["result"]["status"] == "VALID");
    }
    node.settle();
    stop();

    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    std::vector<ReadBlock> frames;
    ReadBlock b;
    while (r.next(b, why)) frames.push_back(b);
    CHECK(why.empty());
    REQUIRE(frames.size() == 3);
    for (size_t i = 0; i < 3; ++i) {
        INFO("frame " << i);
        CHECK(frames[i].number == blocks[i].header.number);
        size_t mine = 0, others = 0;
        for (const auto& a : frames[i].ws.accounts) {
            for (size_t k = 0; k < 3; ++k) {
                const evmc::address recipient = addr(0x71 + k);  // bound first: two calls would be two temporaries
                if (bytes_eq(a.addr, std::vector<uint8_t>{recipient.bytes, recipient.bytes + 20})) (k == i ? mine : others)++;
            }
        }
        CHECK(mine == 1);    // its own withdrawal recipient, in its own frame
        CHECK(others == 0);  // never another block's
        CHECK(frames[i].marks[kMarkCommit1] != 0);  // its commit's marks landed in it
    }
}

//! A thread that ended is not kept: its buffer is freed at the next drain, whatever the level.
TEST_CASE("db_trace: buffers of ended threads are freed at the drain", "[dbtrace]") {
    Scratch s;
    const evmc::address a1 = addr_of(0x11);
    REQUIRE(start(s.dir.string(), "{\"test\":\"buffer retire\"}", /*full=*/false, /*faults=*/false, 1, 3, 0));
    const StopGuard stop_guard{};
    begin_block(1, hash_of(1), 1);
    for (int i = 0; i < 40; ++i) {
        std::thread t{[&] { record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 1, 1); }};
        t.join();
    }
    CHECK(registered_buffers() >= 40);
    flush_block();
    CHECK(registered_buffers() < 10);  // the ended threads are gone; a stray live one may remain
    begin_block(2, hash_of(2), 1);
    record(kClsAccount, a1.bytes, 20, nullptr, 0, kFlagFound, 1, 1);
    flush_block();
    stop();
    Reader r;
    std::string why;
    REQUIRE(r.open(s.trace(), why));
    ReadBlock b1, b2;
    REQUIRE(r.next(b1, why));
    REQUIRE(r.next(b2, why));
    size_t n1 = 0, n2 = 0;
    for (const auto& st : b1.streams) n1 += st.events.size();
    for (const auto& st : b2.streams) n2 += st.events.size();
    CHECK(n1 >= 40);  // each thread's one read; light keeps one per (thread, key)
    CHECK(n2 >= 1);   // this thread's key is new again in the next block
}

TEST_CASE("db_trace: start() reports a directory it cannot create", "[dbtrace]") {
    CHECK_FALSE(start("/proc/z6t-no-such-dir/x", "{}", /*full=*/true, /*faults=*/false, 1, 3, 0));
    CHECK_FALSE(enabled());
}
