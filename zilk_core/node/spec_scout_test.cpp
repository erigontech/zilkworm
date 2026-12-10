// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --spec-scout: the scout backend (scout_backend.hpp), the scout queue on the certain readers, the auto EWMA, and a
// node that scouts across a reorg and with the random arm.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <thread>
#include <vector>

#include <intx/intx.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>

namespace zilkworm {
using Bytes = silkworm::Bytes;  // host_backend.hpp names it unqualified without including the alias
}  // namespace zilkworm

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/certain_prefetch.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/scout_backend.hpp>
#include <zilk_core/node/spec_pass.hpp>  // scout_auto_step

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;

namespace {

//! Forwards to `inner` and counts what reached it.
class Counting final : public ::zilkworm::HostBackend {
  public:
    explicit Counting(const ::zilkworm::HostBackend& inner) noexcept : inner_{inner} {}
    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        ++calls;
        return inner_.get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& out) const noexcept override {
        ++calls;
        return inner_.get_storage(a, k, out);
    }
    ByteView get_code(const evmc::bytes32& h,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override {
        ++calls;
        return inner_.get_code(h, held);
    }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return inner_.get_node(h); }
    mutable size_t calls{0};

  private:
    const ::zilkworm::HostBackend& inner_;
};

struct Store {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    FlatCache flat{4u << 20};
    explicit Store(const char* tag) : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 64ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db->get_meta(*rt);
        flat.bind(m.head, m.head_hash);
        rt->abort();
    }
};

template <class Pred>
bool wait_for(Pred&& p) {
    for (int i = 0; i < 4000; ++i) {
        if (p()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    return p();
}

}  // namespace

TEST_CASE("scout backend: a flat miss is a placeholder that fills, notes and reads nothing", "[scout][prefetch]") {
    Store s{"scout_backend"};
    const auto held = addr(1), gone = addr(2), cold = addr(3);
    const auto slot = word(5), cold_slot = word(6);
    AccountRow row{};
    row.nonce = 7;
    {
        auto w = s.flat.reader();
        w.fill_account(held, row);
        w.fill_account(gone, std::nullopt);
        w.fill_storage(held, slot, word(9));
    }
    auto rt = s.db->begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{*s.db, *rt};
    be.set_flat_cache(s.flat.reader());
    Counting inner{be};
    std::atomic<int> placeholders{0};
    const std::function<void()> hook = [&] { placeholders.fetch_add(1); };
    const auto fills0 = s.flat.stats().fill(FlatCache::Src::kBlock, FlatCache::Kind::kAccount, FlatCache::FillOut::kLanded);
    ScoutBackend sb{inner, *s.db, *rt, s.flat.reader(), /*pool=*/nullptr, 9, &hook};
    CHECK(sb.mode() == ScoutBackend::Mode::kReal);  // blocking unless told
    sb.set_mode(ScoutBackend::Mode::kScout);

    ::zilkworm::Account acc{};
    CHECK(sb.get_account(held, acc));  // the cache's answers are real ones
    CHECK(acc.nonce == 7);
    CHECK_FALSE(sb.get_account(gone, acc));
    evmc::bytes32 v{};
    CHECK(sb.get_storage(held, slot, v));
    CHECK(v == word(9));
    CHECK(sb.misses() == 0);
    CHECK_FALSE(sb.get_account(cold, acc));  // placeholders: absent, zero, no code
    CHECK(sb.misses() == 1);
    CHECK_FALSE(sb.get_storage(held, cold_slot, v));
    CHECK(v == evmc::bytes32{});
    CHECK(sb.get_code(word(77)).empty());
    CHECK(sb.misses() == 3);
    CHECK(placeholders.load() == 3);
    CHECK(inner.calls == 0);  // nothing reached the database backend: no read, no fill, no note, no meter
    CHECK(s.flat.stats().fill(FlatCache::Src::kBlock, FlatCache::Kind::kAccount, FlatCache::FillOut::kLanded) == fills0);
    AccountRow r2;
    CHECK(s.flat.reader().account(cold, r2) == FlatCache::Hit::kMiss);

    // The chain's real run: every read goes behind it, and the keys the scout queued count hits once.
    sb.set_mode(ScoutBackend::Mode::kReal);
    CHECK_FALSE(sb.get_account(cold, acc));
    CHECK(sb.get_storage(held, slot, v));
    (void)sb.get_storage(held, cold_slot, v);
    (void)sb.get_account(cold, acc);
    CHECK(inner.calls == 4);
    CHECK(sb.take_hits() == 2);
    CHECK(sb.take_hits() == 0);
    sb.begin_chain();  // a new chain forgets the last one's keys
    sb.set_mode(ScoutBackend::Mode::kScout);
    CHECK_FALSE(sb.get_account(cold, acc));
    sb.begin_chain();
    sb.set_mode(ScoutBackend::Mode::kReal);
    (void)sb.get_account(cold, acc);
    CHECK(sb.take_hits() == 0);
    rt->abort();
}

// --scout-miss-budget: a chain's first N flat misses are real reads -- the database's own values, its fills and its meter
// -- and a placeholder only from miss N+1, so a chain with <= N misses answers none and its run is clean.
TEST_CASE("scout backend: --scout-miss-budget reads the first N misses for real", "[scout][prefetch]") {
    Store s{"scout_budget"};
    const auto seeded = addr(61), cold = addr(62);
    const auto slot = word(5), absent_slot = word(6);
    {
        AccountRow row{};
        row.nonce = 7;
        row.balance = 1'000;
        auto w = s.db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(s.db->put_account(*w, seeded, row));
        REQUIRE(s.db->put_storage(*w, seeded, slot, word(9)));
        REQUIRE(w->commit().has_value());
    }
    auto rt = s.db->begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{*s.db, *rt};
    be.set_flat_cache(s.flat.reader());
    Counting inner{be};
    std::atomic<int> placeholders{0};
    const std::function<void()> hook = [&] { placeholders.fetch_add(1); };
    ScoutBackend sb{inner, *s.db, *rt, s.flat.reader(), nullptr, 40, &hook, false, /*miss_budget=*/3};
    sb.set_mode(ScoutBackend::Mode::kScout);
    ::zilkworm::Account acc{};
    CHECK(sb.get_account(seeded, acc));  // the database's real row, where a placeholder answers absent
    CHECK(acc.nonce == 7);
    intx::uint256 balance;
    std::memcpy(&balance, acc.balance, 32);  // Account::balance is native-endian
    CHECK(balance == 1'000);
    evmc::bytes32 v{};
    CHECK(sb.get_storage(seeded, slot, v));  // its real slot value, where a placeholder answers zero
    CHECK(v == word(9));
    CHECK_FALSE(sb.get_storage(cold, absent_slot, v));  // a real absent answer, read
    CHECK(sb.misses() == 0);
    CHECK(placeholders.load() == 0);
    CHECK(sb.take_budget_reads() == 3);
    CHECK(inner.calls == 3);  // every miss was a read of the database
    // Past the budget: a placeholder again, the key queued, the run dirty.
    CHECK_FALSE(sb.get_account(cold, acc));
    CHECK(sb.misses() == 1);
    CHECK(placeholders.load() == 1);
    CHECK(sb.take_budget_reads() == 0);
    CHECK(inner.calls == 3);
    // A new chain gets the budget anew.
    sb.begin_chain();
    const size_t calls0 = inner.calls, misses0 = sb.misses();
    CHECK_FALSE(sb.get_account(addr(63), acc));
    CHECK(inner.calls == calls0 + 1);
    CHECK(sb.take_budget_reads() == 1);
    CHECK(sb.misses() == misses0);
    // N = 0 is v1: the first miss is already a placeholder and nothing reaches the database.
    ScoutBackend v1{inner, *s.db, *rt, s.flat.reader(), nullptr, 40, &hook};
    v1.set_mode(ScoutBackend::Mode::kScout);
    CHECK_FALSE(v1.get_account(addr(64), acc));
    CHECK(v1.misses() == 1);
    CHECK(v1.take_budget_reads() == 0);
    CHECK(inner.calls == calls0 + 1);
    rt->abort();
}

TEST_CASE("scout backend: its misses go to the readers once a block, and the readers fill them", "[scout][prefetch]") {
    Store s{"scout_backend_pool"};
    const auto a = addr(11), b = addr(12);
    CertainPrefetch pool{*s.db, s.flat, 2};
    auto rt = s.db->begin_read();
    REQUIRE(rt.has_value());
    DbHostBackend be{*s.db, *rt};
    ScoutBackend sb{be, *s.db, *rt, s.flat.reader(), &pool, 21, nullptr};
    sb.set_mode(ScoutBackend::Mode::kScout);
    ::zilkworm::Account acc{};
    (void)sb.get_account(a, acc);
    (void)sb.get_account(a, acc);  // queued once
    (void)sb.get_account(b, acc);
    CHECK(sb.misses() == 3);
    REQUIRE(wait_for([&] { return pool.stats().scout_n >= 2; }));
    const auto st = pool.finish(21);
    CHECK(st.scout_keys == 2);
    CHECK(st.scout_n == 2);
    CHECK(st.n == 0);  // the certain figures are the certain list's alone
    AccountRow r;
    CHECK(s.flat.reader().account(a, r) == FlatCache::Hit::kAbsent);  // the readers' fill, tag-guarded
    rt->abort();
}

TEST_CASE("certain readers: scout keys survive a publish of their block, and die with it", "[scout][prefetch]") {
    Store s{"scout_queue"};
    const auto a1 = addr(31), a2 = addr(32), a3 = addr(33), a4 = addr(34);
    CertainPrefetch pool{*s.db, s.flat, 1};
    const std::vector<CertainJob> first{{WarmKey::account(a1), true}, {WarmKey::account(a2), false},
                                        {WarmKey::account(a1), true}};
    CHECK(pool.scout_add(0, first) == 0);  // no number, no keys
    CHECK(pool.scout_add(5, first) == 2);  // each key once a block
    CHECK(pool.scout_add(5, first) == 0);
    pool.publish(5, {{WarmKey::account(a3), false}});  // the certain list of the same block keeps the scout keys
    REQUIRE(wait_for([&] { return pool.stats().scout_n >= 2 && pool.stats().n >= 1; }));
    const auto st = pool.finish(5);
    CHECK(st.scout_keys == 2);
    CHECK(st.n == 1);
    const std::vector<CertainJob> late{{WarmKey::account(a4), false}};
    CHECK_FALSE(pool.active());
    CHECK(pool.scout_add(6, late) == 1);  // the next block's own queue
    pool.publish(7, {{WarmKey::account(a3), false}});  // a newer block's list replaces it
    CHECK(pool.scout_add(6, late) == 0);  // and is never displaced by the older block's keys
    CHECK(pool.finish(6).scout_keys == 0);  // block 6 is not the active one: nothing to report
    pool.abort(7);
    CHECK_FALSE(pool.active());
    CHECK(pool.scout_add(5, late) == 1);  // a re-execution of a finished number queues again
}

// A reader whose read transaction fails gives its scout keys back; they are read once the readers wake again.
TEST_CASE("certain readers: scout keys survive a failed read transaction", "[scout][prefetch]") {
    Store s{"scout_read_fail"};
    const auto a1 = addr(51), a2 = addr(52), a3 = addr(53);
    CertainPrefetch pool{*s.db, s.flat, 1};
    std::atomic<int> fails{0};
    std::atomic<bool> fail_reads{true};
    pool.begin_read_for_test = [&]() -> Result<HostDb::Txn> {
        if (fail_reads.load()) {
            fails.fetch_add(1);
            return std::unexpected(Error::kDbIo);
        }
        return s.db->begin_read_overlay();
    };
    REQUIRE(pool.scout_add(12, std::vector<CertainJob>{{WarmKey::account(a1), false}, {WarmKey::account(a2), false}}) == 2);
    REQUIRE(wait_for([&] { return fails.load() >= 1; }));
    std::this_thread::sleep_for(std::chrono::milliseconds{20});
    CHECK(fails.load() == 1);  // no retry storm: a failed read does not wake the readers
    CHECK(pool.stats().scout_n == 0);
    fail_reads.store(false);
    REQUIRE(pool.scout_add(12, std::vector<CertainJob>{{WarmKey::account(a3), false}}) == 1);  // wakes them
    REQUIRE(wait_for([&] { return pool.stats().scout_n >= 3; }));  // the two given back, and the new one
    CHECK(pool.finish(12).scout_n == 3);
}

// As the certain list: the chunk's reader is taken before its read transaction, so a head move between them leaves
// its fills stale and they are dropped.
TEST_CASE("certain readers: a head move after a scout chunk's reader is taken admits no stale row", "[scout][prefetch]") {
    Store s{"scout_head_move"};
    const auto a1 = addr(41), a2 = addr(42);
    CertainPrefetch pool{*s.db, s.flat, 1};
    pool.on_chunk_for_test = [&s] { s.flat.bump_epoch(); };
    const std::vector<CertainJob> jobs{{WarmKey::account(a1), false}, {WarmKey::account(a2), false}};
    REQUIRE(pool.scout_add(11, jobs) == 2);
    REQUIRE(wait_for([&] { return pool.stats().scout_n >= 2; }));
    CHECK(pool.finish(11).scout_n == 2);
    AccountRow row;
    CHECK(s.flat.reader().account(a2, row) == FlatCache::Hit::kMiss);
    CHECK(s.flat.stats().fill(FlatCache::Src::kBlock, FlatCache::Kind::kAccount, FlatCache::FillOut::kDropped) >= 1);
}

TEST_CASE("spec-scout auto: EWMA of the faulting reads' us per fault, clipped, with hysteresis and dwell", "[scout]") {
    constexpr uint32_t kOn = 1000;
    auto st = [](uint64_t p) { return ScoutAuto::unpack(p); };
    uint64_t p = scout_auto_step(0, 8'000'000, 8, kOn);  // the first sample seeds it; no dwell owed at start
    CHECK(st(p).ewma_us == 1000);
    CHECK(st(p).on);
    CHECK(st(scout_auto_step(p, 1'000'000, 7, kOn)).ewma_us == 1000);  // under 8 faults: kept
    // A calm drive: the EWMA falls below half at once, but the arm holds kDwell blocks.
    int held = 0;
    while (st(p).on) {
        p = scout_auto_step(p, 16 * 100'000, 16, kOn);
        ++held;
        REQUIRE(held < 200);
    }
    CHECK(held == static_cast<int>(ScoutAuto::kDwell));
    // One stalled block (18 ms a fault) is clipped at 2 on_us: the EWMA moves by at most on_us / 4, never on.
    for (int i = 0; i < 64; ++i) p = scout_auto_step(p, 16 * 100'000, 16, kOn);
    const uint32_t calm = st(p).ewma_us;
    p = scout_auto_step(p, 16 * 18'000'000, 16, kOn);
    CHECK(st(p).ewma_us <= calm + kOn / 4);
    CHECK_FALSE(st(p).on);
    // Between half and on_us: off stays off.
    for (int i = 0; i < 100; ++i) p = scout_auto_step(p, 16 * 800'000, 16, kOn);
    CHECK_FALSE(st(p).on);
    // A sustained slow drive turns it on, and a dip to the band above half keeps it on.
    for (int i = 0; i < 40; ++i) p = scout_auto_step(p, 16 * 3'000'000, 16, kOn);
    CHECK(st(p).on);
    for (int i = 0; i < 100; ++i) p = scout_auto_step(p, 16 * 600'000, 16, kOn);
    CHECK(st(p).on);
}

namespace {

const std::vector<Signer>& scout_signers() {
    static const std::vector<Signer> s{Signer{301}, Signer{302}, Signer{303}, Signer{304}};
    return s;
}

std::vector<evmc::address> scout_universe() {
    std::vector<evmc::address> u;
    for (const auto& s : scout_signers()) u.push_back(s.address);
    for (uint64_t i = 0; i < 6; ++i) u.push_back(addr(600 + i));
    u.push_back(addr(7));
    return u;
}

std::vector<silkworm::Withdrawal> scout_fund() {
    std::vector<silkworm::Withdrawal> w;
    for (const auto& s : scout_signers()) {
        const uint64_t i = w.size();
        w.push_back({i, 1000 + i, s.address, 1'000'000'000});
    }
    return w;
}

//! Transfers: signer k sends `per` in nonce order from `nonce[k]`, to recipients by `salt`.
std::vector<silkworm::Transaction> scout_txs(std::vector<uint64_t>& nonce, size_t per, uint64_t salt) {
    std::vector<silkworm::Transaction> txs;
    const auto& ss = scout_signers();
    for (size_t j = 0; j < per; ++j) {
        for (size_t k = 0; k < ss.size(); ++k) {
            const evmc::address to = (salt + j + k) % 3 == 0 ? ss[(k + 1) % ss.size()].address : addr(600 + (salt + k + j) % 6);
            txs.push_back(transfer(ss[k], nonce[k]++, to, 1 + salt + j));
        }
    }
    return txs;
}

auto scout_tune(BlockPipeline::Config::Scout mode) {
    return [mode](BlockPipeline::Config& pc) {
        pc.reuse_mode = 2;
        pc.prewarm_threads = 4;
        pc.flat_cache_bytes = 8u << 20;
        pc.spec_scout = mode;
    };
}

}  // namespace

// A reorg executes the new branch's blocks through the pipeline after an unwind: the scout runs on them, its readers
// fill only under the head their read transaction sees, and the node ends where a node that never scouted ends.
TEST_CASE("BlockPipeline with --spec-scout on: a reorg and back end on the branches' states", "[node][pipeline][scout]") {
    std::vector<uint64_t> nonce(scout_signers().size(), 0);
    const auto common = build_branch({}, std::vector<BlockSpec>{BlockSpec{scout_fund(), {}},
                                                                BlockSpec{{}, scout_txs(nonce, 2, 0)}});
    std::vector<uint64_t> nonce_a = nonce, nonce_b = nonce;
    const auto a = build_branch(common, std::vector<BlockSpec>{BlockSpec{{}, scout_txs(nonce_a, 2, 1)},
                                                               BlockSpec{{}, scout_txs(nonce_a, 1, 2)}});
    const auto b = build_branch(common, std::vector<BlockSpec>{BlockSpec{{}, scout_txs(nonce_b, 1, 5)},
                                                               BlockSpec{{}, scout_txs(nonce_b, 2, 7)}});
    const Reference ref_a{cat(common, a)};
    const Reference ref_b{cat(common, b)};
    const auto u = scout_universe();
    REQUIRE(ref_a.node.state(u) != ref_b.node.state(u));

    std::atomic<int> placeholders{0};
    std::atomic<bool> on_engine{false};
    const auto engine_thread = std::this_thread::get_id();
    BlockPipeline::TestHooks hooks;
    hooks.scout_placeholder_for_test = [&] {
        placeholders.fetch_add(1);
        if (std::this_thread::get_id() == engine_thread) on_engine.store(true);
    };
    Rig node{"scout_reorg", 8, false, 0, false, 1, 0, false, false, false, false, false,
             BlockPipeline::Config::Bal::kOn, 0, [&](BlockPipeline::Config& pc) {
                 scout_tune(BlockPipeline::Config::Scout::kOn)(pc);
                 pc.test_hooks = &hooks;
             }};
    feed(node, cat(common, a));
    CHECK(node.state(u) == ref_a.node.state(u));
    for (const auto& blk : b) REQUIRE(node.np(blk)["status"] == "ACCEPTED");
    CHECK(node.fcu(b.back().header.hash())["status"] == "VALID");
    node.settle();
    CHECK(node.head().hash == b.back().header.hash());
    CHECK(node.state(u) == ref_b.node.state(u));
    for (const auto& blk : b) CHECK(node.witness(blk.header.number) == ref_b.node.witness(blk.header.number));
    CHECK(node.fcu(a.back().header.hash())["status"] == "VALID");
    node.settle();
    CHECK(node.head().hash == a.back().header.hash());
    CHECK(node.state(u) == ref_a.node.state(u));
    for (const auto& blk : a) CHECK(node.witness(blk.header.number) == ref_a.node.witness(blk.header.number));
    CHECK(placeholders.load() > 0);  // the scout did run cold
    CHECK_FALSE(on_engine.load());   // and never on the engine thread
}

// --spec-scout random: each block's arm is a draw of its own salt, and the VALID line says which; the off arm
// carries no scout figures.
TEST_CASE("BlockPipeline with --spec-scout random: the VALID line names each block's arm", "[node][pipeline][scout]") {
    std::vector<uint64_t> nonce(scout_signers().size(), 0);
    std::vector<BlockSpec> specs{BlockSpec{scout_fund(), {}}};
    for (uint64_t k = 0; k < 6; ++k) specs.push_back(BlockSpec{{}, scout_txs(nonce, 1, k)});
    const auto blocks = build_branch({}, specs);
    const Reference ref{blocks};
    Rig node{"scout_random", 8, false, 0, false, 1, 0, false, false, false, false, false,
             BlockPipeline::Config::Bal::kOn, 0, scout_tune(BlockPipeline::Config::Scout::kRandom)};
    size_t on = 0, off = 0;
    for (const auto& blk : blocks) {
        CoutCapture cap;
        REQUIRE(node.np(blk)["status"] == "VALID");
        const auto lines = cap.lines_with("\"newPayload\":\"VALID\"");
        REQUIRE(lines.size() == 1);
        const bool arm = scout_arm(blk.header.number);
        INFO("block " << blk.header.number << " line " << lines[0]);
        CHECK(lines[0].find(arm ? "\"scout\":1" : "\"scout\":0") != std::string::npos);
        if (!arm) CHECK(lines[0].find("\"scout_runs\":0") != std::string::npos);
        ++(arm ? on : off);
    }
    node.settle();
    CHECK(node.state(scout_universe()) == ref.node.state(scout_universe()));
    CHECK(on > 0);
    CHECK(off > 0);
}
