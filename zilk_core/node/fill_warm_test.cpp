// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/data_byte_count.hpp>
#include <zilk_core/core/protocol/intrinsic_gas.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/node/fill_warm.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/host_db.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using silkworm::ByteView;

namespace {

std::unique_ptr<HostDb> open_db(const TempDb& t) {
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    o.retention = 8;
    auto db = HostDb::open(t.path, o);
    REQUIRE(db.has_value());
    return std::move(*db);
}

void put_codes(HostDb& db, int n) {
    auto w = db.begin_write();
    REQUIRE(w.has_value());
    const std::string body(64, '\x5a');
    const ByteView v{reinterpret_cast<const uint8_t*>(body.data()), body.size()};
    for (int i = 1; i <= n; ++i) REQUIRE(db.put_code(*w, word(static_cast<uint64_t>(i)), v).has_value());
    REQUIRE(w->commit().has_value());
}

//! 8 GiB of headroom unless the test fakes otherwise; the rate cap, the pressure
//! backoff and the quiet window are off (their own tests).
FillWarm::Config cfg_with(const std::filesystem::path& cursor = {}) {
    FillWarm::Config c{};
    c.cursor_path = cursor.string();
    c.mibps = 0;
    c.psi_max10 = 0;
    c.quiet_s = 0;
    c.max_bytes = 0;
    c.cgroup = [] {
        CgroupSample s;
        s.max_b = 16ull << 30;
        s.cur_b = 8ull << 30;
        return s;
    };
    return c;
}

// ---- a branch whose blocks execute contract code -------------------------------------------------
//
// bal_recorder_test's init contract: SSTORE(1,2), then returns a 4-byte runtime
// (PUSH1 1, SLOAD, STOP) that a call executes. Gas per transaction is known
// ahead, so a block seals with a probe for the root.

const Bytes kInitCode = *silkworm::from_hex("6002600155636001540060005260046" "01cf3");
constexpr uint64_t kInitExecGas = 22'124 + 4 * 200;
constexpr uint64_t kCallGas = 21'000 + 3 + 2'100;

uint64_t deploy_gas(const silkworm::Transaction& t) {
    return static_cast<uint64_t>(silkworm::protocol::intrinsic_gas(
               t, EVMC_CANCUN, zilkworm::count_nonzero_bytes(t.data))) + kInitExecGas;
}

silkworm::Transaction code_tx(const Signer& from, uint64_t nonce, std::optional<evmc::address> to,
                                 uint64_t gas_limit, Bytes data = {}) {
    silkworm::Transaction t;
    t.type = silkworm::TransactionType::kDynamicFee;
    t.chain_id = intx::uint256{1337};
    t.nonce = nonce;
    t.max_priority_fee_per_gas = 1'000'000'000ull;
    t.max_fee_per_gas = 50'000'000'000ull;
    t.gas_limit = gas_limit;
    t.to = to;
    t.set_data(std::move(data));
    from.sign(t);
    return t;
}

//! make_block with each transaction's own gas (fork_test::make_block charges 21,000).
silkworm::Block make_gas_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> ws,
                                std::vector<silkworm::Transaction> txs, const std::vector<uint64_t>& gas,
                                const evmc::bytes32& state_root) {
    REQUIRE(gas.size() == txs.size());
    silkworm::Block b = make_block(parent, std::move(ws), std::move(txs), state_root);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        cumulative += gas[i];
        silkworm::Receipt r;
        r.type = b.transactions[i].type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    b.header.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    b.header.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    return b;
}

silkworm::Withdrawal pay(uint64_t index, const evmc::address& to, uint64_t gwei) {
    silkworm::Withdrawal w;
    w.index = index;
    w.validator_index = 1000 + index;
    w.address = to;
    w.amount = gwei;
    return w;
}

//! Blocks 2 (a withdrawal funds alice), 3 (deploy the init code), 4 (call the
//! contract, which reads the code row block 3's commit wrote).
std::vector<silkworm::Block> code_branch(const Signer& alice) {
    Rig oracle{"fw_code_oracle", 512};
    std::vector<silkworm::Block> out;
    auto parent = base_header();
    const auto seal = [&](std::vector<silkworm::Withdrawal> ws, std::vector<silkworm::Transaction> txs,
                         std::vector<uint64_t> gas) {
        auto probe = oracle.pipe->execute(make_gas_block(parent, ws, txs, gas, evmc::bytes32{}));
        INFO("block " << parent.number + 1 << ": " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");  // anything else: the gas or the store is wrong
        auto b = make_gas_block(parent, std::move(ws), std::move(txs), gas, probe.state_root);
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        parent = b.header;
        out.push_back(b);
    };
    seal({pay(1, alice.address, 10'000'000'000)}, {}, {});
    const auto deploy = code_tx(alice, 0, std::nullopt, 200'000, kInitCode);
    seal({}, {deploy}, {deploy_gas(deploy)});
    const auto call = code_tx(alice, 1, silkworm::create_address(alice.address, 0), 50'000);
    seal({}, {call}, {kCallGas});
    return out;
}

//! A node with the pipeline the test asks for; blocks run with the commit landed.
struct FillNode {
    TempDb tmp;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;

    explicit FillNode(const char* tag, bool fill) : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        o.retention = 8;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        {
            BlockWriteSet ws{};
            ws.number = 1;
            ws.header = base_header();
            ws.block_hash = ws.header.hash();
            ws.state_root = ws.header.state_root;
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";
        pc.emit_witness = true;
        pc.async_commit = false;
        pc.fill_warm = fill;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
    }

    //! status:state_root per block, then each block's witness.
    std::string run(const std::vector<silkworm::Block>& blocks) {
        std::string s;
        for (const auto& b : blocks) {
            const auto o = pipe->execute(silkworm::Block{b});
            REQUIRE(o.status == BlockPipeline::Outcome::Status::kValid);
            s += hex32(o.state_root) + ";";
        }
        REQUIRE(pipe->sync().has_value());
        FillWarm::flush_this_thread();  // the calling thread's code notes
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        for (const auto& b : blocks) {  // a real witness each, not "" on both sides
            const auto w = db->get_witness(*rt, b.header.number);
            REQUIRE(w.has_value());
            REQUIRE(!w->empty());
            s += silkworm::to_hex(ByteView{*w}) + ";";
        }
        return s;
    }
};

}  // namespace

TEST_CASE("fillwarm ranks the warm record's codes first, then executed by count, each once", "[node][fillwarm]") {
    const auto c1 = word(1), c2 = word(2), c3 = word(3), c4 = word(4), c5 = word(5);
    const std::vector<evmc::bytes32> recorded{c2, c1, c2};  // a duplicate
    const std::vector<std::pair<evmc::bytes32, uint64_t>> executed{{c1, 7}, {c3, 5}, {c4, 5}, {c5, 1}};
    const auto ranked = FillWarm::rank_codes(recorded, executed);
    CHECK(ranked == std::vector<evmc::bytes32>{c2, c1, c3, c4, c5});  // the tie by hash
    CHECK(FillWarm::rank_codes({}, {}).empty());
}

TEST_CASE("fillwarm's headroom gate: the container first, then the host's MemAvailable", "[node][fillwarm]") {
    CgroupSample s{};
    s.max_b = 16ull << 30;
    s.cur_b = 12ull << 30;
    CHECK(FillWarm::headroom_ok(s, std::nullopt, 3ull << 30));  // 4 GiB free >= 3
    s.cur_b = 14ull << 30;
    CHECK(!FillWarm::headroom_ok(s, std::nullopt, 3ull << 30));  // 2 GiB free
    s.max_b = UINT64_MAX;  // no numeric limit: MemAvailable decides
    CHECK(FillWarm::headroom_ok(s, uint64_t{8} << 30, 3ull << 30));
    CHECK(!FillWarm::headroom_ok(s, uint64_t{1} << 30, 3ull << 30));
    s.max_b = 0;
    CHECK(FillWarm::headroom_ok(s, uint64_t{8} << 30, 3ull << 30));
    s.max_b = 16ull << 30;  // numeric max, no readable current (cgroup v1): MemAvailable too
    s.cur_b = 0;
    CHECK(!FillWarm::headroom_ok(s, uint64_t{1} << 30, 3ull << 30));
    CHECK(FillWarm::headroom_ok(s, std::nullopt, 3ull << 30));  // neither source: open
    CHECK(FillWarm::headroom_ok(s, std::nullopt, 0));           // the gate off
}

TEST_CASE("fillwarm falls back to /proc/meminfo MemAvailable without a numeric limit", "[node][fillwarm]") {
    TempDb tmp{"fw_memavail"};
    TempDir root;
    auto db = open_db(tmp);
    put_codes(*db, 2);
    std::filesystem::create_directories(root.path / "proc");
    auto cfg = cfg_with();
    cfg.cgroup = [] {
        CgroupSample s;
        s.max_b = UINT64_MAX;
        return s;
    };
    cfg.mem_root = root.path.string();
    std::ofstream{root.path / "proc/meminfo"} << "MemAvailable: 1048576 kB\n";  // 1 GiB < 3
    FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(2) == 0);
    CHECK(f.stats().paused);
    std::ofstream{root.path / "proc/meminfo"} << "MemAvailable: 8388608 kB\n";  // 8 GiB
    CHECK(f.fill_some(2) == 2);
    CHECK(!f.stats().paused);
    f.stop();
}

TEST_CASE("fillwarm fills recorded, then executed, then the table, no code twice", "[node][fillwarm]") {
    TempDb tmp{"fw_order"};
    auto db = open_db(tmp);
    put_codes(*db, 8);
    std::vector<evmc::bytes32> seen;
    FillWarm f{*db, cfg_with(), nullptr, nullptr, {word(2), word(1)}, /*start_thread=*/false};
    f.on_touch_for_test = [&](const evmc::bytes32& h) { seen.push_back(h); };
    f.note_code(word(3));
    f.note_code(word(3));
    f.note_code(word(4));
    f.note_code(word(1));  // recorded: one place only
    CHECK(f.fill_some(8) == 8);
    CHECK(seen == std::vector<evmc::bytes32>{word(2), word(1), word(3), word(4), word(5), word(6), word(7), word(8)});
    f.stop();
}

TEST_CASE("fillwarm pauses without headroom or during a payload and resumes", "[node][fillwarm]") {
    TempDb tmp{"fw_pause"};
    auto db = open_db(tmp);
    put_codes(*db, 4);
    std::atomic<bool> tight{true}, busy{false};
    auto cfg = cfg_with();
    cfg.cgroup = [&] {
        CgroupSample s;
        s.max_b = 16ull << 30;
        s.cur_b = tight ? (15ull << 30) : (8ull << 30);  // 1 GiB free vs 8
        return s;
    };
    FillWarm f{*db, cfg, &busy, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(4) == 0);
    CHECK(f.stats().paused);
    tight = false;
    busy = true;
    CHECK(f.fill_some(4) == 0);
    CHECK(f.stats().paused);
    busy = false;
    CHECK(f.fill_some(4) == 4);
    CHECK(!f.stats().paused);
    CHECK(f.json().find(",\"fill\":{\"mib\":0,\"codes\":4,\"paused\":0,") == 0);
    f.stop();
}

TEST_CASE("fillwarm --fill-warm-mibps is a one-second token bucket, a fake clock", "[node][fillwarm]") {
    TempDb tmp{"fw_rate"};
    auto db = open_db(tmp);
    put_codes(*db, 2);  // 64 B a value: one page each, 8 KiB a batch
    using Clock = std::chrono::steady_clock;
    auto clock = std::make_shared<Clock::time_point>(Clock::time_point{} + std::chrono::seconds(1000));
    std::chrono::milliseconds slept{0};
    auto cfg = cfg_with();
    cfg.mibps = 8192.0 / (1 << 20);  // 8 KiB a second: one batch is the whole burst
    cfg.now = [clock] { return *clock; };
    cfg.sleep = [clock, &slept](std::chrono::milliseconds ms) {
        slept += ms;
        *clock += ms;  // a faithful sleep: the bucket refills by the time it took
        return ms;
    };
    FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(2) == 2);  // a fresh bucket holds the burst: the first batch is free
    CHECK(slept == std::chrono::milliseconds(0));
    CHECK(f.fill_some(2) == 2);  // then one second of the rate a batch
    CHECK(slept >= std::chrono::milliseconds(900));
    CHECK(slept <= std::chrono::milliseconds(1100));
    CHECK(f.stats().throttled_ms == static_cast<uint64_t>(slept.count()));
    CHECK(f.json().find("\"throttled_ms\":") != std::string::npos);
    // 60 s paused: the bucket refills to the burst, not 60 s of credit
    *clock += std::chrono::seconds(60);
    const auto t0 = *clock;
    uint64_t bytes = 0;
    while (*clock - t0 < std::chrono::seconds(10)) {
        CHECK(f.fill_some(2) == 2);
        bytes += 2 * 4096;  // two pages a batch
    }
    CHECK(bytes <= 10 * 8192 + 8192);  // the next 10 s: rate*10 s + the one-second burst
    f.stop();
}

TEST_CASE("fillwarm an interrupted rate wait resumes the remainder, a fake clock", "[node][fillwarm]") {
    TempDb tmp{"fw_rate_cut"};
    auto db = open_db(tmp);
    put_codes(*db, 2);  // 8 KiB a batch
    using Clock = std::chrono::steady_clock;
    auto clock = std::make_shared<Clock::time_point>(Clock::time_point{} + std::chrono::seconds(1000));
    std::chrono::milliseconds slept{0}, last_request{0};
    bool cut = true;
    auto cfg = cfg_with();
    cfg.mibps = 8192.0 / (1 << 20);  // 8 KiB a second: one batch is one second
    cfg.now = [clock] { return *clock; };
    cfg.sleep = [clock, &slept, &last_request, &cut](std::chrono::milliseconds ms) {
        last_request = ms;
        const auto took = cut ? ms / 2 : ms;  // the first wait is cut by a payload at half
        cut = false;
        slept += took;
        *clock += took;
        return took;
    };
    FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(2) == 2);   // the burst is free
    CHECK(f.fill_some(2) == 2);   // one second asked, half slept
    CHECK(last_request >= std::chrono::milliseconds(900));
    CHECK(slept >= std::chrono::milliseconds(450));
    CHECK(f.fill_some(2) == 2);   // the remaining half plus the new batch: ~1.5 s, not 1 s again
    CHECK(last_request >= std::chrono::milliseconds(1400));
    CHECK(last_request <= std::chrono::milliseconds(1600));
    CHECK(f.stats().throttled_ms == static_cast<uint64_t>(slept.count()));  // the meter counts what it slept
    f.stop();
}

TEST_CASE("fillwarm --fill-warm-max-gib is per process start, the cursor position persists",
          "[node][fillwarm]") {
    TempDb tmp{"fw_budget_restart"};
    TempDir dir;
    auto db = open_db(tmp);
    put_codes(*db, 4);
    const auto cursor = dir.path / "fill.cursor";
    auto cfg = cfg_with(cursor);
    cfg.max_bytes = 2 * 4096;  // two pages = two codes
    std::vector<evmc::bytes32> first, second;
    {
        FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
        f.on_touch_for_test = [&](const evmc::bytes32& h) { first.push_back(h); };
        CHECK(f.fill_some(4) == 2);
        CHECK(f.fill_some(4) == 0);  // the round budget is spent
        f.stop();
    }
    {
        FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
        f.on_touch_for_test = [&](const evmc::bytes32& h) { second.push_back(h); };
        CHECK(f.fill_some(4) == 2);  // a fresh start: the full budget again, at the cursor
        f.stop();
    }
    CHECK(first == std::vector<evmc::bytes32>{word(1), word(2)});
    CHECK(second == std::vector<evmc::bytes32>{word(3), word(4)});  // not the top: the position persisted
}

TEST_CASE("fillwarm --fill-warm-max-gib stops the fill, the ranked codes first", "[node][fillwarm]") {
    TempDb tmp{"fw_budget"};
    auto db = open_db(tmp);
    put_codes(*db, 8);
    auto cfg = cfg_with();
    cfg.max_bytes = 2 * 4096;  // two pages = two codes
    FillWarm f{*db, cfg, nullptr, nullptr, {word(2)}, /*start_thread=*/false};
    std::vector<evmc::bytes32> seen;
    f.on_touch_for_test = [&](const evmc::bytes32& h) { seen.push_back(h); };
    CHECK(f.fill_some(8) == 2);
    CHECK(seen == std::vector<evmc::bytes32>{word(2), word(1)});  // the recorded code first, then the table's first
    CHECK(f.fill_some(8) == 0);  // the budget is spent: done until restart
    CHECK(f.json().find("\"budget_left_mib\":0") != std::string::npos);
    f.stop();
}

TEST_CASE("fillwarm backs off on the cgroup's io.pressure, /proc as the fallback", "[node][fillwarm]") {
    TempDb tmp{"fw_psi"};
    TempDir root;
    auto db = open_db(tmp);
    put_codes(*db, 2);
    std::filesystem::create_directories(root.path / "proc/pressure");
    std::filesystem::create_directories(root.path / "proc/self");
    std::filesystem::create_directories(root.path / "sys/fs/cgroup/t");
    std::ofstream{root.path / "proc/self/cgroup"} << "0::/t\n";
    std::ofstream{root.path / "proc/pressure/io"} << "some avg10=1.00 avg60=0.00 avg300=0.00 total=1\n";
    std::ofstream{root.path / "sys/fs/cgroup/t/io.pressure"} << "some avg10=9.00 avg60=0.00 avg300=0.00 total=1\n";
    auto cfg = cfg_with();
    cfg.mem_root = root.path.string();
    cfg.psi_max10 = 5;
    FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(2) == 0);  // the cgroup's 9% decides over /proc's 1%
    CHECK(f.stats().paused);
    std::filesystem::remove(root.path / "sys/fs/cgroup/t/io.pressure");
    CHECK(f.fill_some(2) == 2);  // no cgroup file: /proc/pressure/io's 1%
    CHECK(!f.stats().paused);
    std::filesystem::remove(root.path / "proc/pressure/io");
    CHECK(f.fill_some(2) == 0);  // neither readable: no blind reads
    CHECK(f.stats().paused);
    std::ofstream{root.path / "proc/pressure/io"} << "some avg10=1.00 avg60=0.00 avg300=0.00 total=1\n";
    CHECK(f.fill_some(2) == 2);  // readable again, cool: fills
    CHECK(!f.stats().paused);
    f.stop();
}

TEST_CASE("fillwarm waits the quiet window after a payload, a fake clock", "[node][fillwarm]") {
    TempDb tmp{"fw_quiet"};
    auto db = open_db(tmp);
    put_codes(*db, 2);
    std::atomic<bool> busy{false};
    using Clock = std::chrono::steady_clock;
    auto clock = std::make_shared<Clock::time_point>(Clock::time_point{} + std::chrono::seconds(1000));
    auto cfg = cfg_with();
    cfg.quiet_s = 2;
    cfg.now = [clock] { return *clock; };
    FillWarm f{*db, cfg, &busy, nullptr, {}, /*start_thread=*/false};
    CHECK(f.fill_some(2) == 2);  // a fresh start is quiet
    busy = true;
    CHECK(f.fill_some(2) == 0);
    CHECK(f.stats().paused);
    busy = false;
    *clock += std::chrono::milliseconds(500);
    CHECK(f.fill_some(2) == 0);  // 0.5 s after the payload
    *clock += std::chrono::seconds(2);
    CHECK(f.fill_some(2) == 2);  // 2.5 s: quiet again
    f.stop();
}

TEST_CASE("fillwarm resumes the table from the persisted cursor", "[node][fillwarm]") {
    TempDb tmp{"fw_cursor"};
    TempDir dir;
    auto db = open_db(tmp);
    put_codes(*db, 10);
    const auto cursor = dir.path / "fill.cursor";
    std::vector<evmc::bytes32> first, second;
    {
        auto cfg = cfg_with(cursor);
        cfg.batch_keys = 4;
        FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
        f.on_touch_for_test = [&](const evmc::bytes32& h) { first.push_back(h); };
        CHECK(f.fill_some(4) == 4);
        f.persist_cursor();
        f.stop();
    }
    CHECK(std::filesystem::exists(cursor));
    CHECK(first == std::vector<evmc::bytes32>{word(1), word(2), word(3), word(4)});
    {
        auto cfg = cfg_with(cursor);
        cfg.batch_keys = 4;
        FillWarm f{*db, cfg, nullptr, nullptr, {}, /*start_thread=*/false};
        f.on_touch_for_test = [&](const evmc::bytes32& h) { second.push_back(h); };
        CHECK(f.fill_some(4) == 4);  // continues after word(4), not from the top
        f.stop();
    }
    CHECK(second == std::vector<evmc::bytes32>{word(5), word(6), word(7), word(8)});
}

TEST_CASE("fillwarm the hook's batches from many threads are counted exactly once", "[node][fillwarm][race]") {
    TempDb tmp{"fw_flush"};
    auto db = open_db(tmp);
    put_codes(*db, 4);
    FillWarm f{*db, cfg_with(), nullptr, nullptr, {}, /*start_thread=*/true};
    const evmc::bytes32 h = word(2);
    constexpr int kThreads = 2, kNotes = 1000;
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t)
        ts.emplace_back([h] {
            for (int i = 0; i < kNotes; ++i) fill_note_code(h);
        });
    for (auto& t : ts) t.join();  // thread exit flushes the per-thread buffers
    f.stop();
    CHECK(f.exec_count_for_test(h) == uint64_t{kThreads} * kNotes);
}

TEST_CASE("fillwarm drains the hook's batches while paused, nothing lost to the queue cap",
          "[node][fillwarm][race]") {
    TempDb tmp{"fw_pausedrain"};
    auto db = open_db(tmp);
    put_codes(*db, 2);
    std::atomic<bool> busy{true};
    FillWarm f{*db, cfg_with(), &busy, nullptr, {}, /*start_thread=*/false};
    const evmc::bytes32 h = word(2);
    constexpr int kBatches = 100, kNotes = 256;  // the queue caps at 64 batches
    for (int b = 0; b < kBatches; ++b) {
        for (int i = 0; i < kNotes; ++i) fill_note_code(h);
        FillWarm::flush_this_thread();
        CHECK(f.fill_some(2) == 0);  // paused: still drains
    }
    CHECK(f.exec_count_for_test(h) == uint64_t{kBatches} * kNotes);
    busy = false;
    CHECK(f.fill_some(2) == 2);
    f.stop();
}

TEST_CASE("fillwarm the hook's per-call cost, off and on", "[node][fillwarm]") {
    constexpr int kN = 200'000;
    const auto h = word(99);
    const auto bench = [&] {
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < kN; ++i) fill_note_code(h);
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count();
        return static_cast<double>(ns) / kN;
    };
    const double off_ns = bench();
    TempDb tmp{"fw_bench"};
    auto db = open_db(tmp);
    put_codes(*db, 2);
    // No worker thread: the figure is the hook's own cost (a live fill's CPU
    // would sit inside the measurement, worst of all under TSAN).
    FillWarm f{*db, cfg_with(), nullptr, nullptr, {}, /*start_thread=*/false};
    const double on_ns = bench();
    f.stop();
    INFO("fill_note_code: off " << off_ns << " ns/call, on " << on_ns << " ns/call");
    CHECK(off_ns < 1000.0);   // one atomic load
    CHECK(on_ns < 10000.0);   // a TLS push, one lock-free publish per 256 (TSAN inflates both)
}

TEST_CASE("fillwarm --fill-warm on leaves status, root and witness identical to off", "[node][fillwarm][pipeline]") {
    const Signer alice{1};
    const auto blocks = code_branch(alice);  // blocks 2-4: fund, deploy the code, call it
    const auto off = [&] {
        FillNode n{"fw_off", false};
        CHECK(n.pipe->fill_warm_for_test() == nullptr);
        CHECK(n.pipe->fill_json().empty());
        return n.run(blocks);
    }();
    const auto on = [&] {
        FillNode n{"fw_on", true};
        REQUIRE(n.pipe->fill_warm_for_test() != nullptr);
        CHECK(n.pipe->fill_json().find(",\"fill\":{\"mib\":") == 0);
        const auto s = n.run(blocks);
        auto rt = n.db->begin_read();
        REQUIRE(rt.has_value());
        const auto row = n.db->get_account(*rt, silkworm::create_address(alice.address, 0));
        REQUIRE(row.has_value());
        // the call read the contract's code through the hook
        CHECK(n.pipe->fill_warm_for_test()->exec_count_for_test(row->code_hash) > 0);
        return s;
    }();
    CHECK(!off.empty());
    CHECK(on == off);
}

#endif  // HOST_EXEC
