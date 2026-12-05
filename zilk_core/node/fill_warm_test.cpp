// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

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

//! 8 GiB of headroom unless the test fakes otherwise.
FillWarm::Config cfg_with(const std::filesystem::path& cursor = {}) {
    FillWarm::Config c{};
    c.cursor_path = cursor.string();
    c.cgroup = [] {
        CgroupSample s;
        s.max_b = 16ull << 30;
        s.cur_b = 8ull << 30;
        return s;
    };
    return c;
}

}  // namespace

TEST_CASE("fillwarm ranks the warm record's codes first, then executed by count, each once", "[node][fillwarm]") {
    const auto c1 = word(1), c2 = word(2), c3 = word(3), c4 = word(4), c5 = word(5);
    const std::vector<evmc::bytes32> recorded{c2, c1, c2};  // a duplicate
    const std::vector<std::pair<evmc::bytes32, uint64_t>> executed{{c1, 7}, {c3, 5}, {c4, 5}, {c5, 1}};
    const auto ranked = FillWarm::rank_codes(recorded, executed);
    CHECK(ranked == std::vector<evmc::bytes32>{c2, c1, c3, c4, c5});  // the tie by hash
    CHECK(FillWarm::rank_codes({}, {}).empty());
}

TEST_CASE("fillwarm's headroom gate: memory.max - memory.current against the floor", "[node][fillwarm]") {
    CgroupSample s{};
    s.max_b = 16ull << 30;
    s.cur_b = 12ull << 30;
    CHECK(FillWarm::headroom_ok(s, 3ull << 30));  // 4 GiB free >= 3
    s.cur_b = 14ull << 30;
    CHECK(!FillWarm::headroom_ok(s, 3ull << 30));  // 2 GiB free
    s.cur_b = 12ull << 30;
    s.max_b = UINT64_MAX;  // "max": no limit
    CHECK(FillWarm::headroom_ok(s, 3ull << 30));
    s.max_b = 0;  // unreadable: no limit known
    CHECK(FillWarm::headroom_ok(s, 3ull << 30));
    s.max_b = 16ull << 30;
    CHECK(FillWarm::headroom_ok(s, 0));  // the gate off
    s.cur_b = 0;                         // no memory.current: refuse
    CHECK(!FillWarm::headroom_ok(s, 3ull << 30));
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
    CHECK(f.json().find(",\"fill\":{\"mib\":0,\"codes\":4,\"paused\":0}") == 0);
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

namespace {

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

TEST_CASE("fillwarm --fill-warm on leaves status, root and witness identical to off", "[node][fillwarm][pipeline]") {
    const auto blocks = common_chain();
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
        return n.run(blocks);
    }();
    CHECK(!off.empty());
    CHECK(on == off);
}

#endif  // HOST_EXEC
