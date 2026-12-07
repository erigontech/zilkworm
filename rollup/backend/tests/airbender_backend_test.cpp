// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>

#include <nlohmann/json.hpp>

#include "airbender_backend.hpp"
#include "airbender_resident.hpp"
#include "hex.hpp"
#include "mock_backend.hpp"
#include "proof_store.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

struct Fixture {
    fs::path d;
    BackendConfig cfg;
    std::shared_ptr<AirbenderResident> res;
    fs::path slots, mfbd;
    uint64_t block = 0;
    std::atomic<int> spawned{0}, exited{0};

    explicit Fixture(const std::string& name, std::chrono::seconds idle = std::chrono::seconds(60)) {
        d = fs::path(ROLLUP_TEST_TMP) / name;
        fs::remove_all(d);
        fs::create_directories(d);
        std::ofstream(d / "guest.bin") << "guest";
        std::ofstream(d / "vk.bin") << "vk";
        std::ofstream(d / "w.mfbd") << "MFBD";
        mfbd = d / "w.mfbd";
        cfg.airbender_bin = ROLLUP_FAKE_AIRBENDER;
        cfg.airbender_guest = d / "guest";
        cfg.airbender_vk = d / "vk.bin";
        cfg.work_dir = d / "work";
        cfg.airbender_timeout = std::chrono::seconds(30);
        cfg.version_cache = std::make_shared<VersionCache>();
        std::ifstream vin(ROLLUP_VECTORS_PATH);
        const json v = json::parse(vin);
        for (const auto& l : v["block_proofs"])
            if (l["name"] == "L1") {
                slots = d / "slots.hex";
                std::ofstream(slots) << l["stream_hex"].get<std::string>();
                auto s = read_slots_file(slots);
                REQUIRE(s);
                const auto r = decode(*s, cfg.chain_id);
                block = r->terminal.number;
                fs::create_directories(d / "hashes");
                std::ofstream(d / "hashes" / std::to_string(block)) << to_hex(r->terminal.hash);
            }
        REQUIRE(block != 0);
        cfg.airbender_env = {"FSV_DIR=/fsv/here", "FAKE_AB_LOG=" + (d / "ab.log").string()};
        setenv("FAKE_AB_LOG", (d / "ab.log").c_str(), 1);
        setenv("FAKE_AB_HASH_DIR", (d / "hashes").c_str(), 1);
        unsetenv("FAKE_AB_REAL");
        unsetenv("FAKE_AB_FAIL_BLOCK");
        res = std::make_shared<AirbenderResident>(airbender_argv(cfg, d / "in", d / "out", "1"),
                                                  std::vector<std::string>{"CUDA_VISIBLE_DEVICES=1", "CUDA_DEVICE_ORDER=PCI_BUS_ID", "FSV_DIR=/fsv/here"},
                                                  idle, d / "in", d / "out", d / "resident.log");
        res->set_lifecycle([this] { ++spawned; }, [this] { ++exited; });
        cfg.airbender_resident = res;
    }
    ~Fixture() {
        res.reset();
        unsetenv("FAKE_AB_LOG");
        unsetenv("FAKE_AB_HASH_DIR");
        unsetenv("FAKE_AB_REAL");
        unsetenv("FAKE_AB_FAIL_BLOCK");
    }
    Result<ProofArtifact> prove() {
        auto be = make_backend("airbender", cfg);
        REQUIRE(be);
        BlockInput li;
        li.block_number = block;
        li.slots_file = slots;
        li.mfbd = mfbd;
        return (*be)->prove_block(li);
    }
};

}  // namespace

TEST_CASE("airbender backend: a block proof from the resident prover", "[airbender]") {
    Fixture fx("ab_happy");
    auto be = make_backend("airbender", fx.cfg);
    REQUIRE(be);
    CHECK((*be)->tool().starts_with("z6m_prover_airbender "));
    CHECK(is_real_tool((*be)->tool()));
    auto a = fx.prove();
    REQUIRE(a);
    CHECK(a->backend == "airbender");
    CHECK(is_real_tool(a->tool));
    CHECK(a->kind == ArtifactKind::block);
    CHECK(a->verified == true);
    CHECK(a->block_hash.size() == 66);
    CHECK(a->proof_bytes == 2048);
    CHECK(a->prove_ms == 11);
    CHECK(a->gpu == 1);
    CHECK(a->timing.at("cycles") == 1000);
    CHECK(slurp(a->sidecars.at("airbender.json")).find("\"event\":\"proof\"") != std::string::npos);
    const std::string log = slurp(fx.d / "ab.log");
    CHECK(log.find("cuda=1 order=PCI_BUS_ID label=1 fsv=/fsv/here") != std::string::npos);
    // A second block reuses the process.
    auto b = fx.prove();
    REQUIRE(b);
    CHECK(fx.res->spawns() == 1);
    CHECK(fx.spawned == 1);
    // The store keeps the airbender fields.
    ProofStore store(fx.d / "store", fx.cfg.chain_id);
    auto saved = store.save(*a);
    REQUIRE(saved);
    auto loaded = store.load("airbender", Stage::block, fx.block - 1, fx.block);
    REQUIRE(loaded);
    CHECK(loaded->block_hash == a->block_hash);
    CHECK(loaded->verified == true);
}

TEST_CASE("airbender backend: a proven hash that differs from the block proof publics is refused", "[airbender]") {
    Fixture fx("ab_hash");
    std::ofstream(fx.d / "hashes" / std::to_string(fx.block)) << "0x" << std::string(64, 'a');
    auto a = fx.prove();
    REQUIRE(!a);
    CHECK(a.error().message.find("block proof publics end at") != std::string::npos);
}

TEST_CASE("airbender backend: an event that is not real makes a fake-tagged artifact", "[airbender]") {
    Fixture fx("ab_notreal");
    setenv("FAKE_AB_REAL", "0", 1);
    auto a = fx.prove();
    REQUIRE(a);
    CHECK(!is_real_tool(a->tool));
}

TEST_CASE("airbender backend: a failed event is an error", "[airbender]") {
    Fixture fx("ab_failed");
    setenv("FAKE_AB_FAIL_BLOCK", std::to_string(fx.block).c_str(), 1);
    fx.res->stop();
    auto a = fx.prove();
    REQUIRE(!a);
    CHECK(a.error().message.find("preflight: fake failure") != std::string::npos);
}

TEST_CASE("airbender backend: fold, wrap and verify refuse", "[airbender]") {
    Fixture fx("ab_refuse");
    auto a = fx.prove();
    REQUIRE(a);
    auto be = make_backend("airbender", fx.cfg);
    REQUIRE(be);
    const auto f = (*be)->fold(*a, *a);
    REQUIRE(!f);
    CHECK(f.error().message == "airbender produces block proofs only");
    const auto w = (*be)->wrap(*a, "pilfflonk");
    REQUIRE(!w);
    CHECK(w.error().message == "airbender produces block proofs only");
    const auto v = (*be)->verify(*a);
    REQUIRE(!v);
    CHECK(v.error().message == "airbender produces block proofs only");
}

TEST_CASE("airbender backend: configuration errors", "[airbender]") {
    Fixture fx("ab_config");
    BackendConfig c = fx.cfg;
    c.airbender_vk = fx.d / "missing";
    CHECK(!make_backend("airbender", c));
    c = fx.cfg;
    c.airbender_resident.reset();
    auto be = make_backend("airbender", c);
    REQUIRE(be);
    BlockInput li;
    li.slots_file = fx.slots;
    li.mfbd = fx.mfbd;
    CHECK(!(*be)->prove_block(li));
    li.mfbd.clear();
}

TEST_CASE("airbender resident: idle stop releases, the next block respawns", "[airbender]") {
    Fixture fx("ab_idle", std::chrono::seconds(1));
    auto a = fx.prove();
    REQUIRE(a);
    CHECK(fx.res->pid().has_value());
    for (int i = 0; i < 100 && fx.res->pid(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(!fx.res->pid().has_value());
    CHECK(fx.exited == 1);
    CHECK(slurp(fx.d / "ab.log").find("stop pid=") != std::string::npos);
    auto b = fx.prove();
    REQUIRE(b);
    CHECK(fx.res->spawns() == 2);
    fx.res->stop();
    CHECK(!fx.res->pid().has_value());
    CHECK(fx.exited == 2);
}

TEST_CASE("airbender resident: a dead prover is restarted once, then reported", "[airbender]") {
    Fixture fx("ab_dead");
    auto a = fx.prove();
    REQUIRE(a);
    kill(*fx.res->pid(), SIGKILL);
    auto b = fx.prove();
    REQUIRE(b);
    CHECK(fx.res->spawns() == 2);
    fx.cfg.airbender_bin = fx.d / "nope";
    AirbenderResident bad({(fx.d / "nope").string()}, {}, std::chrono::seconds(60), fx.d / "in2", fx.d / "out2", fx.d / "bad.log");
    auto r = bad.run(1, fx.mfbd, std::chrono::seconds(5), {});
    REQUIRE(!r);
    CHECK(r.error().find("died") != std::string::npos);
}
