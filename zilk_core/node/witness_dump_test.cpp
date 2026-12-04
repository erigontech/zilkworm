// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --witness-dump-dir: the files match GET /witness/<n>, the index, the keep limit, a reorg.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/fork_test_util.hpp>
#include <zilk_core/node/witness_dump.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using nlohmann::json;

namespace {

std::string slurp(const std::filesystem::path& p) {
    std::ifstream f{p, std::ios::binary};
    return {std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
}

std::vector<json> index_lines(const std::filesystem::path& dir) {
    std::vector<json> out;
    std::ifstream f{dir / "index.jsonl"};
    for (std::string line; std::getline(f, line);) out.push_back(json::parse(line));
    return out;
}

std::string served(DiffApi& api, uint64_t n) {
    const auto r = api.get("/witness/" + std::to_string(n));
    REQUIRE(r.has_value());
    return r->body;
}

evmc::bytes32 hash_in(const std::string& mfbd) {
    const auto b = witness_block(ByteView{reinterpret_cast<const uint8_t*>(mfbd.data()), mfbd.size()});
    REQUIRE(b.has_value());
    return b->hash;
}

size_t mfbd_files(const std::filesystem::path& dir) {
    size_t n = 0;
    for (const auto& e : std::filesystem::directory_iterator{dir}) {
        const auto name = e.path().filename().string();
        CHECK_FALSE(name.ends_with(".tmp"));
        if (e.path().extension() == ".mfbd") ++n;
    }
    return n;
}

}  // namespace

TEST_CASE("witness dump: files match the served witness, are indexed, and a reorg replaces one",
          "[node][witness][witness-dump]") {
    const bool async = GENERATE(false, true);
    const bool defer = GENERATE(true, false);
    CAPTURE(async, defer);
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100)});
    const auto b = build_branch(common, {pay(5, 3, 200)});

    TempDir dump;
    TempDir cache;
    Rig node{"wdump", 8, async, /*keep_witness=*/16, false, 1, 0, false, false, false, defer, false,
             BlockPipeline::Config::Bal::kOn, /*fixed_off_path=*/0, dump.path};
    DiffApi api{*node.db, DiffApiConfig{.cache_dir = cache.path}};
    api.set_witness_source([&node](uint64_t n) { return node.pipe->witness(n); });

    feed(node, common);
    REQUIRE(node.np(a[0])["status"] == "VALID");
    node.settle();

    std::vector<silkworm::Block> chain = common;
    chain.push_back(a[0]);
    for (const auto& blk : chain) {
        const uint64_t n = blk.header.number;
        const std::string file = slurp(dump.path / (std::to_string(n) + ".mfbd"));
        CHECK_FALSE(file.empty());
        CHECK(file == served(api, n));
        CHECK(hash_in(file) == blk.header.hash());
    }
    CHECK(mfbd_files(dump.path) == chain.size());
    {
        const auto lines = index_lines(dump.path);
        REQUIRE(lines.size() == chain.size());
        for (size_t i = 0; i < chain.size(); ++i) {
            const auto& l = lines[i];
            CHECK(l["block"] == chain[i].header.number);
            CHECK(l["hash"] == hex32(chain[i].header.hash()));
            CHECK(l["bytes"].get<size_t>() ==
                  std::filesystem::file_size(dump.path / (std::to_string(chain[i].header.number) + ".mfbd")));
            CHECK(l.contains("asm_us"));
            CHECK(l.contains("dump_us"));
            CHECK(l["unix_ms"].get<uint64_t>() > 0);
        }
    }

    // The reorg re-executes height 5: its file now holds B's witness, and the index says so.
    REQUIRE(node.np(b[0])["status"] == "ACCEPTED");
    REQUIRE(node.fcu(b[0].header.hash())["status"] == "VALID");
    node.settle();
    const std::string file5 = slurp(dump.path / "5.mfbd");
    CHECK(hash_in(file5) == b[0].header.hash());
    CHECK(file5 == served(api, 5));
    CHECK(mfbd_files(dump.path) == chain.size());
    const auto lines = index_lines(dump.path);
    REQUIRE(lines.size() == chain.size() + 1);
    CHECK(lines.back()["block"] == 5);
    CHECK(lines.back()["hash"] == hex32(b[0].header.hash()));
    CHECK(lines.back()["bytes"].get<size_t>() == file5.size());
}

TEST_CASE("witness dump: at most --witness-dump-keep files, the lowest blocks removed first",
          "[node][witness][witness-dump]") {
    const auto common = common_chain();
    const auto a = build_branch(common, {pay(4, 2, 100), pay(5, 2, 100)});
    TempDir dump;
    Rig node{"wdump-keep", 8, true, /*keep_witness=*/16, false, 1, 0, false, false, false, true, false,
             BlockPipeline::Config::Bal::kOn, /*fixed_off_path=*/0, dump.path, /*witness_dump_keep=*/2};
    feed(node, common);
    feed(node, a);
    node.settle();
    CHECK(mfbd_files(dump.path) == 2);
    CHECK(std::filesystem::exists(dump.path / "5.mfbd"));
    CHECK(std::filesystem::exists(dump.path / "6.mfbd"));
    CHECK(index_lines(dump.path).size() == 5);  // blocks 2..6, every write
    CHECK(slurp(dump.path / "6.mfbd") == std::string(reinterpret_cast<const char*>(node.witness(6).data()),
                                                     node.witness(6).size()));

    // A restart keeps the limit over the files already there.
    WitnessDump again{dump.path, 1};
    CHECK(again.files() == 1);
    CHECK(std::filesystem::exists(dump.path / "6.mfbd"));
}

TEST_CASE("witness dump: a directory it cannot write fails the write and nothing else", "[node][witness][witness-dump]") {
    TempDir d;
    const auto blocked = d.path / "file";
    { std::ofstream{blocked} << "x"; }
    WitnessDump w{blocked / "sub", 4};  // a path under a regular file
    const Bytes junk(16, 0x01);
    CoutCapture capture;
    CHECK_FALSE(w.write(7, ByteView{junk}, 0).has_value());
    CHECK(capture.lines_with("witness_dump_failed").size() == 1);
    CHECK(w.seen(7, evmc::bytes32{}));
    CHECK(w.files() == 0);
}
