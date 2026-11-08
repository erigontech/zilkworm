// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/node/root_mismatch.hpp>

using namespace zilkworm::host;

namespace {

evmc::bytes32 word(uint8_t b) {
    evmc::bytes32 w{};
    w.bytes[31] = b;
    return w;
}

evmc::address addr(uint8_t b) {
    evmc::address a{};
    a.bytes[19] = b;
    return a;
}

std::vector<std::string> lines_of(const std::filesystem::path& p) {
    std::ifstream f(p);
    std::vector<std::string> out;
    for (std::string l; std::getline(f, l);) out.push_back(l);
    return out;
}

}  // namespace

TEST_CASE("a root mismatch writes what the block would have written, pre and post", "[node][root_mismatch]") {
    const auto dir = std::filesystem::temp_directory_path() / "z6m-root-mismatch-test";
    std::filesystem::remove_all(dir);

    RootMismatchInfo info{};
    info.number = 7;
    info.block_hash = word(0xab);
    info.expected_root = word(1);
    info.computed_root = word(2);

    BlockWriteSet ws{};
    AccountRow post{};
    post.nonce = 5;
    post.balance = 9;
    ws.accounts.emplace_back(addr(1), post);
    ws.accounts.emplace_back(addr(2), std::nullopt);
    ws.storage.emplace_back(addr(1), word(3), evmc::bytes32{});
    ws.undo.accounts.emplace_back(addr(1), std::nullopt);
    ws.undo.storage.emplace_back(addr(1), word(3), word(4));
    BlockWriteSet::NodePut n{};
    n.owner = word(8);
    n.path_len = 3;
    n.path = {0x0a, 0x01, 0x0f};
    n.rlp = silkworm::Bytes{0xc0};
    ws.nodes_put.push_back(n);

    const auto p = write_root_mismatch(dir, info, ws);
    REQUIRE(p.has_value());
    CHECK(p->filename() == "root-mismatch-7-00000000.jsonl");
    const auto l = lines_of(*p);
    REQUIRE(l.size() == 5);
    CHECK(l[0].find("\"root_mismatch\":7") != std::string::npos);
    CHECK(l[0].find("\"accounts\":2,\"slots\":1,\"nodes_put\":1") != std::string::npos);
    CHECK(l[1].find("\"pre\":null") != std::string::npos);
    CHECK(l[1].find("\"nonce\":5,\"balance\":\"9\"") != std::string::npos);
    CHECK(l[2].find("\"pre\":\"unknown\",\"post\":null") != std::string::npos);
    CHECK(l[3].find("\"pre\":\"0x0000000000000000000000000000000000000000000000000000000000000004\"") != std::string::npos);
    CHECK(l[4].find("\"path\":\"a1f\"") != std::string::npos);
    CHECK(l[4].find("\"rlp\":\"0xc0\"") != std::string::npos);

    std::filesystem::remove_all(dir);
}

TEST_CASE("a root mismatch that cannot be written is not an error", "[node][root_mismatch]") {
    const auto file = std::filesystem::temp_directory_path() / "z6m-root-mismatch-a-file";
    { std::ofstream{file} << "x"; }
    CHECK_FALSE(write_root_mismatch(file / "sub", RootMismatchInfo{}, BlockWriteSet{}).has_value());
    std::filesystem::remove(file);
}
