// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "public_values.hpp"
#include "zisk_backend.hpp"

extern char** environ;

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

struct Run {
    int code = -1;
    std::string out;
};

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void put(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
    REQUIRE(f.good());
}

Run fake(const fs::path& dir, std::vector<std::string> args) {
    static int n = 0;
    const fs::path out = dir / ("run-" + std::to_string(n++) + ".out");
    args.insert(args.begin(), ROLLUP_FAKE_ZISK);
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_addopen(&fa, 2, (out.string() + ".err").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    pid_t pid = 0;
    REQUIRE(posix_spawn(&pid, argv[0], &fa, nullptr, argv.data(), environ) == 0);
    posix_spawn_file_actions_destroy(&fa);
    int st = 0;
    waitpid(pid, &st, 0);
    return {WIFEXITED(st) ? WEXITSTATUS(st) : -1, slurp(out)};
}

Bytes32 sha(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

std::string limbs_json(const Bytes32& b) {
    json j = json::array();
    for (size_t i = 0; i < 4; ++i) {
        uint64_t l = 0;
        for (size_t k = 0; k < 8; ++k) l = (l << 8) | b[8 * i + k];
        j.push_back(l);
    }
    return j.dump();
}

json vectors() {
    std::ifstream in(ROLLUP_VECTORS_PATH);
    return json::parse(in);
}

std::string block_hex(const json& v, const std::string& name) {
    for (const auto& l : v["block_proofs"])
        if (l["name"] == name) return l["stream_hex"];
    FAIL("no block proof " << name);
    return {};
}

std::string fold_hex(const json& v, const std::string& name, const char* field) {
    for (const auto& f : v["folds"])
        if (f["name"] == name) return f["expected"][field];
    FAIL("no fold " << name);
    return {};
}

Stream stream_of_block(const json& v, const std::string& name) {
    const auto b = from_hex(block_hex(v, name)).value();
    Stream s{};
    std::copy(b.begin(), b.end(), s.begin());
    return s;
}

void put_stream(const fs::path& p, const std::string& hex) {
    const auto b = from_hex(hex).value();
    put(p, std::string(b.begin(), b.end()));
}

fs::path fresh(const std::string& name) {
    const fs::path d = fs::path(ROLLUP_TEST_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

void tamper_publics(const fs::path& p) {
    std::string s = slurp(p);
    const auto at = s.find("publics=0x");
    REQUIRE(at != std::string::npos);
    char& c = s[at + 10];
    c = c == '0' ? '1' : '0';
    put(p, s);
}

struct Env {
    Env(const fs::path& home, const std::string& exec) {
        setenv("ZISK_HOME", home.c_str(), 1);
        unsetenv("ZISK_CACHE_DIR");
        setenv("Z6M_FAKE_ZISK_EXEC", exec.c_str(), 1);
    }
    ~Env() {
        unsetenv("ZISK_HOME");
        unsetenv("Z6M_FAKE_ZISK_EXEC");
    }
};

}  // namespace

TEST_CASE("fake zisk: setup, prove, aggregate, wrap, export, verify, inspect", "[fakezisk]") {
    const fs::path d = fresh("fake_zisk");
    Env env(d / "home", "cp {input} {out}");
    const json v = vectors();
    const fs::path elf = d / "guest.elf", toml = d / "gnosis.toml";
    put(elf, "not really an elf");
    put(toml, "n-publics-agg = 64\n");
    put_stream(d / "l1.in", block_hex(v, "L1"));
    put_stream(d / "l2.in", block_hex(v, "L2"));
    const Bytes32 vk = sha("not really an elf"), root_c = sha("z6m-fake-rootc"), rec = sha("z6m-fake-recurser");

    SECTION("setup writes the verkeys") {
        REQUIRE(fake(d, {"setup", "-e", elf.string(), "-k", "pk"}).code == 0);
        const std::string bin = slurp(d / "home" / "cache" / (to_hex(vk).substr(2) + "_fake_4194304_blake3_2_2.verkey.bin"));
        REQUIRE(bin.size() == 32);
        for (size_t i = 0; i < 4; ++i)
            for (size_t k = 0; k < 8; ++k) CHECK(static_cast<uint8_t>(bin[8 * i + k]) == vk[8 * i + 7 - k]);
        REQUIRE(fake(d, {"setup", "--aggregation", toml.string()}).code == 0);
        const fs::path rdir = d / "home" / "recurser" / "provingKey" / "recurser" / to_hex(sha("n-publics-agg = 64\n")).substr(2);
        CHECK(fs::file_size(rdir / "recurser_aggregator.verkey.bin") == 32);
        CHECK(fake(d, {"setup", "-e", elf.string(), "--aggregation", toml.string()}).code == 2);
    }

    const std::string p1 = (d / "l1.proof").string(), p2 = (d / "l2.proof").string(), f12 = (d / "f12.proof").string();
    REQUIRE(fake(d, {"prove", "-e", elf.string(), "-i", (d / "l1.in").string(), "-o", p1, "-y", "-k", "pk", "-g"}).code == 0);
    REQUIRE(fake(d, {"prove", "-e", elf.string(), "-i", "file://" + (d / "l2.in").string(), "-o", p2, "-y"}).code == 0);

    SECTION("block proof inspect") {
        const auto r = fake(d, {"inspect", "--proof-path", p1});
        REQUIRE(r.code == 0);
        const json j = json::parse(r.out);
        CHECK(j["kind"] == "vadcop_final");
        CHECK(j["programVk"] == to_hex(vk));
        CHECK(j["rootC"] == to_hex(root_c));
        CHECK(j["publics"] == block_hex(v, "L1"));
        CHECK(j["proofBytes"] == fs::file_size(p1));
        put(d / "rootc.json", limbs_json(root_c));
        put(d / "other.json", limbs_json(rec));
        CHECK(fake(d, {"verify", "-p", p1, "--setup-vk", (d / "rootc.json").string()}).code == 0);
        CHECK(fake(d, {"verify", "-p", p1, "--setup-vk", (d / "other.json").string()}).code == 1);
    }

    SECTION("fold, wrap, export") {
        REQUIRE(fake(d, {"aggregate", "-a", toml.string(), "--proof-a", p1, "--proof-b", p2, "-o", f12, "-k", "pk", "-g"}).code == 0);
        const json j = json::parse(fake(d, {"inspect", "--proof-path", f12}).out);
        CHECK(j["kind"] == "recurser");
        CHECK(j["programVk"] == to_hex(rec));
        CHECK(j["rootC"] == to_hex(rec));
        CHECK(j["publics"] == fold_hex(v, "L1+L2", "stream_hex"));
        put(d / "rec.json", limbs_json(rec));
        CHECK(fake(d, {"verify", "-p", f12, "--setup-vk", (d / "rec.json").string()}).code == 0);
        CHECK(fake(d, {"verify", "-p", f12}).code == 1);
        CHECK(fake(d, {"aggregate", "-a", toml.string(), "--proof-a", p2, "--proof-b", p1, "-o", (d / "bad").string()}).code == 1);

        const std::string w = (d / "f12.snark").string(), x = (d / "f12.export.json").string();
        CHECK(fake(d, {"wrap", "-p", f12, "-o", w}).code == 1);
        CHECK(fake(d, {"wrap", "-p", f12, "--plonk", "-o", w}).code == 1);
        CHECK(fake(d, {"wrap", "-p", f12, "--pilfflonk", "-o", w, "-w", (d / "nope").string()}).code == 1);
        fs::create_directories(d / "pks");
        REQUIRE(fake(d, {"wrap", "-p", f12, "--pilfflonk", "-o", w, "-k", "pk", "-w", (d / "pks").string(), "-g"}).code == 0);
        CHECK(fake(d, {"verify", "-p", w}).code == 1);
        CHECK(fake(d, {"verify", "-p", w, "--setup-vk", (d / "rec.json").string(), "--pilfflonk-vk", (d / "nope").string()}).code == 1);
        put(d / "pilfflonk.vkey.json", "{}");
        CHECK(fake(d, {"verify", "-p", w, "--setup-vk", (d / "rec.json").string(), "--pilfflonk-vk",
                       (d / "pilfflonk.vkey.json").string()}).code == 0);
        CHECK(fake(d, {"export-solidity-calldata", "-p", f12, "-o", x}).code == 1);
        REQUIRE(fake(d, {"export-solidity-calldata", "-p", w, "-o", x}).code == 0);
        const json e = json::parse(slurp(x));
        CHECK(e.size() == 4);
        CHECK(e["programVK"] == to_hex(rec));
        CHECK(e["rootCVadcopFinal"] == to_hex(rec));
        CHECK(e["publicValues"] == fold_hex(v, "L1+L2", "verifier_hex"));
        const auto pv = from_hex(e["publicValues"].get<std::string>()).value();
        auto pub = publics_from_solidity_form(pv);
        REQUIRE(pub.has_value());
        const auto words = mock_proof_words(snark_digest(rec, to_verifier_form(*pub), rec));
        std::string want = "0x";
        for (const auto& wd : words) want += to_hex(wd).substr(2);
        want += std::string(64 * (kPilfflonkBlake3Words - kProofWords), '0');
        CHECK(e["proofBytes"] == want);
        CHECK(e["proofBytes"].get<std::string>().size() == 2 + 64 * kPilfflonkBlake3Words);

        tamper_publics(w);
        CHECK(fake(d, {"verify", "-p", w, "--setup-vk", (d / "rec.json").string()}).code == 1);
    }

    SECTION("tampered proofs are rejected") {
        tamper_publics(p1);
        CHECK(fake(d, {"verify", "-p", p1}).code == 1);
        CHECK(fake(d, {"aggregate", "-a", toml.string(), "--proof-a", p1, "--proof-b", p2, "-o", f12}).code == 1);
        CHECK(fake(d, {"wrap", "-p", p1, "--pilfflonk", "-o", (d / "w").string()}).code == 1);
        const std::string text = slurp(p2);
        const auto at = text.find("publics=0x") + 10;
        const auto wide = to_hex(to_verifier_form(stream_of_block(v, "L2"))).substr(2);
        put(p2, text.substr(0, at) + wide + text.substr(at + 2 * kStreamBytes));
        const auto ok = fake(d, {"inspect", "--proof-path", p2});
        REQUIRE(ok.code == 0);
        CHECK(json::parse(ok.out)["publics"] == block_hex(v, "L2"));
        put(p2, text.substr(0, at) + wide.substr(0, 8) + "01" + wide.substr(10) + text.substr(at + 2 * kStreamBytes));
        CHECK(fake(d, {"inspect", "--proof-path", p2}).code == 1);
        put(p2, "garbage\n");
        CHECK(fake(d, {"inspect", "--proof-path", p2}).code == 1);
    }

    SECTION("usage errors exit 2") {
        CHECK(fake(d, {"prove", "-e", elf.string(), "-i", (d / "l1.in").string(), "--bogus"}).code == 2);
        CHECK(fake(d, {"prove", "-e", elf.string(), "-c", "--pilfflonk", "-i", (d / "l1.in").string()}).code == 2);
        CHECK(fake(d, {"prove", "-e", elf.string(), "--plonk", "-i", (d / "l1.in").string()}).code == 1);
        CHECK(fake(d, {"wrap", "-p", p1, "--plonk", "--pilfflonk"}).code == 2);
        CHECK(fake(d, {"nope"}).code == 2);
        CHECK(fake(d, {"setup", "--aggregation", toml.string(), "-w", "pks"}).code == 2);
        CHECK(fake(d, {"prove", "-e", elf.string(), "--hints", "h", "-i", (d / "l1.in").string()}).code == 2);
        CHECK(fake(d, {"prove", "-e", elf.string(), "--bin", "x", "-i", (d / "l1.in").string()}).code == 2);
        CHECK(fake(d, {"prove", "-e", elf.string(), "-e", elf.string(), "-i", (d / "l1.in").string()}).code == 2);
        CHECK(fake(d, {"verify", "-p", p1, "-k", d.string()}).code == 1);
    }
}

TEST_CASE("fake zisk: executor failures fail prove", "[fakezisk]") {
    const fs::path d = fresh("fake_zisk_exec");
    put(d / "elf", "elf");
    put(d / "in", "input");
    const std::vector<std::string> args = {"prove", "-e", (d / "elf").string(), "-i", (d / "in").string(), "-o",
                                           (d / "p").string()};
    {
        Env env(d / "home", "false");
        CHECK(fake(d, args).code == 1);
    }
    {
        Env env(d / "home", "cp {input} {out}");
        CHECK(fake(d, args).code == 1);  // 5 bytes, not 256
        CHECK(fake(d, {"prove", "-e", (d / "missing").string(), "-i", (d / "in").string()}).code == 1);
    }
    CHECK_FALSE(fs::exists(d / "p"));
}

TEST_CASE("fake zisk: ziskemu on the real guest ELF", "[fakezisk][ziskemu]") {
    const char* elf = std::getenv("Z6M_TEST_ZISK_ELF");
    const char* input = std::getenv("Z6M_TEST_ZISK_INPUT");
    if (!elf || !*elf || !input || !*input) SKIP("set Z6M_TEST_ZISK_ELF and Z6M_TEST_ZISK_INPUT (framed input)");
    const fs::path d = fresh("fake_zisk_emu");
    setenv("ZISK_HOME", (d / "home").c_str(), 1);
    unsetenv("Z6M_FAKE_ZISK_EXEC");
    const std::string p = (d / "block.proof").string();
    REQUIRE(fake(d, {"prove", "-e", elf, "-i", input, "-o", p, "-y"}).code == 0);
    const json j = json::parse(fake(d, {"inspect", "--proof-path", p}).out);
    unsetenv("ZISK_HOME");
    CHECK(j["kind"] == "vadcop_final");
    const auto pub = from_hex(j["publics"].get<std::string>()).value();
    const auto slots = to_slots([&] {
        Stream s{};
        std::copy(pub.begin(), pub.end(), s.begin());
        return s;
    }());
    CHECK(slots[0] == kSchemaV1);
    const uint64_t chain = slots[1] | static_cast<uint64_t>(slots[2]) << 32;
    CHECK(decode(pub, chain).has_value());
}
