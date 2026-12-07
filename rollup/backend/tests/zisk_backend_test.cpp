// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <thread>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "proof_store.hpp"
#include "zisk_backend.hpp"
#include "zisk_resident.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void put(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
    REQUIRE(f.good());
}

Bytes32 sha(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

const json& vectors() {
    static const json v = [] {
        std::ifstream in(ROLLUP_VECTORS_PATH);
        return json::parse(in);
    }();
    return v;
}

std::string block_hex(const std::string& name) {
    for (const auto& l : vectors()["block_proofs"])
        if (l["name"] == name) return l["stream_hex"];
    FAIL("no block proof " << name);
    return {};
}

std::string fold_hex(const std::string& name) {
    for (const auto& f : vectors()["folds"])
        if (f["name"] == name) return f["expected"]["stream_hex"];
    FAIL("no fold " << name);
    return {};
}

// Flips one publics hex digit of a fake proof file.
void tamper(const fs::path& p) {
    std::string s = slurp(p);
    const auto at = s.find("publics=0x");
    REQUIRE(at != std::string::npos);
    s[at + 12] = s[at + 12] == '0' ? '1' : '0';
    put(p, s);
}

const char* const kElfText = "fake guest elf";

struct Fixture {
    fs::path d;
    BackendConfig cfg;

    explicit Fixture(const std::string& name, const std::string& exec = "cp {input} {out}") {
        d = fs::path(ROLLUP_TEST_TMP) / name;
        fs::remove_all(d);
        fs::create_directories(d);
        setenv("ZISK_HOME", (d / "home").c_str(), 1);
        fs::create_directories(d / "home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
        put(d / "home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", "{}");
        setenv("Z6M_FAKE_ZISK_EXEC", exec.c_str(), 1);
        unsetenv("Z6M_FAKE_ZISK_SLEEP_MS");
        put(d / "guest.elf", kElfText);
        put(d / "gnosis.toml", "n-publics-agg = 64\n");
        for (const char* n : {"L1", "L2", "L3"}) {
            const auto b = from_hex(block_hex(n)).value();
            put(d / (std::string(n) + ".in"), std::string(b.begin(), b.end()));
            put(d / (std::string(n) + ".slots"), block_hex(n) + "\n");
        }
        cfg.chain_id = kChiadoChainId;
        cfg.zisk_cli = cfg.zisk_dev_cli = cfg.zisk_host = ROLLUP_FAKE_ZISK;
        cfg.guest_elf = d / "guest.elf";
        cfg.aggregation_toml = d / "gnosis.toml";
        cfg.program_vk = sha(kElfText);
        cfg.root_c = sha("z6m-fake-rootc");
        cfg.recurser_vk = sha("z6m-fake-recurser");
        cfg.work_dir = d / "work";
        cfg.zisk_timeout = std::chrono::seconds(60);
    }
    ~Fixture() {
        unsetenv("ZISK_HOME");
        unsetenv("Z6M_FAKE_ZISK_EXEC");
        unsetenv("Z6M_FAKE_ZISK_SLEEP_MS");
    }

    std::unique_ptr<ProofBackend> backend() const {
        auto b = make_backend("zisk", cfg);
        if (!b) FAIL(b.error().message);
        return std::move(*b);
    }

    BlockInput block_input(const std::string& input, const std::string& slots = "") const {
        BlockInput in;
        in.input = d / (input + ".in");
        in.slots_file = d / ((slots.empty() ? input : slots) + ".slots");
        return in;
    }
};

}  // namespace

TEST_CASE("zisk backend over the fake: block, fold, wrap, verify, calldata", "[zisk][fakezisk]") {
    Fixture f("zisk_e2e");
    auto be = f.backend();
    ProofStore store(f.d / "store", f.cfg.chain_id);

    std::map<std::string, ProofArtifact> block_proof;
    for (const char* n : {"L1", "L2", "L3"}) {
        auto a = be->prove_block(f.block_input(n));
        REQUIRE(a.has_value());
        CHECK(a->backend == "zisk");
        CHECK(a->tool == "fake");
        CHECK(to_hex(a->publics) == block_hex(n));
        CHECK(a->proof_bytes == fs::file_size(a->blob));
        CHECK(a->prove_ms.has_value());
        REQUIRE(be->verify(*a).has_value());
        auto saved = store.save(*a);
        REQUIRE(saved.has_value());
        block_proof[n] = *saved;
    }
    const json lm = json::parse(slurp(fs::path(block_proof["L1"].blob).replace_extension(".json")));
    CHECK(lm["tool"] == "fake");
    CHECK(lm["proofBytes"] == fs::file_size(block_proof["L1"].blob));
    CHECK(lm.contains("proveMs"));

    auto f12 = be->fold(block_proof["L1"], block_proof["L2"]);
    REQUIRE(f12.has_value());
    CHECK(f12->is_aggregate);
    CHECK(f12->program_vk == f.cfg.recurser_vk);
    REQUIRE(be->verify(*f12).has_value());
    auto f123 = be->fold(*f12, block_proof["L3"]);
    REQUIRE(f123.has_value());
    CHECK(to_hex(f123->publics) == fold_hex("(L1+L2)+L3"));
    CHECK_FALSE(be->fold(block_proof["L2"], block_proof["L1"]).has_value());
    auto sf = store.save(*f123);
    REQUIRE(sf.has_value());

    CHECK_FALSE(be->wrap(*sf, "mock").has_value());
    const auto plonk = be->wrap(*sf, "plonk");
    REQUIRE_FALSE(plonk.has_value());
    CHECK(plonk.error().message == "wrapper id 'plonk' is ZisK 1.3.2; ZisK 1.4 wraps with 'pilfflonk'");
    auto w = be->wrap(*sf, "pilfflonk");
    REQUIRE(w.has_value());
    CHECK(fs::file_size(w->blob) == 32 * kPilfflonkBlake3Words);
    CHECK(w->sidecars.size() == 2);
    CHECK(w->proof_bytes == fs::file_size(w->sidecars.at("snark.bin")));
    REQUIRE(be->verify(*w).has_value());
    auto sw = store.save(*w);
    REQUIRE(sw.has_value());
    auto range = artifact_range(*sw, f.cfg.chain_id).value();
    auto loaded = store.load("zisk", Stage::wrap, range.anchor.number, range.terminal.number);
    REQUIRE(loaded.has_value());
    CHECK(loaded->sidecars.at("snark.bin").parent_path() == store.dir("zisk", Stage::wrap));
    CHECK(fs::exists(loaded->sidecars.at("export.json")));
    CHECK(loaded->tool == "fake");
    REQUIRE(be->verify(*loaded).has_value());

    auto cd = export_calldata(*loaded);
    REQUIRE(cd.has_value());
    REQUIRE(cd->proof.size() == kPilfflonkBlake3Words);
    const auto mock = mock_proof_words(snark_digest(f.cfg.recurser_vk, to_verifier_form(cd->public_values), f.cfg.recurser_vk));
    CHECK(std::equal(mock.begin(), mock.end(), cd->proof.begin()));
    auto back = calldata_from_json(calldata_to_json(*cd));
    REQUIRE(back.has_value());
    CHECK(back->proof == cd->proof);
    CHECK(json::parse(calldata_to_json(*cd))["proofBytes"].get<std::string>().size() == 2 + 64 * kPilfflonkBlake3Words);
    CHECK(cd->is_aggregate);

    SECTION("tampered artifacts fail verify, fold and wrap") {
        tamper(block_proof["L3"].blob);
        CHECK_FALSE(be->verify(block_proof["L3"]).has_value());
        CHECK_FALSE(be->fold(*f12, block_proof["L3"]).has_value());
        CHECK_FALSE(be->wrap(block_proof["L3"], "pilfflonk").has_value());
        tamper(sf->blob);
        CHECK_FALSE(be->verify(*sf).has_value());
        tamper(loaded->sidecars.at("snark.bin"));
        CHECK_FALSE(be->verify(*loaded).has_value());
    }
    SECTION("tampered proof words fail verify") {
        std::string words = slurp(loaded->blob);
        words[40] ^= 1;
        put(loaded->blob, words);
        CHECK_FALSE(be->verify(*loaded).has_value());
    }
    SECTION("an artifact relabelled with other publics fails verify") {
        ProofArtifact a = block_proof["L1"];
        a.publics = block_proof["L2"].publics;
        CHECK_FALSE(be->verify(a).has_value());
    }
}

TEST_CASE("zisk backend refuses key mismatches", "[zisk][fakezisk]") {
    Fixture f("zisk_keys");
    SECTION("program VK") {
        f.cfg.program_vk[0] ^= 1;
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("program VK") != std::string::npos);
    }
    SECTION("rootC") {
        f.cfg.root_c[0] ^= 1;
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("rootC") != std::string::npos);
    }
    SECTION("recurser VK") {
        auto good = f.backend();
        auto a = good->prove_block(f.block_input("L1"));
        auto b = good->prove_block(f.block_input("L2"));
        REQUIRE((a && b));
        f.cfg.recurser_vk[0] ^= 1;
        auto r = f.backend()->fold(*a, *b);
        REQUIRE_FALSE(r.has_value());
        INFO(r.error().message);
        CHECK(r.error().message.find("recurser VK") != std::string::npos);
    }
    SECTION("artifact keys differ from the configured keys") {
        auto a = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        f.cfg.program_vk[0] ^= 1;
        CHECK_FALSE(f.backend()->verify(*a).has_value());
    }
}

TEST_CASE("zisk backend refuses publics that differ from the emulator stream", "[zisk][fakezisk]") {
    Fixture f("zisk_publics");
    auto r = f.backend()->prove_block(f.block_input("L1", "L2"));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("emulator stream") != std::string::npos);
}

TEST_CASE("zisk backend refuses a missing or wrong ELF", "[zisk][fakezisk]") {
    Fixture f("zisk_elf");
    SECTION("missing configured ELF") {
        f.cfg.guest_elf = f.d / "nope.elf";
        CHECK_FALSE(make_backend("zisk", f.cfg).has_value());
    }
    SECTION("wrong sha256 in keys.json") {
        f.cfg.guest_elf_sha256 = sha("other");
        auto b = make_backend("zisk", f.cfg);
        REQUIRE_FALSE(b.has_value());
        CHECK(b.error().message.find("guestElfSha256") != std::string::npos);
    }
    SECTION("right sha256 passes") {
        f.cfg.guest_elf_sha256 = sha(kElfText);
        CHECK(f.backend()->prove_block(f.block_input("L1")).has_value());
    }
    SECTION("block input ELF missing") {
        auto in = f.block_input("L1");
        in.elf = f.d / "nope.elf";
        auto r = f.backend()->prove_block(in);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("not found") != std::string::npos);
    }
    SECTION("no framed input") {
        auto in = f.block_input("L1");
        in.input.clear();
        CHECK_FALSE(f.backend()->prove_block(in).has_value());
    }
}

TEST_CASE("zisk backend reports timeouts and non-zero exits with the log", "[zisk][fakezisk]") {
    SECTION("timeout") {
        Fixture f("zisk_timeout");
        f.cfg.zisk_timeout = std::chrono::seconds(1);
        auto be = f.backend();
        setenv("Z6M_FAKE_ZISK_SLEEP_MS", "5000", 1);
        const auto t0 = std::chrono::steady_clock::now();
        auto r = be->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("timed out") != std::string::npos);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(4));
    }
    SECTION("non-zero exit") {
        Fixture f("zisk_exit", "false");
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("exited 1") != std::string::npos);
        const auto at = r.error().message.find("log ");
        REQUIRE(at != std::string::npos);
        CHECK(fs::exists(r.error().message.substr(at + 4)));
    }
}

TEST_CASE("zisk backend needs tools and real keys", "[zisk]") {
    Fixture f("zisk_cfg");
    BackendConfig c = f.cfg;
    c.zisk_host.clear();
    CHECK_FALSE(make_backend("zisk", c).has_value());
    c = f.cfg;
    c.recurser_vk = {};
    auto r = make_backend("zisk", c);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("no example keys") != std::string::npos);

    std::map<std::string, std::string> opt = {{"--test-keys", "1"}};
    BackendConfig k;
    CHECK_FALSE(apply_backend_flags(opt, "zisk", k).has_value());
    CHECK(apply_backend_flags(opt, "mock", k).has_value());
    CHECK_FALSE(apply_backend_flags({}, "zisk", k).has_value());
}

TEST_CASE("keys.json loads the keys, the ELF hash, version and pilfflonk VK", "[zisk]") {
    Fixture f("zisk_keys_json");
    json j = {{"zisk", "1.4.0-alpha"},
              {"hash", "blake3"},
              {"snark", "pilfflonk"},
              {"pilfflonkVk", to_hex(sha("{}"))},
              {"guestElfSha256", to_hex(sha(kElfText))},
              {"programVK", to_hex(f.cfg.program_vk)},
              {"rootC", to_hex(f.cfg.root_c)},
              {"recurserVK", to_hex(f.cfg.recurser_vk)}};
    put(f.d / "keys.json", j.dump());
    BackendConfig c;
    std::map<std::string, std::string> opt = {{"--keys-json", (f.d / "keys.json").string()}};
    REQUIRE(apply_backend_flags(opt, "zisk", c).has_value());
    CHECK(c.program_vk == f.cfg.program_vk);
    CHECK(c.root_c == f.cfg.root_c);
    CHECK(c.recurser_vk == f.cfg.recurser_vk);
    CHECK(c.guest_elf_sha256 == sha(kElfText));
    CHECK(c.zisk_version == "1.4.0-alpha");
    CHECK(c.zisk_hash == "blake3");
    CHECK(c.pilfflonk_vk_sha256 == sha("{}"));
    SECTION("--zisk-version wins over keys.json") {
        BackendConfig v;
        opt["--zisk-version"] = "1.4.1";
        REQUIRE(apply_backend_flags(opt, "zisk", v).has_value());
        CHECK(v.zisk_version == "1.4.1");
    }
    SECTION("a pilfflonk verkey with another sha256 is refused") {
        BackendConfig b = f.cfg;
        b.pilfflonk_vk_sha256 = sha("other");
        auto r = make_backend("zisk", b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("sha256 differs from keys.json pilfflonkVk") != std::string::npos);
        b.pilfflonk_vk_sha256 = sha("{}");
        CHECK(make_backend("zisk", b).has_value());
    }
    SECTION("1.3.2 keys are refused") {
        j["zisk"] = "1.3.2-alpha";
        j["hash"] = "poseidon1";
        put(f.d / "keys.json", j.dump());
        auto r = load_keys_json(f.d / "keys.json", c);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("is for ZisK 1.3.2 (PLONK)") != std::string::npos);
    }
    j["hash"] = "sha3";
    put(f.d / "keys.json", j.dump());
    CHECK_FALSE(load_keys_json(f.d / "keys.json", c).has_value());
    j["hash"] = "blake3";
    j.erase("recurserVK");
    put(f.d / "keys.json", j.dump());
    CHECK_FALSE(load_keys_json(f.d / "keys.json", c).has_value());
}

namespace {

// Wraps the fake; sed rewrites its stdout, or the -o file.
std::string shim(const fs::path& dir, const std::string& name, const std::string& sed) {
    const fs::path p = dir / name;
    put(p, "#!/bin/sh\nout=\"\"; prev=\"\"\nfor a in \"$@\"; do [ \"$prev\" = \"-o\" ] && out=$a; prev=$a; done\n"
           "if [ -n \"$out\" ]; then " ROLLUP_FAKE_ZISK " \"$@\" || exit $?; sed -i -E '" + sed + "' \"$out\"\n"
           "else " ROLLUP_FAKE_ZISK " \"$@\" | sed -E '" + sed + "'; fi\n");
    fs::permissions(p, fs::perms::owner_all);
    return p.string();
}

std::string fail_of(const Result<ProofArtifact>& r) {
    REQUIRE_FALSE(r.has_value());
    return r.error().message;
}

const std::string kOnes = "0x" + std::string(64, '1');

}  // namespace

TEST_CASE("zisk backend: a stop request ends the running command", "[zisk][fakezisk]") {
    Fixture f("zisk_stop");
    const auto t0 = std::chrono::steady_clock::now();
    f.cfg.stop = [t0] { return std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(300); };
    auto be = f.backend();
    setenv("Z6M_FAKE_ZISK_SLEEP_MS", "10000", 1);
    const std::string m = fail_of(be->prove_block(f.block_input("L1")));
    CHECK(m.find("interrupted") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
}

TEST_CASE("zisk backend: construction checks tools, files and versions", "[zisk][fakezisk]") {
    Fixture f("zisk_construct");
    auto refused = [&](const BackendConfig& c, const std::string& text) {
        auto b = make_backend("zisk", c);
        REQUIRE_FALSE(b.has_value());
        INFO(b.error().message);
        CHECK(b.error().message.find(text) != std::string::npos);
    };
    BackendConfig c = f.cfg;
    c.zisk_host = f.d / "gnosis.toml";
    refused(c, "--zisk-host is not executable");
    c = f.cfg;
    c.zisk_dev_cli = "no-such-zisk-tool";
    refused(c, "--zisk-dev-cli is not executable");
    c = f.cfg;
    c.aggregation_toml = f.d / "missing.toml";
    refused(c, "--aggregation-toml");
    c = f.cfg;
    c.proving_key = f.d / "gnosis.toml";
    refused(c, "--proving-key is not a directory");
    c = f.cfg;
    c.proving_key_snark = f.d;
    refused(c, "pilfflonk.vkey.json");
    fs::create_directories(f.d / "final" / "provingKey" / "final" / "pilfflonk");
    put(f.d / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", "{}");
    CHECK(make_backend("zisk", c).has_value());
    c = f.cfg;
    c.zisk_cli = shim(f.d, "old.sh", "s/1\\.4\\.0-alpha/1.3.2-alpha/");
    refused(c, "is not ZisK 1.4.0-alpha");
    c.zisk_version = "1.3.2-alpha";
    refused(c, "ZisK 1.3.2-alpha is not supported: this build drives the 1.4 pilfflonk argv");
    c = f.cfg;
    for (const char* v : {"1.4.1", "1.4", "1.4.0", "4.0-alpha"}) {
        c.zisk_version = v;
        refused(c, std::string("is not ZisK ") + v);
    }
    CHECK(version_line_matches("cargo-zisk v1.4.0-alpha (64a1f16)", "1.4.0-alpha"));
    CHECK_FALSE(version_line_matches("cargo-zisk 1.4.0-alpha.2", "1.4.0-alpha"));
    c = f.cfg;
    c.zisk_host = shim(f.d, "fakehost.sh", "s/z6m fake/fake host/");
    c.zisk_cli = c.zisk_dev_cli = shim(f.d, "realcli.sh", "s/ (z6m fake)//");
    auto mixed = make_backend("zisk", c);
    REQUIRE(mixed.has_value());
    CHECK((*mixed)->tool() == "fake");
    CHECK(make_backend("airbender", f.cfg).error().message == "airbender needs --airbender-bin");
}

TEST_CASE("zisk backend: pilfflonk key dir defaults to $ZISK_HOME, then ~/.zisk", "[zisk][fakezisk]") {
    Fixture f("zisk_pks_default");
    const fs::path args = f.d / "args.txt";
    put(f.d / "argv.sh", "#!/bin/sh\necho \"$*\" >> " + args.string() + "\nexec " ROLLUP_FAKE_ZISK " \"$@\"\n");
    fs::permissions(f.d / "argv.sh", fs::perms::owner_all);
    BackendConfig c = f.cfg;
    c.zisk_cli = f.d / "argv.sh";
    auto be = make_backend("zisk", c);
    REQUIRE(be.has_value());
    auto a = (*be)->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    auto w = (*be)->wrap(*a, "pilfflonk");
    REQUIRE(w.has_value());
    const std::string pks = (f.d / "home" / "provingKeySnark").string();
    const std::string vk = pks + "/final/provingKey/final/pilfflonk/pilfflonk.vkey.json";
    const std::string log = slurp(args);
    CHECK(log.find("wrap -p " + a->blob.string() + " --pilfflonk -w " + pks + " -o " + w->sidecars.at("snark.bin").string()) !=
          std::string::npos);
    CHECK(log.find("verify -p " + w->sidecars.at("snark.bin").string() + " --pilfflonk-vk " + vk + "\n") != std::string::npos);
    CHECK(log.find("--plonk") == std::string::npos);
    auto b = (*be)->prove_block(f.block_input("L2"));
    REQUIRE(b.has_value());
    auto f12 = (*be)->fold(*a, *b);
    REQUIRE(f12.has_value());
    auto wf = (*be)->wrap(*f12, "pilfflonk");
    REQUIRE(wf.has_value());
    CHECK(slurp(args).find("verify -p " + wf->sidecars.at("snark.bin").string() + " --pilfflonk-vk " + vk + " --setup-vk ") !=
          std::string::npos);

    fs::remove(f.d / "home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json");
    auto missing = make_backend("zisk", f.cfg);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().message.find(vk) != std::string::npos);

    struct HomeGuard {
        std::optional<std::string> old = std::getenv("HOME") ? std::optional<std::string>(std::getenv("HOME")) : std::nullopt;
        ~HomeGuard() {
            if (old) setenv("HOME", old->c_str(), 1);
            else unsetenv("HOME");
        }
    } guard;
    unsetenv("ZISK_HOME");
    unsetenv("HOME");
    auto unset = make_backend("zisk", f.cfg);
    REQUIRE_FALSE(unset.has_value());
    CHECK(unset.error().message.find("pilfflonk key dir unknown") != std::string::npos);
    setenv("HOME", (f.d / "user").c_str(), 1);
    auto no_home = make_backend("zisk", f.cfg);
    REQUIRE_FALSE(no_home.has_value());
    CHECK(no_home.error().message.find((f.d / "user" / ".zisk" / "provingKeySnark").string()) != std::string::npos);
    fs::create_directories(f.d / "user" / ".zisk" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
    put(f.d / "user" / ".zisk" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", "{}");
    CHECK(make_backend("zisk", f.cfg).has_value());
}

TEST_CASE("zisk backend: fold inspects its input blobs", "[zisk][fakezisk]") {
    Fixture f("zisk_fold_inputs");
    auto be = f.backend();
    auto a = be->prove_block(f.block_input("L1"));
    auto b = be->prove_block(f.block_input("L2"));
    REQUIRE((a && b));
    fs::copy_file(b->blob, a->blob, fs::copy_options::overwrite_existing);
    CHECK(fail_of(be->fold(*a, *b)).find("fold input a rejected") != std::string::npos);
}

TEST_CASE("zisk backend: each inspect and export compare refuses on its own", "[zisk][fakezisk]") {
    Fixture f("zisk_shims");
    auto good = f.backend();
    auto l1 = good->prove_block(f.block_input("L1"));
    auto l2 = good->prove_block(f.block_input("L2"));
    REQUIRE((l1 && l2));
    auto host = [&](const std::string& sed) {
        BackendConfig c = f.cfg;
        c.zisk_host = shim(f.d, "host.sh", sed);
        return make_backend("zisk", c).value();
    };
    auto dev = [&](const std::string& sed) {
        BackendConfig c = f.cfg;
        c.zisk_dev_cli = shim(f.d, "dev.sh", sed);
        return make_backend("zisk", c).value();
    };
    CHECK(fail_of(host("s/\"vadcop_final\"/\"minimal\"/")->prove_block(f.block_input("L1"))).find("expected vadcop_final") !=
          std::string::npos);
    CHECK(fail_of(host("s/\\{/[/")->prove_block(f.block_input("L1"))).find("not a JSON object") != std::string::npos);
    CHECK(fail_of(host("s/\"publics\":\"0x31/\"publics\":\"0x32/")->prove_block(f.block_input("L1"))).find("emulator stream") !=
          std::string::npos);
    {
        auto be = host("s/\"kind\":\"recurser\"/\"kind\":\"vadcop_final\"/");
        CHECK(fail_of(be->fold(*l1, *l2)).find("expected recurser") != std::string::npos);
    }
    auto f12 = good->fold(*l1, *l2);
    REQUIRE(f12.has_value());
    CHECK(fail_of(dev("s/\"programVK\": \"0x[0-9a-f]*\"/\"programVK\": \"" + kOnes + "\"/")->wrap(*f12, "pilfflonk"))
              .find("keys differ") != std::string::npos);
    CHECK(fail_of(dev("s/\"publicValues\": \"0x31/\"publicValues\": \"0x32/")->wrap(*f12, "pilfflonk")).find("publics differ") !=
          std::string::npos);
    CHECK(fail_of(dev("s/\"proofBytes\": \"0x/\"proofBytes\": \"0x00/")->wrap(*f12, "pilfflonk")).find("6752 bytes (211 words)") !=
          std::string::npos);
    auto w = good->wrap(*f12, "pilfflonk");
    REQUIRE(w.has_value());
    auto bad_words = dev("s/\"proofBytes\": \"0x47/\"proofBytes\": \"0x48/")->verify(*w);
    REQUIRE_FALSE(bad_words.has_value());
    CHECK(bad_words.error().message.find("proof words differ") != std::string::npos);
}

TEST_CASE("proof store refuses a sidecar suffix with a path", "[zisk]") {
    Fixture f("zisk_sidecar");
    auto be = f.backend();
    auto a = be->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    ProofStore store(f.d / "store", f.cfg.chain_id);
    ProofArtifact bad = *a;
    bad.sidecars = {{"../x", a->blob}};
    CHECK_FALSE(store.save(bad).has_value());
    auto saved = store.save(*a);
    REQUIRE(saved.has_value());
    const fs::path m = fs::path(saved->blob).replace_extension(".json");
    json j = json::parse(slurp(m));
    j["files"] = {{"../x", "y"}};
    put(m, j.dump());
    auto r = artifact_range(*a, f.cfg.chain_id).value();
    CHECK_FALSE(store.load("zisk", Stage::block, r.anchor.number, r.terminal.number).has_value());
}

TEST_CASE("zisk backend: resident prover spawn, idle stop, crash fallback", "[zisk][fakezisk][resident]") {
    Fixture f("zisk_resident");
    f.cfg.zisk_resident = ROLLUP_FAKE_ZISK;
    auto alive = [](pid_t p) { return kill(p, 0) == 0; };
    SECTION("spawned on the first job, reused, stopped after idle") {
        f.cfg.zisk_resident_idle = std::chrono::seconds(1);
        auto client = std::make_shared<ZiskResidentClient>(resident_argv(f.cfg), f.cfg.env, f.cfg.zisk_resident_idle,
                                                           f.d / "resident.log", std::string(kZiskVersionDefault));
        f.cfg.resident_client = client;
        auto be = f.backend();
        CHECK_FALSE(client->pid().has_value());
        auto a = be->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        CHECK(a->resident == true);
        const auto pid = client->pid();
        REQUIRE(pid.has_value());
        auto b = be->prove_block(f.block_input("L2"));
        REQUIRE(b.has_value());
        CHECK(client->pid() == pid);
        auto f12 = be->fold(*a, *b);
        REQUIRE(f12.has_value());
        CHECK(f12->resident == true);
        auto w = be->wrap(*f12, "pilfflonk");
        REQUIRE(w.has_value());
        CHECK(w->resident == true);
        CHECK(client->spawns() == 1);
        CHECK(to_hex(f12->publics) == fold_hex("L1+L2"));
        for (int i = 0; i < 50 && client->pid(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        CHECK_FALSE(client->pid().has_value());
        CHECK_FALSE(alive(*pid));
        REQUIRE(be->prove_block(f.block_input("L3")).has_value());
        CHECK(client->spawns() == 2);
        const auto pid2 = client->pid();
        REQUIRE(pid2.has_value());
        client->stop();
        CHECK_FALSE(client->pid().has_value());
        CHECK_FALSE(alive(*pid2));
    }
    SECTION("idle 0 stops right after each job") {
        f.cfg.zisk_resident_idle = std::chrono::seconds(0);
        auto client = std::make_shared<ZiskResidentClient>(resident_argv(f.cfg), f.cfg.env, f.cfg.zisk_resident_idle,
                                                           f.d / "resident.log", std::string(kZiskVersionDefault));
        f.cfg.resident_client = client;
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        CHECK(a->resident == true);
        CHECK_FALSE(client->pid().has_value());
        auto b = be->prove_block(f.block_input("L2"));
        REQUIRE(b.has_value());
        CHECK(client->spawns() == 2);
        CHECK_FALSE(client->pid().has_value());
    }
    auto own = [&] {
        auto client = std::make_shared<ZiskResidentClient>(resident_argv(f.cfg), f.cfg.env, std::chrono::seconds(30),
                                                           f.d / "resident.log", std::string(kZiskVersionDefault));
        f.cfg.resident_client = client;
        return client;
    };
    auto one_shot = [&](const char* env, const char* value) {
        auto client = own();
        auto be = f.backend();
        setenv(env, value, 1);
        auto a = be->prove_block(f.block_input("L1"));
        unsetenv(env);
        REQUIRE(a.has_value());
        CHECK_FALSE(a->resident.has_value());
        CHECK(client->spawns() == 1);
        CHECK(client->disabled());
        CHECK_FALSE(client->pid().has_value());
        CHECK(to_hex(a->publics) == to_hex(be->prove_block(f.block_input("L1")).value().publics));
        CHECK(client->spawns() == 1);  // sticky: no reload per job
    };
    SECTION("garbage on stdout before ready: one-shot") { one_shot("Z6M_FAKE_RESIDENT_PRE", "Loading proving key..."); }
    SECTION("version mismatch in ready: one-shot") {
        one_shot("Z6M_FAKE_ZISK_VERSION", "1.4.1");
        CHECK(slurp(f.d / "resident.log").find("FAKE ZISK") != std::string::npos);
    }
    SECTION("a leading v in the ready version is not a mismatch") {
        setenv("Z6M_FAKE_ZISK_VERSION", (std::string("v") + kZiskVersionDefault).c_str(), 1);
        auto client = own();
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        unsetenv("Z6M_FAKE_ZISK_VERSION");
        REQUIRE(a.has_value());
        CHECK(a->resident == true);
        CHECK_FALSE(client->disabled());
    }
    SECTION("the job that starts the resident reports startMs") {
        auto client = own();
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        CHECK(a->timing.contains("startMs"));
        auto b = be->prove_block(f.block_input("L2"));
        REQUIRE(b.has_value());
        CHECK_FALSE(b->timing.contains("startMs"));
    }
    SECTION("a crash mid-job restarts the resident for that job") {
        auto client = own();
        auto be = f.backend();
        REQUIRE(be->prove_block(f.block_input("L1")).has_value());
        const auto pid = client->pid();
        REQUIRE(pid.has_value());
        put(f.d / "crash", "1");
        setenv("Z6M_FAKE_RESIDENT_CRASH_FILE", (f.d / "crash").c_str(), 1);
        client->stop();
        auto b = be->prove_block(f.block_input("L2"));
        unsetenv("Z6M_FAKE_RESIDENT_CRASH_FILE");
        REQUIRE(b.has_value());
        CHECK(b->resident == true);
        CHECK(client->spawns() == 3);
        CHECK_FALSE(alive(*pid));
    }
    SECTION("a reply line over 1 MiB fails the job and kills the resident") {
        setenv("Z6M_FAKE_RESIDENT_BIG", "1", 1);
        auto client = own();
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        unsetenv("Z6M_FAKE_RESIDENT_BIG");
        REQUIRE_FALSE(a.has_value());
        CHECK(a.error().message.find("line over 1 MiB") != std::string::npos);
        CHECK_FALSE(client->pid().has_value());
    }
    SECTION("pid and spawns do not wait behind a running job") {
        setenv("Z6M_FAKE_ZISK_SLEEP_MS", "1500", 1);
        auto client = own();
        auto be = f.backend();
        std::atomic<bool> done{false};
        bool proved = false;
        std::thread t([&] {
            proved = be->prove_block(f.block_input("L1")).has_value();
            done = true;
        });
        // Time every call: a pid() that waited on the job's lock would take about 1.5 s.
        std::chrono::steady_clock::duration slowest{};
        bool seen = false, seen_while_running = false;
        for (int i = 0; i < 300 && !seen; ++i) {
            const auto t0 = std::chrono::steady_clock::now();
            const auto pid = client->pid();
            const auto spawns = client->spawns();
            slowest = std::max(slowest, std::chrono::steady_clock::now() - t0);
            if (pid) {
                seen = true;
                seen_while_running = !done.load();
                CHECK(spawns == 1);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        }
        t.join();
        unsetenv("Z6M_FAKE_ZISK_SLEEP_MS");
        CHECK(proved);
        CHECK(seen);
        CHECK(seen_while_running);
        CHECK(slowest < std::chrono::milliseconds(200));
    }
    SECTION("a crash restarts once, then one-shot takes over") {
        put(f.d / "crash", "1");
        setenv("Z6M_FAKE_RESIDENT_CRASH_FILE", (f.d / "crash").c_str(), 1);
        auto client = std::make_shared<ZiskResidentClient>(resident_argv(f.cfg), f.cfg.env, std::chrono::seconds(30),
                                                           f.d / "resident.log", std::string(kZiskVersionDefault));
        f.cfg.resident_client = client;
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        unsetenv("Z6M_FAKE_RESIDENT_CRASH_FILE");
        REQUIRE(a.has_value());
        CHECK(a->resident == true);
        CHECK(client->spawns() == 2);
        setenv("Z6M_FAKE_RESIDENT_CRASH", "1", 1);
        client->stop();
        auto b = be->prove_block(f.block_input("L2"));
        unsetenv("Z6M_FAKE_RESIDENT_CRASH");
        REQUIRE(b.has_value());
        CHECK_FALSE(b->resident.has_value());
        CHECK(client->spawns() == 4);
        CHECK_FALSE(client->pid().has_value());
    }
    SECTION("a failed job is reported, not retried one-shot") {
        setenv("Z6M_FAKE_ZISK_EXEC", "false", 1);
        auto be = f.backend();
        auto bad = be->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(bad.has_value());
        unsetenv("Z6M_FAKE_ZISK_EXEC");
        CHECK(bad.error().message.find("resident block: block failed") != std::string::npos);
    }
}

TEST_CASE("zisk backend: inspect refuses another hash family; empty keys hash means blake3", "[zisk][fakezisk]") {
    Fixture f("zisk_hash_family");
    auto be = f.backend();
    REQUIRE(be->prove_block(f.block_input("L1")).has_value());
    setenv("Z6M_FAKE_INSPECT_HASH", "poseidon1", 1);
    auto bad = be->prove_block(f.block_input("L2"));
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().message.find("is a poseidon1 proof, the keys are blake3") != std::string::npos);
    f.cfg.zisk_hash = "poseidon1";
    CHECK(f.backend()->prove_block(f.block_input("L2")).has_value());
    unsetenv("Z6M_FAKE_INSPECT_HASH");
}

TEST_CASE("zisk backend: --zisk-resident without the resident feature fails at startup", "[zisk][fakezisk][resident]") {
    Fixture f("zisk_no_resident");
    f.cfg.zisk_resident = ROLLUP_FAKE_ZISK;
    setenv("Z6M_FAKE_ZISK_NO_RESIDENT", "1", 1);
    auto b = make_backend("zisk", f.cfg);
    unsetenv("Z6M_FAKE_ZISK_NO_RESIDENT");
    REQUIRE_FALSE(b.has_value());
    CHECK(b.error().message.find("built without the resident feature") != std::string::npos);
    CHECK(make_backend("zisk", f.cfg).has_value());
}

TEST_CASE("a resident start that times out backs off and is not sticky", "[zisk][resident]") {
    const auto log = std::filesystem::path(ROLLUP_TEST_TMP) / "resident_backoff.log";
    ZiskResidentClient client({"/bin/sh", "-c", "sleep 30"}, {}, std::chrono::seconds(30), log, "1.4.0");
    const auto r = client.run(nlohmann::json{{"job", 1}}, std::chrono::seconds(1), {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == ResidentFailure::unavailable);
    CHECK(r.error().message.find("retry in") != std::string::npos);
    CHECK_FALSE(client.disabled());
    CHECK(client.start_error().find("timed out") != std::string::npos);
    const auto again = client.run(nlohmann::json{{"job", 2}}, std::chrono::seconds(1), {});
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().message.find("backs off") != std::string::npos);
    CHECK(client.spawns() == 1);
    CHECK_FALSE(client.pid().has_value());
    std::filesystem::remove(log);
}

TEST_CASE("a resident start is extended while its log grows and disabled after three failures", "[zisk][resident]") {
    ResidentTimings t;
    t.start = t.retry_start = t.grace = std::chrono::milliseconds(300);
    t.retry_min = t.retry_max = std::chrono::milliseconds(0);
    const auto log = std::filesystem::path(ROLLUP_TEST_TMP) / "resident_retry.log";
    std::filesystem::remove(log);
    SECTION("slow start that keeps logging") {
        ZiskResidentClient client({"/bin/sh", "-c",
                                   "for i in 1 2 3 4 5 6; do echo loading >&2; sleep 0.2; done\n"
                                   "echo '{\"ready\":true,\"zisk\":\"1.4.0\"}'\nread l\necho '{\"ok\":true,\"ms\":1}'\nread l"},
                                  {}, std::chrono::seconds(30), log, "1.4.0", t);
        const auto r = client.run(nlohmann::json{{"job", 1}}, std::chrono::seconds(10), {});
        INFO((r ? std::string() : r.error().message));
        REQUIRE(r.has_value());
        CHECK(r->ok);
        CHECK(r->start_ms >= 1000);
        CHECK(client.spawns() == 1);
    }
    SECTION("hung start: short retries, then disabled") {
        ZiskResidentClient client({"/bin/sh", "-c", "sleep 30"}, {}, std::chrono::seconds(30), log, "1.4.0", t);
        for (int i = 1; i <= 3; ++i) {
            const auto t0 = std::chrono::steady_clock::now();
            const auto r = client.run(nlohmann::json{{"job", i}}, std::chrono::seconds(10), {});
            CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().kind == ResidentFailure::unavailable);
            CHECK(r.error().message.find(i < 3 ? "retry in" : "(resident disabled)") != std::string::npos);
        }
        CHECK(client.disabled());
        CHECK(client.spawns() == 3);
        CHECK(client.start_error().find("timed out") != std::string::npos);
        const auto after = client.run(nlohmann::json{{"job", 4}}, std::chrono::seconds(10), {});
        REQUIRE_FALSE(after.has_value());
        CHECK(client.spawns() == 3);
    }
    std::filesystem::remove(log);
}

TEST_CASE("a resident that exits before its ready line names its exit and error line", "[zisk][resident]") {
    const auto log = std::filesystem::path(ROLLUP_TEST_TMP) / "resident_exit.log";
    std::filesystem::remove(log);
    std::ofstream(log) << "error: from an earlier start\n";
    SECTION("argument error") {
        ZiskResidentClient client({"/bin/sh", "-c",
                                   "printf 'error: the following required arguments were not provided:\\n  --proving-key <PK>\\n"
                                   "\\nUsage: resident\\n' >&2; exit 2"},
                                  {}, std::chrono::seconds(30), log, "1.4.0");
        const auto r = client.run(nlohmann::json{{"job", 1}}, std::chrono::seconds(10), {});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("did not start: eof (exit 2), log " + log.string() +
                                     ": error: the following required arguments were not provided: --proving-key <PK>") !=
              std::string::npos);
    }
    SECTION("killed with an empty log") {
        ZiskResidentClient client({"/bin/sh", "-c", "kill -9 $$"}, {}, std::chrono::seconds(30), log, "1.4.0");
        const auto r = client.run(nlohmann::json{{"job", 1}}, std::chrono::seconds(10), {});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("eof (signal 9)") != std::string::npos);
        CHECK(r.error().message.find("; the log is empty") != std::string::npos);
    }
    std::filesystem::remove(log);
}

TEST_CASE("the resident gets both proving keys, defaulting under ZISK_HOME", "[zisk][resident]") {
    BackendConfig c;
    c.zisk_resident = "/bin/true";
    c.guest_elf = "/x/guest.elf";
    const char* had = std::getenv("ZISK_HOME");
    const std::string saved = had ? had : "";
    setenv("ZISK_HOME", "/zh", 1);
    auto argv = resident_argv(c);
    auto after = [&](const std::string& flag) {
        const auto it = std::find(argv.begin(), argv.end(), flag);
        return it == argv.end() || it + 1 == argv.end() ? std::string() : *(it + 1);
    };
    CHECK(after("--proving-key") == "/zh/provingKey");
    CHECK(after("--proving-key-snark") == "/zh/provingKeySnark");
    c.proving_key = "/pk";
    argv = resident_argv(c);
    CHECK(after("--proving-key") == "/pk");
    if (had) setenv("ZISK_HOME", saved.c_str(), 1);
    else unsetenv("ZISK_HOME");
}
