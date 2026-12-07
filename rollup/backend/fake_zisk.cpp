// SPDX-License-Identifier: Apache-2.0
// Test-only fake of cargo-zisk 1.4.0-alpha (blake3, pilfflonk); proves nothing.
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "public_values.hpp"
#include "result.hpp"
#include "zisk_backend.hpp"

#ifndef Z6M_FAKE_ZISK_ZISKEMU
#define Z6M_FAKE_ZISK_ZISKEMU "ziskemu"
#endif

namespace {

using namespace zilk::rollup;
namespace fs = std::filesystem;

constexpr std::string_view kMagic = "Z6M-FAKE-ZISK-PROOF-V1";

constexpr const char* kNoPlonk = "PLONK needs a self-built poseidon key; ZisK 1.4 blake3 wraps with --pilfflonk";

// clap exits 2 on a usage error
constexpr int kUsage = 2;

Bytes32 sha256_of(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

const Bytes32& fake_root_c() {
    static const Bytes32 k = sha256_of("z6m-fake-rootc");
    return k;
}

const Bytes32& fake_recurser_vk() {
    static const Bytes32 k = sha256_of("z6m-fake-recurser");
    return k;
}

std::string hex_bare(const Bytes32& b) { return to_hex(b).substr(2); }

// 4 limbs, big-endian each, limb 0 first
std::array<uint64_t, 4> limbs_of(const Bytes32& b) {
    std::array<uint64_t, 4> l{};
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = 0; j < 8; ++j) l[i] = (l[i] << 8) | b[8 * i + j];
    return l;
}

Bytes32 bytes_of(const std::array<uint64_t, 4>& l) {
    Bytes32 b{};
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = 0; j < 8; ++j) b[8 * i + j] = static_cast<uint8_t>(l[i] >> (56 - 8 * j));
    return b;
}

Result<std::string> read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

Result<void> write_text(const fs::path& p, std::string_view text) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    f.close();
    if (!f) return fail("cannot write " + p.string());
    return {};
}

struct FakeProof {
    std::string kind;  // vadcop_final | recurser | minimal | pilfflonk
    Bytes32 program_vk{};
    Bytes32 root_c{};
    std::vector<uint8_t> publics;  // 64 u32 LE, or 64 u64 LE
    Bytes32 seal{};
};

std::string proof_body(const FakeProof& p) {
    std::string s(kMagic);
    s += "\nkind=" + p.kind + "\nprogramVk=" + to_hex(p.program_vk) + "\nrootC=" + to_hex(p.root_c) +
         "\npublics=" + to_hex(p.publics) + "\n";
    return s;
}

Result<void> save_proof(const fs::path& out, const FakeProof& p) {
    const std::string body = proof_body(p);
    return write_text(out, body + "seal=" + to_hex(sha256_of(body)) + "\n");
}

bool known_kind(std::string_view k) { return k == "vadcop_final" || k == "recurser" || k == "minimal" || k == "pilfflonk"; }

// Parses only; verify_proof checks the seal.
Result<FakeProof> load_proof(const fs::path& path) {
    auto text = read_text(path);
    if (!text) return std::unexpected(text.error());
    std::vector<std::string> lines;
    std::istringstream in(*text);
    for (std::string l; std::getline(in, l);) lines.push_back(l);
    const auto bad = [&](const std::string& why) { return fail("Error loading proof from " + path.string() + ": " + why); };
    if (lines.size() != 6 || lines[0] != kMagic) return bad("not a " + std::string(kMagic) + " file");
    const char* keys[] = {"kind=", "programVk=", "rootC=", "publics=", "seal="};
    std::string vals[5];
    for (size_t i = 0; i < 5; ++i) {
        if (!lines[i + 1].starts_with(keys[i])) return bad(std::string("missing ") + keys[i]);
        vals[i] = lines[i + 1].substr(std::strlen(keys[i]));
    }
    FakeProof p;
    p.kind = vals[0];
    if (!known_kind(p.kind)) return bad("unknown kind '" + p.kind + "'");
    auto vk = bytes32_from_hex(vals[1]);
    auto rc = bytes32_from_hex(vals[2]);
    auto pub = from_hex(vals[3]);
    auto seal = bytes32_from_hex(vals[4]);
    if (!vk || !rc || !seal || !pub || (pub->size() != kStreamBytes && pub->size() != kVerifierBytes))
        return bad("malformed field");
    p.program_vk = *vk;
    p.root_c = *rc;
    p.seal = *seal;
    p.publics = std::move(*pub);
    return p;
}

Result<Stream> stream_of(const FakeProof& p) {
    if (p.publics.size() == kVerifierBytes) {
        auto s = publics_from_solidity_form(p.publics);
        if (!s) return fail("public slot is not a u32: " + s.error().message);
        return *s;
    }
    Stream s{};
    std::copy(p.publics.begin(), p.publics.end(), s.begin());
    return s;
}

Result<void> verify_proof(const FakeProof& p, const std::optional<Bytes32>& setup_vk) {
    if (sha256_of(proof_body(p)) != p.seal) return fail("proof seal does not match its contents");
    const bool recursive = p.root_c == fake_recurser_vk();
    if (p.kind == "recurser" && !recursive) return fail("recurser proof is not stamped with the recurser verkey");
    if (recursive && p.program_vk != p.root_c) return fail("recurser proof program VK differs from its rootC");
    if (recursive && p.kind == "vadcop_final") return fail("vadcop_final proof stamped with the recurser verkey");
    if (!recursive && p.root_c != fake_root_c()) return fail("proof rootC is not the vadcop_final verkey");
    if (setup_vk && *setup_vk != p.root_c) return fail("proof rootC differs from the trusted setup key");
    return {};
}

struct Opt {
    char short_name;  // 0: long only
    std::string long_name;
    bool takes_value;
};

struct Args {
    std::map<std::string, std::string> values;
    std::set<std::string> flags;
    bool has(const std::string& n) const { return flags.contains(n) || values.contains(n); }
    std::optional<std::string> get(const std::string& n) const {
        auto it = values.find(n);
        if (it == values.end()) return std::nullopt;
        return it->second;
    }
};

std::optional<Args> parse(const std::string& cmd, const std::vector<Opt>& spec, int argc, char** argv, int first) {
    Args a;
    const auto usage = [&](const std::string& why) -> std::optional<Args> {
        std::fprintf(stderr, "error: %s\n\nUsage: cargo-zisk %s [OPTIONS]\n", why.c_str(), cmd.c_str());
        return std::nullopt;
    };
    for (int i = first; i < argc; ++i) {
        std::string tok = argv[i];
        const Opt* o = nullptr;
        std::optional<std::string> inline_val;
        if (tok.starts_with("--")) {
            std::string name = tok.substr(2);
            if (auto eq = name.find('='); eq != std::string::npos) {
                inline_val = name.substr(eq + 1);
                name = name.substr(0, eq);
            }
            for (const auto& s : spec)
                if (s.long_name == name) o = &s;
        } else if (tok.size() >= 2 && tok[0] == '-') {
            if (tok.find_first_not_of('v', 1) == std::string::npos) {
                a.flags.insert("verbose");
                continue;
            }
            if (tok.size() == 2)
                for (const auto& s : spec)
                    if (s.short_name == tok[1]) o = &s;
        }
        if (!o) return usage("unexpected argument '" + tok + "' found");
        if (a.has(o->long_name)) return usage("the argument '--" + o->long_name + "' cannot be used multiple times");
        if (!o->takes_value) {
            if (inline_val) return usage("unexpected value for '--" + o->long_name + "'");
            a.flags.insert(o->long_name);
            continue;
        }
        if (inline_val) {
            a.values[o->long_name] = *inline_val;
        } else if (i + 1 < argc) {
            a.values[o->long_name] = argv[++i];
        } else {
            return usage("a value is required for '--" + o->long_name + "' but none was supplied");
        }
    }
    return a;
}

using Pairs = std::vector<std::pair<std::string, std::string>>;

// clap conflicts_with and requires; true when usage is fine.
bool relations_ok(const Args& a, const Pairs& conflicts, const Pairs& needs) {
    for (const auto& [x, y] : conflicts)
        if (a.has(x) && a.has(y)) {
            std::fprintf(stderr, "error: the argument '--%s' cannot be used with '--%s'\n", x.c_str(), y.c_str());
            return false;
        }
    for (const auto& [x, y] : needs)
        if (a.has(x) && !a.has(y)) {
            std::fprintf(stderr, "error: the argument '--%s' requires '--%s'\n", x.c_str(), y.c_str());
            return false;
        }
    return true;
}

const Pairs kElfSelectorConflicts = {{"elf", "release"}, {"elf", "debug"}, {"elf", "bin"}, {"release", "debug"}};

const std::vector<Opt> kSelector = {{0, "release", false}, {0, "debug", false}, {0, "bin", true}, {'v', "verbose", false}};

std::vector<Opt> with_selector(std::vector<Opt> v) {
    v.insert(v.end(), kSelector.begin(), kSelector.end());
    return v;
}

int error(const std::string& msg) {
    std::fprintf(stderr, "Error: %s\n", msg.c_str());
    return 1;
}

void fake_sleep() {
    const char* e = std::getenv("Z6M_FAKE_ZISK_SLEEP_MS");
    if (!e || !*e) return;
    const long ms = std::strtol(e, nullptr, 10);
    if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

fs::path zisk_home() {
    if (const char* h = std::getenv("ZISK_HOME"); h && *h) return h;
    const char* home = std::getenv("HOME");
    return fs::path(home ? home : ".") / ".zisk";
}

fs::path zisk_cache() {
    if (const char* c = std::getenv("ZISK_CACHE_DIR"); c && *c) return c;
    return zisk_home() / "cache";
}

fs::path default_output() { return std::to_string(std::time(nullptr)) + "-proof.bin"; }

Result<Bytes32> program_vk_of(const fs::path& elf) {
    std::error_code ec;
    if (!fs::is_regular_file(elf, ec)) return fail("ELF file not found: " + elf.string());
    auto bytes = read_text(elf);
    if (!bytes) return std::unexpected(bytes.error());
    return sha256_of(*bytes);
}

std::string verkey_bin(const Bytes32& key) {
    std::string out(32, '\0');
    const auto l = limbs_of(key);
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = 0; j < 8; ++j) out[8 * i + j] = static_cast<char>(l[i] >> (8 * j));
    return out;
}

Result<Bytes32> read_setup_vk(const fs::path& p) {
    auto text = read_text(p);
    if (!text) return std::unexpected(text.error());
    auto j = nlohmann::json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_array() || j.size() != 4)
        return fail("Error parsing setup vkey from " + p.string() + " (expected a JSON array of u64)");
    std::array<uint64_t, 4> l{};
    for (size_t i = 0; i < 4; ++i) {
        if (!j[i].is_number_unsigned())
            return fail("Error parsing setup vkey from " + p.string() + " (expected a JSON array of u64)");
        l[i] = j[i].get<uint64_t>();
    }
    return bytes_of(l);
}

Result<std::array<uint64_t, 4>> parse_limbs_csv(const std::string& s) {
    std::array<uint64_t, 4> l{};
    std::istringstream in(s);
    std::string part;
    size_t n = 0;
    while (std::getline(in, part, ',')) {
        if (n == 4 || part.empty() || part.find_first_not_of("0123456789") != std::string::npos)
            return fail("--root-c-recurser-agg expects 4 comma-separated decimal limbs");
        l[n++] = std::stoull(part);
    }
    if (n != 4) return fail("--root-c-recurser-agg expects 4 comma-separated decimal limbs");
    return l;
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream in(s);
    for (std::string w; in >> w;) out.push_back(w);
    return out;
}

void replace_all(std::string& s, std::string_view from, const std::string& to) {
    for (size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size()) s.replace(pos, from.size(), to);
}

// First 256 bytes the executor writes.
Result<Stream> execute_guest(const fs::path& elf, const fs::path& input, const fs::path& out_hint) {
    std::string tmpl;
    if (const char* e = std::getenv("Z6M_FAKE_ZISK_EXEC"); e && *e) {
        tmpl = e;
    } else {
        const char* emu = std::getenv("ZISKEMU");
        tmpl = std::string(emu && *emu ? emu : Z6M_FAKE_ZISK_ZISKEMU) + " -e {elf} -i {input} -o {out} -m";
    }
    const fs::path out = out_hint.string() + ".exec." + std::to_string(getpid());
    std::vector<std::string> args = split_ws(tmpl);
    if (args.empty()) return fail("Z6M_FAKE_ZISK_EXEC is empty");
    const std::string dir = input.has_parent_path() ? input.parent_path().string() : ".";
    for (auto& a : args) {
        replace_all(a, "{elf}", elf.string());
        replace_all(a, "{input}", input.string());
        replace_all(a, "{out}", out.string());
        replace_all(a, "{dir}", dir);
    }
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    std::fflush(nullptr);
    const pid_t pid = fork();
    if (pid < 0) return fail("fork failed");
    if (pid == 0) {
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);
        dup2(2, 1);
        execvp(argv[0], argv.data());
        std::fprintf(stderr, "cannot run %s: %s\n", argv[0], std::strerror(errno));
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    std::error_code ec;
    const auto cleanup = [&] { fs::remove(out, ec); };
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        cleanup();
        return fail("executor " + args[0] + " failed with status " + std::to_string(status));
    }
    auto bytes = read_text(out);
    cleanup();
    if (!bytes) return fail("executor wrote no output");
    if (bytes->size() < kStreamBytes) return fail("executor output shorter than 256 bytes");
    Stream s{};
    std::memcpy(s.data(), bytes->data(), kStreamBytes);
    bool zero = true;
    for (uint8_t b : s) zero = zero && b == 0;
    if (zero) return fail("executor committed no publics (all-zero stream)");
    return s;
}

Result<FakeProof> load_and_verify(const fs::path& p) {
    auto proof = load_proof(p);
    if (!proof) return proof;
    if (auto v = verify_proof(*proof, std::nullopt); !v) return fail(p.string() + ": " + v.error().message);
    return proof;
}

int cmd_setup(int argc, char** argv) {
    auto a = parse("setup",
                   with_selector({{'e', "elf", true}, {0, "aggregation", true}, {'a', "asm", false}, {0, "hints", false},
                                  {'k', "proving-key", true}, {'w', "proving-key-snark", true},
                                  {0, "proving-key-plonk", true}, {'u', "unlock-mapped-memory", false}}),
                   argc, argv, 2);
    if (!a) return kUsage;
    Pairs conflicts = kElfSelectorConflicts;
    for (const char* x : {"elf", "bin", "asm", "hints", "proving-key-snark", "unlock-mapped-memory"})
        conflicts.emplace_back("aggregation", x);
    if (!relations_ok(*a, conflicts, {{"hints", "asm"}, {"unlock-mapped-memory", "asm"}})) return kUsage;
    if (auto toml = a->get("aggregation")) {
        auto text = read_text(*toml);
        if (!text) return error("aggregation file not found: " + *toml);
        const std::string id = hex_bare(sha256_of(*text));
        const fs::path dir = zisk_home() / "recurser" / "provingKey" / "recurser" / id;
        if (auto r = write_text(dir / "recurser_aggregator.verkey.bin", verkey_bin(fake_recurser_vk())); !r)
            return error(r.error().message);
        nlohmann::json j = nlohmann::json::array();
        for (uint64_t l : limbs_of(fake_recurser_vk())) j.push_back(l);
        if (auto r = write_text(dir / "recurser_aggregator.verkey.json", j.dump() + "\n"); !r) return error(r.error().message);
        std::printf("Recurser ID: %s\nSetup completed for recurser ID: %s\n", id.c_str(), id.c_str());
        return 0;
    }
    auto elf = a->get("elf");
    if (!elf) return error("no ELF given (the fake does not auto-detect a cargo project)");
    auto vk = program_vk_of(*elf);
    if (!vk) return error(vk.error().message);
    const std::string id = hex_bare(*vk);
    if (auto r = write_text(zisk_cache() / (id + "_fake_4194304_blake3_2_2.verkey.bin"), verkey_bin(*vk)); !r) return error(r.error().message);
    std::printf("Setup completed for %s\nHash ID: %s\n", elf->c_str(), id.c_str());
    return 0;
}

int cmd_prove(int argc, char** argv) {
    auto a = parse("prove",
                   with_selector({{'e', "elf", true}, {'i', "inputs", true}, {0, "hints", true}, {'a', "asm", false},
                                  {'o', "output", true}, {'k', "proving-key", true}, {'w', "proving-key-snark", true},
                                  {0, "proving-key-plonk", true}, {'m', "minimal-memory", false},
                                  {'x', "max-witness-stored", true}, {'u', "unlock-mapped-memory", false},
                                  {'c', "minimal", false}, {0, "plonk", false}, {0, "pilfflonk", false},
                                  {0, "random-seed", true},
                                  {'y', "verify-proof", false}, {'g', "gpu", false}, {0, "cpu-mops", false}}),
                   argc, argv, 2);
    if (!a) return kUsage;
    Pairs conflicts = kElfSelectorConflicts;
    conflicts.insert(conflicts.end(), {{"minimal", "plonk"}, {"minimal", "pilfflonk"}, {"plonk", "pilfflonk"}});
    if (!relations_ok(*a, conflicts, {{"hints", "asm"}, {"unlock-mapped-memory", "asm"}})) return kUsage;
    if (a->has("plonk")) return error(kNoPlonk);
    auto elf = a->get("elf");
    if (!elf) return error("no ELF given (the fake does not auto-detect a cargo project)");
    auto in = a->get("inputs");
    if (!in) return error("no input given");
    std::string input = *in;
    if (input.starts_with("inline://")) return error("the fake does not support inline:// inputs");
    if (input.starts_with("file://")) input = input.substr(7);
    if (!fs::is_regular_file(input)) return error("input file not found: " + input);
    auto vk = program_vk_of(*elf);
    if (!vk) return error(vk.error().message);
    const fs::path out = a->get("output").value_or(default_output().string());
    auto publics = execute_guest(*elf, input, out);
    if (!publics) return error(publics.error().message);
    fake_sleep();
    FakeProof p;
    p.kind = a->has("pilfflonk") ? "pilfflonk" : a->has("minimal") ? "minimal" : "vadcop_final";
    p.program_vk = *vk;
    p.root_c = fake_root_c();
    p.publics.assign(publics->begin(), publics->end());
    if (auto r = save_proof(out, p); !r) return error(r.error().message);
    if (a->has("verify-proof")) {
        if (auto v = load_and_verify(out); !v) return error(v.error().message);
        std::puts("proof was verified");
    }
    std::printf("Proof saved to %s\n", out.c_str());
    return 0;
}

int cmd_aggregate(int argc, char** argv) {
    auto a = parse("aggregate",
                   {{'a', "aggregation", true}, {0, "proof-a", true}, {0, "proof-b", true}, {0, "free-inputs-a", true},
                    {0, "free-inputs-b", true}, {0, "root-c-recurser-agg", true}, {'o', "output", true},
                    {'k', "proving-key", true}, {'g', "gpu", false}, {'v', "verbose", false}},
                   argc, argv, 2);
    if (!a) return kUsage;
    for (const char* req : {"aggregation", "proof-a", "proof-b"})
        if (!a->has(req)) {
            std::fprintf(stderr, "error: the following required arguments were not provided:\n  --%s\n", req);
            return kUsage;
        }
    if (!fs::is_regular_file(*a->get("aggregation"))) return error("aggregation file not found: " + *a->get("aggregation"));
    if (a->has("free-inputs-a") || a->has("free-inputs-b")) return error("the recurser declares n_free = 0");
    if (auto rc = a->get("root-c-recurser-agg")) {
        auto l = parse_limbs_csv(*rc);
        if (!l) return error(l.error().message);
        if (bytes_of(*l) != fake_recurser_vk()) return error("--root-c-recurser-agg is not the recurser verkey");
    }
    FakeProof in[2];
    for (int k = 0; k < 2; ++k) {
        auto p = load_and_verify(*a->get(k == 0 ? "proof-a" : "proof-b"));
        if (!p) return error(p.error().message);
        if (p->kind != "vadcop_final" && p->kind != "recurser")
            return error("cannot aggregate a " + p->kind + " proof (vadcop_final or recurser only)");
        in[k] = *p;
    }
    auto ia = stream_of(in[0]), ib = stream_of(in[1]);
    if (!ia || !ib) return error((ia ? ib : ia).error().message);
    const Slots sa = to_slots(*ia), sb = to_slots(*ib);
    const uint64_t chain = static_cast<uint64_t>(sa[1]) | static_cast<uint64_t>(sa[2]) << 32;
    auto folded = fold(sa, sb, chain);
    if (!folded) return error("AggregatePublics rejected the pair: " + std::string(to_string(folded.error())));
    fake_sleep();
    FakeProof out;
    out.kind = "recurser";
    out.program_vk = out.root_c = fake_recurser_vk();
    const Stream folded_stream = to_stream(*folded);
    out.publics.assign(folded_stream.begin(), folded_stream.end());
    const fs::path path = a->get("output").value_or(default_output().string());
    if (auto r = save_proof(path, out); !r) return error(r.error().message);
    std::printf("Recurser proof saved to %s\n", path.c_str());
    return 0;
}

int cmd_wrap(int argc, char** argv) {
    auto a = parse("wrap",
                   {{'p', "proof", true}, {'o', "output", true}, {'k', "proving-key", true}, {'w', "proving-key-snark", true},
                    {0, "proving-key-plonk", true}, {'c', "minimal", false}, {0, "plonk", false}, {0, "pilfflonk", false},
                    {'g', "gpu", false}, {'v', "verbose", false}},
                   argc, argv, 2);
    if (!a) return kUsage;
    if (!a->has("proof")) {
        std::fputs("error: the following required arguments were not provided:\n  --proof <PROOF>\n", stderr);
        return kUsage;
    }
    if (!relations_ok(*a, {{"minimal", "plonk"}, {"minimal", "pilfflonk"}, {"plonk", "pilfflonk"}}, {})) return kUsage;
    if (a->has("plonk")) return error(kNoPlonk);
    if (!a->has("minimal") && !a->has("pilfflonk")) return error("One of --plonk, --pilfflonk or --minimal must be specified.");
    if (auto w = a->get("proving-key-snark")) {
        std::error_code ec;
        if (!fs::is_directory(*w, ec)) return error("proving key snark dir not found: " + *w);
    }
    auto p = load_and_verify(*a->get("proof"));
    if (!p) return error(p.error().message);
    if (p->kind != "vadcop_final" && p->kind != "recurser")
        return error("cannot wrap a " + p->kind + " proof (vadcop_final or recurser only)");
    fake_sleep();
    p->kind = a->has("pilfflonk") ? "pilfflonk" : "minimal";
    const fs::path out = a->get("output").value_or(default_output().string());
    if (auto r = save_proof(out, *p); !r) return error(r.error().message);
    std::printf("Final %s proof saved to %s\n", a->has("pilfflonk") ? "pilfflonk" : "minimal", out.c_str());
    return 0;
}

int cmd_verify(int argc, char** argv) {
    auto a = parse("verify",
                   {{'p', "proof", true}, {'k', "plonk-vk", true}, {0, "pilfflonk-vk", true}, {0, "setup-vk", true},
                    {0, "leaf-setup-vk", true}, {'v', "verbose", false}},
                   argc, argv, 2);
    if (!a) return kUsage;
    if (!a->has("proof")) {
        std::fputs("error: the following required arguments were not provided:\n  --proof <PROOF>\n", stderr);
        return kUsage;
    }
    auto p = load_proof(*a->get("proof"));
    if (!p) return error(p.error().message);
    if (a->has("plonk-vk")) return error(kNoPlonk);
    if (auto k = a->get("pilfflonk-vk")) {
        std::error_code ec;
        if (!fs::is_regular_file(*k, ec)) return error("Error loading pilfflonk vkey from " + *k + ": not a file");
    }
    if (p->kind == "pilfflonk" && std::getenv("Z6M_FAKE_ZISK_NO_NODE")) return error("node not found (pilfflonk-js needs node >= 18)");
    std::optional<Bytes32> setup_vk;
    if (auto s = a->get("setup-vk")) {
        auto vk = read_setup_vk(*s);
        if (!vk) return error(vk.error().message);
        setup_vk = *vk;
    }
    if (p->root_c == fake_recurser_vk() && !setup_vk) return error("proof verifies under another key: give --setup-vk of the recurser");
    if (auto v = verify_proof(*p, setup_vk); !v) {
        std::fprintf(stderr, "x %s proof was not verified\n", p->kind.c_str());
        return error(v.error().message);
    }
    std::printf("%s proof was verified\n", p->kind.c_str());
    return 0;
}

int cmd_export(int argc, char** argv) {
    auto a = parse("export-solidity-calldata", {{'p', "proof", true}, {'o', "output", true}, {'v', "verbose", false}}, argc,
                   argv, 2);
    if (!a) return kUsage;
    if (!a->has("proof") || !a->has("output")) {
        std::fputs("error: the following required arguments were not provided:\n  --proof <PROOF>\n  --output <OUTPUT>\n",
                   stderr);
        return kUsage;
    }
    auto p = load_proof(*a->get("proof"));
    if (!p) return error(p.error().message);
    if (p->kind != "pilfflonk")
        return error("Expected a SNARK-wrapped proof; got " + p->kind + ". Run `cargo-zisk wrap --pilfflonk` first.");
    auto stream = stream_of(*p);
    if (!stream) return error(stream.error().message);
    const VerifierForm form = to_verifier_form(*stream);
    std::vector<uint8_t> proof_bytes;
    for (const auto& w : mock_proof_words(snark_digest(p->program_vk, form, p->root_c)))
        proof_bytes.insert(proof_bytes.end(), w.begin(), w.end());
    proof_bytes.resize(32 * kPilfflonkBlake3Words);
    nlohmann::ordered_json j;
    j["programVK"] = to_hex(p->program_vk);
    j["rootCVadcopFinal"] = to_hex(p->root_c);
    j["publicValues"] = to_hex(form);
    j["proofBytes"] = to_hex(proof_bytes);
    const fs::path out = *a->get("output");
    if (auto r = write_text(out, j.dump(2)); !r) return error("failed to create fixture file " + out.string());
    std::printf("Solidity fixture written to %s\n", out.c_str());
    return 0;
}

int cmd_inspect(int argc, char** argv) {
    auto a = parse("inspect", {{0, "proof-path", true}}, argc, argv, 2);
    if (!a) return kUsage;
    auto path = a->get("proof-path");
    if (!path) {
        std::fputs("error: --proof-path is required\n", stderr);
        return kUsage;
    }
    auto p = load_proof(*path);
    if (!p) return error(p.error().message);
    auto stream = stream_of(*p);
    if (!stream) return error(stream.error().message);
    std::error_code ec;
    const auto size = fs::file_size(*path, ec);
    nlohmann::ordered_json j;
    j["kind"] = p->kind;
    j["programVk"] = to_hex(p->program_vk);
    j["rootC"] = to_hex(p->root_c);
    j["publics"] = to_hex(*stream);
    j["proofBytes"] = ec ? 0 : size;
    const char* h = std::getenv("Z6M_FAKE_INSPECT_HASH");
    j["hash"] = h && *h ? h : "blake3";
    std::printf("%s\n", j.dump().c_str());
    return 0;
}

// Fake of `z6m_prover_zisk resident`: one JSON job per stdin line.
int cmd_resident(int argc, char** argv) {
    std::set<std::string> extra;
    std::vector<char*> kept;
    for (int i = 0; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--extra-elf" && i + 1 < argc) extra.insert(argv[++i]);
        else kept.push_back(argv[i]);
    }
    argc = static_cast<int>(kept.size());
    argv = kept.data();
    auto a = parse("resident",
                   {{0, "elf", true}, {0, "proving-key", true}, {0, "proving-key-snark", true}, {0, "aggregation-toml", true},
                    {0, "gpu", false}, {'v', "verbose", false}},
                   argc, argv, 2);
    if (!a) return kUsage;
    if (!a->has("elf")) return error("resident needs --elf");
    const std::string elf = *a->get("elf");
    const std::string toml = a->get("aggregation-toml").value_or("");
    const int saved = dup(1);
    FILE* out = fdopen(saved, "w");
    if (!out) return error("cannot reopen stdout");
    dup2(2, 1);
    if (const char* pre = std::getenv("Z6M_FAKE_RESIDENT_PRE"); pre && *pre) std::fprintf(out, "%s\n", pre);
    const char* v = std::getenv("Z6M_FAKE_ZISK_VERSION");
    std::fprintf(out, "%s\n", nlohmann::json{{"ready", true}, {"ms", 1}, {"zisk", v && *v ? v : kZiskVersionDefault}}.dump().c_str());
    std::fflush(out);
    const char* crash = std::getenv("Z6M_FAKE_RESIDENT_CRASH");
    const char* crash_file = std::getenv("Z6M_FAKE_RESIDENT_CRASH_FILE");
    const char* big = std::getenv("Z6M_FAKE_RESIDENT_BIG");
    for (std::string line; std::getline(std::cin, line);) {
        if (crash && *crash) _exit(3);
        if (big && *big) {
            std::fputs(std::string(size_t{2} << 20, 'x').c_str(), out);
            std::fflush(out);
            pause();
        }
        std::error_code ec;
        if (crash_file && *crash_file && fs::exists(crash_file, ec)) {
            fs::remove(crash_file, ec);
            _exit(3);
        }
        const auto t0 = std::chrono::steady_clock::now();
        auto j = nlohmann::json::parse(line, nullptr, false);
        int rc = 1;
        std::string why;
        if (j.is_discarded() || !j.is_object() || !j.contains("op") || !j["op"].is_string()) {
            why = "bad job line";
        } else {
            std::vector<std::string> args = {"cargo-zisk"};
            const std::string op = j["op"];
            auto s = [&](const char* k) { return j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : std::string(); };
            const std::string pick = s("elf").empty() ? elf : s("elf");
            if (op == "leaf" && pick != elf && !extra.contains(pick)) why = pick + " is not set up (--elf or --extra-elf)";
            else if (op == "leaf") args.insert(args.end(), {"prove", "-e", pick, "-i", s("input"), "-o", s("out"), "-y"});
            else if (op == "fold") args.insert(args.end(), {"aggregate", "-a", toml, "--proof-a", s("a"), "--proof-b", s("b"), "-o", s("out")});
            else if (op == "wrap") args.insert(args.end(), {"wrap", "-p", s("in"), "--pilfflonk", "-o", s("out")});
            else if (op == "verify") {
                args.insert(args.end(), {"verify", "-p", s("proof")});
                if (!s("setupVk").empty()) args.insert(args.end(), {"--setup-vk", s("setupVk")});
                if (!s("pilfflonkVk").empty()) args.insert(args.end(), {"--pilfflonk-vk", s("pilfflonkVk")});
            } else if (why.empty()) why = "unknown op '" + op + "'";
            if (why.empty()) {
                std::vector<char*> cargv;
                for (auto& x : args) cargv.push_back(x.data());
                const int n = static_cast<int>(cargv.size());
                cargv.push_back(nullptr);
                const std::string cmd = args[1];
                rc = cmd == "prove" ? cmd_prove(n, cargv.data()) : cmd == "aggregate" ? cmd_aggregate(n, cargv.data())
                   : cmd == "wrap" ? cmd_wrap(n, cargv.data()) : cmd_verify(n, cargv.data());
                std::fflush(stdout);
                if (rc != 0) why = op + " failed (fake rc " + std::to_string(rc) + ")";
            }
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        nlohmann::json r = {{"ok", rc == 0}, {"ms", ms}, {"proveMs", ms}, {"steps", nullptr},
                            {"error", why.empty() ? nlohmann::json(nullptr) : nlohmann::json(why)}};
        std::fprintf(out, "%s\n", r.dump().c_str());
        std::fflush(out);
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::fputs("FAKE ZISK: proves nothing\n", stderr);
    if (argc < 2) {
        std::fputs("usage: z6m_fake_zisk <setup|prove|aggregate|wrap|verify|export-solidity-calldata|inspect> ...\n", stderr);
        return kUsage;
    }
    const std::string cmd = argv[1];
    if (cmd == "--version" || cmd == "-V") {
        const char* v = std::getenv("Z6M_FAKE_ZISK_VERSION");
        const char* no_res = std::getenv("Z6M_FAKE_ZISK_NO_RESIDENT");
        std::printf("cargo-zisk %s (z6m fake)%s\n", v && *v ? v : kZiskVersionDefault, no_res && *no_res ? "" : " resident");
        return 0;
    }
    if (cmd == "setup") return cmd_setup(argc, argv);
    if (cmd == "prove") return cmd_prove(argc, argv);
    if (cmd == "aggregate") return cmd_aggregate(argc, argv);
    if (cmd == "wrap") return cmd_wrap(argc, argv);
    if (cmd == "verify") return cmd_verify(argc, argv);
    if (cmd == "export-solidity-calldata") return cmd_export(argc, argv);
    if (cmd == "inspect") return cmd_inspect(argc, argv);
    if (cmd == "resident") return cmd_resident(argc, argv);
    std::fprintf(stderr, "error: unrecognized subcommand '%s'\n", cmd.c_str());
    return kUsage;
}
