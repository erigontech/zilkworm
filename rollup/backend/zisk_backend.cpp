// SPDX-License-Identifier: Apache-2.0
#include "zisk_backend.hpp"

#include <cstdlib>
#include <fstream>
#include <iterator>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "mock_backend.hpp"
#include "subprocess.hpp"
#include "zisk_resident.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;
using nlohmann::json;

constexpr std::string_view kWrapper = "pilfflonk";

Result<std::string> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

Result<void> write_file(const fs::path& p, std::string_view bytes) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    f.close();
    if (!f) return fail("cannot write " + p.string());
    return {};
}

Bytes32 sha256_of(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

// setup-vk JSON: 4 big-endian limbs
std::string limbs_json(const Bytes32& b) {
    json j = json::array();
    for (size_t i = 0; i < 4; ++i) {
        uint64_t l = 0;
        for (size_t k = 0; k < 8; ++k) l = (l << 8) | b[8 * i + k];
        j.push_back(l);
    }
    return j.dump() + "\n";
}

bool zero(const Bytes32& b) {
    for (uint8_t x : b)
        if (x) return false;
    return true;
}

std::string range_name(const RangePublics& r) {
    return std::to_string(r.anchor.number) + "-" + std::to_string(r.terminal.number);
}

using Inspected = InspectedProof;

struct Export {
    Bytes32 program_vk{};
    Bytes32 root_c{};
    Stream publics{};
    std::string proof_bytes;  // 211 words blake3, 69 poseidon1
};

Result<Export> read_export(const fs::path& file, size_t words) {
    auto text = read_file(file);
    if (!text) return std::unexpected(text.error());
    auto j = json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("export is not a JSON object: " + file.string());
    for (const char* k : {"programVK", "rootCVadcopFinal", "publicValues", "proofBytes"})
        if (!j.contains(k) || !j[k].is_string()) return fail(std::string("export lacks ") + k + ": " + file.string());
    Export e;
    auto vk = bytes32_from_hex(j["programVK"].get<std::string>());
    auto rc = bytes32_from_hex(j["rootCVadcopFinal"].get<std::string>());
    auto pv = from_hex(j["publicValues"].get<std::string>());
    auto pb = from_hex(j["proofBytes"].get<std::string>());
    if (!vk || !rc) return fail("export keys are not 32 bytes: " + file.string());
    if (!pv) return fail("export publicValues is not hex: " + file.string());
    if (!pb || pb->size() != 32 * words)
        return fail("export proofBytes is not " + std::to_string(32 * words) + " bytes (" + std::to_string(words) +
                    " words): " + file.string());
    auto pub = publics_from_solidity_form(*pv);
    if (!pub) return std::unexpected(pub.error());
    e.program_vk = *vk;
    e.root_c = *rc;
    e.publics = *pub;
    e.proof_bytes.assign(pb->begin(), pb->end());
    return e;
}

class ZiskBackend final : public ProofBackend {
public:
    ZiskBackend(BackendConfig c, std::string tool, fs::path pilfflonk_vk)
        : cfg_(std::move(c)), tool_(std::move(tool)), pilfflonk_vk_(std::move(pilfflonk_vk)), work_(cfg_.work_dir / "zisk") {
        resident_ = cfg_.resident_client;
        if (!resident_ && !cfg_.zisk_resident.empty())
            resident_ = std::make_shared<ZiskResidentClient>(resident_argv(cfg_), cfg_.env, cfg_.zisk_resident_idle,
                                                             work_ / "resident.log", expected_zisk_version(cfg_));
    }

    std::string_view id() const override { return "zisk"; }
    std::string_view tool() const override { return tool_; }

    Result<ProofArtifact> prove_leaf(const LeafInput& in) override {
        const fs::path elf = in.elf.empty() ? cfg_.leaf_elf : in.elf;
        if (auto r = check_elf(elf); !r) return std::unexpected(r.error());
        std::error_code ec;
        if (in.input.empty() || !fs::is_regular_file(in.input, ec))
            return fail("zisk leaf needs the framed guest input, got '" + in.input.string() + "'");
        std::optional<Stream> expected;
        if (!in.slots_file.empty()) {
            auto s = read_slots_file(in.slots_file);
            if (!s) return std::unexpected(s.error());
            expected = *s;
        }
        if (auto r = make_work(); !r) return std::unexpected(r.error());
        uint64_t n = in.block_number;
        if (n == 0 && expected)
            if (auto r = decode(*expected, cfg_.chain_id)) n = r->terminal.number;
        const std::string tag = "leaf-" + std::to_string(n);
        const fs::path proof = work_ / (tag + ".proof.bin");
        fs::remove(proof, ec);
        std::vector<std::string> argv = {cfg_.zisk_cli.string(), "prove", "-e", elf.string(), "-i", in.input.string(),
                                         "-o", proof.string(), "-y"};
        add_common(argv);
        bool resident = false;
        const json job = {{"op", "leaf"}, {"input", in.input.string()}, {"out", proof.string()}};
        auto ran = step(fs::equivalent(elf, cfg_.leaf_elf, ec) ? &job : nullptr, argv,
                        work_ / ("prove_leaf-" + std::to_string(n) + ".log"), resident);
        if (!ran) return fail("zisk prove: " + ran.error().message);
        auto got = inspect(proof, tag);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "vadcop_final") return fail("leaf proof kind is " + got->kind + ", expected vadcop_final");
        if (got->program_vk != cfg_.leaf_program_vk) return fail("leaf proof program VK differs from the configured leaf VK");
        if (got->root_c != cfg_.root_c) return fail("leaf proof rootC differs from the configured rootC");
        if (expected && got->publics != *expected) return fail("leaf proof publics differ from the emulator stream");
        auto range = decode(got->publics, cfg_.chain_id);
        if (!range) return fail("leaf publics rejected: " + std::string(to_string(range.error())));
        if (in.block_number != 0 && in.block_number != range->terminal.number)
            return fail("block number does not match the proof's terminalNumber");
        ProofArtifact a = artifact(ArtifactKind::leaf, *got, proof, ran->ms);
        if (resident) a.resident = true;
        if (start_ms_) a.timing["startMs"] = start_ms_;
        a.program_vk = cfg_.leaf_program_vk;
        a.root_c = cfg_.root_c;
        return a;
    }

    Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) override {
        for (const ProofArtifact* p : {&a, &b}) {
            if (p->kind == ArtifactKind::wrapped) return fail("cannot fold a wrapped artifact");
            if (auto v = check_static(*p); !v) return fail("fold input rejected: " + v.error().message);
        }
        if (cfg_.aggregation_toml.empty()) return fail("zisk fold needs --aggregation-toml");
        auto expected = zilk::rollup::fold(to_slots(a.publics), to_slots(b.publics), cfg_.chain_id);
        if (!expected) return fail("fold rejected: " + std::string(to_string(expected.error())));
        const Stream want = to_stream(*expected);
        auto range = decode(want, cfg_.chain_id);
        if (!range) return fail("fold publics rejected: " + std::string(to_string(range.error())));
        if (auto r = make_work(); !r) return std::unexpected(r.error());
        const std::string rn = range_name(*range);
        if (auto r = check_blob(a, "fold-" + rn + "-a"); !r) return fail("fold input a rejected: " + r.error().message);
        if (auto r = check_blob(b, "fold-" + rn + "-b"); !r) return fail("fold input b rejected: " + r.error().message);
        const fs::path out = work_ / ("fold-" + rn + ".proof.bin");
        std::error_code ec;
        fs::remove(out, ec);
        std::vector<std::string> argv = {cfg_.zisk_cli.string(), "aggregate", "-a", cfg_.aggregation_toml.string(),
                                         "--proof-a", a.blob.string(), "--proof-b", b.blob.string(), "-o", out.string()};
        add_common(argv);
        bool resident = false;
        const json job = {{"op", "fold"}, {"a", a.blob.string()}, {"b", b.blob.string()}, {"out", out.string()}};
        auto ran = step(&job, argv, work_ / ("fold-" + rn + ".log"), resident);
        if (!ran) return fail("zisk aggregate: " + ran.error().message);
        auto got = inspect(out, "fold-" + rn);
        if (!got) return std::unexpected(got.error());
        if (got->kind != "recurser") return fail("fold proof kind is " + got->kind + ", expected recurser");
        if (got->program_vk != cfg_.recurser_vk || got->root_c != cfg_.recurser_vk)
            return fail("fold proof keys differ from the configured recurser VK");
        if (got->publics != want) return fail("fold proof publics differ from the C++ fold rule");
        ProofArtifact o = artifact(ArtifactKind::fold, *got, out, ran->ms);
        o.program_vk = o.root_c = cfg_.recurser_vk;
        o.is_aggregate = true;
        if (resident) o.resident = true;
        if (start_ms_) o.timing["startMs"] = start_ms_;
        if (auto v = verify(o); !v) return fail("fresh fold fails verify: " + v.error().message);
        return o;
    }

    Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view wrapper_id) override {
        if (wrapper_id == "plonk") return fail("wrapper id 'plonk' is ZisK 1.3.2; ZisK 1.4 wraps with 'pilfflonk'");
        if (wrapper_id != kWrapper) return fail("zisk backend wraps with wrapper id 'pilfflonk' only");
        if (p.kind == ArtifactKind::wrapped) return fail("artifact is already wrapped");
        if (auto v = check_static(p); !v) return fail("wrap input rejected: " + v.error().message);
        auto range = artifact_range(p, cfg_.chain_id);
        if (!range) return std::unexpected(range.error());
        if (auto r = make_work(); !r) return std::unexpected(r.error());
        const std::string rn = range_name(*range);
        const fs::path stem = work_ / ("wrap-" + rn);
        const fs::path snark = stem.string() + ".snark", exp = stem.string() + ".export.json",
                       words = stem.string() + ".words.bin";
        std::error_code ec;
        for (const auto& f : {snark, exp, words}) fs::remove(f, ec);
        std::vector<std::string> argv = {cfg_.zisk_cli.string(), "wrap", "-p", p.blob.string(), "--pilfflonk",
                                         "-w", cfg_.proving_key_snark.string(), "-o", snark.string()};
        add_common(argv);
        const fs::path log = work_ / ("wrap-" + rn + ".log");
        bool resident = false;
        const json job = {{"op", "wrap"}, {"in", p.blob.string()}, {"out", snark.string()}};
        auto ran = step(&job, argv, log, resident);
        if (!ran) return fail("zisk wrap: " + ran.error().message);
        auto ex = export_calldata_json(snark, exp, log);
        if (!ex) return std::unexpected(ex.error());
        if (ex->first.program_vk != p.program_vk || ex->first.root_c != p.root_c)
            return fail("wrapped proof keys differ from the input artifact, " + exp.string());
        if (ex->first.publics != p.publics) return fail("wrapped proof publics differ from the input artifact, " + exp.string());
        if (auto r = write_file(words, ex->first.proof_bytes); !r) return std::unexpected(r.error());
        ProofArtifact o = p;
        o.kind = ArtifactKind::wrapped;
        o.wrapper_id = std::string(kWrapper);
        o.blob = words;
        o.sidecars = {{"snark.bin", snark}, {"export.json", exp}};
        o.tool = tool_;
        o.resident = resident ? std::optional<bool>(true) : std::nullopt;
        o.timing.clear();
        if (start_ms_) o.timing["startMs"] = start_ms_;
        const auto size = fs::file_size(snark, ec);
        o.proof_bytes = ec ? std::nullopt : std::optional<uint64_t>(size);
        o.prove_ms = ran->ms + ex->second;
        if (auto v = verify(o); !v) return fail("fresh wrap fails verify: " + v.error().message);
        return o;
    }

    Result<void> verify(const ProofArtifact& a) override {
        if (auto v = check_static(a); !v) return v;
        auto range = artifact_range(a, cfg_.chain_id);
        if (!range) return std::unexpected(range.error());
        if (auto r = make_work(); !r) return std::unexpected(r.error());
        const std::string rn = range_name(*range);
        const std::string op = "verify-" + std::string(to_string(a.kind)) + "-" + rn;
        const fs::path log = work_ / (op + ".log");
        if (a.kind == ArtifactKind::wrapped) {
            if (a.wrapper_id == "plonk") return fail("wrapper id 'plonk' is ZisK 1.3.2; re-wrap with 'pilfflonk' (ZisK 1.4)");
            if (a.wrapper_id != kWrapper) return fail("unknown wrapper id '" + a.wrapper_id + "'");
            const auto it = a.sidecars.find("snark.bin");
            if (it == a.sidecars.end()) return fail("wrapped artifact has no pilfflonk proof file (snark.bin)");
            std::vector<std::string> argv = {cfg_.zisk_cli.string(), "verify", "-p", it->second.string(),
                                             "--pilfflonk-vk", pilfflonk_vk_.string()};
            if (a.is_aggregate) {
                const fs::path vk = work_ / (op + ".setup-vk.json");
                if (auto r = write_file(vk, limbs_json(a.root_c)); !r) return r;
                argv.insert(argv.end(), {"--setup-vk", vk.string()});
            }
            auto ran = run(argv, log, cfg_.zisk_timeout);
            if (!ran) return fail("zisk verify: " + ran.error().message);
            auto ex = export_calldata_json(it->second, work_ / (op + ".export.json"), log);
            if (!ex) return std::unexpected(ex.error());
            if (ex->first.program_vk != a.program_vk || ex->first.root_c != a.root_c || ex->first.publics != a.publics)
                return fail("pilfflonk proof does not match the artifact keys and publics");
            auto blob = read_file(a.blob);
            if (!blob) return std::unexpected(blob.error());
            if (*blob != ex->first.proof_bytes) return fail("proof words differ from the pilfflonk proof's export");
            return {};
        }
        const fs::path vk = work_ / (op + ".setup-vk.json");
        if (auto r = write_file(vk, limbs_json(a.root_c)); !r) return r;
        auto ran = run({cfg_.zisk_cli.string(), "verify", "-p", a.blob.string(), "--setup-vk", vk.string()}, log,
                               cfg_.zisk_timeout);
        if (!ran) return fail("zisk verify: " + ran.error().message);
        auto got = inspect(a.blob, op);
        if (!got) return std::unexpected(got.error());
        const std::string want_kind = a.kind == ArtifactKind::leaf ? "vadcop_final" : "recurser";
        if (got->kind != want_kind) return fail("proof kind is " + got->kind + ", expected " + want_kind);
        if (got->program_vk != a.program_vk || got->root_c != a.root_c) return fail("proof keys differ from the artifact");
        if (got->publics != a.publics) return fail("proof publics differ from the artifact");
        return {};
    }

private:
    Result<void> make_work() {
        std::error_code ec;
        fs::create_directories(work_, ec);
        if (ec) return fail("cannot create " + work_.string() + ": " + ec.message());
        return {};
    }

    void add_common(std::vector<std::string>& argv) const {
        if (!cfg_.proving_key.empty()) argv.insert(argv.end(), {"-k", cfg_.proving_key.string()});
        if (cfg_.gpu) argv.push_back("-g");
    }

    Result<void> check_elf(const fs::path& elf) const {
        std::error_code ec;
        if (elf.empty()) return fail("zisk leaf needs the guest ELF (--leaf-elf)");
        if (!fs::is_regular_file(elf, ec)) return fail("guest ELF not found: " + elf.string());
        if (cfg_.leaf_elf_sha256) {
            auto bytes = read_file(elf);
            if (!bytes) return std::unexpected(bytes.error());
            if (sha256_of(*bytes) != *cfg_.leaf_elf_sha256)
                return fail("guest ELF " + elf.string() + " sha256 differs from keys.json leafElfSha256");
        }
        return {};
    }

    // No tool run: keys, kind, backend.
    Result<void> check_static(const ProofArtifact& a) const {
        if (a.backend != "zisk") return fail("artifact belongs to backend '" + a.backend + "'");
        if (auto r = artifact_range(a, cfg_.chain_id); !r) return std::unexpected(r.error());
        const Bytes32& want_vk = a.is_aggregate ? cfg_.recurser_vk : cfg_.leaf_program_vk;
        const Bytes32& want_root = a.is_aggregate ? cfg_.recurser_vk : cfg_.root_c;
        if (a.program_vk != want_vk || a.root_c != want_root) return fail("artifact keys differ from the configured keys");
        if (a.kind == ArtifactKind::leaf && a.is_aggregate) return fail("a leaf cannot be an aggregate");
        if (a.kind == ArtifactKind::fold && !a.is_aggregate) return fail("a fold must be an aggregate");
        return {};
    }

    Result<Inspected> inspect(const fs::path& proof, const std::string& tag) {
        return inspect_zisk_proof(cfg_, proof, work_ / ("inspect-" + tag + ".json"), work_ / ("inspect-" + tag + ".log"));
    }

    // Resident prover when configured, one-shot argv otherwise or after it failed twice.
    Result<CommandRun> step(const json* job, const std::vector<std::string>& argv, const fs::path& log, bool& resident) {
        start_ms_ = 0;
        if (resident_ && job) {
            if (cfg_.on_command) cfg_.on_command({cfg_.zisk_resident.string(), argv.at(1)});
            auto r = resident_->run(*job, cfg_.zisk_timeout, cfg_.stop);
            if (r) {
                if (!r->ok) return fail("resident " + (*job)["op"].get<std::string>() + ": " + r->error);
                resident = true;
                start_ms_ = r->start_ms;
                return CommandRun{r->prove_ms.value_or(r->ms)};
            }
            if (r.error().kind == ResidentFailure::job) return fail(r.error().message);
            std::ofstream(log, std::ios::app) << "resident prover unavailable, one-shot fallback: " << r.error().message << "\n";
        }
        // A resident holds about 41 GB of the GPU.
        if (resident_ && cfg_.gpu) resident_->stop();
        return run(argv, log, cfg_.zisk_timeout);
    }

    size_t proof_words() const {
        return cfg_.zisk_hash == "poseidon1" ? kPilfflonkPoseidon1Words : kPilfflonkBlake3Words;
    }

    Result<std::pair<Export, uint64_t>> export_calldata_json(const fs::path& snark, const fs::path& out, const fs::path& log) {
        std::error_code ec;
        fs::remove(out, ec);
        auto ran = run({cfg_.zisk_dev_cli.string(), "export-solidity-calldata", "-p", snark.string(), "-o", out.string()},
                               log, cfg_.zisk_timeout);
        if (!ran) return fail("zisk export-solidity-calldata: " + ran.error().message);
        auto ex = read_export(out, proof_words());
        if (!ex) return std::unexpected(ex.error());
        return std::pair{std::move(*ex), ran->ms};
    }

    ProofArtifact artifact(ArtifactKind kind, const Inspected& got, const fs::path& blob, uint64_t ms) const {
        ProofArtifact a;
        a.backend = "zisk";
        a.kind = kind;
        a.publics = got.publics;
        a.blob = blob;
        a.tool = tool_;
        a.proof_bytes = got.proof_bytes;
        a.prove_ms = ms;
        return a;
    }

    Result<CommandRun> run(const std::vector<std::string>& argv, const fs::path& log, std::chrono::seconds timeout,
                           const fs::path& stdout_file = {}) const {
        if (cfg_.on_command) cfg_.on_command(argv);
        return run_command_env(argv, log, timeout, stdout_file, cfg_.stop, cfg_.env);
    }

    // Blob must say what the artifact says.
    Result<void> check_blob(const ProofArtifact& a, const std::string& tag) {
        auto got = inspect(a.blob, tag);
        if (!got) return std::unexpected(got.error());
        const std::string want = a.is_aggregate ? "recurser" : "vadcop_final";
        if (got->kind != want) return fail(a.blob.string() + " is a " + got->kind + " proof, expected " + want);
        if (got->program_vk != a.program_vk || got->root_c != a.root_c || got->publics != a.publics)
            return fail(a.blob.string() + " keys or publics differ from its artifact");
        return {};
    }

    BackendConfig cfg_;
    std::string tool_;
    fs::path pilfflonk_vk_;
    fs::path work_;
    std::shared_ptr<ZiskResidentClient> resident_;
    uint64_t start_ms_ = 0;
};

}  // namespace

Result<InspectedProof> inspect_zisk_proof(const BackendConfig& c, const fs::path& proof, const fs::path& out,
                                          const fs::path& log) {
    const std::vector<std::string> argv = {c.zisk_host.string(), "inspect", "--proof-path", proof.string()};
    if (c.on_command) c.on_command(argv);
    auto ran = run_command_env(argv, log, c.zisk_timeout, out, c.stop, c.env);
    if (!ran) return fail("zisk inspect: " + ran.error().message);
    auto text = read_file(out);
    if (!text) return std::unexpected(text.error());
    auto j = json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("inspect output is not a JSON object: " + out.string());
    try {
        InspectedProof r;
        r.kind = j.at("kind").get<std::string>();
        auto vk = bytes32_from_hex(j.at("programVk").get<std::string>());
        auto rc = bytes32_from_hex(j.at("rootC").get<std::string>());
        auto pub = from_hex(j.at("publics").get<std::string>());
        if (!vk || !rc || !pub || pub->size() != kStreamBytes) return fail("inspect output field sizes are wrong: " + out.string());
        r.program_vk = *vk;
        r.root_c = *rc;
        std::copy(pub->begin(), pub->end(), r.publics.begin());
        r.proof_bytes = j.at("proofBytes").get<uint64_t>();
        if (j.contains("hash") && j["hash"].is_string()) r.hash = j["hash"].get<std::string>();
        const std::string want = c.zisk_hash.empty() ? "blake3" : c.zisk_hash;
        if (!r.hash.empty() && r.hash != want) return fail(proof.string() + " is a " + r.hash + " proof, the keys are " + want);
        return r;
    } catch (const json::exception& e) {
        return fail(std::string("inspect output field error: ") + e.what() + ", " + out.string());
    }
}

fs::path resolve_proving_key_snark(const BackendConfig& c) {
    if (!c.proving_key_snark.empty()) return c.proving_key_snark;
    if (const char* h = std::getenv("ZISK_HOME"); h && *h) return fs::path(h) / "provingKeySnark";
    const char* home = std::getenv("HOME");
    return home && *home ? fs::path(home) / ".zisk" / "provingKeySnark" : fs::path();
}

fs::path resolve_proving_key(const BackendConfig& c) {
    if (!c.proving_key.empty()) return c.proving_key;
    if (const char* h = std::getenv("ZISK_HOME"); h && *h) return fs::path(h) / "provingKey";
    const char* home = std::getenv("HOME");
    return home && *home ? fs::path(home) / ".zisk" / "provingKey" : fs::path();
}

bool version_line_matches(std::string_view line, std::string_view want) {
    auto bare = [](std::string_view v) { return v.starts_with('v') || v.starts_with('V') ? v.substr(1) : v; };
    want = bare(want);
    for (size_t pos = 0; pos < line.size();) {
        const size_t e = std::min(line.find_first_of(" \t", pos), line.size());
        if (e > pos && bare(line.substr(pos, e - pos)) == want) return true;
        pos = e + 1;
    }
    return false;
}

std::string expected_zisk_version(const BackendConfig& c) {
    return c.zisk_version.empty() ? std::string(kZiskVersionDefault) : c.zisk_version;
}

fs::path pilfflonk_vk_path(const fs::path& pks) {
    return pks / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json";
}

std::vector<std::string> resident_argv(const BackendConfig& c) {
    std::vector<std::string> argv = {c.zisk_resident.string(), "resident", "--elf", c.leaf_elf.string()};
    // The resident requires both key paths.
    argv.insert(argv.end(), {"--proving-key", resolve_proving_key(c).string()});
    argv.insert(argv.end(), {"--proving-key-snark", resolve_proving_key_snark(c).string()});
    if (!c.aggregation_toml.empty()) argv.insert(argv.end(), {"--aggregation-toml", c.aggregation_toml.string()});
    for (const auto& e : c.extra_elfs) argv.insert(argv.end(), {"--extra-elf", e.string()});
    if (c.gpu) argv.push_back("--gpu");
    return argv;
}

Result<ProgramProof> prove_program(const BackendConfig& c, const fs::path& elf, const fs::path& input, const fs::path& work) {
    std::error_code ec;
    fs::create_directories(work, ec);
    if (ec) return fail("cannot create " + work.string() + ": " + ec.message());
    const fs::path proof = work / "program.proof.bin", snark = work / "program.snark", exp = work / "program.export.json";
    for (const auto& f : {proof, snark, exp}) fs::remove(f, ec);
    ProgramProof out;
    out.snark = snark;
    auto tool = [&](const std::vector<std::string>& argv, const char* name) -> Result<uint64_t> {
        if (c.on_command) c.on_command(argv);
        auto r = run_command_env(argv, work / (std::string(name) + ".log"), c.zisk_timeout, {}, c.stop, c.env);
        if (!r) return fail(std::string("zisk ") + name + ": " + r.error().message);
        return r->ms;
    };
    bool one_shot = !c.resident_client;
    if (!one_shot) {
        auto resident = [&](const json& job, const char* stage) -> std::expected<ResidentReply, ResidentError> {
            if (c.on_command) c.on_command({c.zisk_resident.string(), stage});
            return c.resident_client->run(job, c.zisk_timeout, c.stop);
        };
        auto p = resident({{"op", "leaf"}, {"input", input.string()}, {"out", proof.string()}, {"elf", elf.string()}}, "prove");
        if (!p && p.error().kind == ResidentFailure::job) return fail(p.error().message);
        if (p) {
            if (!p->ok) return fail("resident prove: " + p->error);
            out.resident = true;
            out.start_ms = p->start_ms;
            out.prove_ms = p->prove_ms.value_or(p->ms);
            out.steps = p->steps;
            auto w = resident({{"op", "wrap"}, {"in", proof.string()}, {"out", snark.string()}}, "wrap");
            if (!w) return fail("resident wrap: " + w.error().message);
            if (!w->ok) return fail("resident wrap: " + w->error);
            out.wrap_ms = w->prove_ms.value_or(w->ms);
        } else {
            std::ofstream(work / "prove.log", std::ios::app) << "resident prover unavailable, one-shot fallback: " << p.error().message << "\n";
            // A resident holds about 41 GB of the GPU.
            if (c.gpu) c.resident_client->stop();
            one_shot = true;
        }
    }
    if (one_shot) {
        std::vector<std::string> pa = {c.zisk_cli.string(), "prove", "-e", elf.string(), "-i", input.string(), "-o", proof.string(), "-y"};
        std::vector<std::string> wa = {c.zisk_cli.string(), "wrap", "-p", proof.string(), "--pilfflonk",
                                       "-w", resolve_proving_key_snark(c).string(), "-o", snark.string()};
        for (auto* a : {&pa, &wa}) {
            if (!c.proving_key.empty()) a->insert(a->end(), {"-k", c.proving_key.string()});
            if (c.gpu) a->push_back("-g");
        }
        auto p = tool(pa, "prove");
        if (!p) return std::unexpected(p.error());
        out.prove_ms = *p;
        auto w = tool(wa, "wrap");
        if (!w) return std::unexpected(w.error());
        out.wrap_ms = *w;
    }
    auto e = tool({c.zisk_dev_cli.string(), "export-solidity-calldata", "-p", snark.string(), "-o", exp.string()}, "export");
    if (!e) return std::unexpected(e.error());
    out.export_ms = *e;
    auto text = read_file(exp);
    if (!text) return std::unexpected(text.error());
    auto j = json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return fail("export is not a JSON object: " + exp.string());
    for (const char* k : {"programVK", "rootCVadcopFinal", "publicValues", "proofBytes"})
        if (!j.contains(k) || !j[k].is_string()) return fail(std::string("export lacks ") + k + ": " + exp.string());
    auto vk = bytes32_from_hex(j["programVK"].get<std::string>());
    auto rc = bytes32_from_hex(j["rootCVadcopFinal"].get<std::string>());
    auto pv = from_hex(j["publicValues"].get<std::string>());
    auto pb = from_hex(j["proofBytes"].get<std::string>());
    const size_t words = c.zisk_hash == "poseidon1" ? kPilfflonkPoseidon1Words : kPilfflonkBlake3Words;
    if (!vk || !rc) return fail("export keys are not 32 bytes: " + exp.string());
    if (!pv || pv->size() != 512) return fail("export publicValues is not 512 bytes: " + exp.string());
    if (!pb || pb->size() != 32 * words) return fail("export proofBytes is not " + std::to_string(words) + " words: " + exp.string());
    out.program_vk = *vk;
    out.root_c = *rc;
    out.public_values = std::move(*pv);
    out.proof_bytes = std::move(*pb);
    return out;
}

Result<std::unique_ptr<ProofBackend>> make_zisk_backend(const BackendConfig& c) {
    if (c.zisk_cli.empty() || c.zisk_dev_cli.empty() || c.zisk_host.empty())
        return fail("zisk backend needs --zisk-cli, --zisk-dev-cli and --zisk-host");
    if (zero(c.leaf_program_vk) || zero(c.root_c) || zero(c.recurser_vk))
        return fail("zisk backend needs real keys (--keys-json or --leaf-vk, --root-c, --recurser-vk); it has no example keys");
    if (c.work_dir.empty()) return fail("zisk backend needs a work directory");
    if (!c.zisk_hash.empty() && c.zisk_hash != "blake3" && c.zisk_hash != "poseidon1")
        return fail("zisk hash family must be blake3 or poseidon1, got '" + c.zisk_hash + "'");
    if (!c.leaf_elf.empty()) {
        std::error_code ec;
        if (!fs::is_regular_file(c.leaf_elf, ec)) return fail("guest ELF not found: " + c.leaf_elf.string());
        if (c.leaf_elf_sha256) {
            auto bytes = read_file(c.leaf_elf);
            if (!bytes) return std::unexpected(bytes.error());
            if (sha256_of(*bytes) != *c.leaf_elf_sha256)
                return fail("guest ELF " + c.leaf_elf.string() + " sha256 differs from keys.json leafElfSha256");
        }
    }
    for (const auto& [tool, flag] : {std::pair{&c.zisk_cli, "--zisk-cli"}, std::pair{&c.zisk_dev_cli, "--zisk-dev-cli"},
                                     std::pair{&c.zisk_host, "--zisk-host"}})
        if (!is_executable_command(tool->string())) return fail(std::string(flag) + " is not executable: " + tool->string());
    if (!c.zisk_resident.empty()) {
        if (!c.resident_client && !is_executable_command(c.zisk_resident.string()))
            return fail("--zisk-resident is not executable: " + c.zisk_resident.string());
        if (c.leaf_elf.empty()) return fail("--zisk-resident needs --leaf-elf (the resident prover loads one ELF)");
    }
    std::error_code ec;
    if (!c.aggregation_toml.empty() && !fs::is_regular_file(c.aggregation_toml, ec))
        return fail("--aggregation-toml is not a file: " + c.aggregation_toml.string());
    if (!c.proving_key.empty() && !fs::is_directory(c.proving_key, ec))
        return fail("--proving-key is not a directory: " + c.proving_key.string());
    BackendConfig cfg = c;
    cfg.proving_key_snark = resolve_proving_key_snark(cfg);
    if (cfg.proving_key_snark.empty()) return fail("pilfflonk key dir unknown: set --proving-key-snark, ZISK_HOME or HOME");
    if (!fs::is_directory(cfg.proving_key_snark, ec))
        return fail("pilfflonk key dir (--proving-key-snark) is not a directory: " + cfg.proving_key_snark.string());
    const fs::path vk = pilfflonk_vk_path(cfg.proving_key_snark);
    auto vk_bytes = read_file(vk);
    if (!vk_bytes) return fail("pilfflonk verkey not found: " + vk.string());
    if (c.pilfflonk_vk_sha256 && sha256_of(*vk_bytes) != *c.pilfflonk_vk_sha256)
        return fail("pilfflonk verkey " + vk.string() + " sha256 differs from keys.json pilfflonkVk");
    const fs::path dir = c.work_dir / "zisk";
    fs::create_directories(dir, ec);
    if (ec) return fail("cannot create " + dir.string() + ": " + ec.message());
    const fs::path ver = dir / "version.txt";
    const std::string want = expected_zisk_version(c);
    {
        std::string_view v = want;
        if (v.starts_with('v') || v.starts_with('V')) v.remove_prefix(1);
        const auto d1 = v.find('.');
        const auto d2 = d1 == std::string_view::npos ? d1 : v.find_first_of(".-", d1 + 1);
        if (d1 != std::string_view::npos && v.substr(0, d1) == "1" && v.substr(d1 + 1, d2 == std::string_view::npos ? d2 : d2 - d1 - 1) == "3")
            return fail("ZisK " + want + " is not supported: this build drives the 1.4 pilfflonk argv");
    }
    auto version_line = [&](const fs::path& cli) -> Result<std::string> {
        const std::string key = cli.string();
        if (c.version_cache) {
            std::lock_guard lock(c.version_cache->mu);
            if (auto it = c.version_cache->lines.find(key); it != c.version_cache->lines.end()) return it->second;
        }
        auto run = run_command({cli.string(), "--version"}, dir / "version.log", std::chrono::seconds(60), ver);
        if (!run) return fail(cli.string() + " --version failed: " + run.error().message);
        auto text = read_file(ver);
        std::string line = text ? text->substr(0, text->find('\n')) : "";
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (c.version_cache) {
            std::lock_guard lock(c.version_cache->mu);
            c.version_cache->lines[key] = line;
        }
        return line;
    };
    bool fake = false;
    for (const fs::path& cli : {c.zisk_cli, c.zisk_dev_cli}) {
        auto line = version_line(cli);
        if (!line) return std::unexpected(line.error());
        if (!version_line_matches(*line, want))
            return fail(cli.string() + " is not ZisK " + want + ": '" + *line + "' (set --zisk-version or keys.json zisk)");
        fake = fake || line->find("fake") != std::string::npos;
    }
    // Real only if every role reports a real tool.
    for (const fs::path& role : {c.zisk_host, c.zisk_resident}) {
        if (role.empty() || (role == c.zisk_resident && c.resident_client)) continue;
        auto line = version_line(role);
        if (!line) return std::unexpected(line.error());
        fake = fake || line->find("fake") != std::string::npos;
        if (role == c.zisk_resident && !version_line_matches(*line, "resident"))
            return fail("--zisk-resident " + role.string() + " is built without the resident feature ('" + *line +
                        "'); build it with --features gpu,resident");
    }
    return std::make_unique<ZiskBackend>(std::move(cfg), fake ? "fake" : "cargo-zisk " + want, vk);
}

Result<Stream> publics_from_solidity_form(std::span<const uint8_t> form) {
    if (form.size() != kVerifierBytes) return fail("publicValues is not 512 bytes");
    Stream s{};
    for (size_t k = 0; k < kSlotCount; ++k) {
        for (size_t i = 0; i < 4; ++i) s[4 * k + i] = form[8 * k + i];
        for (size_t i = 4; i < 8; ++i)
            if (form[8 * k + i] != 0) return fail("publicValues slot " + std::to_string(k) + " has a non-zero high half");
    }
    return s;
}

Result<AllowListElf> stage_allow_list_elf(const fs::path& toml, const fs::path& elf, const fs::path& log_dir) {
    auto text = read_file(toml);
    if (!text) return std::unexpected(text.error());
    AllowListElf out;
    // First name of `programs = [...]`.
    for (size_t pos = 0; pos < text->size();) {
        const size_t eol = std::min(text->find('\n', pos), text->size());
        const std::string_view line = std::string_view(*text).substr(pos, eol - pos);
        if (line.starts_with("programs") && line.find('=') != std::string_view::npos) {
            const size_t open = text->find('[', pos);
            const size_t close = open == std::string::npos ? open : text->find(']', open);
            const size_t q0 = close == std::string::npos ? close : text->find('"', open);
            const size_t q1 = q0 == std::string::npos || q0 > close ? std::string::npos : text->find('"', q0 + 1);
            if (q1 != std::string::npos && q1 < close) out.program = text->substr(q0 + 1, q1 - q0 - 1);
            break;
        }
        pos = eol + 1;
    }
    if (out.program.empty()) return out;
    std::error_code ec;
    const fs::path def = fs::weakly_canonical(toml, ec);
    const fs::path manifest = def.parent_path().parent_path() / "Cargo.toml";
    if (def.parent_path().filename() != "aggregations" || !fs::is_regular_file(manifest, ec))
        return fail("aggregation TOML " + toml.string() + " must sit at <guest workspace>/aggregations/ next to " +
                    manifest.string());
    fs::create_directories(log_dir, ec);
    const fs::path meta = log_dir / "cargo-metadata.json";
    if (auto r = run_command({"cargo", "metadata", "--offline", "--no-deps", "--format-version", "1", "--manifest-path",
                              manifest.string()},
                             log_dir / "cargo-metadata.log", std::chrono::seconds(120), meta);
        !r)
        return fail("cannot locate the allow-list ELF of " + toml.string() + ": cargo metadata failed (" + r.error().message +
                    "); put cargo on PATH or run rollup/circuits/stage_leaf_elf.sh <ELF>");
    auto mtext = read_file(meta);
    const json m = mtext ? json::parse(*mtext, nullptr, false) : json();
    if (!m.is_object() || !m.contains("target_directory") || !m["target_directory"].is_string())
        return fail("cargo metadata for " + manifest.string() + " has no target_directory");
    out.path = fs::path(m["target_directory"].get<std::string>()) / "elf" / "riscv64ima-zisk-zkvm-elf" / "release" / out.program;
    auto want = read_file(elf);
    if (!want) return std::unexpected(want.error());
    out.sha256 = to_hex(sha256_of(*want));
    if (fs::exists(out.path, ec)) {
        auto have = read_file(out.path);
        if (!have) return std::unexpected(have.error());
        if (*have == *want) return out;
        return fail("allow-list ELF " + out.path.string() + " (sha256 " + to_hex(sha256_of(*have)) + ") differs from --leaf-elf " +
                    elf.string() + " (sha256 " + out.sha256 + "); the recurser would bind another program. Stage it: " +
                    "rollup/circuits/stage_leaf_elf.sh " + elf.string());
    }
    fs::create_directories(out.path.parent_path(), ec);
    const fs::path tmp = out.path.string() + ".tmp";
    if (auto r = write_file(tmp, *want); !r) return std::unexpected(r.error());
    fs::rename(tmp, out.path, ec);
    if (ec) return fail("cannot stage " + out.path.string() + ": " + ec.message());
    out.staged = true;
    return out;
}

}  // namespace zilk::rollup
