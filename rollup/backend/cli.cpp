// SPDX-License-Identifier: Apache-2.0
// z6m_rollup_backend: prove-leaf | fold | wrap | verify | calldata over a store directory.
#include <csignal>
#include <charconv>
#include <cstdio>
#include <map>
#include <string>

#include "parse_u64.hpp"
#include "proof_store.hpp"

namespace {

using namespace zilk::rollup;
namespace fs = std::filesystem;

constexpr const char* kUsage =
    "usage: z6m_rollup_backend <prove-leaf|fold|wrap|verify|calldata> --store DIR [options]\n"
    "  common:     --backend mock|zisk (mock)  --chain-id N (10200 Chiado, 100 Gnosis)  --work-dir DIR (<store>/work)\n"
    "              --keys-json FILE  or  --leaf-vk 0x..  --root-c 0x..  --recurser-vk 0x..  or  --test-keys (mock)\n"
    "  zisk:       --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --leaf-elf PATH --aggregation-toml PATH\n"
    "              [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N (3600)]\n"
    "               [--zisk-version V (else keys.json zisk, else env ZISK_VERSION, else the build default)] [--zisk-resident Z6M_PROVER_ZISK [--zisk-resident-idle-s N (30)]]\n"
    "  remote zisk: --prover-url http://127.0.0.1:PORT [--prover-poll-ms N (2000)] [--prover-url-allow-remote]\n"
    "               [--prover-max-proof-mib N (64)] [--remote-no-local-inspect]\n"
    "               [--prover zisk|airbender (zisk): the server's prover]\n"
    "              (tools not needed; --leaf-elf or keys.json leafElfSha256 names the ELF)\n"
    "              --witness-generator PATH   circom AggregatePublics generator; omit for the C++ rule only\n"
    "              --generator-timeout SECONDS (120)\n"
    "  prove-leaf: --slots FILE [--block N]   zisk: --input FRAMED_INPUT [--slots FILE] [--elf PATH]\n"
    "  fold:       --a ANCHOR-TERMINAL --b ANCHOR-TERMINAL   (each found in fold/ or leaf/)\n"
    "  wrap:       --range ANCHOR-TERMINAL [--wrapper mock|pilfflonk] (by backend)\n"
    "  verify:     --range ANCHOR-TERMINAL                  (wrap/, else fold/, else leaf/)\n"
    "  calldata:   --range ANCHOR-TERMINAL                  (writes calldata/ and prints its path)\n";

bool parse_range(const std::string& s, uint64_t& a, uint64_t& t) {
    const auto dash = s.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= s.size()) return false;
    return parse_u64(s.substr(0, dash), a) && parse_u64(s.substr(dash + 1), t);
}

int die(const std::string& m) {
    std::fprintf(stderr, "error: %s\n", m.c_str());
    return 1;
}

Result<ProofArtifact> find_artifact(const ProofStore& store, const std::string& backend, const std::string& range,
                                    std::initializer_list<Stage> stages) {
    uint64_t a = 0, t = 0;
    if (!parse_range(range, a, t)) return fail("bad range '" + range + "', expected ANCHOR-TERMINAL");
    for (Stage s : stages)
        if (std::filesystem::exists(store.manifest_path(backend, s, a, t))) return store.load(backend, s, a, t);
    return fail("no artifact for range " + range);
}

}  // namespace

int main(int argc, char** argv) {
    struct sigaction cur {};
    sigaction(SIGCHLD, nullptr, &cur);
    if (cur.sa_handler == SIG_IGN) signal(SIGCHLD, SIG_DFL);  // waitid needs SIGCHLD
    if (argc < 2) return std::fputs(kUsage, stderr), 2;
    const std::string cmd = argv[1];
    std::map<std::string, std::string> opt;
    for (int i = 2; i < argc; ++i) {
        const std::string k = argv[i];
        if (k == "--test-keys" || k == "--gpu" || k == "--prover-url-allow-remote" || k == "--remote-no-local-inspect") {
            opt[k] = "1";
        } else if (k.starts_with("--") && i + 1 < argc) {
            if (opt.contains(k)) return std::fprintf(stderr, "error: %s given twice\n", k.c_str()), 2;
            opt[k] = argv[++i];
        } else {
            return std::fputs(kUsage, stderr), 2;
        }
    }
    auto get = [&](const char* k, std::string def = "") { return opt.contains(k) ? opt[k] : def; };
    if (!opt.contains("--store")) return std::fputs(kUsage, stderr), 2;

    BackendConfig cfg;
    if (opt.contains("--chain-id") && !parse_u64(opt["--chain-id"], cfg.chain_id))
        return die("bad --chain-id");
    if (opt.contains("--generator-timeout")) {
        uint64_t secs = 0;
        if (!parse_u64(opt["--generator-timeout"], secs) || secs > 86400 * 365) return die("bad --generator-timeout");
        cfg.generator_timeout = std::chrono::seconds(static_cast<int64_t>(secs));
    }
    const std::string backend_id = get("--backend", "mock");
    if (auto r = apply_backend_flags(opt, backend_id, cfg); !r) return die(r.error().message);
    cfg.work_dir = opt.contains("--work-dir") ? fs::path(opt["--work-dir"]) : fs::path(opt["--store"]) / "work";
    cfg.witness_generator = get("--witness-generator");

    auto backend = make_backend(backend_id, cfg);
    if (!backend) return die(backend.error().message);
    ProofStore store(opt["--store"], cfg.chain_id);

    auto report = [&](const ProofArtifact& a) {
        auto saved = store.save(a);
        if (!saved) return die(saved.error().message);
        std::printf("%s\n", saved->blob.string().c_str());
        return 0;
    };

    if (cmd == "prove-leaf") {
        LeafInput in;
        in.slots_file = get("--slots");
        in.elf = get("--elf");
        in.input = get("--input");
        if (opt.contains("--block")) {
            if (!parse_u64(opt["--block"], in.block_number)) return die("bad --block '" + opt["--block"] + "'");
        }
        auto a = (*backend)->prove_leaf(in);
        return a ? report(*a) : die(a.error().message);
    }
    if (cmd == "fold") {
        auto a = find_artifact(store, backend_id, get("--a"), {Stage::fold, Stage::leaf});
        auto b = find_artifact(store, backend_id, get("--b"), {Stage::fold, Stage::leaf});
        if (!a) return die(a.error().message);
        if (!b) return die(b.error().message);
        auto out = (*backend)->fold(*a, *b);
        return out ? report(*out) : die(out.error().message);
    }
    if (cmd == "wrap") {
        auto p = find_artifact(store, backend_id, get("--range"), {Stage::fold, Stage::leaf});
        if (!p) return die(p.error().message);
        auto out = (*backend)->wrap(*p, get("--wrapper", backend_id == "zisk" ? "pilfflonk" : "mock"));
        return out ? report(*out) : die(out.error().message);
    }
    if (cmd == "verify") {
        auto p = find_artifact(store, backend_id, get("--range"), {Stage::wrap, Stage::fold, Stage::leaf});
        if (!p) return die(p.error().message);
        auto v = (*backend)->verify(*p);
        if (!v) return die(v.error().message);
        std::puts("ok");
        return 0;
    }
    if (cmd == "calldata") {
        uint64_t a = 0, t = 0;
        if (!parse_range(get("--range"), a, t)) return die("bad --range");
        auto p = store.load(backend_id, Stage::wrap, a, t);
        if (!p) return die(p.error().message);
        auto c = export_calldata(*p);
        if (!c) return die(c.error().message);
        auto path = store.save_calldata(*c, a, t);
        if (!path) return die(path.error().message);
        std::printf("%s\n", path->string().c_str());
        return 0;
    }
    return std::fputs(kUsage, stderr), 2;
}
