// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstdlib>
#include <fstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <map>

#include <nlohmann/json.hpp>

#include "circom_witness.hpp"
#include "mock_backend.hpp"
#include "parse_u64.hpp"
#include "proof_store.hpp"
#include "utf8.hpp"
#include "zisk_backend.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

struct VectorSet {
    json doc;
    uint64_t chain;
};

const VectorSet& vector_set(int i) {
    static const VectorSet sets[2] = {
        {[] {
             std::ifstream in(ROLLUP_VECTORS_PATH);
             REQUIRE(in.good());
             return json::parse(in);
         }(),
         kChiadoChainId},
        {[] {
             std::ifstream in(ROLLUP_VECTORS_PATH_GNOSIS);
             REQUIRE(in.good());
             return json::parse(in);
         }(),
         kGnosisChainId}};
    return sets[i];
}

int g_set_index = 0;

// Selects the vector set of a chain for the test case; the default is Chiado.
struct UseVectors {
    explicit UseVectors(int i) { g_set_index = i; }
    ~UseVectors() { g_set_index = 0; }
};

const json& vectors() { return vector_set(g_set_index).doc; }
uint64_t vec_chain() { return vector_set(g_set_index).chain; }
uint64_t other_chain() { return vec_chain() == kChiadoChainId ? kGnosisChainId : kChiadoChainId; }

Bytes32 b32(const json& s) { return bytes32_from_hex(s.get<std::string>()).value(); }

std::vector<uint64_t> raw_slots(const json& a) {
    std::vector<uint64_t> v;
    for (const auto& s : a) v.push_back(std::stoull(s.get<std::string>()));
    return v;
}

Slots slots_of(const json& a) { return from_slots(raw_slots(a)).value(); }

Stream stream_of_hex(const json& s) {
    auto b = from_hex(s.get<std::string>()).value();
    Stream out;
    REQUIRE(b.size() == out.size());
    std::copy(b.begin(), b.end(), out.begin());
    return out;
}

Bytes32 example_key(const char* name) { return b32(vectors()["constants"]["example_keys"][name]); }

void check_words(const json& words, const Bytes32& digest) {
    const ProofWords got = mock_proof_words(digest);
    REQUIRE(words.size() == kProofWords);
    for (size_t i = 0; i < kProofWords; ++i) CHECK(to_hex(got[i]) == words[i].get<std::string>());
}

fs::path generator_path() {
    if (const char* e = std::getenv("ROLLUP_WITNESS_GENERATOR"); e && *e) return e;
    return ROLLUP_WITNESS_GENERATOR;
}

fs::path require_generator() {
    const fs::path g = generator_path();
    if (g.empty() || !fs::is_regular_file(g)) {
        SKIP("circom witness generator not built: run rollup/circuits/test/run_vectors.sh, then set "
             "ROLLUP_WITNESS_GENERATOR or -DZILK_ROLLUP_WITNESS_GENERATOR");
    }
    return g;
}

BackendConfig test_config(const fs::path& work, const fs::path& generator) {
    BackendConfig c;
    c.program_vk = example_key("program_vk");
    c.root_c = example_key("root_c_vadcop_final");
    c.recurser_vk = example_key("recurser_vk");
    c.work_dir = work;
    c.witness_generator = generator;
    return c;
}

fs::path fresh_dir(const std::string& name) {
    const fs::path d = fs::path(ROLLUP_TEST_TMP) / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

void write_file(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary);
    f << text;
    REQUIRE(f.good());
}

// L1..L3 slots files as the block prover would hand them over.
std::map<std::string, fs::path> write_block_files(const fs::path& dir) {
    std::map<std::string, fs::path> out;
    for (const auto& block_proof : vectors()["block_proofs"]) {
        const std::string name = block_proof["name"];
        if (name != "L1" && name != "L2" && name != "L3") continue;
        out[name] = dir / (name + ".json");
        write_file(out[name], block_proof["slots"].dump());
    }
    return out;
}

}  // namespace

TEST_CASE("constants match the vector file", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const auto& c = vectors()["constants"];
    CHECK(c["chain_id"].get<uint64_t>() == vec_chain());
    CHECK(c["chain_name"].get<std::string>() == (vec_chain() == kChiadoChainId ? "chiado" : "gnosis"));
    CHECK(chain_id_from_name(c["chain_name"].get<std::string>()) == vec_chain());
    CHECK(to_hex(kMockProofWord0) == c["mock_proof_word0"].get<std::string>());
    CHECK(std::stoull(c["schema_u32"]["decimal"].get<std::string>()) == kSchemaV1);
}

TEST_CASE("block proofs: encode, decode, slots, verifier form, digest, mock words", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const Bytes32 program_vk = example_key("program_vk"), root_c = example_key("root_c_vadcop_final");
    const Bytes32 rec = example_key("recurser_vk");
    for (const auto& block_proof : vectors()["block_proofs"]) {
        INFO(block_proof["name"]);
        const auto& f = block_proof["fields"];
        RangePublics p;
        p.chain_id = std::stoull(f["chain_id"].get<std::string>());
        p.anchor = {std::stoull(f["anchor_number"].get<std::string>()), b32(f["anchor_hash"]), b32(f["anchor_state_root"])};
        p.terminal = {std::stoull(f["terminal_number"].get<std::string>()), b32(f["terminal_hash"]),
                      b32(f["terminal_state_root"])};
        const Stream expected = stream_of_hex(block_proof["stream_hex"]);
        const Stream s = encode(p);
        CHECK(s == expected);
        auto d = decode(s, p.chain_id);
        REQUIRE(d.has_value());
        CHECK(*d == p);
        CHECK(to_slots(s) == slots_of(block_proof["slots"]));
        CHECK(to_stream(to_slots(s)) == s);
        const VerifierForm form = to_verifier_form(s);
        CHECK(to_hex(form) == block_proof["verifier_hex"].get<std::string>());
        const Bytes32 dl = snark_digest(program_vk, form, root_c), da = snark_digest(rec, form, rec);
        CHECK(to_hex(dl) == block_proof["mock_digest"]["program_pair"].get<std::string>());
        CHECK(to_hex(da) == block_proof["mock_digest"]["aggregate_pair"].get<std::string>());
        check_words(block_proof["mock_proof_words"]["program_pair"], dl);
        check_words(block_proof["mock_proof_words"]["aggregate_pair"], da);
    }
}

TEST_CASE("folds: C++ rule equals the expected slots", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const Bytes32 rec = example_key("recurser_vk");
    std::map<std::string, Slots> known;
    for (const auto& block_proof : vectors()["block_proofs"]) known[block_proof["name"]] = slots_of(block_proof["slots"]);
    size_t n = 0;
    for (const auto& fo : vectors()["folds"]) {
        INFO(fo["name"]);
        const Slots a = slots_of(fo["a"]["slots"]), b = slots_of(fo["b"]["slots"]);
        REQUIRE(known.contains(fo["a"]["ref"]));
        REQUIRE(known.contains(fo["b"]["ref"]));
        CHECK(known[fo["a"]["ref"]] == a);
        CHECK(known[fo["b"]["ref"]] == b);
        const Slots expected = slots_of(fo["expected"]["slots"]);
        auto r = fold(a, b, vec_chain());
        REQUIRE(r.has_value());
        CHECK(*r == expected);
        CHECK(to_hex(to_stream(*r)) == fo["expected"]["stream_hex"].get<std::string>());
        const VerifierForm form = to_verifier_form(*r);
        CHECK(to_hex(form) == fo["expected"]["verifier_hex"].get<std::string>());
        const Bytes32 d = snark_digest(rec, form, rec);
        CHECK(to_hex(d) == fo["expected"]["mock_digest"]["aggregate_pair"].get<std::string>());
        check_words(fo["expected"]["mock_proof_words"]["aggregate_pair"], d);
        known[fo["name"]] = expected;
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("fold_rejects: exact C++ error code", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    size_t n = 0;
    for (const auto& r : vectors()["fold_rejects"]) {
        const auto& layers = r["layers"];
        if (std::find(layers.begin(), layers.end(), "cpp") == layers.end()) continue;
        INFO(r["name"]);
        auto a = from_slots(raw_slots(r["a_slots"])), b = from_slots(raw_slots(r["b_slots"]));
        REQUIRE(a.has_value());
        REQUIRE(b.has_value());
        auto out = fold(*a, *b, vec_chain());
        REQUIRE_FALSE(out.has_value());
        CHECK(std::string(to_string(out.error())) == r["reason"].get<std::string>());
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("circuit-only rejects: out-of-range slots fail from_slots", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    size_t n = 0;
    for (const auto& r : vectors()["fold_rejects"]) {
        const auto& layers = r["layers"];
        if (std::find(layers.begin(), layers.end(), "cpp") != layers.end()) continue;
        INFO(r["name"]);
        const bool bad = !from_slots(raw_slots(r["a_slots"])) || !from_slots(raw_slots(r["b_slots"]));
        CHECK(bad);
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("decode_rejects: exact C++ error code", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    size_t n = 0;
    for (const auto& r : vectors()["decode_rejects"]) {
        const auto& layers = r["layers"];
        if (std::find(layers.begin(), layers.end(), "cpp") == layers.end()) continue;
        INFO(r["name"]);
        const auto bytes = from_hex(r["stream_hex"].get<std::string>()).value();
        auto d = decode(bytes, vec_chain());
        REQUIRE_FALSE(d.has_value());
        CHECK(std::string(to_string(d.error())) == r["reason"].get<std::string>());
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("wrong chain id is rejected on decode and fold", "[codec]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const auto& l1 = vectors()["block_proofs"][0];
    CHECK(decode(stream_of_hex(l1["stream_hex"]), other_chain()).error() == DecodeError::chain);
    const Slots s = slots_of(l1["slots"]);
    CHECK(fold(s, s, other_chain()).error() == FoldError::chain_a);
    CHECK(decode(stream_of_hex(l1["stream_hex"]), vec_chain()).has_value());
}

TEST_CASE("zisk publics conversion", "[zisk]") {
    const auto& l1 = vectors()["block_proofs"][0];
    auto form = from_hex(l1["verifier_hex"].get<std::string>()).value();
    auto s = publics_from_solidity_form(form);
    REQUIRE(s.has_value());
    CHECK(*s == stream_of_hex(l1["stream_hex"]));
    form[4] = 1;
    CHECK_FALSE(publics_from_solidity_form(form).has_value());
    form.resize(511);
    CHECK_FALSE(publics_from_solidity_form(form).has_value());
}

TEST_CASE("zisk backend refuses a config without tools or keys", "[zisk]") {
    auto b = make_backend("zisk", {});
    REQUIRE_FALSE(b.has_value());
    CHECK(b.error().message.find("--zisk-cli") != std::string::npos);
    CHECK_FALSE(make_backend("nope", {}).has_value());
}

TEST_CASE("slots file accepts JSON array and hex stream", "[mock]") {
    const fs::path dir = fresh_dir("slots_file");
    const auto& l1 = vectors()["block_proofs"][0];
    write_file(dir / "a.json", l1["slots"].dump());
    write_file(dir / "b.hex", l1["stream_hex"].get<std::string>() + "\n");
    auto a = read_slots_file(dir / "a.json"), b = read_slots_file(dir / "b.hex");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(*a == *b);
    json big = l1["slots"];
    big[0] = "4294967296";
    write_file(dir / "big.json", big.dump());
    CHECK_FALSE(read_slots_file(dir / "big.json").has_value());
    for (const char* bad : {"18446744073709551616", "99999999999999999999", "", "-1", "+1", "12a"}) {
        big[0] = bad;
        write_file(dir / "bad.json", big.dump());
        CHECK_FALSE(read_slots_file(dir / "bad.json").has_value());
    }
    for (const char* text : {"\"\"", "\"   \"", "   \n"}) {
        write_file(dir / "empty.hex", text);
        CHECK_FALSE(read_slots_file(dir / "empty.hex").has_value());
    }
}

TEST_CASE("mock block proof rejects bad input and the M5 path", "[mock]") {
    const fs::path dir = fresh_dir("block_reject");
    auto b = make_backend("mock", test_config(dir / "work", {}));
    REQUIRE(b.has_value());
    CHECK_FALSE((*b)->prove_block({17000001, {}, "x.elf", "in.bin"}).has_value());
    json slots = vectors()["block_proofs"][0]["slots"];
    slots[0] = "1196316210";
    write_file(dir / "bad.json", slots.dump());
    auto r = (*b)->prove_block({0, dir / "bad.json", {}, {}});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("schema") != std::string::npos);
}

namespace {

void run_end_to_end(const fs::path& generator, const std::string& tag) {
    const fs::path dir = fresh_dir(tag);
    const BackendConfig cfg = test_config(dir / "work", generator);
    auto made = make_backend("mock", cfg);
    REQUIRE(made.has_value());
    ProofBackend& be = **made;
    ProofStore store(dir / "store", cfg.chain_id);
    const auto files = write_block_files(dir);

    std::map<std::string, ProofArtifact> block_proof;
    for (const char* name : {"L1", "L2", "L3"}) {
        auto a = be.prove_block({0, files.at(name), {}, {}});
        REQUIRE(a.has_value());
        CHECK(a->backend == "mock");
        CHECK_FALSE(a->is_aggregate);
        CHECK(a->program_vk == cfg.program_vk);
        CHECK(a->root_c == cfg.root_c);
        REQUIRE(be.verify(*a).has_value());
        auto saved = store.save(*a);
        REQUIRE(saved.has_value());
        block_proof[name] = *saved;
    }

    auto f12 = be.fold(block_proof["L1"], block_proof["L2"]);
    REQUIRE(f12.has_value());
    CHECK(f12->is_aggregate);
    CHECK(f12->program_vk == cfg.recurser_vk);
    CHECK(f12->root_c == cfg.recurser_vk);
    REQUIRE(store.save(*f12).has_value());
    auto f123 = be.fold(*f12, block_proof["L3"]);
    REQUIRE(f123.has_value());
    // expected output of (L1+L2)+L3 from the vectors
    for (const auto& fo : vectors()["folds"])
        if (fo["name"] == "(L1+L2)+L3") CHECK(to_stream(slots_of(fo["expected"]["slots"])) == f123->publics);
    CHECK_FALSE(be.fold(block_proof["L2"], block_proof["L1"]).has_value());
    CHECK_FALSE(be.fold(block_proof["L1"], block_proof["L3"]).has_value());

    auto saved_fold = store.save(*f123);
    REQUIRE(saved_fold.has_value());
    auto wrapped = be.wrap(*saved_fold, "mock");
    REQUIRE(wrapped.has_value());
    CHECK(wrapped->kind == ArtifactKind::wrapped);
    CHECK(wrapped->wrapper_id == "mock");
    REQUIRE(be.verify(*wrapped).has_value());
    CHECK_FALSE(be.wrap(*wrapped, "mock").has_value());
    CHECK_FALSE(be.wrap(*saved_fold, "pilfflonk").has_value());
    auto saved_wrap = store.save(*wrapped);
    REQUIRE(saved_wrap.has_value());

    auto block_wrapped = be.wrap(block_proof["L1"], "mock");
    REQUIRE(block_wrapped.has_value());
    CHECK_FALSE(block_wrapped->is_aggregate);
    REQUIRE(be.verify(*block_wrapped).has_value());

    auto calldata = export_calldata(*saved_wrap);
    REQUIRE(calldata.has_value());
    CHECK(calldata->is_aggregate);
    CHECK(calldata->public_values == f123->publics);
    CHECK(calldata->proof[0] == kMockProofWord0);
    CHECK(calldata->proof[1] ==
          snark_digest(cfg.recurser_vk, to_verifier_form(f123->publics), cfg.recurser_vk));
    auto cd_path = store.save_calldata(*calldata, 17000000, 17000003);
    REQUIRE(cd_path.has_value());
    auto cd_back = store.load_calldata("mock", 17000000, 17000003);
    REQUIRE(cd_back.has_value());
    CHECK(calldata_to_json(*cd_back) == calldata_to_json(*calldata));
    auto j = json::parse(calldata_to_json(*calldata));
    CHECK(j["proof"].size() == 24);
    CHECK(j["isAggregate"] == true);
    CHECK(j["backend"] == "mock");
    CHECK(j["wrapperId"] == "mock");
    CHECK(j["publicValues"].get<std::string>().size() == 2 + 512);

    // reload from the store
    auto reloaded = store.load("mock", Stage::wrap, 17000000, 17000003);
    REQUIRE(reloaded.has_value());
    CHECK(reloaded->publics == wrapped->publics);
    CHECK(reloaded->program_vk == wrapped->program_vk);
    REQUIRE(be.verify(*reloaded).has_value());
    CHECK(store.load("mock", Stage::fold, 17000000, 17000002).has_value());
    CHECK_FALSE(store.load("mock", Stage::fold, 1, 2).has_value());

    // tampered manifest: change one hash byte in the stored publics
    const fs::path manifest = store.manifest_path("mock", Stage::wrap, 17000000, 17000003);
    json m = json::parse(std::ifstream(manifest));
    std::string pub = m["publics"];
    pub[2 + 2 * 30] = pub[2 + 2 * 30] == '0' ? '1' : '0';  // inside anchorHash
    m["publics"] = pub;
    write_file(manifest, m.dump());
    auto tampered = store.load("mock", Stage::wrap, 17000000, 17000003);
    REQUIRE(tampered.has_value());
    auto v = be.verify(*tampered);
    REQUIRE_FALSE(v.has_value());
    CHECK(v.error().message.find("mock proof") != std::string::npos);

    // manifest whose publics no longer decode fails at load
    m["publics"] = "0x00";
    write_file(manifest, m.dump());
    CHECK_FALSE(store.load("mock", Stage::wrap, 17000000, 17000003).has_value());
}

}  // namespace

TEST_CASE("mock backend end to end, C++ fold rule only", "[mock]") { run_end_to_end({}, "e2e_cpp"); }

TEST_CASE("mock backend end to end with the circom witness generator", "[mock][circom]") {
    run_end_to_end(require_generator(), "e2e_circom");
}

TEST_CASE("circom generator: every fold vector accepts with the expected slots", "[circom]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const fs::path gen = require_generator();
    const fs::path dir = fresh_dir("circom_accept");
    for (const auto& fo : vectors()["folds"]) {
        INFO(fo["name"]);
        auto a = raw_slots(fo["a"]["slots"]), b = raw_slots(fo["b"]["slots"]);
        auto r = run_fold_witness(gen, dir, a, b);
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK(**r == slots_of(fo["expected"]["slots"]));
    }
}

TEST_CASE("circom generator: every circuit-layer reject fails", "[circom]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const fs::path gen = require_generator();
    const fs::path dir = fresh_dir("circom_reject");
    size_t n = 0;
    for (const auto& rj : vectors()["fold_rejects"]) {
        const auto& layers = rj["layers"];
        if (std::find(layers.begin(), layers.end(), "circuit") == layers.end()) continue;
        INFO(rj["name"]);
        auto r = run_fold_witness(gen, dir, raw_slots(rj["a_slots"]), raw_slots(rj["b_slots"]));
        REQUIRE(r.has_value());
        CHECK_FALSE(r->has_value());
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("circom generator: C++ rule and circuit agree on every reject with both layers", "[circom]") {
    const UseVectors use(GENERATE(0, 1));
    INFO((vec_chain() == kChiadoChainId ? "chiado vectors" : "gnosis vectors"));
    const fs::path gen = require_generator();
    const fs::path dir = fresh_dir("circom_agree");
    size_t n = 0;
    for (const auto& rj : vectors()["fold_rejects"]) {
        const auto& layers = rj["layers"];
        if (std::find(layers.begin(), layers.end(), "cpp") == layers.end() ||
            std::find(layers.begin(), layers.end(), "circuit") == layers.end())
            continue;
        INFO(rj["name"]);
        const auto ra = raw_slots(rj["a_slots"]), rb = raw_slots(rj["b_slots"]);
        auto cpp = fold(slots_of(rj["a_slots"]), slots_of(rj["b_slots"]), vec_chain());
        auto circ = run_fold_witness(gen, dir, ra, rb);
        REQUIRE(circ.has_value());
        CHECK_FALSE(cpp.has_value());
        CHECK_FALSE(circ->has_value());
        ++n;
    }
    CHECK(n > 0);
}

TEST_CASE("circom generator: one chain-neutral circuit, chains pass through and never mix", "[circom]") {
    const fs::path gen = require_generator();
    const fs::path dir = fresh_dir("circom_chains");
    const auto fold_of = [&](int set) {
        const UseVectors use(set);
        const auto& fo = vectors()["folds"][0];
        return std::pair{raw_slots(fo["a"]["slots"]), raw_slots(fo["b"]["slots"])};
    };
    const auto [ca, cb] = fold_of(0);
    const auto [ga, gb] = fold_of(1);
    for (const auto& [a, b, chain] : {std::tuple{ca, cb, kChiadoChainId}, std::tuple{ga, gb, kGnosisChainId}}) {
        auto r = run_fold_witness(gen, dir, a, b);
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK((**r)[1] == chain);
        CHECK((**r)[2] == 0);
    }
    for (const auto& [a, b] : {std::pair{ca, gb}, std::pair{ga, cb}}) {
        auto r = run_fold_witness(gen, dir, a, b);
        REQUIRE(r.has_value());
        CHECK_FALSE(r->has_value());
    }
    for (int set : {0, 1}) {
        const UseVectors use(set);
        size_t n = 0;
        for (const auto& rj : vectors()["fold_rejects"]) {
            const auto& layers = rj["layers"];
            if (std::find(layers.begin(), layers.end(), "circuit") != layers.end()) continue;
            if (std::find(layers.begin(), layers.end(), "cpp") == layers.end()) continue;
            INFO(rj["name"]);
            auto circ = run_fold_witness(gen, dir, raw_slots(rj["a_slots"]), raw_slots(rj["b_slots"]));
            REQUIRE(circ.has_value());
            REQUIRE(circ->has_value());
            CHECK_FALSE(fold(slots_of(rj["a_slots"]), slots_of(rj["b_slots"]), vec_chain()).has_value());
            ++n;
        }
        CHECK(n == 2);
    }
}

TEST_CASE("mock fold with a linked-wrong pair reports the C++ code", "[circom]") {
    const fs::path gen = require_generator();
    const fs::path dir = fresh_dir("circom_pair");
    const BackendConfig cfg = test_config(dir / "work", gen);
    auto made = make_backend("mock", cfg);
    REQUIRE(made.has_value());
    const auto files = write_block_files(dir);
    auto l1 = (*made)->prove_block({0, files.at("L1"), {}, {}});
    auto l3 = (*made)->prove_block({0, files.at("L3"), {}, {}});
    REQUIRE(l1.has_value());
    REQUIRE(l3.has_value());
    auto r = (*made)->fold(*l1, *l3);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("disagreement") == std::string::npos);
    CHECK(r.error().message.find("number_link") != std::string::npos);
}

namespace {

fs::path fake_generator(const fs::path& dir, const std::string& name, const std::string& body) {
    fs::create_directories(dir);
    const fs::path p = dir / name;
    write_file(p, "#!/bin/sh\n" + body + "\n");
    fs::permissions(p, fs::perms::owner_all);
    return p;
}

}  // namespace

TEST_CASE("fake generators: only the assert text counts as a reject", "[witness]") {
    const fs::path dir = fresh_dir("fake_gen");
    const auto a = raw_slots(vectors()["folds"][0]["a"]["slots"]), b = raw_slots(vectors()["folds"][0]["b"]["slots"]);
    const auto expect_error = [&](const fs::path& gen, const char* what) {
        INFO(what);
        auto r = run_fold_witness(gen, dir, a, b);
        CHECK_FALSE(r.has_value());
    };
    expect_error(fake_generator(dir, "exit1", "exit 1"), "exit 1 without assert text");
    expect_error(fake_generator(dir, "exit0", "exit 0"), "exit 0 without output");
    expect_error(fake_generator(dir, "usage", "echo usage: gen input output; exit 2"), "usage text");
    expect_error(fake_generator(dir, "kill", "kill -SEGV $$"), "other signal");
    expect_error(fake_generator(dir, "garbage", "echo garbage > \"$2\"; exit 0"), "garbage output");
    expect_error("/bin/false", "/bin/false");
    expect_error(dir / "missing", "missing binary");

    auto rej = run_fold_witness(fake_generator(dir, "assert", "echo 'Failed assert in template X'; exit 1"), dir, a, b);
    REQUIRE(rej.has_value());
    CHECK_FALSE(rej->has_value());

    auto slow = run_fold_witness(fake_generator(dir, "slow", "sleep 30"), dir, a, b, std::chrono::seconds(1));
    REQUIRE_FALSE(slow.has_value());
    CHECK(slow.error().message.find("timed out") != std::string::npos);

    CHECK_FALSE(run_fold_witness("/bin/true", dir, std::span<const uint64_t>(a).first(63), b).has_value());
    CHECK_FALSE(run_fold_witness("/bin/true", dir, a, {}).has_value());

    // scratch dirs are removed on every path
    size_t leftovers = 0;
    for (const auto& e : fs::directory_iterator(dir))
        if (e.path().filename().string().starts_with("circom-")) ++leftovers;
    CHECK(leftovers == 0);
}

TEST_CASE("mock fold with a generator that dies without assert text is a hard error", "[witness]") {
    const fs::path dir = fresh_dir("fake_gen_mock");
    BackendConfig cfg = test_config(dir / "work", "/bin/false");
    auto made = make_backend("mock", cfg);
    REQUIRE(made.has_value());
    const auto files = write_block_files(dir);
    auto l1 = (*made)->prove_block({0, files.at("L1"), {}, {}});
    auto l3 = (*made)->prove_block({0, files.at("L3"), {}, {}});
    REQUIRE(l1.has_value());
    REQUIRE(l3.has_value());
    auto r = (*made)->fold(*l1, *l3);  // C++ rejects this pair; /bin/false must not be read as a circuit reject
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("no assert") != std::string::npos);
}

TEST_CASE("manifest blob name must match the range", "[mock]") {
    const fs::path dir = fresh_dir("blob_name");
    const BackendConfig cfg = test_config(dir / "work", {});
    auto made = make_backend("mock", cfg);
    REQUIRE(made.has_value());
    ProofStore store(dir / "store", cfg.chain_id);
    const auto files = write_block_files(dir);
    auto l1 = (*made)->prove_block({0, files.at("L1"), {}, {}});
    REQUIRE(l1.has_value());
    REQUIRE(store.save(*l1).has_value());
    const fs::path manifest = store.manifest_path("mock", Stage::block, 17000000, 17000001);
    const json original = json::parse(std::ifstream(manifest));
    REQUIRE(store.load("mock", Stage::block, 17000000, 17000001).has_value());
    for (const char* bad : {"../17000000-17000001.bin", "/etc/passwd", "sub/17000000-17000001.bin", "other.bin", ""}) {
        INFO(bad);
        json m = original;
        m["blob"] = bad;
        write_file(manifest, m.dump());
        CHECK_FALSE(store.load("mock", Stage::block, 17000000, 17000001).has_value());
    }
}

TEST_CASE("parse_u64 accepts u64 and rejects the rest", "[cli]") {
    uint64_t v = 7;
    CHECK(parse_u64("10200", v));
    CHECK(v == 10200);
    CHECK(parse_u64("18446744073709551615", v));
    CHECK(v == UINT64_MAX);
    v = 7;
    for (const char* bad : {"", "-1", "+1", "18446744073709551616", "99999999999999999999999", "12a", " 1", "0x10"}) {
        CHECK_FALSE(parse_u64(bad, v));
        CHECK(v == 7);
    }
}

TEST_CASE("the circom generator child inherits no fd above 2", "[circom]") {
    const fs::path dir = fresh_dir("generator_fds");
    const fs::path seen = dir / "fds.txt", gen = dir / "gen.sh";
    std::ofstream(gen) << "#!/bin/sh\nfor f in /proc/$$/fd/*; do echo \"${f##*/} $(readlink \"$f\")\"; done > " << seen.string() << "\nexit 1\n";
    chmod(gen.c_str(), 0755);
    int sv[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);  // not close-on-exec
    const std::vector<uint64_t> zeros(kSlotCount, 0);
    auto r = run_fold_witness(gen, dir / "scratch", zeros, zeros);
    close(sv[0]);
    close(sv[1]);
    CHECK_FALSE(r.has_value());
    std::ifstream in(seen);
    size_t lines = 0;
    for (std::string line; std::getline(in, line); ++lines) {
        INFO(line);
        if (std::stoi(line) > 2) CHECK(line.find("socket:") == std::string::npos);  // stdio is the caller's
    }
    CHECK(lines > 0);
}

TEST_CASE("utf8_clean: invalid bytes in an error never reach a strict json dump", "[utf8]") {
    using zilk::rollup::utf8_clean;
    const std::string cut = std::string("ok \xe2\x82\xac end \xe2\x82");  // euro sign, then a cut one
    CHECK(utf8_clean("plain") == "plain");
    CHECK(utf8_clean(cut) == std::string("ok \xe2\x82\xac end ??"));
    CHECK(utf8_clean("\x80\xc0\xaf\xed\xa0\x80\xf5") == "???????");
    for (const std::string& bad : {cut, std::string("\xff\xfe tail")}) {
        CHECK_NOTHROW(nlohmann::json{{"error", utf8_clean(bad)}}.dump());
        CHECK_THROWS(nlohmann::json{{"error", bad}}.dump());
        CHECK_NOTHROW(nlohmann::json{{"error", bad}}.dump(2, ' ', false, nlohmann::json::error_handler_t::replace));
    }
}
