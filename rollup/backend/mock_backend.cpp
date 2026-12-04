// SPDX-License-Identifier: Apache-2.0
#include "mock_backend.hpp"

#include <charconv>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "circom_witness.hpp"

namespace zilk::rollup {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view kLeafTag = "GNL3-MOCK-LEAF-V1";
constexpr std::string_view kFoldTag = "GNL3-MOCK-FOLD-V1";

Bytes32 sha256_of(std::span<const uint8_t> in) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(in.data()),
                           in.size());
    return h;
}

// Label blob: tag padded to 32 bytes, then sha256 of the publics.
std::vector<uint8_t> label_blob(std::string_view tag, const Stream& publics) {
    std::vector<uint8_t> b(64, 0);
    std::memcpy(b.data(), tag.data(), tag.size());
    const Bytes32 h = sha256_of(publics);
    std::copy(h.begin(), h.end(), b.begin() + 32);
    return b;
}

std::vector<uint8_t> proof_blob(const ProofWords& words) {
    std::vector<uint8_t> b;
    for (const auto& w : words) b.insert(b.end(), w.begin(), w.end());
    return b;
}

Result<std::vector<uint8_t>> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

class MockBackend final : public ProofBackend {
public:
    explicit MockBackend(BackendConfig c) : cfg_(std::move(c)) {}

    std::string_view id() const override { return "mock"; }

    Result<ProofArtifact> prove_leaf(const LeafInput& in) override {
        const auto t0 = std::chrono::steady_clock::now();
        if (in.slots_file.empty())
            return fail("mock backend proves leaves from a slots file only; ELF + input proving is --backend zisk");
        auto stream = read_slots_file(in.slots_file);
        if (!stream) return std::unexpected(stream.error());
        auto range = decode(*stream, cfg_.chain_id);
        if (!range) return fail("leaf publics rejected: " + std::string(to_string(range.error())));
        if (range->anchor.number + 1 != range->terminal.number) return fail("a leaf covers exactly one block");
        if (in.block_number != 0 && in.block_number != range->terminal.number)
            return fail("block number does not match the slots' terminalNumber");
        ProofArtifact a;
        a.backend = "mock";
        a.kind = ArtifactKind::leaf;
        a.publics = *stream;
        a.program_vk = cfg_.leaf_program_vk;
        a.root_c = cfg_.root_c;
        a.is_aggregate = false;
        if (auto r = write_blob(a, label_blob(kLeafTag, a.publics), *range, t0); !r) return std::unexpected(r.error());
        return a;
    }

    Result<ProofArtifact> fold(const ProofArtifact& a, const ProofArtifact& b) override {
        const auto t0 = std::chrono::steady_clock::now();
        for (const ProofArtifact* p : {&a, &b}) {
            if (p->kind == ArtifactKind::wrapped) return fail("cannot fold a wrapped artifact");
            if (auto v = verify(*p); !v) return fail("fold input rejected: " + v.error().message);
        }
        const Slots sa = to_slots(a.publics), sb = to_slots(b.publics);
        const auto cpp = zilk::rollup::fold(sa, sb, cfg_.chain_id);
        if (!cfg_.witness_generator.empty()) {
            std::array<uint64_t, kSlotCount> ua, ub;
            std::copy(sa.begin(), sa.end(), ua.begin());
            std::copy(sb.begin(), sb.end(), ub.begin());
            auto circ = run_fold_witness(cfg_.witness_generator, cfg_.work_dir, ua, ub, cfg_.generator_timeout);
            if (!circ) return std::unexpected(circ.error());
            const std::string c_said = cpp ? "accept" : "reject " + std::string(to_string(cpp.error()));
            if (cpp.has_value() != circ->has_value())
                return fail("fold rule disagreement: C++ " + c_said + ", circom " + (circ->has_value() ? "accept" : "reject"));
            if (cpp && **circ != *cpp) return fail("fold rule disagreement: C++ and circom accept with different slots");
        }
        if (!cpp) return fail("fold rejected: " + std::string(to_string(cpp.error())));
        ProofArtifact out;
        out.backend = "mock";
        out.kind = ArtifactKind::fold;
        out.publics = to_stream(*cpp);
        out.program_vk = out.root_c = cfg_.recurser_vk;
        out.is_aggregate = true;
        auto range = artifact_range(out, cfg_.chain_id);
        if (!range) return std::unexpected(range.error());
        if (auto r = write_blob(out, label_blob(kFoldTag, out.publics), *range, t0); !r) return std::unexpected(r.error());
        return out;
    }

    Result<ProofArtifact> wrap(const ProofArtifact& p, std::string_view wrapper_id) override {
        const auto t0 = std::chrono::steady_clock::now();
        if (wrapper_id != "mock") return fail("mock backend wraps with wrapper id 'mock' only");
        if (p.kind == ArtifactKind::wrapped) return fail("artifact is already wrapped");
        if (auto v = verify(p); !v) return fail("wrap input rejected: " + v.error().message);
        ProofArtifact out = p;
        out.kind = ArtifactKind::wrapped;
        out.wrapper_id = "mock";
        auto range = artifact_range(out, cfg_.chain_id);
        if (!range) return std::unexpected(range.error());
        const Bytes32 digest = snark_digest(out.program_vk, to_verifier_form(out.publics), out.root_c);
        if (auto r = write_blob(out, proof_blob(mock_proof_words(digest)), *range, t0); !r) return std::unexpected(r.error());
        return out;
    }

    Result<void> verify(const ProofArtifact& a) override {
        if (a.backend != "mock") return fail("artifact belongs to backend '" + a.backend + "'");
        if (auto r = artifact_range(a, cfg_.chain_id); !r) return std::unexpected(r.error());
        const Bytes32& want_vk = a.is_aggregate ? cfg_.recurser_vk : cfg_.leaf_program_vk;
        const Bytes32& want_root = a.is_aggregate ? cfg_.recurser_vk : cfg_.root_c;
        if (a.program_vk != want_vk || a.root_c != want_root) return fail("artifact keys differ from the configured keys");
        if (a.kind == ArtifactKind::leaf && a.is_aggregate) return fail("a leaf cannot be an aggregate");
        if (a.kind == ArtifactKind::fold && !a.is_aggregate) return fail("a fold must be an aggregate");
        auto blob = read_file(a.blob);
        if (!blob) return std::unexpected(blob.error());
        std::vector<uint8_t> want;
        switch (a.kind) {
            case ArtifactKind::leaf: want = label_blob(kLeafTag, a.publics); break;
            case ArtifactKind::fold: want = label_blob(kFoldTag, a.publics); break;
            case ArtifactKind::wrapped: {
                if (a.wrapper_id != "mock") return fail("unknown wrapper id '" + a.wrapper_id + "'");
                want = proof_blob(mock_proof_words(snark_digest(a.program_vk, to_verifier_form(a.publics), a.root_c)));
                break;
            }
        }
        if (*blob != want) return fail("mock proof does not match the publics and keys");
        return {};
    }

private:
    Result<void> write_blob(ProofArtifact& a, const std::vector<uint8_t>& bytes, const RangePublics& r,
                            std::chrono::steady_clock::time_point t0) {
        std::error_code ec;
        fs::create_directories(cfg_.work_dir, ec);
        if (ec) return fail("cannot create " + cfg_.work_dir.string() + ": " + ec.message());
        a.blob = cfg_.work_dir / (std::string(to_string(a.kind)) + "-" + std::to_string(r.anchor.number) + "-" +
                                  std::to_string(r.terminal.number) + ".bin");
        std::ofstream f(a.blob, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!f) return fail("cannot write " + a.blob.string());
        a.tool = "mock";
        a.proof_bytes = bytes.size();
        a.prove_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        return {};
    }

    BackendConfig cfg_;
};

}  // namespace

Result<std::unique_ptr<ProofBackend>> make_mock_backend(const BackendConfig& config) {
    return std::make_unique<MockBackend>(config);
}

Result<Stream> read_slots_file(const fs::path& file) {
    auto raw = read_file(file);
    if (!raw) return std::unexpected(raw.error());
    std::string text(raw->begin(), raw->end());
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return fail("empty slots file " + file.string());
    if (text[first] == '[') {
        auto j = nlohmann::json::parse(text, nullptr, false);
        if (j.is_discarded() || !j.is_array()) return fail("slots file is not a JSON array");
        std::vector<uint64_t> values;
        for (const auto& v : j) {
            if (v.is_number_unsigned()) {
                values.push_back(v.get<uint64_t>());
            } else if (v.is_string()) {
                const auto s = v.get<std::string>();
                uint64_t n = 0;
                const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
                if (s.empty() || s[0] == '+' || s[0] == '-' || ec != std::errc{} || end != s.data() + s.size())
                    return fail("slot is not a decimal u64");
                values.push_back(n);
            } else {
                return fail("slot is not an unsigned integer");
            }
        }
        auto slots = from_slots(values);
        if (!slots) return fail("slots file: value out of u32 range or wrong count");
        return to_stream(*slots);
    }
    if (text[first] == '"') {
        auto j = nlohmann::json::parse(text, nullptr, false);
        if (j.is_discarded() || !j.is_string()) return fail("slots file is not a hex string");
        text = j.get<std::string>();
    }
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
    const auto start = text.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return fail("slots file hex is empty");
    auto bytes = from_hex(text.substr(start));
    if (!bytes || bytes->size() != kStreamBytes) return fail("slots file hex is not 256 bytes");
    Stream s;
    std::copy(bytes->begin(), bytes->end(), s.begin());
    return s;
}

}  // namespace zilk::rollup
