// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ blob profile: packing against the eez-payload-codec rules, KZG against the
// consensus-spec verify_blob_kzg_proof vectors, envelope v2, unchanged v1 P.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/dev/eez/eez_blob.hpp>
#include <zilk_core/dev/eez/eez_envelope.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>
#include <rollup/kzg/blob_kzg.hpp>

#ifndef Z6M_EEZ
int main() { return 77; }
#else

using namespace zilkworm::eez;
namespace fs = std::filesystem;
namespace hk = zilk::rollup::kzg;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

Buf stream_of(size_t len, uint32_t seed) {
    Buf s(len);
    uint32_t x = seed * 2654435761u + 1;
    for (auto& b : s) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b = static_cast<uint8_t>(x);
    }
    return s;
}

// container.rs pack_blobs, verbatim rules.
Buf rust_pack(Buf stream) {
    stream.push_back(0x01);
    stream.resize((stream.size() + kLogicalBytesPerBlob - 1) / kLogicalBytesPerBlob * kLogicalBytesPerBlob, 0);
    Buf packed;
    for (size_t i = 0; i < stream.size(); i += 31) {
        packed.push_back(0);
        for (size_t j = 31; j-- > 0;) packed.push_back(stream[i + j]);
    }
    return packed;
}

// container.rs decode_blob_container up to decode_container.
bool rust_unpack(const Buf& blobs, Buf& out) {
    if (blobs.size() % kBytesPerBlob != 0) return false;
    Buf s;
    for (size_t f = 0; f < blobs.size(); f += 32) {
        if (blobs[f] != 0) return false;
        for (size_t j = 31; j >= 1; --j) s.push_back(blobs[f + j]);
    }
    size_t end = s.size();
    while (end > 0 && s[end - 1] == 0) --end;
    if (end == 0 || s[end - 1] != 0x01) return false;
    out.assign(s.begin(), s.begin() + static_cast<std::ptrdiff_t>(end - 1));
    return true;
}

void test_packing() {
    const size_t L = kLogicalBytesPerBlob;
    for (const size_t len : {size_t{0}, size_t{1}, size_t{30}, size_t{31}, size_t{32}, size_t{1000}, L - 2, L - 1, L,
                             L + 1, 2 * L - 1, 2 * L, 3 * L + 77}) {
        const Buf s = stream_of(len, static_cast<uint32_t>(len));
        const Buf packed = pack_blobs(s);
        const size_t n = (len + 1 + L - 1) / L;
        CHECK(blob_count_for(len) == n);
        CHECK(packed.size() == n * kBytesPerBlob);
        CHECK(packed == rust_pack(s));
        Buf back;
        if (!s.empty() && s.back() == 0) continue;
        CHECK(rust_unpack(packed, back) && back == s);
    }
    // Byte k of a chunk sits at offset 31 - k.
    Buf s(62);
    for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<uint8_t>(i + 2);
    const Buf p = pack_blobs(s);
    CHECK(p[0] == 0 && p[31] == 2 && p[1] == 32 && p[32] == 0 && p[63] == 33 && p[33] == 63);
    CHECK(p[64] == 0 && p[95] == kCloseBlobStream && p[94] == 0);
}

struct Case {
    std::string name;
    Buf blob, commitment, proof;
    int output;  // 1 true, 0 false, -1 null
};

Buf yaml_hex(const std::string& t, const std::string& key) {
    const size_t at = t.find(key + ": '0x");
    if (at == std::string::npos) return {};
    const size_t s = at + key.size() + 5;
    const auto b = silkworm::from_hex(t.substr(s, t.find('\'', s) - s));
    return b ? Buf(b->begin(), b->end()) : Buf{};
}

void test_kzg_vectors(const hk::Setup& setup) {
    const Buf bin = [] {
        const std::string r = slurp(fs::path{EEZ_TESTDATA_DIR} / "kzg_blob_84d8089232bc23a8.bin");
        return Buf(r.begin(), r.end());
    }();
    CHECK(bin.size() == kBytesPerBlob + 96);
    if (bin.size() == kBytesPerBlob + 96) {
        uint8_t c[48], p[48];
        CHECK(hk::blob_to_kzg_commitment(setup, bin.data(), c));
        CHECK(std::memcmp(c, bin.data() + kBytesPerBlob, 48) == 0);
        CHECK(hk::compute_blob_kzg_proof(setup, bin.data(), c, p));
        CHECK(std::memcmp(p, bin.data() + kBytesPerBlob + 48, 48) == 0);
        CHECK(verify_blob_kzg_proof(bin.data(), bin.data() + kBytesPerBlob, bin.data() + kBytesPerBlob + 48));
        Buf bad = bin;
        bad[kBytesPerBlob + 48 + 47] ^= 1;
        CHECK(!verify_blob_kzg_proof(bad.data(), bad.data() + kBytesPerBlob, bad.data() + kBytesPerBlob + 48));
    }

    const fs::path dir{EEZ_KZG_VECTORS_DIR};
    if (std::string{EEZ_KZG_VECTORS_DIR}.empty() || !fs::is_directory(dir)) {
        std::cout << "kzg vectors: directory absent, committed vector only\n";
        return;
    }
    int verified = 0, matched = 0;
    for (const auto& e : fs::directory_iterator(dir)) {
        const std::string t = slurp(e.path() / "data.yaml");
        Case c{e.path().filename().string(), yaml_hex(t, "blob"), yaml_hex(t, "commitment"), yaml_hex(t, "proof"),
               t.find("output: true") != std::string::npos ? 1 : t.find("output: false") != std::string::npos ? 0 : -1};
        const bool shaped = c.blob.size() == kBytesPerBlob && c.commitment.size() == 48 && c.proof.size() == 48;
        const bool got = shaped && verify_blob_kzg_proof(c.blob.data(), c.commitment.data(), c.proof.data());
        const bool ok = got == (c.output == 1);
        if (!ok) std::cerr << "vector " << c.name << " got " << got << " want " << c.output << "\n";
        CHECK(ok);
        ++verified;
        if (c.output == 1) {
            uint8_t cm[48], pr[48];
            const bool host = hk::blob_to_kzg_commitment(setup, c.blob.data(), cm) &&
                              hk::compute_blob_kzg_proof(setup, c.blob.data(), c.commitment.data(), pr);
            const bool eq = host && std::memcmp(cm, c.commitment.data(), 48) == 0 &&
                            std::memcmp(pr, c.proof.data(), 48) == 0;
            if (!eq) std::cerr << "host " << c.name << " differs\n";
            CHECK(eq);
            matched += eq ? 1 : 0;
        }
    }
    std::cout << "kzg vectors: verify " << verified << " cases, host commitment+proof equal on " << matched << "\n";
    CHECK(verified >= 29);
}

void test_stream(const hk::Setup& setup) {
    for (const size_t len : {size_t{42}, kLogicalBytesPerBlob + 5}) {
        const Buf s = stream_of(len, 7);
        const Buf blobs = pack_blobs(s);
        const size_t n = blobs.size() / kBytesPerBlob;
        Buf rec(n * 96);
        for (size_t i = 0; i < n; ++i) {
            CHECK(hk::blob_to_kzg_commitment(setup, blobs.data() + i * kBytesPerBlob, rec.data() + i * 96));
            CHECK(hk::compute_blob_kzg_proof(setup, blobs.data() + i * kBytesPerBlob, rec.data() + i * 96,
                                             rec.data() + i * 96 + 48));
        }
        std::vector<Hash> vh;
        CHECK(verify_blob_stream(s, rec, vh) && vh.size() == n);
        for (size_t i = 0; i < n && i < vh.size(); ++i) {
            CHECK(vh[i] == versioned_hash(rec.data() + i * 96));
            CHECK(vh[i].bytes[0] == 0x01);
        }
        Buf bad = rec;
        bad[5] ^= 1;
        CHECK(!verify_blob_stream(s, bad, vh));
        bad = rec;
        bad[48 + 7] ^= 1;
        CHECK(!verify_blob_stream(s, bad, vh));
        bad = rec;
        bad.insert(bad.end(), rec.begin(), rec.begin() + 96);
        CHECK(!verify_blob_stream(s, bad, vh));
        CHECK(!verify_blob_stream(s, std::span<const uint8_t>{rec.data(), rec.size() - 1}, vh));
        Buf s2 = s;
        s2[0] ^= 1;
        CHECK(!verify_blob_stream(s2, rec, vh));
        if (n == 2) CHECK(!verify_blob_stream(s, std::span<const uint8_t>{rec.data(), 96}, vh));
    }
}

Buf v1_envelope() {
    Buf e = {'E', 'E', 'Z', '1', 1, 0, 0, 0};
    auto u64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) e.push_back(static_cast<uint8_t>(v >> (8 * i)));
    };
    u64(9);
    u64(7331);
    e.insert(e.end(), 20, 0xaa);
    e.insert(e.end(), {128, 0, 0, 0});
    const size_t r = e.size();
    u64(6290);
    for (int i = 0; i < 4; ++i) u64(0);
    e.push_back(0);
    e.insert(e.end(), 20, 0);
    const evmc::address sys = silkworm::protocol::eez::kSystemAddress;
    const evmc::address l2 = silkworm::protocol::eez::kL2Address;
    e.insert(e.end(), sys.bytes, sys.bytes + 20);
    e.insert(e.end(), l2.bytes, l2.bytes + 20);
    u64(2);
    u64(30'000'000);
    e.resize(r + kRulesSize, 0);
    return e;
}

Buf v2_envelope(uint8_t flags, const Hash& parent, uint32_t n, size_t records) {
    Buf e = v1_envelope();
    e[4] = 2;
    e.push_back(flags);
    e.insert(e.end(), parent.bytes, parent.bytes + 32);
    for (int i = 0; i < 4; ++i) e.push_back(static_cast<uint8_t>(n >> (8 * i)));
    e.insert(e.end(), 3, 0);
    for (size_t i = 0; i < records * 96; ++i) e.push_back(static_cast<uint8_t>(i));
    e.insert(e.end(), {'M', 'F', 'B', 'D'});
    return e;
}

void test_envelope_v2() {
    Buf v1 = v1_envelope();
    v1.insert(v1.end(), {'M', 'F', 'B', 'D'});
    auto e1 = parse_envelope(v1);
    CHECK(e1 && e1->version == 1 && e1->flags == 0 && e1->blob_records.empty() && e1->mfbd.size() == 4);

    Hash p{};
    p.bytes[3] = 9;
    Buf b = v2_envelope(0, {}, 0, 0);
    auto e = parse_envelope(b);
    CHECK(e && e->version == 2 && !e->live() && !e->blob() && e->mfbd.size() == 4 && e->mfbd[0] == 'M');
    b = v2_envelope(kFlagBlob, {}, 2, 2);
    e = parse_envelope(b);
    CHECK(e && e->blob() && e->blob_count() == 2 && e->commitment(1)[0] == 96 && e->proof(0)[0] == 48 &&
          e->mfbd.size() == 4);
    b = v2_envelope(kFlagLive | kFlagBlob, p, 1, 1);
    e = parse_envelope(b);
    CHECK(e && e->live() && e->blob() && e->l1_parent_hash == p);
    b = v2_envelope(kFlagLive, p, 0, 0);
    CHECK(parse_envelope(b) && parse_envelope(b)->live());

    b = v2_envelope(0x04, {}, 0, 0);
    CHECK(!parse_envelope(b));
    b = v2_envelope(0x80 | kFlagBlob, {}, 1, 1);
    CHECK(!parse_envelope(b));
    b = v2_envelope(0, p, 0, 0);
    CHECK(!parse_envelope(b));
    b = v2_envelope(kFlagBlob, {}, 0, 0);
    CHECK(!parse_envelope(b));
    b = v2_envelope(kFlagBlob, {}, 17, 17);
    CHECK(!parse_envelope(b));
    b = v2_envelope(0, {}, 1, 1);
    CHECK(!parse_envelope(b));
    b = v2_envelope(kFlagBlob, {}, 3, 0);
    CHECK(!parse_envelope(b));
    b = v2_envelope(kFlagBlob, {}, 1, 1);
    b.resize(kEnvelopeFixedSize + kSettlementFixedSize + 95);
    CHECK(!parse_envelope(b));
    b = v2_envelope(0, {}, 0, 0);
    b.resize(kEnvelopeFixedSize + 10);
    CHECK(!parse_envelope(b));
    b = v2_envelope(0, {}, 0, 0);
    b[kEnvelopeFixedSize + 38] = 1;
    CHECK(!parse_envelope(b));
    b = v2_envelope(0, {}, 0, 0);
    b[4] = 3;
    CHECK(!parse_envelope(b));
}

void test_v1_p_unchanged() {
    Hash vkey{}, a{}, t{};
    vkey.bytes[0] = 0x61;
    a.bytes[1] = 2;
    t.bytes[2] = 3;
    const Buf da = stream_of(300, 3);
    const Hash entry = entry_hash(anchor_entry(5, a, t));
    const Hash custom = custom_data_hash(5, {});
    const Hash shared = shared_public_input(std::span<const Hash>{&entry, 1}, {}, {}, da,
                                            std::span<const Hash>{&custom, 1}, evmc::address{});
    const RollupVkey rv{5, vkey};
    const Hash old = public_inputs_hash(shared, vkey_accumulator(std::span<const RollupVkey>{&rv, 1}));
    CHECK(public_inputs(5, vkey, a, t, da) == old);
    CHECK(public_inputs_batch(5, vkey, std::span<const Hash>{&entry, 1}, {}, da, {}) == old);
    Hash vh{};
    vh.bytes[0] = 1;
    CHECK(public_inputs_batch(5, vkey, std::span<const Hash>{&entry, 1}, std::span<const Hash>{&vh, 1}, {}, {}) != old);
}

}  // namespace

int main() {
    test_packing();
    test_envelope_v2();
    test_v1_p_unchanged();
    std::string err;
    const auto setup = hk::Setup::load("", err);
    CHECK(setup != nullptr);
    if (!setup) std::cerr << err << "\n";
    if (setup) {
        test_kzg_vectors(*setup);
        test_stream(*setup);
    }
    std::cout << (g_fail == 0 ? "PASS" : "FAIL") << " failures=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}

#endif
