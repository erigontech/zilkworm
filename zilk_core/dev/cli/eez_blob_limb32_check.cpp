// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Blob proof check on blst with 32-bit limbs under LTO (tools/scripts/eez_blob_limb32_check.sh).

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

#include <zilk_core/dev/eez/eez_blob.hpp>
#include <zilk_core/dev/eez/eez_kzg_field.hpp>

using namespace zilkworm::eez;

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::ifstream in(argv[1], std::ios::binary);
    std::vector<uint8_t> v{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    if (v.size() != kBytesPerBlob + 96) return 2;
    int fail = 0;
    blst_fr w, x, one;
    kzg::root_of_unity(w);
    kzg::fr_from_u64(one, 1);
    std::memcpy(&x, &w, sizeof(x));
    for (int i = 0; i < 11; ++i) blst_fr_sqr(&x, &x);
    if (std::memcmp(&x, &one, sizeof(x)) == 0) ++fail;
    blst_fr_sqr(&x, &x);
    if (std::memcmp(&x, &one, sizeof(x)) != 0) ++fail;
    const uint8_t* c = v.data() + kBytesPerBlob;
    if (!verify_blob_kzg_proof(v.data(), c, c + 48)) ++fail;
    v[kBytesPerBlob + 95] ^= 1;
    if (verify_blob_kzg_proof(v.data(), c, c + 48)) ++fail;
    const std::vector<uint8_t> stream(100, 0x5a);
    std::vector<Hash> vh;
    if (verify_blob_stream(stream, std::span<const uint8_t>{v.data() + kBytesPerBlob, 96}, vh)) ++fail;
    std::printf("%s failures=%d\n", fail == 0 ? "PASS" : "FAIL", fail);
    return fail == 0 ? 0 : 1;
}
