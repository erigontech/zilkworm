#!/bin/bash
# Builds blst with 32-bit limbs (as on rv32 Airbender) and the blob proof code with -O3 -flto,
# then checks a consensus-spec blob vector. Usage: eez_blob_limb32_check.sh REPO BLST_SRC OUT_DIR
set -euo pipefail
repo=$(cd "$1" && pwd); blst=$2; out=$3
rm -rf "$out" && mkdir -p "$out/blst"
cp -r "$blst/src" "$blst/bindings" "$out/blst/"
sed -i 's/^#if defined(__x86_64__) || defined(__aarch64__)$/#if 0/' "$out/blst/src/vect.h"
grep -q '^#if 0$' "$out/blst/src/vect.h"
${CC:-gcc} -O3 -flto -D__BLST_NO_ASM__ -c "$out/blst/src/server.c" -o "$out/blst.o"
k=$repo/third_party/evmone/lib/evmone_precompiles
inc=(-I"$repo" -I"$repo/third_party/evmone/include" -I"$repo/third_party/evmone/lib" -I"$repo/third_party"
     -I"$repo/third_party/evmone/third_party/intx/include" -I"$repo/third_party/evmone/evmc/include" -I"$out/blst/bindings")
# Same per-source flag as zilk_core/dev/CMakeLists.txt.
${CXX:-g++} -std=c++23 -O3 -flto -DZ6M_EEZ "${inc[@]}" -fno-strict-aliasing -c "$repo/zilk_core/dev/eez/eez_blob.cpp" -o "$out/eez_blob.o"
${CXX:-g++} -std=c++23 -O3 -flto -DZ6M_EEZ -w "${inc[@]}" "$repo/zilk_core/dev/cli/eez_blob_limb32_check.cpp" "$out/eez_blob.o" \
    "$k/sha256.cpp" "$k/kzg.cpp" "$k/kzg_precomputed_lines.cpp" "$out/blst.o" -o "$out/check" 2> "$out/link.log"
"$out/check" "$repo/zilk_core/dev/eez/testdata/kzg_blob_84d8089232bc23a8.bin"
