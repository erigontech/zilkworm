#!/bin/bash
# Rebuilds the aggregation ELFs in airbender_frame_join.patch from source and compares them byte for byte.
# Needs Rust 1.99.1 with rust-src, llvm-tools and riscv32i-unknown-none-elf. Usage: rebuild_aggregation_elf.sh [work dir]
set -eo pipefail
cd "$(dirname "$0")"
rev=$(grep -o 'rev = "[0-9a-f]*"' Cargo.toml | head -1 | cut -d'"' -f2)
work=${1:-target/aggregation-elf}
rm -rf "$work" && mkdir -p "$work" && git init -q "$work"
git -C "$work" fetch -q --depth 1 https://github.com/matter-labs/zksync-airbender.git "$rev"
git -C "$work" checkout -q FETCH_HEAD
# The stack cargo_44g.sh applies.
git -C "$work" apply "$PWD/patches/airbender_preset_44g.patch" "$PWD/patches/airbender_worker_stack.patch" \
  "$PWD/patches/airbender_no_word_fusion.patch" "$PWD/patches/airbender_aggregation.patch" \
  "$PWD/patches/airbender_frame_join.patch" "$PWD/patches/airbender_shared_programs.patch"
dir=tools/gkr_verifier/full_statement_verifiers
elf=fsv_aggregation_layer_sec_100
for m in pessimistic_conjecture ethproofs_soundcalc; do
  mv "$work/$dir/$m/${elf}_blake2_with_compression.elf" "$work/$dir/$m/${elf}.expected"
done
(cd "$work/tools/gkr_verifier" && ./dump_bin.sh --variant caches "${elf}_pessimistic_conjecture" "${elf}_ethproofs_soundcalc")
for m in pessimistic_conjecture ethproofs_soundcalc; do
  cmp "$work/$dir/$m/$elf.elf" "$work/$dir/$m/$elf.expected"
  echo "$(sha256sum < "$work/$dir/$m/$elf.elf" | cut -d' ' -f1)  $m/${elf}_blake2_with_compression.elf reproduced"
done
