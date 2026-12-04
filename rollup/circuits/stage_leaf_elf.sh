#!/usr/bin/env bash
# usage: stage_leaf_elf.sh <rollup-elf>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
elf="${1:?usage: stage_leaf_elf.sh <rollup-elf>}"
[ -f "$elf" ] || { echo "stage_leaf_elf: not a file: $elf" >&2; exit 2; }
command -v cargo >/dev/null || { echo "stage_leaf_elf: cargo not in PATH" >&2; exit 2; }
name="$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["programs"][0])' "$here/aggregations/gnosis_chiado.toml")"
target="$(cargo metadata --offline --no-deps --format-version 1 --manifest-path "$here/Cargo.toml" \
  | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
# Layout of ziskbuild generate_elf_paths
dest="$target/elf/riscv64ima-zisk-zkvm-elf/release/$name"
mkdir -p "$(dirname "$dest")"
cp "$elf" "$dest"
echo "staged $dest"
sha256sum "$dest"
"$here/aggregations/check_config.sh"
