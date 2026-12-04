#!/bin/bash
# Builds the prover with an extra 44 GiB GPU memory preset (48 GB cards): cargo_44g.sh [cargo args]
# Checks out the pinned Airbender rev from matter-labs, applies patches/airbender_preset_44g.patch,
# and points the git dependencies at that checkout for this build only (Cargo.lock is kept).
set -eo pipefail
cd "$(dirname "$0")"
rev=$(grep -o 'rev = "[0-9a-f]*"' Cargo.toml | head -1 | cut -d'"' -f2)
# Outside every workspace: cargo would take a nested checkout for a member.
src=${AIRBENDER_44G_SRC:-${XDG_CACHE_HOME:-$HOME/.cache}/z6m/airbender-44g-$rev}
if [ ! -f "$src/.patched-$rev" ]; then
  rm -rf "$src" && mkdir -p "$src" && git init -q "$src"
  git -C "$src" fetch -q --depth 1 https://github.com/matter-labs/zksync-airbender.git "$rev"
  git -C "$src" checkout -q FETCH_HEAD
  git -C "$src" apply "$PWD/patches/airbender_preset_44g.patch"
  touch "$src/.patched-$rev"
fi
url=https://github.com/somnergy/zksync-airbender
cfg=()
for c in prover_pipeline:prover_pipeline full_statement_verifier:full_statement_verifier \
         riscv_transpiler:riscv_transpiler setups:circuit_defs/setups field:field; do
  cfg+=(--config "patch.\"$url\".${c%%:*}.path=\"$src/${c#*:}\"")
done
# The path overrides rewrite Cargo.lock sources; keep the committed lock.
mkdir -p target && cp Cargo.lock target/Cargo.lock.keep
trap 'cp target/Cargo.lock.keep Cargo.lock' EXIT
cargo build --release "${cfg[@]}" "$@"
