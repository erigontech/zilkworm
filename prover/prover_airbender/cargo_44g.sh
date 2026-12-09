#!/bin/bash
# Patched build: cargo_44g.sh [cargo args]; Z6M_CARGO_CMD=test runs tests.
set -eo pipefail
cd "$(dirname "$0")"
rev=$(grep -o 'rev = "[0-9a-f]*"' Cargo.toml | head -1 | cut -d'"' -f2)
# Outside every workspace: cargo would take a nested checkout for a member.
src=${AIRBENDER_44G_SRC:-${XDG_CACHE_HOME:-$HOME/.cache}/z6m/airbender-44g-$rev}
if [ ! -f "$src/.patched6-$rev" ]; then
  rm -rf "$src" && mkdir -p "$src" && git init -q "$src"
  git -C "$src" fetch -q --depth 1 https://github.com/matter-labs/zksync-airbender.git "$rev"
  git -C "$src" checkout -q FETCH_HEAD
  git -C "$src" apply "$PWD/patches/airbender_preset_44g.patch" "$PWD/patches/airbender_worker_stack.patch" \
    "$PWD/patches/airbender_no_word_fusion.patch" "$PWD/patches/airbender_aggregation.patch" \
    "$PWD/patches/airbender_frame_join.patch" "$PWD/patches/airbender_shared_programs.patch"
  touch "$src/.patched6-$rev"
fi
url=https://github.com/matter-labs/zksync-airbender
cfg=()
for c in prover_pipeline:prover_pipeline full_statement_verifier:full_statement_verifier \
         riscv_transpiler:riscv_transpiler setups:circuit_defs/setups field:field prover:prover worker:worker; do
  cfg+=(--config "patch.\"$url\".${c%%:*}.path=\"$src/${c#*:}\"")
done
# The path overrides rewrite Cargo.lock sources; keep the committed lock.
mkdir -p target && cp Cargo.lock target/Cargo.lock.keep
trap 'cp target/Cargo.lock.keep Cargo.lock' EXIT
# Read by option_env! in src/prove.rs: a plain cargo build refuses to prove.
Z6M_AIRBENDER_PATCHED=1 cargo "${Z6M_CARGO_CMD:-build}" --release "${cfg[@]}" "$@"
