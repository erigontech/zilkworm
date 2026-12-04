#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
build="$here/../build"
vec="${VECTORS:-$root/rollup/vectors/public_values_v1.json}"
vec_gnosis="${VECTORS_GNOSIS:-$root/rollup/vectors/public_values_v1_gnosis.json}"
mkdir -p "$build"
cores="$(nproc)"
jobs="${JOBS:-$((cores < 12 ? cores : 12))}"
[ -z "${ALLOW_INSPECT_WARNINGS:-}" ] || echo "NOTICE: ALLOW_INSPECT_WARNINGS set, inspect warnings ignored"
# fail on any warning but P1004
build_main() {
  local src="$1" stem="$2" opt="$3" log
  log="$(mktemp "$build/circom.XXXXXX")"
  circom --r1cs --c --wasm --prime goldilocks "$opt" --inspect "$src" -o "$build" >"$log" 2>&1 || { cat "$log"; exit 1; }
  cat "$log"
  if [ -z "${ALLOW_INSPECT_WARNINGS:-}" ] && grep -aoE 'warning\[[A-Z0-9]+\]' "$log" | grep -avq 'P1004'; then
    echo "unexpected circom warning in $stem"; exit 1
  fi
  rm -f "$log"
  make -C "$build/${stem}_cpp" -j"$jobs" >/dev/null
}
build_main "$here/fold_test_main.circom" fold_test_main --O2
mkdir -p "$build/o0src"
cp "$here/fold_test_main.circom" "$build/o0src/fold_test_main_O0.circom"
sed -i 's#"../aggregate_publics.circom"#"'"$here"'/../aggregate_publics.circom"#' "$build/o0src/fold_test_main_O0.circom"
build_main "$build/o0src/fold_test_main_O0.circom" fold_test_main_O0 --O0
python3 "$here/run_vectors.py" "$vec" "$vec_gnosis" "$build"
