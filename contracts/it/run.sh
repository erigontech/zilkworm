#!/usr/bin/env bash
# Integration against the pinned EEZ core-protocol; scratch project is generated, not committed.
# Needs: EEZ_CP (core-protocol checkout at f1535a3d), OZ_DIR (dir with openzeppelin-contracts{,-upgradeable} v5.6.1), IT_DIR (scratch).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; SRC="$(cd "$HERE/../src" && pwd)"
: "${EEZ_CP:?}" "${OZ_DIR:?}" "${IT_DIR:?}"
mkdir -p "$IT_DIR/test"
cp "$HERE/ZilkwormEEZ.t.sol" "$IT_DIR/test/"
cat >"$IT_DIR/foundry.toml" <<TOML
[profile.default]
src = "src"
test = "test"
solc = "0.8.34"
optimizer = true
optimizer_runs = 1
via_ir = true
isolate = true
allow_paths = ["$EEZ_CP", "$SRC", "$OZ_DIR"]
remappings = [
  "forge-std/=$EEZ_CP/lib/forge-std/src/",
  "@openzeppelin/contracts/=$OZ_DIR/openzeppelin-contracts/contracts/",
  "@openzeppelin/contracts-upgradeable/=$OZ_DIR/openzeppelin-contracts-upgradeable/contracts/",
  "eez/=$EEZ_CP/",
  "ours/=$SRC/",
]
TOML
cd "$IT_DIR" && forge test "$@"
