#!/usr/bin/env bash
# Integration against the pinned EEZ core-protocol; scratch project is generated, not committed.
# Needs: EEZ_CP (core-protocol checkout at f1535a3d), OZ_DIR (dir with openzeppelin-contracts{,-upgradeable} v5.6.1), IT_DIR (scratch).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; SRC="$(cd "$HERE/../src" && pwd)"; CT="$(cd "$HERE/.." && pwd)"
: "${EEZ_CP:?}" "${OZ_DIR:?}" "${IT_DIR:?}"
mkdir -p "$IT_DIR/test"
cp "$HERE/ZilkwormEEZ.t.sol" "$IT_DIR/test/"
mkdir -p "$IT_DIR/it" && rm -rf "$IT_DIR/it/fixtures" && cp -r "$HERE/fixtures" "$IT_DIR/it/fixtures"
# Airbender wrap verifier: 0.8.38 artifact, deployed by bytecode (EEZ pins 0.8.34).
AB_ART="$CT/out-airbender/GkrWhirVerifier.sol/GkrWhirVerifier.json"
[ -f "$AB_ART" ] || (cd "$CT" && FOUNDRY_PROFILE=airbender forge build --skip test --skip script >/dev/null)
mkdir -p "$IT_DIR/it/airbender" && cp "$AB_ART" "$CT/airbender/setup.json" "$CT/airbender/test/fixtures/eez_two_of_two.json" "$IT_DIR/it/airbender/"
cat >"$IT_DIR/foundry.toml" <<TOML
[profile.default]
src = "src"
test = "test"
solc = "0.8.34"
evm_version = "osaka"
optimizer = true
optimizer_runs = 1
via_ir = true
isolate = true
allow_paths = ["$EEZ_CP", "$SRC", "$OZ_DIR", "$CT"]
fs_permissions = [{ access = "read", path = "it" }]
additional_compiler_profiles = [{ name = "zisk", via_ir = false, optimizer = true, optimizer_runs = 200 }]
compilation_restrictions = [{ paths = "$CT/lib/zisk-contracts/blake3/PilfflonkVerifier.sol", via_ir = false }]
remappings = [
  "forge-std/=$EEZ_CP/lib/forge-std/src/",
  "@openzeppelin/contracts/=$OZ_DIR/openzeppelin-contracts/contracts/",
  "@openzeppelin/contracts-upgradeable/=$OZ_DIR/openzeppelin-contracts-upgradeable/contracts/",
  "eez/=$EEZ_CP/",
  "ours/=$SRC/",
  "zisk/=$CT/lib/zisk-contracts/blake3/",
  "family/=$CT/family/blake3/",
]
TOML
cd "$IT_DIR" && forge test "$@"
