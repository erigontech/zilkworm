#!/usr/bin/env bash
# deploy_zisk_verifier.sh reads the default profile's zisk/ remapping.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../deploy_zisk_verifier.sh"
T="$(mktemp -d "${TMPDIR:-$HERE}/family.XXXXXX")"
trap 'rm -rf "$T"' EXIT
want="$(sed -n 's#.*"zisk/=lib/zisk-contracts/\([a-z0-9]*\)/\?".*#\1#p' "$HERE/../../../contracts/foundry.toml" | head -n 1)"
got="$("$S" --print-family)"
[ "$got" = "$want" ] || { echo "FAIL: repository toml gave '$got', want '$want'" >&2; exit 1; }
cat > "$T/a.toml" <<'EOT'
[profile.default]
remappings = ["forge-std/=lib/forge-std/src/", "zisk/=lib/zisk-contracts/blake3/", "family/=family/blake3/"]

[profile.poseidon1]
remappings = ["zisk/=lib/zisk-contracts/poseidon1/"]
EOT
cat > "$T/b.toml" <<'EOT'
[profile.poseidon1]
remappings = ["zisk/=lib/zisk-contracts/poseidon1/"]

[profile.default]
remappings = ["zisk/=lib/zisk-contracts/blake3/"]
EOT
[ "$(FOUNDRY_TOML="$T/a.toml" "$S" --print-family)" = blake3 ] || { echo "FAIL: default first" >&2; exit 1; }
[ "$(FOUNDRY_TOML="$T/b.toml" "$S" --print-family)" = blake3 ] || { echo "FAIL: default last" >&2; exit 1; }
echo PASS
