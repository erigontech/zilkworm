#!/usr/bin/env bash
# tools/version.sh [--write]: print the z6m version string; --write stores it in
# .version for builds mirrored without .git (wsbuild.sh runs it before rsync).
set -euo pipefail
cd "$(dirname "$0")/.."
v=$(sed -n 's/^set(PROJECT_VERSION \([^)]*\))$/\1/p' CMakeLists.txt | head -1)
if sha=$(git rev-parse --short=8 HEAD 2>/dev/null); then
  tag=$(git describe --exact-match --tags HEAD 2>/dev/null | grep -E '^v[0-9]' || true)
  if [ -n "${tag:-}" ]; then
    v=${tag#v}
  else
    br=$(git rev-parse --abbrev-ref HEAD); n=$(git rev-list --count HEAD)
    v="$v+$br.$n.$sha"
    [ -z "$(git status --porcelain --untracked-files=no)" ] || v="$v.dirty"
  fi
fi
if [ "${1:-}" = "--write" ]; then printf '%s\n' "$v" > .version; else printf '%s\n' "$v"; fi