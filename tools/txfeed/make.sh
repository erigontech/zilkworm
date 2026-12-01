#!/usr/bin/env bash
# Builds, vets or tests the txfeed in an Erigon checkout: sources are copied to <checkout>/cmd/txfeed and removed after.
# Usage: ERIGON_SRC=<erigon checkout, release 3.7.x> [OUT=<binary>] make.sh [build|vet|test [go test flags]]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${ERIGON_SRC:?set ERIGON_SRC to an Erigon checkout}"
src="$(cd "$ERIGON_SRC" && pwd)"
out="${OUT:-$here/z6m-txfeed}"
dst="$src/cmd/txfeed"
mkdir "$dst" || { echo "$dst exists (another run?)" >&2; exit 1; }
trap 'rm -rf "$dst"' EXIT
mkdir "$dst/feed"
cp "$here"/*.go "$dst/"
cp "$here"/feed/*.go "$dst/feed/"
cd "$src"
cmd="${1:-build}"; [ $# -gt 0 ] && shift
case "$cmd" in
  build) go build -o "$out" ./cmd/txfeed ;;
  vet)   go vet ./cmd/txfeed/... ;;
  test)  go test -race "$@" ./cmd/txfeed/... ;;
  *) echo "usage: make.sh [build|vet|test]" >&2; exit 2 ;;
esac
