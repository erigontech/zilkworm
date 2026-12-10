#!/usr/bin/env bash
# Exports a named commit into DEPLOY_ROOT/<sha9> with a DEPLOYED marker; --driver also builds z6m_rollup there.
# Switching generations is an ops.env edit (LOOP_SRC, DRIVER_SRC) and a loop restart: docs/rollup/run.md.
set -euo pipefail
# shellcheck source=rollup/ops/env.sh
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
die() { echo "deploy: $*" >&2; exit 2; }
[ $# -ge 1 ] || die "usage: deploy.sh <commit> [--driver]"
[ -n "${DEPLOY_ROOT:-}" ] || die "DEPLOY_ROOT is not set in $Z6M_OPS_ENV"
REPO=${REPO:-$(git -C "$OPS_DIR" rev-parse --show-toplevel)}
sha=$(git -C "$REPO" rev-parse --verify "$1^{commit}")
build=0
[ "${2:-}" = --driver ] && build=1
dst=$DEPLOY_ROOT/${sha:0:9}
[ -e "$dst" ] && die "$dst exists"
mkdir -p "$dst.tmp"
git -C "$REPO" archive "$sha" | tar -x -C "$dst.tmp"
if [ $build = 1 ]; then
  git -C "$REPO" ls-tree -r "$sha" | awk '$2 == "commit" {print $3, $4}' | while read -r sub path; do
    git -C "$REPO/$path" cat-file -e "$sub^{commit}" 2>/dev/null || die "submodule $path at $sub is not fetched in $REPO/$path"
    mkdir -p "$dst.tmp/$path"
    git -C "$REPO/$path" archive "$sub" | tar -x -C "$dst.tmp/$path"
  done
  (cd "$dst.tmp" && cmake -G Ninja -S . -B build_rollup -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain/cxx23.cmake \
     -DZILK_ROLLUP_BACKEND=ON -DZ6M_EEZ=ON -DBUILD_TESTING=OFF > build_rollup.cmake.log 2>&1 \
   && nice -n 15 cmake --build build_rollup -j"${JOBS:-12}" --target z6m_rollup > build_rollup.log 2>&1) \
    || die "driver build failed: $dst.tmp/build_rollup.log"
fi
printf '%s\n' "$sha" > "$dst.tmp/DEPLOYED"
mv "$dst.tmp" "$dst"
echo "deployed $sha to $dst"
echo "now running: LOOP_SRC=$LOOP_SRC ($(head -c 12 "$LOOP_SRC/DEPLOYED" 2>/dev/null || echo no marker)), DRIVER_SRC=$DRIVER_SRC"
echo "to switch: set LOOP_SRC=$dst$([ $build = 1 ] && echo " and DRIVER_SRC=$dst") in $Z6M_OPS_ENV, re-render LOOP_CONFIG (render_config.py), then stop.sh --keep-box && start.sh"
