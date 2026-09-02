#!/usr/bin/env bash
# Re-import hoodi from the block-stamped base snapshot.
#
# The old database is kept, not deleted: it is the only reproducer for the
# stale-position failure at block 3471834 (impl unit 17 §17.9), and a database
# that reproduces a bug is worth more than the disk it occupies.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
Z6M=/home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli
SNAP=${SNAP:-/mnt/Nodes_Nuc/z6m-hoodi/snap}
DB=${DB:-/mnt/Nodes_Nuc/z6m-hoodi/state.mdbx}
TMP=${TMP:-/mnt/Nodes_Nuc/z6m-hoodi/tmp}

BASE_FILE=$(ls -1 "$SNAP"/base-*.meta.json 2>/dev/null | sort -V | tail -1)
[ -n "$BASE_FILE" ] || { echo "no base-*.meta.json under $SNAP" >&2; exit 1; }
PREFIX=${BASE_FILE%.meta.json}
BLOCK=$(python3 -c "import json;print(json.load(open('$BASE_FILE'))['block_number'])")
echo "importing $PREFIX (block $BLOCK)"

./stop-z6m-node.sh 2>/dev/null || true
if [ -f "$DB" ]; then
  KEEP="$DB.stale-$(date +%Y%m%d-%H%M%S)"
  echo "keeping the old database as $KEEP"
  mv "$DB" "$KEEP"
  rm -f "$DB-lck"
fi
rm -rf "$TMP"
mkdir -p "$TMP" "$(dirname "$DB")"

time "$Z6M/z6m_import" --dump "$PREFIX" --db "$DB" --tmp "$TMP" --sort-buffer-mb 512
