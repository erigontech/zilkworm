#!/usr/bin/env bash
# Clear historical path-store damage by round-tripping the database through its
# own export (impl unit 17 §17.9).
#
# A bad node row is never repaired in place: a position is only rewritten when a
# fold descends through it AND the node there changes, so damage that predates a
# fix outlives it. The import rebuilds every trie from flat state, and flat state
# is the part that was never wrong -- every block's root verified against it. So
# exporting and re-importing is a repair, not a resync, and it needs no peer.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
Z6M=/home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli
DB=${DB:-/mnt/Nodes_Nuc/z6m-hoodi/state.mdbx}
SNAP=${SNAP:-/mnt/Nodes_Nuc/z6m-hoodi/snap}
TMP=${TMP:-/mnt/Nodes_Nuc/z6m-hoodi/tmp}
mkdir -p "$SNAP" "$TMP"

./stop-z6m-node.sh 2>/dev/null || true

HEAD=$("$Z6M/z6m_dbstat" --db "$DB" 2>/dev/null | awk '/^head /{print $2}')
[ -n "$HEAD" ] || { echo "cannot read the head from $DB" >&2; exit 1; }
echo "=== exporting $DB at block $HEAD ==="
STAGE="$SNAP/.selfheal"
rm -f "$STAGE".*
time "$Z6M/z6m_export" --db "$DB" --out "$STAGE"

for ext in acct stor code hdrs meta.json; do
  mv "$STAGE.$ext" "$SNAP/self-$HEAD.$ext"
done
echo "=== re-importing self-$HEAD ==="
KEEP="$DB.pre-selfheal-$(date +%Y%m%d-%H%M%S)"
mv "$DB" "$KEEP"; rm -f "$DB-lck"
echo "previous database kept at $KEEP"
rm -rf "$TMP"; mkdir -p "$TMP"
time "$Z6M/z6m_import" --dump "$SNAP/self-$HEAD" --db "$DB" --tmp "$TMP" --sort-buffer-mb 512
echo "=== done; walk before trusting it ==="
"$Z6M/z6m_dbstat" --db "$DB"
