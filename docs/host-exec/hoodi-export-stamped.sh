#!/usr/bin/env bash
# Export hoodi state from Erigon and stamp the filenames with the block number.
#
# A dump is only meaningful at a block, and a bare "state.acct" tells you nothing
# about which. Stamping makes a base snapshot self-identifying, which matters
# once diffs are layered on top of it: base-<N> plus diff-<N+1>-<M> has to be
# unambiguous.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
DIR=${DIR:?set DIR to the snapshot directory}
mkdir -p "$DIR"

TMP="$DIR/.staging"
rm -f "$TMP".*
/tmp/integration dump_state_full \
  --datadir="$BASE/data/erigon-hoodi" --chain=hoodi --latest --out="$TMP" 2>&1 |
  grep -E "dump_state_full|error" || true

BLOCK=$(python3 -c "import json;print(json.load(open('$TMP.meta.json'))['block_number'])")
for ext in acct stor code hdrs meta.json; do
  mv "$TMP.$ext" "$DIR/base-$BLOCK.$ext"
done
echo "base snapshot at block $BLOCK -> $DIR/base-$BLOCK.*"
ls -la "$DIR" | awk '{print $5, $9}'
