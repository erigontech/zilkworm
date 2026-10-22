#!/usr/bin/env bash
# z6m as the execution client, driven by a consensus client over the Engine API.
#
#   CHAIN=hoodi   ./run-z6m-node.sh     # authrpc 8562, CL 5062
#   CHAIN=mainnet ./run-z6m-node.sh     # authrpc 8552, CL 5052
#
# The Engine API port is deliberately not the one Erigon uses, so z6m can run
# beside the Erigon stack instead of displacing it -- that stack stays available
# as a reference to diff against.
#
# --catchup-cl backfills from the consensus client's beacon blocks. A freshly
# imported database is always behind by the time the import finishes and the
# Engine API only offers the current head, so without it the node answers
# SYNCING forever.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
CHAIN="${CHAIN:-hoodi}"
# CATCHUP=cl backfills from the consensus client's beacon blocks, which only
# reaches as far back as the CL retains full payloads (impl/11 §11.8) -- right
# for a tail. CATCHUP=el pulls from a peer execution client and is what a large
# gap needs.
CATCHUP="${CATCHUP:-cl}"
BIN=${BIN:-/home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli/z6m_node}

case "$CHAIN" in
  hoodi)
    DB=${DB:-/mnt/Nodes_Nuc/z6m-hoodi/state.mdbx}
    JWT="$BASE/jwt/jwt-hoodi.hex"; PORT=8562; CL=127.0.0.1:5062; EL=127.0.0.1:8555
    DIFF_PORT=${DIFF_PORT:-8572}; BLOBS_EL=${BLOBS_EL:-127.0.0.1:8561}
    ERIGON_DATADIR="$BASE/data/erigon-hoodi" ;;
  mainnet)
    DB=${DB:-/home/somnath/z6m-state/state.mdbx}   # NVMe (Crucial P3); moved off the SATA 870 for witness-commit latency
    # CL is the Lighthouse that drives z6m (5053), not Erigon's (5052): with
    # CATCHUP=cl a restart gap is backfilled from it, so z6m runs with Erigon off.
    JWT="$BASE/jwt/jwt.hex"; PORT=8552; CL=127.0.0.1:5053; EL=127.0.0.1:8545
    # BLOBS_EL="" (empty) disables the getBlobs passthrough -- required when
    # Erigon is off; restart lighthouse-z6m afterwards so it re-reads capabilities.
    DIFF_PORT=${DIFF_PORT:-8571}; BLOBS_EL=${BLOBS_EL-127.0.0.1:8551}
    ERIGON_DATADIR="$BASE/data/erigon" ;;
  *) echo "CHAIN must be hoodi or mainnet" >&2; exit 2 ;;
esac
PIDFILE="z6m-node-$CHAIN.pid"
LOG="$BASE/logs/z6m-node-$CHAIN.log"

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "z6m_node ($CHAIN) already running (pid $(cat "$PIDFILE"))"; exit 0
fi
if [ ! -f "$DB" ]; then
  echo "no state database at $DB -- run z6m_import first" >&2; exit 1
fi
mkdir -p "$BASE/logs"

# NO_HASH_NODES=1 stops writing the hash-keyed node table, so a position the
# path store is missing fails instead of being answered from content. Only on a
# database whose path store has been shown complete -- see impl 17 §17.12.
HASH_FLAG=""
[ "${NO_HASH_NODES:-0}" = "1" ] && HASH_FLAG="--no-hash-nodes"

BLOBS_FLAG=""
[ -n "$BLOBS_EL" ] && BLOBS_FLAG="--blobs-el $BLOBS_EL"

# SAVE_DIFF_DIR=<dir> keeps a trail of collapsed diffs, one Z6SD file per
# 1000-block boundary once the head is 96 past it (impl/19 §19.3). The diff
# is built from the undo journal, so retention has to cover every + lag + 64:
# the flag raises it to RETENTION (default 1200) from the node's 512.
SAVE_DIFF_FLAG=""
[ -n "${SAVE_DIFF_DIR:-}" ] && SAVE_DIFF_FLAG="--save-diff $SAVE_DIFF_DIR --retention ${RETENTION:-1200}"

case "$CATCHUP" in
  cl) CATCHUP_FLAG="--catchup-cl $CL" ;;
  # Far behind, --catchup-erigon replays Erigon's state history in ranges
  # (no execution, one trie fold per range) via the integration tool's
  # dump_state_diff; the last CATCHUP_THRESHOLD blocks are executed one by
  # one so they stay unwindable. See design-review-catchup-throughput.md.
  el) CATCHUP_FLAG="--catchup-el $EL --catchup-erigon $ERIGON_DATADIR \
        --catchup-dump-bin $BASE/bin/integration-371 \
        --catchup-range ${CATCHUP_RANGE:-2048} --catchup-threshold ${CATCHUP_THRESHOLD:-64}" ;;
  *)  echo "CATCHUP must be cl or el" >&2; exit 2 ;;
esac

setsid nohup "$BIN" \
  --db "$DB" \
  --jwt-secret "$JWT" \
  --authrpc-addr 127.0.0.1 \
  --authrpc-port "$PORT" \
  --workers 4 \
  --diff-port "$DIFF_PORT" \
  $BLOBS_FLAG \
  $HASH_FLAG \
  $CATCHUP_FLAG \
  $SAVE_DIFF_FLAG \
  ${EXTRA_FLAGS:-} \
  >> "$LOG" 2>&1 &

echo $! > "$PIDFILE"
echo "z6m_node ($CHAIN) started (pid $(cat "$PIDFILE")) on 127.0.0.1:$PORT"
echo "  state diff api on 127.0.0.1:$DIFF_PORT (DIFF_PORT=0 to disable); log: $LOG"
