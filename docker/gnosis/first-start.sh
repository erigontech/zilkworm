#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# First start of the Gnosis stack on a fresh GPU machine, one step per call, in this order:
#   check prepare lighthouse fetch restore keys node all
# Runbook with the expected output of each step: docs/rollup/z6m-container.md.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/.env" ] && set -a && . "$here/.env" && set +a
ROOT=${Z6M_ROOT:-/srv/z6m}
UIDGID="${Z6M_UID:-10001}:${Z6M_GID:-10001}"
dc() { docker compose -f "$here/compose.yaml" "$@"; }
die() { echo "first-start: $*" >&2; exit 1; }

step_check() {
  docker info --format '{{.ServerVersion}}' >/dev/null || die "docker is not usable by this user"
  docker info --format '{{json .Runtimes}}' | grep -q nvidia || die "the NVIDIA container runtime is not configured (nvidia-ctk runtime configure)"
  nvidia-smi --query-gpu=index,name,memory.total,driver_version --format=csv,noheader
  free -g | awk '/Mem:/ {print "memory " $2 " GiB"; if ($2 < 120) print "warning: the restore peaks at about 50 GB and each ZisK prover at about 23 GB"}'
  df -BG --output=avail "$(dirname "$ROOT")" | tail -1 | awk '{print "free " $1; if ($1+0 < 700) print "warning: less than 700 GB free (budget: docs/rollup/z6m-container.md)"}'
}

step_prepare() {
  mkdir -p "$ROOT"/{data/node,data/diffs,data/witness_dump,data/run,data/logs,keys,config,secrets,lighthouse,sync}
  if [ ! -f "$ROOT/secrets/jwt.hex" ]; then
    (umask 077 && openssl rand -hex 32 > "$ROOT/secrets/jwt.hex")
  fi
  [ -f "$ROOT/config/z6m.json" ] || cp "$here/z6m.example.json" "$ROOT/config/z6m.json"
  chmod 0400 "$ROOT/secrets/jwt.hex"
  echo "chown -R $UIDGID $ROOT/{data,keys,secrets} (needs root once; skip when the dirs are yours and Z6M_UID is your uid)"
  ls -ld "$ROOT"/*
}

step_lighthouse() {
  dc up -d lighthouse
  echo "waiting for the beacon API"
  until curl -fsS http://127.0.0.1:25052/eth/v1/node/syncing >/dev/null 2>&1; do sleep 5; done
  curl -fsS http://127.0.0.1:25052/eth/v1/node/syncing; echo
}

step_fetch() {
  : "${STATE_REPO_DIR:?set STATE_REPO_DIR to a clone of the private erigontech/z6m-state-gnosis}"
  : "${GH_TOKEN:?set GH_TOKEN to a token that can read erigontech/z6m-state-gnosis releases}"
  Z6M_CHAIN=gnosis "$STATE_REPO_DIR/scripts/fetch.sh" latest "$ROOT/sync"
  du -sh "$ROOT/sync/checkpoint" "$ROOT/sync/diffs"
}

step_restore() {
  [ -e "$ROOT/data/node/state.mdbx" ] && echo "note: $ROOT/data/node/state.mdbx exists: reconcile applies only the new diff files"
  dc run --rm --no-deps -v "$ROOT/sync:/sync:ro" z6m z6m_reconcile --db /data/node/state.mdbx \
    --checkpoint-dir /sync/checkpoint --diffs /sync/diffs --tmp /data/node/tmp --sort-buffer-mb 2048 \
    --import-threads 8 --beacon http://127.0.0.1:25052
}

step_keys() {
  dc run --rm --no-deps z6m zisk-keys
}

step_node() {
  Z6M_ROLE=node dc up -d z6m
  sleep 20; dc exec z6m z6m health || true
}

step_all() {
  Z6M_ROLE=all dc up -d z6m
  sleep 20; dc exec z6m z6m health || true
}

[ $# -ge 1 ] || { sed -n '3,6p' "$0"; exit 2; }
for s in "$@"; do
  declare -F "step_$s" >/dev/null || die "unknown step $s"
  echo "=== $s"
  "step_$s"
done
