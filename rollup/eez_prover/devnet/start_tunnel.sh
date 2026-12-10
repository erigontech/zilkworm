#!/usr/bin/env bash
# Own loopback tunnel to the GPU prove server (127.0.0.1:TUNNEL_PORT -> remote 127.0.0.1:PROVER_REMOTE_PORT).
source "$(dirname "$0")/common.sh"
exec $REPO/rollup/scripts/prover_tunnel.sh --host $PROVER_HOST --port $PROVER_SSH_PORT --identity $PROVER_IDENTITY \
  --known-hosts $PROVER_KNOWN_HOSTS --local-port $TUNNEL_PORT --remote-port $PROVER_REMOTE_PORT --log $LOGS/tunnel.log
