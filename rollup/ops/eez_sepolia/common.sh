# shellcheck shell=bash
# Sourced by the EEZ Sepolia scripts: loads the env file, defines paths and helpers.
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
EEZ_SEPOLIA_ENV=${EEZ_SEPOLIA_ENV:-$D/env}
[ -r "$EEZ_SEPOLIA_ENV" ] || { echo "no env file $EEZ_SEPOLIA_ENV (copy $D/env.example)" >&2; exit 2; }
set -a
# shellcheck source=/dev/null
. "$EEZ_SEPOLIA_ENV"
set +a
[ -z "${TOOLS_ENV:-}" ] || . "$TOOLS_ENV"
for v in EEZ_HOME REPO UPSTREAM_RPC_FILE EEZ_POSTER_KEY_FILE EEZ_POSTER_ADDRESS; do
  [ -n "${!v:-}" ] || { echo "$v is not set in $EEZ_SEPOLIA_ENV" >&2; exit 2; }
done
RUN=$EEZ_HOME/run LOGS=$EEZ_HOME/logs WORK=$EEZ_HOME/work EVENTS=$EEZ_HOME/events.jsonl PAUSE_FILE=$EEZ_HOME/run/PAUSE STOP_FILE=$EEZ_HOME/run/STOP
export TMPDIR=$RUN/tmp
mkdir -p "$RUN" "$LOGS" "$WORK" "$TMPDIR"
alive() { [ -f "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }
# name pidfile logname cmd...: runs cmd in its own session, output through the rotating log
spawn() {
  local name=$1 pidf=$2 log=$3; shift 3
  if alive "$pidf"; then echo "$name: running $(cat "$pidf")"; return; fi
  setsid nohup bash -c 'log=$1; shift; exec "$@" 2>&1 | python3 -I "$LOGROT" "$log" "$LOG_MAX_BYTES" "$LOG_KEEP"' \
    _ "$LOGS/$log" "$@" > /dev/null 2>&1 < /dev/null &
  echo $! > "$pidf"
  echo "$name: started $(cat "$pidf")"
}
LOGROT=$D/logrot.py LOG_MAX_BYTES=${LOG_MAX_BYTES:-10000000} LOG_KEEP=${LOG_KEEP:-5}
export LOGROT LOG_MAX_BYTES LOG_KEEP
