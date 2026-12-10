# shellcheck shell=bash
# Sourced by the ops scripts: loads the machine env file and derives the shared settings.
OPS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
Z6M_OPS_ENV=${Z6M_OPS_ENV:-$OPS_DIR/ops.env}
[ -r "$Z6M_OPS_ENV" ] || { echo "ops: no env file $Z6M_OPS_ENV (copy $OPS_DIR/ops.env.example)" >&2; exit 2; }
set -a
# shellcheck source=/dev/null
. "$Z6M_OPS_ENV"
set +a
if [ -n "${TOOLS_ENV:-}" ]; then
  # shellcheck source=/dev/null
  . "$TOOLS_ENV"
fi
for v in OPS_HOME LOOP_SRC DRIVER_SRC LOOP_CONFIG GUEST_ELF GUEST_ELF_SHA256 AB_GUEST_SHA256 KEYS_JSON ZISKEMU PORT \
         BOX_HOST BOX_SSH_PORT BOX_USER SSH_KEY SSH_KNOWN_HOSTS BOX_D; do
  [ -n "${!v:-}" ] || { echo "ops: $v is not set in $Z6M_OPS_ENV" >&2; exit 2; }
done
RUN=$OPS_HOME/run
LOGS=$OPS_HOME/logs
CFG=${CFG:-$LOOP_CONFIG}
export TMPDIR=$RUN/tmp ZISKEMU CFG
SSHB="ssh -F /dev/null -p $BOX_SSH_PORT -i $SSH_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=$SSH_KNOWN_HOSTS -o BatchMode=yes $BOX_USER@$BOX_HOST"
BOX_ELF=$BOX_D/$BOX_ELF_NAME
mkdir -p "$TMPDIR" "$LOGS"
alive() { [ -f "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }
