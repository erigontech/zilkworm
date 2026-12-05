#!/usr/bin/env bash
# call() in readback.sh retries an empty or no-code answer, and fails at once on any other error or a wrong value.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d "${TMPDIR:-$HERE}/readback.XXXXXX")"
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"
cat > "$T/bin/cast" <<'EOT'
#!/usr/bin/env bash
n=$(cat "$STUB_DIR/n" 2>/dev/null || echo 0); echo $((n + 1)) > "$STUB_DIR/n"
if [ "$n" -lt "$STUB_FAILS" ]; then
  case "$STUB_MODE" in
    nocode) echo "Error: contract $2 does not have any code" >&2; exit 1 ;;
    empty) exit 0 ;;
    revert) echo "Error: execution reverted" >&2; exit 1 ;;
  esac
fi
echo "${STUB_VALUE:-211}"
EOT
chmod +x "$T/bin/cast"
export PATH="$T/bin:$PATH" STUB_DIR="$T" RPC=http://127.0.0.1:1 READBACK_STEP_S=0
source "$HERE/../readback.sh"
run() { rm -f "$T/n"; STUB_MODE=$1 STUB_FAILS=$2 READBACK_RETRY_S=${3:-5} call 0xabc 'f()(uint256)' 2>"$T/err"; }
[ "$(run nocode 3)" = 211 ] || { echo "FAIL: no-code answer not retried" >&2; exit 1; }
[ "$(cat "$T/n")" = 4 ] || { echo "FAIL: attempts $(cat "$T/n"), want 4" >&2; exit 1; }
[ "$(run empty 2)" = 211 ] || { echo "FAIL: empty answer not retried" >&2; exit 1; }
rc=0; run revert 1 >/dev/null || rc=$?
[ "$rc" -ne 0 ] && [ "$(cat "$T/n")" = 1 ] || { echo "FAIL: revert was retried" >&2; exit 1; }
[ "$(STUB_VALUE=212 run nocode 0)" = 212 ] && [ "$(cat "$T/n")" = 1 ] || { echo "FAIL: value changed or retried" >&2; exit 1; }
rc=0; run nocode 1000 1 >/dev/null || rc=$?
[ "$rc" -ne 0 ] && grep -q 'still empty' "$T/err" || { echo "FAIL: no bounded failure" >&2; exit 1; }
echo PASS
