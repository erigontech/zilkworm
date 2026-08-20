#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
#
# HOST_EXEC layering guard.
#
# The guest-facing libraries (zilk_core/core, zilk_core/dev) must never acquire
# a build dependency on the host node: no mdbx, no sockets, no <node/...>
# includes. They may reference host types only as forward-declared pointers
# behind #ifdef HOST_EXEC.
#
# Run from the repository root. Exits non-zero on a violation.
# See temp/impl/00-interfaces.md §0.7 and temp/impl/14-build-and-ci.md.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

GUEST_DIRS=(zilk_core/core zilk_core/dev)
status=0

fail() {
  echo "FAIL: $1"
  shift
  printf '  %s\n' "$@"
  status=1
}

# 1. No #include of node/ headers from guest-facing code.
mapfile -t hits < <(grep -rn --include='*.hpp' --include='*.cpp' --include='*.h' \
  -E '^[[:space:]]*#[[:space:]]*include.*(zilk_core/)?node/' "${GUEST_DIRS[@]}" 2>/dev/null)
if ((${#hits[@]})); then
  fail "guest-facing code includes a node/ header" "${hits[@]}"
fi

# 2. No mdbx *dependency* under the guest-facing tree. Matches includes, API
#    identifiers and CMake linkage -- not prose, so a comment may explain why
#    the layering exists without tripping its own guard.
mapfile -t hits < <(grep -rn --include='*.hpp' --include='*.cpp' --include='*.h' \
  -E '#[[:space:]]*include[[:space:]]*[<"]mdbx|\bmdbx_[a-z_]+[[:space:]]*\(|\bMDBX_[A-Z_]+\b' \
  "${GUEST_DIRS[@]}" 2>/dev/null)
if ((${#hits[@]})); then
  fail "guest-facing code uses the mdbx API" "${hits[@]}"
fi
mapfile -t hits < <(grep -rn --include='CMakeLists.txt' -E 'mdbx' "${GUEST_DIRS[@]}" 2>/dev/null \
  | grep -v '^zilk_core/node/')
if ((${#hits[@]})); then
  fail "guest-facing CMake links mdbx" "${hits[@]}"
fi

# 3. No sockets / networking headers in guest-facing code.
mapfile -t hits < <(grep -rn --include='*.hpp' --include='*.cpp' --include='*.h' \
  -E '#[[:space:]]*include[[:space:]]*<(sys/socket|netinet/|arpa/inet|sys/epoll|poll)\.h>' \
  "${GUEST_DIRS[@]}" 2>/dev/null)
if ((${#hits[@]})); then
  fail "guest-facing code includes networking headers" "${hits[@]}"
fi

# 4. Every HOST_EXEC conditional must be balanced. Merely *mentioning* the flag
#    in a comment is fine -- an earlier version of this rule failed any file
#    that named HOST_EXEC without an #ifdef, which wrongly rejected files that
#    only reference the config-independent abi::build_tag() guard.
for f in $(grep -rl -E '^[[:space:]]*#[[:space:]]*(ifdef|ifndef|if)\b.*HOST_EXEC' \
             "${GUEST_DIRS[@]}" --include='*.hpp' --include='*.cpp' 2>/dev/null); do
  if ! awk '
      /^[[:space:]]*#[[:space:]]*(ifdef|ifndef|if)\b/ { d++ }
      /^[[:space:]]*#[[:space:]]*endif\b/             { d-- ; if (d < 0) bad = 1 }
      END { exit (bad || d != 0) ? 1 : 0 }' "$f"; then
    fail "unbalanced preprocessor conditionals" "$f"
  fi
done

if ((status == 0)); then
  echo "OK: layering clean (${GUEST_DIRS[*]})"
fi
exit $status
