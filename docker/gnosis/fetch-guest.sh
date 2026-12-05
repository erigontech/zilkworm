#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Downloads the pinned rollup guest program from a private release asset into <dir>/z6m_guest_rollup.elf
# (the image build's `guest` context) and checks its sha256.
# Local and machine builds only; CI takes the guest program rebuilt by the guest-repro job.
#   GH_TOKEN=... (optional when gh is logged in) GUEST_REPO=owner/repo GUEST_TAG=tag GUEST_ASSET=name ZISK_GUEST_SHA256=hex fetch-guest.sh <dir>
set -euo pipefail
out=${1:?usage: fetch-guest.sh <dir>}
: "${GUEST_REPO:?}" "${GUEST_TAG:?}" "${GUEST_ASSET:?}" "${ZISK_GUEST_SHA256:?}"
fail() { echo "::error title=Guest program::$*"; echo "fetch-guest: $*" >&2; exit 1; }
[ -n "${GH_TOKEN:-}" ] || gh auth status >/dev/null 2>&1 || fail "no token: set GH_TOKEN or run gh auth login with read access to $GUEST_REPO"
mkdir -p "$out"
gh release download "$GUEST_TAG" -R "$GUEST_REPO" -p "$GUEST_ASSET" -D "$out" --clobber \
  || fail "cannot download $GUEST_ASSET from release $GUEST_TAG of $GUEST_REPO: upload it there (docs/rollup/z6m-container.md, section CI) and give PAT_TOKEN read access to $GUEST_REPO"
mv -f "$out/$GUEST_ASSET" "$out/z6m_guest_rollup.elf"
got=$(sha256sum "$out/z6m_guest_rollup.elf" | cut -d' ' -f1)
[ "$got" = "$ZISK_GUEST_SHA256" ] || fail "$GUEST_ASSET has sha256 $got, the image pins $ZISK_GUEST_SHA256"
echo "guest program $GUEST_REPO@$GUEST_TAG/$GUEST_ASSET sha256 $got"
