#!/usr/bin/env bash
# Clean build of the Airbender rollup guest program; compares the .bin sha256 with the keys file.
set -euo pipefail

usage() {
  cat <<EOF
usage: airbender_guest.sh [--keys FILE] [--jobs N] [--no-clean] [--joined-key PROVER]
Builds prover/guest_airbender/build-rollup/z6m_guest.bin (make z6m_guest_airbender_rollup) and checks
its sha256 against .airbender.guestBinSha256 of the keys file.
  --keys        keys file (default docker/z6m/keys-e7b2144b.json)
  --jobs        build jobs (default unbounded)
  --no-clean    keep an existing build-rollup directory
  --joined-key  also derive the joined range key with this patched z6m_prover_airbender
                (prover/prover_airbender/cargo_44g.sh build; FSV_DIR set) and compare with
                .airbender.joinedProgramVK
Env XPACKS_LINUX: riscv-none-elf-gcc bin dir (default: the first under ~/.local/xPacks).
EOF
}

root="$(cd "$(dirname "$0")/../.." && pwd)"
keys="$root/docker/z6m/keys-e7b2144b.json"
jobs="" clean=1 prover=""
while [ $# -gt 0 ]; do
  case "$1" in
    --keys) keys="$2"; shift 2 ;;
    --jobs) jobs="$2"; shift 2 ;;
    --no-clean) clean=0; shift ;;
    --joined-key) prover="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["airbender"][sys.argv[2]])' "$keys" "$1"; }
want_bin="$(field guestBinSha256)"
want_bin="${want_bin#0x}"

out="$root/prover/guest_airbender/build-rollup"
[ "$clean" = 0 ] || rm -rf "$out"
make -C "$root" z6m_guest_airbender_rollup ${jobs:+GUEST_JOBS=$jobs} ${XPACKS_LINUX:+XPACKS_LINUX=$XPACKS_LINUX}
gcc_bin="$(command -v riscv-none-elf-gcc || true)"
[ -z "${XPACKS_LINUX:-}" ] || gcc_bin="$XPACKS_LINUX/riscv-none-elf-gcc"
[ -z "$gcc_bin" ] || echo "riscv-none-elf-gcc $("$gcc_bin" -dumpfullversion)"

rc=0
got_bin="$(sha256sum "$out/z6m_guest.bin" | cut -d' ' -f1)"
echo "z6m_guest.bin sha256 $got_bin (pin $want_bin)"
echo "z6m_guest.text sha256 $(sha256sum "$out/z6m_guest.text" | cut -d' ' -f1)"
[ "$got_bin" = "$want_bin" ] || { echo "MISMATCH: guest .bin"; rc=1; }

if [ -n "$prover" ]; then
  want_key="$(field joinedProgramVK)"
  got_key="$(RUST_MIN_STACK="${RUST_MIN_STACK:-1073741824}" "$prover" --guest-bin "$out/z6m_guest.bin" aggregated-key | tail -n 1)"
  echo "joined range key $got_key (pin $want_key)"
  [ "${got_key,,}" = "${want_key,,}" ] || { echo "MISMATCH: joined range key"; rc=1; }
fi
exit "$rc"
