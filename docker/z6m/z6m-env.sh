# shellcheck shell=bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Sourced by the image's scripts: paths of the guest programs, the ZisK tools and the keys volume.
OPT=/opt/z6m
ZISK_VERSION=${ZISK_VERSION:-1.4.0-alpha}
Z6M_KEYS_DIR=${Z6M_KEYS_DIR:-/keys}
# install_zisk_gpu.sh layout: WORK=$Z6M_KEYS_DIR
ZW=$Z6M_KEYS_DIR/zisk-$ZISK_VERSION
ZISK_HOME=${ZISK_HOME:-$ZW/home-blake3}
if [ "${ZISK_BUNDLE:-bake}" = reference ]; then
  ZISK_BIN=$ZW/bin
  PROVER_ZISK=$Z6M_KEYS_DIR/z6m-prover-zisk/${ZILKWORM_REVISION:-local}/z6m_prover_zisk
  # cargo (rustup's, in the volume) answers the server's `cargo metadata`
  export RUSTUP_HOME=$ZW/rustup CARGO_HOME=$ZW/cargo
  PATH=$ZW/cargo/bin:$PATH
else
  ZISK_BIN=/opt/zisk/bin
  PROVER_ZISK=$OPT/bin/z6m_prover_zisk
fi
Z6M_ZISK_ELF=$OPT/guest/zisk/z6m_guest.elf
Z6M_ZISK_ELF_SHA256=${Z6M_GUEST_SHA256:?Z6M_GUEST_SHA256 is set by the image}
ZISKEMU=$ZISK_BIN/ziskemu
PATH=$ZISK_BIN:$PATH
export ZISK_VERSION Z6M_KEYS_DIR ZISK_HOME ZISK_BIN PROVER_ZISK Z6M_ZISK_ELF Z6M_ZISK_ELF_SHA256 ZISKEMU PATH

z6m_die() { echo "z6m: $*" >&2; exit "${Z6M_DIE_CODE:-2}"; }

# ZisK tools present: in reference mode the first call builds them into the keys volume.
z6m_zisk_tools() {
  if [ ! -x "$ZISK_BIN/cargo-zisk" ] || [ ! -x "$PROVER_ZISK" ]; then
    [ "${ZISK_BUNDLE:-bake}" = reference ] || z6m_die "ZisK tools missing from the image ($ZISK_BIN)"
    z6m-zisk-bootstrap
  fi
  mkdir -p "$ZISK_HOME"
  [ "$(readlink "$ZISK_HOME/bin" 2>/dev/null)" = "$ZISK_BIN" ] || ln -sfn "$ZISK_BIN" "$ZISK_HOME/bin"
  # The image's zisk/ (pilfflonk-js, emulator sources) is copied once per image into the writable home.
  if [ -d /opt/zisk/home/zisk ]; then
    local id; id=$(cat /opt/zisk/home/zisk/.z6m-id)
    if [ "$(cat "$ZISK_HOME/zisk/.z6m-id" 2>/dev/null)" != "$id" ]; then
      rm -rf "$ZISK_HOME/zisk.new" && cp -a /opt/zisk/home/zisk "$ZISK_HOME/zisk.new"
      rm -rf "$ZISK_HOME/zisk" && mv "$ZISK_HOME/zisk.new" "$ZISK_HOME/zisk"
    fi
  fi
}

z6m_zisk_keys_ok() {
  compgen -G "$ZISK_HOME/provingKey/.md5-*" >/dev/null && compgen -G "$ZISK_HOME/provingKeySnark/.md5-*" >/dev/null \
    && [ -f "$ZISK_HOME/.checksetup-ok" ]
}
