#!/usr/bin/env bash
# 2 of 2 prove server: ZisK on card 0, Airbender range proofs (batches joined in-proof) on card 1. Restarts on exit.
# start.sh uploads this file to the box and passes the BOX_* settings of ops.env in the environment.
for v in BOX_ENV_SH BOX_SRC BOX_ZISK_SRC BOX_D BOX_ELF BOX_KEYS BOX_JOBS BOX_AB BOX_AB_GUEST BOX_LOGS BOX_DISK_PATH BOX_GPU_POOL; do
  [ -n "${!v:-}" ] || { echo "run_server: $v is not set" >&2; exit 2; }
done
# shellcheck source=/dev/null
source "$BOX_ENV_SH"
unset CUDA_VISIBLE_DEVICES GPU_ID
export CUDA_DEVICE_ORDER=PCI_BUS_ID ZISK_VERSION=1.4.0-alpha
N=$BOX_SRC; ELF=$BOX_ELF; AB=$BOX_AB
P=$BOX_ZISK_SRC/prover/prover_zisk/target/release/z6m_prover_zisk
Z6M_ZISK_ELF_SHA256=$(sha256sum "$ELF" | cut -d' ' -f1)
ZISKEMU=$(command -v ziskemu)
export Z6M_ZISK_ELF=$ELF Z6M_ZISK_ELF_SHA256 ZISKEMU
cd "$N/rollup/circuits" || exit 2
LOGS=$BOX_LOGS; LOG_MAX_MB=${LOG_MAX_MB:-200}; LOG_KEEP=${LOG_KEEP:-2}
AB_TRIM_GB=${AB_TRIM_GB:-1}; AB_TRIM_DAYS=${AB_TRIM_DAYS:-7}
rotate_logs() {
  local f i
  for f in "$LOGS"/prove_server*.log; do
    [ -f "$f" ] || continue
    [ "$(stat -c %s "$f")" -gt $((LOG_MAX_MB << 20)) ] || continue
    for ((i = LOG_KEEP - 1; i >= 1; i--)); do [ -f "$f.$i" ] && mv -f "$f.$i" "$f.$((i + 1))"; done
    cp -f "$f" "$f.1" && : > "$f"
    rm -f "$f.$((LOG_KEEP + 1))"
  done
}
trim_dir() {
  local d=$1 f
  [ -d "$d" ] || return 0
  find "$d" -mindepth 1 -maxdepth 1 -mtime +"$AB_TRIM_DAYS" -exec rm -rf {} +
  while [ "$(du -sb "$d" | cut -f1)" -gt $((AB_TRIM_GB << 30)) ]; do
    # shellcheck disable=SC2012
    f=$(ls -tr "$d" | head -1)
    [ -n "$f" ] || break
    rm -rf "${d:?}/$f"
  done
}
maintain() { while true; do rotate_logs; trim_dir "$AB/logs"; trim_dir "$AB/runs"; sleep 300; done; }
maintain & maint=$!
child=0
trap '[ $child -gt 0 ] && kill -TERM $child; kill $maint 2>/dev/null; wait $child; exit 0' TERM INT
while true; do
  "$AB/bin/z6m_prove_server" --jobs-dir "$BOX_JOBS" --disk-path "$BOX_DISK_PATH" --listen "127.0.0.1:${PORT:-18961}" \
    --prover zisk:0 --prover airbender:1 --gpu-pool "$BOX_GPU_POOL" --gpus 0,1 --zisk-version "$ZISK_VERSION" \
    --max-blocks-per-proof 10 --range-batching adaptive --range-batch-min "${BATCHMIN:-10}" --range-client-ttl-s 60 \
    --guest-cmd "$N/rollup/guest/z6m_zisk_guest.sh" --keys-json "$BOX_KEYS" \
    --zisk-cli "$(command -v cargo-zisk)" --zisk-dev-cli "$(command -v cargo-zisk-dev)" --zisk-host "$P" \
    --guest-elf "$ELF" --aggregation-toml "$N/rollup/circuits/aggregations/gnosis.toml" \
    --zisk-resident "$P" --zisk-resident-idle-s 3600 \
    --airbender-bin "$AB/bin/z6m_prover_airbender" --airbender-range-guest "$BOX_AB_GUEST" \
    --airbender-calldata "$AB/bin/airbender_l1_calldata" --airbender-range-max-blocks "${AB_MAX:-20}" \
    --program-retain "${PROGRAM_KEEP:-32}" \
    --range-retain-gb "${STORE_GB:-12}" --orphan-age-s 3600 \
    --airbender-idle-s 86400 --airbender-timeout-s 900 \
    --airbender-env "FSV_DIR=$AB/airbender-44g/tools/gkr_verifier/full_statement_verifiers" \
    --airbender-env RISCV_MERGE_WINDOW=0 --airbender-env RUST_MIN_STACK=1073741824 --airbender-env RUST_LOG=info &
  child=$!; wait $child; rc=$?; child=0
  echo "$(date -u +%FT%TZ) server-exit=$rc; restart in 5 s"
  sleep 5
done
