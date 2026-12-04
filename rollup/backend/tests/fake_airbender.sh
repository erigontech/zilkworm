#!/bin/bash
# Fake `z6m_prover_airbender prove-dir`: one event per witness. Env: FAKE_AB_FAIL_BLOCK, FAKE_AB_SLEEP, FAKE_AB_LOG, FAKE_AB_HASH_DIR (file per block), FAKE_AB_REAL=0.
in=; out=; gpu=
while [ $# -gt 0 ]; do
    case "$1" in
        --in-dir) in=$2; shift 2 ;;
        --out-dir) out=$2; shift 2 ;;
        --gpu-label) gpu=$2; shift 2 ;;
        *) shift ;;
    esac
done
[ -n "$FAKE_AB_LOG" ] && echo "start pid=$$ cuda=$CUDA_VISIBLE_DEVICES order=$CUDA_DEVICE_ORDER label=$gpu fsv=$FSV_DIR" >> "$FAKE_AB_LOG"
mkdir -p "$in" "$out"
stop=0
trap 'stop=1' TERM
while [ $stop = 0 ]; do
    for f in "$in"/flatWitnessBundle*.mfbd; do
        [ -e "$f" ] || continue
        n=$(basename "$f" | tr -dc 0-9)
        [ -n "$FAKE_AB_SLEEP" ] && sleep "$FAKE_AB_SLEEP"
        h=$(printf '0x%064x' "$n")
        [ -n "$FAKE_AB_HASH_DIR" ] && [ -f "$FAKE_AB_HASH_DIR/$n" ] && h=$(cat "$FAKE_AB_HASH_DIR/$n")
        real=true; [ "$FAKE_AB_REAL" = 0 ] && real=false
        mkdir -p "$out/$n"
        if [ "$n" = "$FAKE_AB_FAIL_BLOCK" ]; then
            ev="{\"prover\":\"zilkworm-airbender\",\"event\":\"failed\",\"block\":$n,\"hash\":null,\"timings\":{},\"proofBytes\":null,\"gpu\":\"$gpu\",\"verified\":false,\"real\":true,\"error\":\"preflight: fake failure\"}"
        else
            head -c 2048 /dev/zero > "$out/$n/proof.bin"
            ev="{\"prover\":\"zilkworm-airbender\",\"event\":\"proof\",\"block\":$n,\"hash\":\"$h\",\"gasUsed\":21000,\"cycles\":1000,\"proofs\":1,\"timings\":{\"queueMs\":5,\"preflightMs\":7,\"proveMs\":11,\"totalMs\":30,\"verifyMs\":3},\"proofBytes\":2048,\"gpu\":\"$gpu\",\"verified\":true,\"real\":$real}"
        fi
        echo "$ev" >> "$out/events.jsonl"
        rm -f "$f"
    done
    sleep 0.05 &
    wait $!
done
[ -n "$FAKE_AB_LOG" ] && echo "stop pid=$$" >> "$FAKE_AB_LOG"
exit 0
