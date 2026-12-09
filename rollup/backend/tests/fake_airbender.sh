#!/bin/bash
# Fake `z6m_prover_airbender prove-dir`: one event per witness. Env: FAKE_AB_FAIL_BLOCK, FAKE_AB_SLEEP, FAKE_AB_LOG, FAKE_AB_HASH_DIR (file per block), FAKE_AB_REAL=0.
# Fake `prove-range-dir`: one event per <job>.range. Env: FAKE_AB_PV (256-byte hex), FAKE_AB_FAIL_JOB (1 fails every job), FAKE_AB_SLEEP, FAKE_AB_LOG.
# `<job>.batch` gives a batch event (no calldata); `<job>.range` with `<job>.prev` gives the aggregated event. FAKE_AB_PV_KECCAK: keccak256 of FAKE_AB_PV (default pv's own).
# Fake `prove-shared-dir`: both, from one spool in arrival order; FAKE_AB_ORDER appends "block N" or "range JOB" per input.
in=; out=; gpu=; mode=block; calldata=
while [ $# -gt 0 ]; do
    case "$1" in
        --in-dir) in=$2; shift 2 ;;
        --out-dir) out=$2; shift 2 ;;
        --gpu-label) gpu=$2; shift 2 ;;
        --calldata-bin) calldata=$2; shift 2 ;;
        prove-range-dir) mode=range; shift ;;
        prove-shared-dir) mode=shared; shift ;;
        *) shift ;;
    esac
done
[ -n "$FAKE_AB_LOG" ] && echo "start pid=$$ mode=$mode cuda=$CUDA_VISIBLE_DEVICES order=$CUDA_DEVICE_ORDER label=$gpu fsv=$FSV_DIR" >> "$FAKE_AB_LOG"
mkdir -p "$in" "$out"
stop=0
trap 'stop=1' TERM
setup=',"setupMs":21'
pv=${FAKE_AB_PV:-0x$(printf 'ab%.0s' $(seq 256))}
pvk=${FAKE_AB_PV_KECCAK:-0x78b8b933f9f832bc8f522aa3875faad2e3cad2cc35094f0c95566f4995006210}
range_one() {
    local f=$1 job n real ev prev= mid kind=range
    job=$(basename "$f" .range)
    case "$f" in *.batch) job=$(basename "$f" .batch); kind=batch ;; esac
    [ -f "$in/$job.prev" ] && prev=$(cat "$in/$job.prev")
    [ -n "$FAKE_AB_ORDER" ] && echo "$kind $job" >> "$FAKE_AB_ORDER"
    [ -n "$FAKE_AB_SLEEP" ] && sleep "$FAKE_AB_SLEEP"
    n=$(od -An -tu8 -j8 -N8 "$f" | tr -d ' ')
    real=true; [ "$FAKE_AB_REAL" = 0 ] && real=false
    mkdir -p "$out/$job"
    if [ -n "$FAKE_AB_FAIL_JOB" ]; then
        ev="{\"prover\":\"zilkworm-airbender\",\"event\":\"failed\",\"job\":\"$job\",\"timings\":{},\"gpu\":\"$gpu\",\"real\":$real,\"error\":\"execute: fake failure\"$setup}"
    elif [ "$kind" = batch ]; then
        ev="{\"prover\":\"zilkworm-airbender\",\"event\":\"proof\",\"kind\":\"batch\",\"job\":\"$job\",\"blocks\":$n,\"cycles\":$((n * 1000)),\"publicValues\":\"$pv\",\"publicValuesKeccak\":\"$pvk\",\"artifact\":\"$out/$job/batch.bin\",\"artifactBytes\":99,\"publicInput\":null,\"auxInput\":null,\"timings\":{\"queueMs\":1,\"executeMs\":3,\"proveMs\":20,\"baseMs\":11,\"recursionMs\":4,\"totalMs\":30},\"gpu\":\"$gpu\",\"real\":$real$setup}"
    else
        agg=; aggt=
        if [ -n "$prev" ]; then
            mid=0x$(printf '%072d' 5)
            agg=",\"prev\":\"$prev\",\"mid\":\"$mid\",\"batchBlocks\":[1,$n],\"batchPublicValuesKeccak\":[\"$pvk\",\"$pvk\"],\"batchPublicValues\":[\"$pv\",\"$pv\"],\"batchProveMs\":20"
            aggt=',"batchMs":6,"aggregationMs":8'
            rm -f "$in/$job.prev"
        fi
        printf 'c0de%064x' "$n" > "$out/$job/calldata.hex"
        echo "{\"publicValues\":\"$pv\"}" > "$out/$job/statement.json"
        ev="{\"prover\":\"zilkworm-airbender\",\"event\":\"proof\",\"job\":\"$job\",\"blocks\":$n,\"cycles\":$((n * 1000)),\"publicValues\":\"$pv\",\"publicValuesKeccak\":\"$pvk\"$agg,\"publicInput\":\"0x$(printf '%064d' 7)\",\"auxInput\":\"0x$(printf '%064d' 9)\",\"artifactBytes\":505,\"calldataBytes\":34,\"timings\":{\"queueMs\":1,\"executeMs\":3,\"proveMs\":30,\"baseMs\":11,\"recursionMs\":4,\"compressionMs\":2,\"l1WrapMs\":13,\"calldataMs\":5,\"totalMs\":40$aggt},\"gpu\":\"$gpu\",\"real\":$real$setup}"
    fi
    setup=
    echo "$ev" > "$out/$job/result.json"
    echo "$ev" >> "$out/events.jsonl"
    rm -f "$f"
}
block_one() {
    local f=$1 n h real ev
    n=$(basename "$f" | tr -dc 0-9)
    [ -n "$FAKE_AB_ORDER" ] && echo "block $n" >> "$FAKE_AB_ORDER"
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
}
while [ $stop = 0 ]; do
    case $mode in
        range) pat="$in/*.range $in/*.batch" ;;
        block) pat="$in/flatWitnessBundle*.mfbd" ;;
        *) pat="$in/*.range $in/*.batch $in/flatWitnessBundle*.mfbd" ;;
    esac
    # shellcheck disable=SC2086
    for f in $(ls -tr $pat 2>/dev/null); do
        [ -e "$f" ] || continue
        case "$f" in
            *.range | *.batch) range_one "$f" ;;
            *) block_one "$f" ;;
        esac
    done
    sleep 0.05 &
    wait $!
done
[ -n "$FAKE_AB_LOG" ] && echo "stop pid=$$" >> "$FAKE_AB_LOG"
exit 0
