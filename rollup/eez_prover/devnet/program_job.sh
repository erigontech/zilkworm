#!/usr/bin/env bash
# program_job.sh FILE QUERY OUTDIR: post FILE as a /v1/program job through the P3 tunnel, wait, save job and result JSON.
set -euo pipefail
F=$1; Q=$2; O=$3; U=${PROVE_URL:?source env first}
mkdir -p "$O"
t0=$(date +%s.%N)
id=$(curl -s -m 60 -X POST -H 'Content-Type: application/octet-stream' --data-binary @"$F" "$U/v1/program?$Q" | python3 -I -c 'import json,sys; j=json.load(sys.stdin); print(j.get("jobId") or sys.exit("refused: %s" % j))')
echo "job $id"
while :; do
  st=$(curl -s -m 40 "$U/v1/jobs/$id?wait=30")
  s=$(printf '%s' "$st" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("state",""))')
  [ "$s" = done ] || [ "$s" = failed ] && break
done
t1=$(date +%s.%N)
printf '%s\n' "$st" > "$O/job.json"
curl -s -m 60 "$U/v1/jobs/$id/result" > "$O/result.json" || true
echo "state $s wall $(python3 -c "print(round($t1-$t0,1))") s"
