#!/bin/bash
# On the prover box, under gpu_run.sh: box_prove.sh ID (input $D/run/ID.zin). Needs $D/box_env.sh (ZisK environment, PKS, ELF).
set -u
D=${BOX_DIR:-/root/eez}
source $D/box_env.sh
id=$1; O=$D/out/$id; mkdir -p $O
now() { date +%s%N; }
t=$(now)
cargo-zisk prove -e $ELF -i $D/run/$id.zin -o $O/proof.bin -g -y > $O/prove.log 2>&1 || { echo "prove failed"; exit 1; }
echo "prove_ms=$(( ($(now) - t) / 1000000 ))" > $O/times.txt
t=$(now)
cargo-zisk wrap -p $O/proof.bin --pilfflonk -w $PKS -o $O/final.snark -g > $O/wrap.log 2>&1 || { echo "wrap failed"; exit 1; }
echo "wrap_ms=$(( ($(now) - t) / 1000000 ))" >> $O/times.txt
t=$(now)
cargo-zisk-dev export-solidity-calldata -p $O/final.snark -o $O/export.json > $O/export.log 2>&1 || { echo "export failed"; exit 1; }
echo "export_ms=$(( ($(now) - t) / 1000000 ))" >> $O/times.txt
rm -f $O/proof.bin $O/final.snark $D/run/$id.zin
