#!/usr/bin/env bash
# window.sh <label> [n]: wait until the node is at the head (live VALID lines), then
# measure the next n live blocks; result in loop/<label>.txt
F=${Z6M_LOOP_DIR:-/mnt/nodes_legion/z6m-fresh}; L=$1; N=${2:-300}
until grep -aq '"newPayload":"VALID"' <(tail -n 50 $F/logs/node.log); do /usr/bin/sleep 30; done
/usr/bin/sleep ${SETTLE:-0}
start=$(wc -l < $F/logs/node.log)
echo "label=$L start_line=$start at $(date -u +%FT%TZ)" > $F/loop/$L.txt
until [ "$(tail -n +$((start+1)) $F/logs/node.log | grep -ac '"newPayload":"VALID"')" -ge "$N" ]; do /usr/bin/sleep 60; done
python3 $F/loop/stats.py $F/logs/node.log $start $N >> $F/loop/$L.txt
tail -1 $F/logs/txfeed.log >> $F/loop/$L.txt
grep -a "txpool pending" $F/logs/node.log | tail -1 | cut -c1-250 >> $F/loop/$L.txt
