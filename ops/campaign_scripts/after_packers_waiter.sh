#!/bin/sh
while [ -d /proc/160042 ]; do sleep 120; done
cd /home/resbears/projects/corpus
L=/data/packer_runs_final1/campaign.log
echo "$(date -Is) packer run finished" >> $L
if ! .venv/bin/python /data/determinism/scripts/packer_gate.py $L "=== packer run 2026-11-23T20:3" > /data/packer_runs_final1/gate.json 2>&1; then
  echo "$(date -Is) GATE FAILED: nothing further started, see /data/packer_runs_final1/gate.json" >> $L
  exit 1
fi
echo "$(date -Is) gate clean; waiting for /data/determinism/vmarm/READY" >> $L
while [ ! -f /data/determinism/vmarm/READY ]; do sleep 300; done
echo "$(date -Is) VM arm ready; running /data/determinism/scripts/after_packers.sh" >> $L
exec /data/determinism/scripts/after_packers.sh >> $L 2>&1
