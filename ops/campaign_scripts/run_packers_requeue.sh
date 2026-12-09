#!/bin/sh
while [ -d /proc/31991 ]; do sleep 120; done
cd /home/resbears/projects/corpus
echo "$(date -Is) requeue pre-fix packer conditions" >> /data/packer_runs_final1/campaign.log
uv run python /data/determinism/scripts/requeue_packers_prefix.py 2026-11-23T16:43:00-06:00 >> /data/packer_runs_final1/campaign.log 2>&1
/data/determinism/scripts/run_packers.sh >> /data/packer_runs_final1/campaign.log 2>&1
