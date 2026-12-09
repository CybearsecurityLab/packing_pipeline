#!/bin/sh
while pgrep -f run_ember.sh >/dev/null; do sleep 300; done
cd /home/resbears/projects/corpus
echo "$(date -Is) ember retry pass for failed verdicts" >> /data/ember2024/logs/campaign_final1.log
/data/determinism/scripts/run_ember.sh >> /data/ember2024/logs/campaign_final1.log 2>&1
set -a; . ./.env; set +a
echo "$(date -Is) start malware plugin $(sha256sum $MALWARE_PLUGIN | cut -c1-16) worklist $(grep -c . empirical_results/malware/worklist.jsonl)"
uv run python ops/qemu/label_malware_types.py run
echo "$(date -Is) done rc=$?"
