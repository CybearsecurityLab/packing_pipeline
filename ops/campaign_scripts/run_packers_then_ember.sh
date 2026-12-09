#!/bin/sh
cd /home/resbears/projects/corpus
MARK="=== packer run $(date -Is) ==="
echo "$MARK" >> /data/packer_runs_final1/campaign.log
. /data/determinism/scripts/packer_env.sh
export LABEL_CONDITIONS=2 LABEL_JOBS=6
uv run python ops/qemu/label_all.py --rerun-failed >> /data/packer_runs_final1/campaign.log 2>&1
echo "$(date -Is) packer run exited rc=$?" >> /data/packer_runs_final1/campaign.log
if ! .venv/bin/python /data/determinism/scripts/packer_gate.py /data/packer_runs_final1/campaign.log "$MARK" > /data/packer_runs_final1/gate.json 2>&1; then
  echo "$(date -Is) GATE FAILED: EMBER not started, see /data/packer_runs_final1/gate.json" >> /data/packer_runs_final1/campaign.log
  exit 1
fi
echo "$(date -Is) gate clean: resuming EMBER" >> /data/ember2024/logs/campaign_final1.log
set -a; . ./.env; set +a
export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts MALWARE_LOCAL_MIRROR=/data/ember2024/binaries
uv run python ops/qemu/label_malware_types.py run --rerun-failed >> /data/ember2024/logs/campaign_final1.log 2>&1
echo "$(date -Is) ember exited rc=$?" >> /data/ember2024/logs/campaign_final1.log
unset MALWARE_WORKLIST MALWARE_VERDICTS MALWARE_LOCAL_MIRROR
set -a; . ./.env; set +a
uv run python ops/qemu/label_malware_types.py run --rerun-failed >> empirical_results/malware/campaign_final1.log 2>&1
echo "$(date -Is) malware exited rc=$?" >> empirical_results/malware/campaign_final1.log
