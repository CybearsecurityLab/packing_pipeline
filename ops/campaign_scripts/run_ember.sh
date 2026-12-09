#!/bin/sh
cd /home/resbears/projects/corpus
set -a; . ./.env; set +a
export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts MALWARE_LOCAL_MIRROR=/data/ember2024/binaries
echo "$(date -Is) start ember plugin $(sha256sum $MALWARE_PLUGIN | cut -c1-16)"
uv run python ops/qemu/label_malware_types.py run
echo "$(date -Is) done rc=$?"
