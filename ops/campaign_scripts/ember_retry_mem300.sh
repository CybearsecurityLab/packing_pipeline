#!/bin/sh
set -u
cd /home/resbears/projects/corpus
while kill -0 1306905 2>/dev/null; do sleep 60; done
echo "$(date -Is) retrying 4376c7ba69 alone with a 300 GB classifier cap"
python3 -c "
import json
for l in open('/data/ember2024/retry_mem_cert.jsonl'):
    if l.startswith('{') and '4376c7ba69' in l: open('/data/ember2024/retry_mem300.jsonl','w').write(l)
"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1 MALWARE_CLASSIFY_MEM_GB=300 MALWARE_CLASSIFY_SLOTS=1 MALWARE_JOBS=1
  export MALWARE_WORKLIST=/data/ember2024/retry_mem300.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  echo "$(date -Is) 300 GB retry exited rc=$?"
)
echo "$(date -Is) all memory retries done; malware campaign NOT started"
