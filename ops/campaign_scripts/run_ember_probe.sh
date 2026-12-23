#!/bin/sh
cd /home/resbears/projects/corpus
set -a; . ./.env; set +a
export CORPUS_RUNLOCK=$HOME/.local/state/corpus/qemu_runlock_probe MALWARE_WORKLIST=/data/ember_probe/worklist.jsonl MALWARE_VERDICTS=/data/ember_probe/verdicts \
  MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_SCRATCH=/data/ember_probe/scratch MALWARE_RUNAS= \
  MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 \
  MALWARE_RETAIN_DIR=/data/ember_probe/retain MALWARE_RETAIN_MAX_GB=25 MALWARE_TRACE_CAP_GB=60 \
  MALWARE_JOBS=4 MALWARE_GUEST_SLOTS=4 MALWARE_BOOT_SLOTS=4 MALWARE_CLASSIFY_SLOTS=4 \
  MALWARE_GUARD_ARM_AFTER=1000000
echo "$(date -Is) start probe"
uv run python ops/qemu/label_malware_types.py run
echo "$(date -Is) done rc=$?"
