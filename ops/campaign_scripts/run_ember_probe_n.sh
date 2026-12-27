#!/bin/sh
P=$1; shift
cd /home/resbears/projects/corpus
set -a; . ./.env; set +a
export MALWARE_INCOMING=/data/determinism/snap_nodef/booted.migstate MALWARE_BOOTED_BASE=/data/determinism/snap_nodef/booted.qcow2
export CORPUS_RUNLOCK=$HOME/.local/state/corpus/qemu_runlock_$P MALWARE_WORKLIST=/data/ember_probe_$P/worklist.jsonl MALWARE_VERDICTS=/data/ember_probe_$P/verdicts \
  MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_SCRATCH=/data/ember_probe_$P/scratch MALWARE_RUNAS= \
  MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 \
  MALWARE_RETAIN_DIR=/data/ember_probe_$P/retain MALWARE_JOBS=3 MALWARE_GUEST_SLOTS=3 MALWARE_BOOT_SLOTS=3 MALWARE_CLASSIFY_SLOTS=3 \
  MALWARE_GUARD_ARM_AFTER=1000000 "$@"
echo "$(date -Is) start probe $P $*"
uv run python ops/qemu/label_malware_types.py run
echo "$(date -Is) done rc=$?"
