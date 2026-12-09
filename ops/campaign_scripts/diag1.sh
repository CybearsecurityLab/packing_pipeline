#!/bin/sh
cd /home/resbears/projects/corpus
set -a; . ./.env; set +a
export MALWARE_ALLOW_UNCERTIFIED=1 MALWARE_ACCEPT_DOM0_RISK=1 MALWARE_WORKLIST=${WORKLIST:-/data/determinism/diag1/worklist.jsonl}
export MALWARE_JOBS=20 MALWARE_BOOT_SLOTS=20 MALWARE_BOOT_STAGGER=5 MALWARE_CLASSIFY_SLOTS=6 MALWARE_CLASSIFY_MEM_GB=96 MALWARE_CLASSIFY_TIMEOUT=14400 MALWARE_RETAIN_MAX_GB=40
export MALWARE_QEMU=/data/determinism/qemu-det-build/qemu-system-x86_64
export MALWARE_INCOMING=/data/determinism/snap_nodef/booted.migstate MALWARE_BOOTED_BASE=/data/determinism/snap_nodef/booted.qcow2 MALWARE_PLUGIN=${PLUGIN:-/data/determinism/paper_trace.diag1.so}
export MALWARE_GUEST_COMPLETION=1 MALWARE_HOST_TIMEOUT=14400 MALWARE_NO_START_SECONDS=1800 MALWARE_TRACE_ARGS="--deterministic"
b=${BUDGET:-100}; d=${OUTDIR:-/data/determinism/diag1}/b$b; mkdir -p $d
echo "$(date -Is) start budget ${b}M"
MALWARE_REPS=1 MALWARE_MIN_AGREE=1 MALWARE_INSN_BUDGET=${b}000000 MALWARE_GUEST_INSN_BUDGET=20000000000 \
MALWARE_VERDICTS=$d/verdicts MALWARE_SCRATCH=$d/scratch MALWARE_RETAIN_DIR=$d/retained \
  uv run python ops/qemu/label_malware_types.py run > $d/run.log 2>&1
echo "$(date -Is) done budget ${b}M rc=$?"
