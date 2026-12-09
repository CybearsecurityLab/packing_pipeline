#!/bin/sh
cd ${REPO:-/data/determinism/wt-speed}
set -a; . /home/resbears/projects/corpus/.env; set +a
export MALWARE_ALLOW_UNCERTIFIED=1 MALWARE_ACCEPT_DOM0_RISK=1 MALWARE_WORKLIST=$WORKLIST
export MALWARE_JOBS=${JOBS:-20} MALWARE_GUEST_SLOTS=${GUESTS:-20} MALWARE_BOOT_SLOTS=${GUESTS:-20} MALWARE_BOOT_STAGGER=5 MALWARE_CLASSIFY_SLOTS=${CSLOTS:-6} MALWARE_CLASSIFY_MEM_GB=48 MALWARE_CLASSIFY_TIMEOUT=14400 MALWARE_RETAIN_MAX_GB=${RETAIN_GB:-40}
export MALWARE_QEMU=/data/determinism/qemu-det-build/qemu-system-x86_64
export MALWARE_INCOMING=/data/determinism/snap_nodef/booted.migstate MALWARE_BOOTED_BASE=/data/determinism/snap_nodef/booted.qcow2 MALWARE_PLUGIN=$PLUGIN
export MALWARE_GUEST_COMPLETION=1 MALWARE_HOST_TIMEOUT=14400 MALWARE_NO_START_SECONDS=1800 MALWARE_TRACE_ARGS="--deterministic"
b=${BUDGET:-100}; d=$OUTDIR/b$b; mkdir -p $d
echo "$(date -Is) start $PLUGIN budget ${b}M repo $(pwd)"
MALWARE_REPS=${REPS:-1} MALWARE_MIN_AGREE=${REPS:-1} MALWARE_INSN_BUDGET=${b}000000 MALWARE_GUEST_INSN_BUDGET=20000000000 \
MALWARE_VERDICTS=$d/verdicts MALWARE_SCRATCH=${SCRATCH:-$d/scratch} MALWARE_RETAIN_DIR=$d/retained \
  uv run python ops/qemu/label_malware_types.py run > $d/run.log 2>&1
echo "$(date -Is) done rc=$?"
