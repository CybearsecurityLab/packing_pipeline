#!/bin/sh
cd /home/resbears/projects/corpus
set -a; . ./.env; set +a
export CORPUS_RUNLOCK=$HOME/.local/state/corpus/qemu_runlock_vmprobe MALWARE_WORKLIST=/data/ember_probe_vm/worklist.jsonl \
  MALWARE_VERDICTS=/data/ember_probe_vm/verdicts MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
  MALWARE_SCRATCH=/data/ember_probe_vm/scratch MALWARE_RUNAS= MALWARE_ARM=vmarm \
  MALWARE_CERTIFIED_VERDICTS=/data/ember_probe/verdicts \
  MALWARE_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 \
  MALWARE_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
  MALWARE_INCOMING=/data/determinism/snap_vmarm2/booted.migstate \
  MALWARE_BOOTED_BASE=/data/determinism/snap_vmarm2/booted.qcow2 \
  MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60 \
  MALWARE_RETAIN_DIR=/data/ember_probe_vm/retain MALWARE_RETAIN_MAX_GB=25 \
  MALWARE_JOBS=2 MALWARE_GUEST_SLOTS=2 MALWARE_BOOT_SLOTS=2 MALWARE_CLASSIFY_SLOTS=2 MALWARE_GUARD_ARM_AFTER=1000000
echo "$(date -Is) start vmarm probe"
uv run python ops/qemu/label_malware_types.py run --from-untyped /data/ember_probe/verdicts
echo "$(date -Is) done rc=$?"
