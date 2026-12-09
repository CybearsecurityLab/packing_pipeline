#!/bin/sh
set -u
cd /home/resbears/projects/corpus
stamp() { echo "$(date -Is) $*"; }
stamp "retrying classifier-memory failures: one classifier at a time, 192 GB cap"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1 MALWARE_CLASSIFY_MEM_GB=192 MALWARE_CLASSIFY_SLOTS=1
  export MALWARE_WORKLIST=/data/ember2024/retry_mem_cert.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "certified memory retry exited rc=$?"
)
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1 MALWARE_CLASSIFY_MEM_GB=192 MALWARE_CLASSIFY_SLOTS=1
  export MALWARE_WORKLIST=/data/ember2024/retry_mem_vmarm.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_vmarm \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_ARM=vmarm \
    MALWARE_CERTIFIED_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 MALWARE_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
    MALWARE_INCOMING=/data/determinism/snap_vmarm_quiet_dismiss/booted.migstate \
    MALWARE_BOOTED_BASE=/data/determinism/snap_vmarm_quiet_dismiss/booted.qcow2 \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "VM-arm memory retry exited rc=$?"
)
stamp "memory retries done; malware campaign NOT started"
