#!/bin/sh
set -u
cd /home/resbears/projects/corpus
stamp() { echo "$(date -Is) $*"; }
CERT_PID=${1:?certified runner pid}
stamp "waiting for certified lane pid $CERT_PID"
while kill -0 "$CERT_PID" 2>/dev/null; do sleep 60; done
stamp "certified lane finished; retrying failed certified samples (classifier memory cap 96 GB)"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1 MALWARE_CLASSIFY_MEM_GB=96
  export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "certified retry pass exited rc=$?"
)
stamp "stage: higher budget for untyped samples that ran out of instructions"
python3 ops/campaign_scripts/budget_tier.py select /data/ember2024/verdicts_1b /data/ember2024/worklist_high.jsonl
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1
  export MALWARE_WORKLIST=/data/ember2024/worklist_high.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_high \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_HOST_TIMEOUT=${HIGH_HOST_TIMEOUT:-86400} \
    MALWARE_INSN_BUDGET=${HIGH_BUDGET:-5000000000} MALWARE_GUEST_INSN_BUDGET=${HIGH_GUEST_BUDGET:-1000000000000} \
    MALWARE_TRACE_CAP_GB=60
  mkdir -p /data/ember2024/verdicts_high
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "higher tier exited rc=$?"
)
python3 ops/campaign_scripts/budget_tier.py merge /data/ember2024/verdicts_1b /data/ember2024/verdicts_high /data/ember2024/verdicts_certified || exit 1
stamp "stage: VM arm on untyped EMBER samples"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1
  export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_vmarm \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_ARM=vmarm \
    MALWARE_CERTIFIED_VERDICTS=/data/ember2024/verdicts_certified \
    MALWARE_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 MALWARE_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
    MALWARE_INCOMING=/data/determinism/snap_vmarm_quiet_dismiss/booted.migstate \
    MALWARE_BOOTED_BASE=/data/determinism/snap_vmarm_quiet_dismiss/booted.qcow2 \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  mkdir -p /data/ember2024/verdicts_vmarm
  uv run python ops/qemu/label_malware_types.py run --from-untyped /data/ember2024/verdicts_certified
  stamp "VM arm exited rc=$?"
)
ls /data/ember2024/verdicts_vmarm/*.json >/dev/null 2>&1 || stamp "WARNING: VM arm wrote no verdicts"
stamp "EMBER pipeline complete; malware campaign NOT started (awaiting decision)"
