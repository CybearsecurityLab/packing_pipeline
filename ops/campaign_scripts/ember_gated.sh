#!/bin/sh
set -u
cd /home/resbears/projects/corpus
stamp() { echo "$(date -Is) $*"; }
if ! uv run python /data/determinism/scripts/packers_all_typed.py > /data/ember2024/gate.json; then
  stamp "REFUSED: packer conditions without a deterministic Type"; cat /data/ember2024/gate.json; exit 1
fi
stamp "gate passed: all packer conditions typed; starting EMBER certified lane at 1B (trace tap)"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC' MALWARE_TRACE_TAP=1
  export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "EMBER certified lane exited rc=$?"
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
stamp "EMBER pipeline complete; malware campaign NOT started (awaiting decision)"
