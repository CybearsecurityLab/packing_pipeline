#!/bin/sh
set -u
cd /home/resbears/projects/corpus
mkdir -p /data/packer_runs_vmarm
ln -sfn /data/packer_runs_vmarm empirical_results/qemu_runtime/runs_vmarm
stamp() { echo "$(date -Is) $*"; }

stamp "stage 1: VM arm on unresolved packer conditions"
(
  . /data/determinism/scripts/packer_env.sh
  export LABEL_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 LABEL_ARM=vmarm LABEL_RELABEL=0 LABEL_CONDITIONS=2 LABEL_JOBS=6 \
    LABEL_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
    LABEL_INCOMING=/data/determinism/snap_vmarm3/booted.migstate \
    LABEL_BOOTED_BASE=/data/determinism/snap_vmarm3/booted.qcow2 \
    LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_vmarm \
    LABEL_CERTIFIED_RUNS_ROOT=empirical_results/qemu_runtime/runs_final1 \
    LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
  uv run python ops/qemu/label_all.py
)
stamp "stage 1 exited rc=$?"

stamp "stage 2: packer label report and commit"
uv run python /data/determinism/scripts/packer_label_report.py > docs/PACKER_RELABEL_2026-11.md 2>/data/determinism/vmarm/report.err
uv run python ops/qemu/build_label_document.py >/dev/null 2>&1 || true
git add manifest/type docs/EMPIRICAL_TYPE_LABELS.md docs/PACKER_TYPE_LABELS.md docs/PACKER_RELABEL_2026-11.md
git commit -q -m "Relabel the benign packer corpus on the redist guest with the corrected paper classifier and record the VM arm for unresolved conditions" && git push -q origin main
stamp "stage 2 committed rc=$?"

stamp "stage 3: EMBER certified lane at 1B"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC'
  export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_1b \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  mkdir -p /data/ember2024/verdicts_1b
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "stage 3a exited rc=$?"
  export MALWARE_TRACE_CAP_GB=250 MALWARE_JOBS=2 MALWARE_GUEST_SLOTS=2 MALWARE_BOOT_SLOTS=2
  uv run python ops/qemu/label_malware_types.py run --rerun-failed
  stamp "stage 3b (large lane) exited rc=$?"
)

stamp "stage 3c: higher budget for untyped samples that ran out of instructions"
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
stamp "stage 4: VM arm on untyped EMBER samples"
(
  set -a; . ./.env; set +a
  export MALWARE_NSIS_ARGS='/S /NCRC'
  export MALWARE_WORKLIST=/data/ember2024/worklist.jsonl MALWARE_VERDICTS=/data/ember2024/verdicts_vmarm \
    MALWARE_LOCAL_MIRROR=/data/ember2024/binaries MALWARE_ARM=vmarm \
    MALWARE_CERTIFIED_VERDICTS=/data/ember2024/verdicts_certified \
    MALWARE_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 MALWARE_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
    MALWARE_INCOMING=/data/determinism/snap_vmarm3/booted.migstate \
    MALWARE_BOOTED_BASE=/data/determinism/snap_vmarm3/booted.qcow2 \
    MALWARE_INSN_BUDGET=1000000000 MALWARE_GUEST_INSN_BUDGET=200000000000 MALWARE_TRACE_CAP_GB=60
  mkdir -p /data/ember2024/verdicts_vmarm
  uv run python ops/qemu/label_malware_types.py run --from-untyped /data/ember2024/verdicts_certified
)
stamp "stage 4 exited rc=$?"
stamp "pipeline complete; malware campaign NOT started (awaiting decision)"
