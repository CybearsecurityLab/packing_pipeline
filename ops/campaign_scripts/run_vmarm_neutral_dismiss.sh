#!/bin/sh
set -u
TAG=$1 CERT=$2 BUDGET=${3:-100000000} GUEST=${4:-20000000000}
cd /home/resbears/projects/corpus
mkdir -p /data/packer_runs_${TAG}_vmarm
ln -sfn /data/packer_runs_${TAG}_vmarm empirical_results/qemu_runtime/runs_${TAG}_vmarm
mkdir -p empirical_results/full_matrix_${TAG}_vmarm
. /data/determinism/scripts/packer_env.sh
export LABEL_WORKLIST=/data/packer_runs_quiet/worklist_neutral.json LABEL_NEUTRAL_ONLY=1 \
  LABEL_ARM=vmarm LABEL_RELABEL=1 LABEL_CONDITIONS=1 LABEL_JOBS=6 LABEL_ONLY=$5 \
  LABEL_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 \
  LABEL_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
  LABEL_INCOMING=/data/determinism/snap_vmarm_quiet_dismiss/booted.migstate LABEL_SAMPLE_DISMISS=1 \
  LABEL_BOOTED_BASE=/data/determinism/snap_vmarm_quiet_dismiss/booted.qcow2 \
  LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget $BUDGET --guest-insn-budget $GUEST --trace-tap" \
  LABEL_HOST_TIMEOUT=86400 LABEL_DONE_DIR=empirical_results/full_matrix_$CERT \
  LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_${TAG}_vmarm \
  LABEL_CERTIFIED_RUNS_ROOT=empirical_results/qemu_runtime/runs_$CERT LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
uv run python ops/qemu/label_all.py >> /data/packer_runs_${TAG}_vmarm/campaign.log 2>&1
echo "$(date -Is) vmarm $TAG exited rc=$?" >> /data/packer_runs_${TAG}_vmarm/campaign.log
