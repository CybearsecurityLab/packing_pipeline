#!/bin/sh
set -u
TIER=$1 BUDGET=$2 ONLY=$3
cd /home/resbears/projects/corpus
mkdir -p /data/packer_runs_$TIER empirical_results/full_matrix_$TIER
ln -sfn /data/packer_runs_$TIER empirical_results/qemu_runtime/runs_$TIER
. /data/determinism/scripts/packer_env.sh
export LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget $BUDGET --guest-insn-budget 1000000000000 --trace-tap"
export LABEL_HOST_TIMEOUT=${TIER_HOST_TIMEOUT:-86400} LABEL_ONLY=$ONLY LABEL_CONDITIONS=2 LABEL_JOBS=6 \
  LABEL_DONE_DIR=empirical_results/full_matrix_$TIER LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_$TIER \
  LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
echo "$(date -Is) tier $TIER budget $BUDGET start: $ONLY"
uv run python ops/qemu/label_all.py
echo "$(date -Is) tier $TIER exited rc=$?"
