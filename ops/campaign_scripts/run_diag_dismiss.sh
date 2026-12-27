#!/bin/sh
cd /home/resbears/projects/corpus
. /data/determinism/scripts/packer_env.sh
export LABEL_SAMPLE_DISMISS=1 LABEL_INCOMING=/data/determinism/snap_quiet_dismiss/booted.migstate LABEL_BOOTED_BASE=/data/determinism/snap_quiet_dismiss/booted.qcow2
export LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget 1000000000 --guest-insn-budget 200000000000 --trace-tap" LABEL_JOBS=8 LABEL_HOST_TIMEOUT=86400 LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_diag LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
for c in "$@"; do python3 ops/qemu/run_condition_matrix.py empirical_results/qemu_runtime/configs/diag_$c.json; done
echo "$(date -Is) diag done"
