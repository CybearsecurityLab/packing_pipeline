#!/bin/sh
cd /home/resbears/projects/corpus
. /data/determinism/scripts/packer_env.sh
export LABEL_ARM=vmarm LABEL_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64 LABEL_PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so \
  LABEL_INCOMING=/data/determinism/snap_vmarm_quiet_dismissdbg/booted.migstate LABEL_SAMPLE_DISMISS=1 LABEL_BOOTED_BASE=/data/determinism/snap_vmarm_quiet_dismissdbg/booted.qcow2 \
  LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget 1000000000 --guest-insn-budget 200000000000 --trace-tap" \
  LABEL_JOBS=4 LABEL_HOST_TIMEOUT=43200 LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_diag_vm LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
for c in "$@"; do python3 ops/qemu/run_condition_matrix.py empirical_results/qemu_runtime/configs/diag_$c.json; done
echo "$(date -Is) diag vm done"
