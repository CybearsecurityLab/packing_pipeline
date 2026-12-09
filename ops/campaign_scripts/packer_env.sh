export LABEL_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64
export LABEL_PLUGIN=/data/determinism/paper_trace.final1.so
export LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget 100000000 --guest-insn-budget 20000000000"
export LABEL_HOST_TIMEOUT=14400 LABEL_STAGE_TIMEOUT=1800
export STAGE_BASE=/data/determinism/base_nodef.qcow2 STAGE_LAUNCHER=/data/determinism/guest_launcher.delivery.exe STAGE_OVERLAY=1 STAGE_NBD=/dev/nbd14
export LABEL_RELABEL=1 LABEL_NO_GIT=1 LABEL_DONE_DIR=empirical_results/full_matrix_final1 LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_final1
export LABEL_CLASSIFY_JOBS=6
export LABEL_WORKLIST=/data/packer_runs_final1/worklist_final1.json LABEL_LOCAL_MIRROR=/data/benign_packed
export LABEL_INCOMING=/data/determinism/snap_quiet/booted.migstate LABEL_BOOTED_BASE=/data/determinism/snap_quiet/booted.qcow2
export LABEL_MAX_ATTEMPTS=8
