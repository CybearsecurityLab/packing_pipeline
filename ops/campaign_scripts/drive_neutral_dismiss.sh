#!/bin/sh
set -u
PFX=$2
cd /home/resbears/projects/corpus
L=/data/packer_runs_${PFX}/drive.log
mkdir -p /data/packer_runs_${PFX}
stamp() { echo "$(date -Is) $*" >> $L; }
run_tier() {
  case $2 in 100000000) guest=20000000000;; *) guest=200000000000;; esac
  name=$1 budget=$2 only=$3
  mkdir -p /data/packer_runs_$name empirical_results/full_matrix_$name
  ln -sfn /data/packer_runs_$name empirical_results/qemu_runtime/runs_$name
  (
    . /data/determinism/scripts/packer_env.sh
    export LABEL_SAMPLE_DISMISS=1 LABEL_INCOMING=/data/determinism/snap_quiet_dismiss/booted.migstate LABEL_BOOTED_BASE=/data/determinism/snap_quiet_dismiss/booted.qcow2
    export LABEL_WORKLIST=/data/packer_runs_quiet/worklist_neutral.json LABEL_NEUTRAL_ONLY=1 \
      LABEL_TRACE_ARGS="--deterministic --guest-completion --no-start-seconds 1800 --insn-budget $budget --guest-insn-budget $guest --trace-tap" \
      LABEL_HOST_TIMEOUT=86400 LABEL_CONDITIONS=2 LABEL_JOBS=6 LABEL_ONLY=$only \
      LABEL_DONE_DIR=empirical_results/full_matrix_$name LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_$name \
      LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
    uv run python ops/qemu/label_all.py >> /data/packer_runs_$name/campaign.log 2>&1
  )
}
untyped_in() {
  python3 -c "
import json,sys
d=sys.argv[1]; out=[]
for c in sys.argv[2].split(','):
    try: e=json.load(open(f'empirical_results/full_matrix_{d}/{c}.done'))
    except OSError: out.append(c); continue
    runs=set((e.get('runs') or {}).values())
    if not (str(e.get('label','')).startswith('TYPE_') and runs=={e['label']}): out.append(c)
print(','.join(out))" "$1" "$2"
}
ALL=$1
stamp "neutral 100M on $ALL"
run_tier ${PFX} 100000000 $ALL
left=$(untyped_in ${PFX} $ALL); stamp "100M done; untyped: $left"
if [ -n "$left" ]; then run_tier ${PFX}_1b 1000000000 $left; left=$(untyped_in ${PFX}_1b $left); stamp "1B done; untyped: $left"; fi
if [ -n "$left" ]; then run_tier ${PFX}_2b 2000000000 $left; left=$(untyped_in ${PFX}_2b $left); stamp "2B done; untyped: $left"; fi
stamp "neutral driver done; untyped: $left"
