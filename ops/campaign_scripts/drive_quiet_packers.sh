#!/bin/sh
set -u
cd /home/resbears/projects/corpus
L=/data/packer_runs_quiet/drive.log
mkdir -p /data/packer_runs_quiet empirical_results/full_matrix_quiet
ln -sfn /data/packer_runs_quiet empirical_results/qemu_runtime/runs_quiet
stamp() { echo "$(date -Is) $*" >> $L; }
untyped() { uv run python /data/determinism/scripts/packers_all_typed.py | python3 -c "import json,sys;print(','.join(json.load(sys.stdin)['untyped']))"; }
until grep -q "vmarm rc=" /data/determinism/quiet/build.log; do sleep 30; done
stamp "campaign 100M on snap_quiet"
(
  . /data/determinism/scripts/packer_env.sh
  export LABEL_CONDITIONS=3 LABEL_JOBS=6 LABEL_DONE_DIR=empirical_results/full_matrix_quiet \
    LABEL_RUNS_ROOT=empirical_results/qemu_runtime/runs_quiet LABEL_SUDO_PW="${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}"
  uv run python ops/qemu/label_all.py >> /data/packer_runs_quiet/campaign.log 2>&1
)
stamp "campaign exited; untyped: $(untyped)"
for tier in quiet_1b:1000000000 quiet_2b:2000000000; do
  name=${tier%%:*} budget=${tier##*:}
  left=$(untyped)
  [ -z "$left" ] && { stamp "all typed"; break; }
  stamp "tier $name budget $budget on: $left"
  /data/determinism/scripts/run_packer_tier.sh $name $budget "$left" >> /data/packer_runs_$name.log 2>&1
  stamp "tier $name exited; untyped: $(untyped)"
done
stamp "driver done; untyped: $(untyped)"
