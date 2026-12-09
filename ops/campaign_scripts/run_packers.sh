#!/bin/sh
cd /home/resbears/projects/corpus
. /data/determinism/scripts/packer_env.sh
export LABEL_CONDITIONS=2 LABEL_JOBS=6
echo "$(date -Is) start packers plugin $(sha256sum $LABEL_PLUGIN | cut -c1-16)"
uv run python ops/qemu/label_all.py
echo "$(date -Is) done rc=$?"
