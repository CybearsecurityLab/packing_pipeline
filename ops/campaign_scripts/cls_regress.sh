#!/bin/bash
cd /data/determinism/wt-speed
OUT=${OUT:-/data/determinism/speed/regress}; mkdir -p $OUT
run() {
  rep=$1; name=$(basename $(dirname $rep))
  for m in forced real; do
    if [ $m = forced ]; then meta=$rep/meta.forced.json; ref=$rep/cls.forced.json; else meta=$rep/meta.json; ref=$rep/classification.json; fi
    [ -f $meta ] && [ -f $ref ] || { echo "$name $m SKIP"; continue; }
    sid=$(python3 -c "import json;print(json.load(open('$ref'))['sample_id'])")
    /usr/bin/time -f "%e %M" -o $OUT/$name.$m.time .venv/bin/packer-types classify-paper-trace $rep/trace.jsonl --sample-id "$sid" --meta $meta --output $OUT/$name.$m.json 2>$OUT/$name.$m.err
    if cmp -s $OUT/$name.$m.json $ref; then r=IDENTICAL; else r=DIFF; fi
    echo "$name $m $r $(cat $OUT/$name.$m.time)"
  done
}
export -f run; export OUT
ls -d /data/determinism/sweep2/b200/retained/*/rep1 | xargs -P ${P:-20} -I{} bash -c 'run {}'
