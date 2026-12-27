#!/bin/bash
# On the dev station: copy results out of the typer VM: pull_results.sh DEST [SSH_HOST]
# The files describe malware and come from the machine that ran it: treat them as untrusted data.
# Only small plain .json, .jsonl, .log and .csv files are taken; no links, no samples, no traces.
set -euo pipefail
dest=${1:?usage: pull_results.sh DEST [SSH_HOST]}
host=${2:-malware-typer}
mkdir -p "$dest"
rsync -rt --no-links --no-devices --no-specials --chmod=D0700,F0600 --max-size=64m \
    --include='verdicts_*/' --include='logs/' --include='*.json' --include='*.jsonl' \
    --include='*.log' --include='*.csv' --exclude='*' "$host:/data/malware_campaign/" "$dest/"
python3 -I - "$dest" <<'PY'
import json, sys
from pathlib import Path
good, bad = 0, []
for path in Path(sys.argv[1]).glob("verdicts_*/*.json"):
    try:
        assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict)
        good += 1
    except Exception as error:
        bad.append(f"{path.name}: {type(error).__name__}")
print(f"{good} verdicts, {len(bad)} unreadable", *bad, sep="\n")
PY
