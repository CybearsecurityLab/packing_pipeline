#!/bin/bash
# On the dev station: stream the worklist's zips from the controller to the typer and prove they arrived.
#   deliver_samples.sh CONTROLLER WORKLIST [TYPER]            copy what is missing or different, then check
#   CHECK=1 deliver_samples.sh CONTROLLER WORKLIST [TYPER]    only compare
# WORKLIST is a path on the controller. SOURCE_DIR is the zip directory there; mount it with
# iocharset=utf8. REFERENCE=FILE uses known hashes, one JSON [zip_file, sha256] per line, instead of
# reading every zip on the controller again. Each file is compared by name and SHA-256, never by one
# checksum over everything. Zips stay packed and are not stored on the dev station. The worklist is
# copied last, and only if every file is equal.
set -euo pipefail
controller=${1:?usage: deliver_samples.sh CONTROLLER WORKLIST [TYPER]}
worklist=${2:?usage: deliver_samples.sh CONTROLLER WORKLIST [TYPER]}
typer=${3:-malware-typer}
source_dir=${SOURCE_DIR:-/mnt/qnap_utf8/flat_zip_malware}
target_dir=/data/malware_zips
target_list=/data/malware_worklist.jsonl
jobs=${JOBS:-12}
[[ $worklist$source_dir =~ ^[A-Za-z0-9_./-]+$ && $jobs =~ ^[0-9]+$ ]] || { echo "unsupported path" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/hash.py" <<'PY'
import hashlib, json, os, sys
from concurrent.futures import ThreadPoolExecutor
folder, jobs = sys.argv[1], int(sys.argv[2])
def one(name):
    try:
        with open(os.path.join(folder, name), "rb") as handle:
            return json.dumps([name, hashlib.file_digest(handle, "sha256").hexdigest()])
    except FileNotFoundError:
        return json.dumps([name, None])
names = [json.loads(line) for line in sys.stdin]
with ThreadPoolExecutor(jobs) as pool:
    for line in pool.map(one, names):
        print(line)
PY
code=$(printf %q "$(cat "$work/hash.py")")
hashes() { ssh "$1" "python3 -I -c $code $2 $jobs"; }

cat > "$work/differ.py" <<'PY'
import json, sys
rows = lambda path: dict(json.loads(line) for line in open(path, encoding="utf-8"))
names = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
source, target = rows(sys.argv[2]), rows(sys.argv[3])
absent = [n for n in names if not source.get(n)]
wrong = [n for n in names if source.get(n) and source[n] != target.get(n)]
with open(sys.argv[4], "wb") as out:
    for name in wrong:
        out.write(name.encode() + b"\0")
print(f"{len(names)} files: {len(names) - len(absent) - len(wrong)} equal, "
      f"{len(wrong)} missing or different on the typer, {len(absent)} not at the source")
for name in absent[:10]:
    print("  not at the source:", ascii(name))
sys.exit(bool(absent or wrong))
PY

ssh -n "$controller" "cat $worklist" > "$work/worklist.jsonl"
python3 -I - "$work/worklist.jsonl" > "$work/names" <<'PY'
import json, sys
names = [json.loads(line)["zip_file"] for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
bad = [n for n in names if "/" in n or "\0" in n or n in ("", ".", "..")]
if bad or len(set(names)) != len(names):
    sys.exit(f"worklist has {len(bad)} unusable and {len(names) - len(set(names))} repeated names")
print(*map(json.dumps, names), sep="\n")
PY
if [ -n "${REFERENCE:-}" ]; then cp "$REFERENCE" "$work/source"; else hashes "$controller" "$source_dir" < "$work/names" > "$work/source"; fi
hashes "$typer" $target_dir < "$work/names" > "$work/target"
if ! python3 -I "$work/differ.py" "$work/names" "$work/source" "$work/target" "$work/todo"; then
    [ "${CHECK:-0}" = 0 ] || exit 1
    [ -s "$work/todo" ] || exit 1
    list=$(ssh "$controller" 'f=$(mktemp); cat > "$f"; echo "$f"' < "$work/todo")
    [[ $list =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "unexpected list name" >&2; exit 1; }
    ssh -n "$controller" "tar -C $source_dir --null --no-unquote --verbatim-files-from -T $list -cf - ; code=\$?; rm -f $list; exit \$code" \
        | ssh "$typer" "tar -C $target_dir --no-same-owner --no-same-permissions -xf -"
    hashes "$typer" $target_dir < "$work/names" > "$work/target"
    python3 -I "$work/differ.py" "$work/names" "$work/source" "$work/target" "$work/todo" || exit 1
fi
[ "${CHECK:-0}" = 0 ] || exit 0
ssh "$typer" "cat > $target_list.partial && mv $target_list.partial $target_list" < "$work/worklist.jsonl"
echo "worklist delivered; next: malware_campaign.sh prepare"
