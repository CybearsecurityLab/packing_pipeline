#!/bin/bash
# Check that the launcher closes a message box: dismiss_test.sh MSGBOX_PROBE.exe
# i686-w64-mingw32-gcc -O1 -static -o ops/qemu/build/msgbox_probe.exe ops/qemu/msgbox_probe.c
set -euo pipefail
FIXTURE=$(realpath "${1:?usage: dismiss_test.sh MSGBOX_PROBE.exe}")
PLUGIN=${PLUGIN:-/data/determinism/paper_trace.final1.so}
LAUNCHER=${LAUNCHER:-/data/determinism/guest_launcher.dismiss.exe}
BASE=${BASE:-/data/determinism/base_quiet.qcow2}
. "$(dirname "$(realpath "$0")")/recert_common.sh"
begin dismiss-test
echo 1 > "$OUT/DISMISS.TXT"
stage DISMISS.TXT "$OUT/DISMISS.TXT"
trace
closed=0
zstd -dcq "$RUN/trace.jsonl.zst" | python3 -c '
import json, struct, sys
data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 60)[0]
count, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
base = json.load(open(sys.argv[2]))["summary"]["root_image_base"]
for at in range(pe + 24 + optional, pe + 24 + optional + 40 * count, 40):
    if data[at:at + 8].rstrip(b"\0") == b".closed":
        size, start = struct.unpack_from("<II", data, at + 8)
        break
else:
    sys.exit("the probe has no .closed section")
hit = False
for line in sys.stdin:
    if not hit and "\"event\":\"exec\"" in line:
        hit = base + start <= json.loads(line)["address"] < base + start + size
sys.exit(0 if hit else 1)' "$FIXTURE" "$OUT/meta.json" || closed=$?
finish
[ "$closed" = 0 ] || die "the message box was not closed"
echo "[recert] the launcher closed the message box"
