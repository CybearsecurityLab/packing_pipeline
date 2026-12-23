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
# dismiss.log is written only by the debug launcher
for name in dismiss.log msgbox_done.txt; do
  python3 - "$RUN" "$OUT" "$name" <<'PY'
import subprocess, sys
from pathlib import Path
sys.path[:0] = ["ops/isolation", "ops/qemu"]
import run_trace, sandbox
run, out, name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
box = run / "box"
subprocess.run(sandbox.tool("windows", [box], [box / "work.qcow2", f"Panda/{name}", box / name],
                            reads=run_trace._backing_chain(out / "staged.qcow2"), seconds=1800),
               stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    with sandbox.open_untrusted(box / name, 1 << 20) as source:
        (out / name).write_bytes(source.read())
    print(f"== {name}\n{(out / name).read_text(errors='replace')[:2000]}")
except OSError:
    print(f"== {name}: not present")
PY
done
finish
grep -q closed "$OUT/msgbox_done.txt" 2>/dev/null || die "the message box was not closed"
echo "[recert] the launcher closed the message box"
