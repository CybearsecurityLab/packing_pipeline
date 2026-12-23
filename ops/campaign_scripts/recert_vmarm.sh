#!/bin/bash
set -euo pipefail
cd ${REPO:-/home/resbears/projects/corpus}
PW=${LABEL_SUDO_PW:?set LABEL_SUDO_PW in the environment}
OUT=${OUT:-/data/determinism/cert_vmarm}
RT=empirical_results/qemu_runtime
QEMU=${QEMU:-/data/determinism/qemu-det-build/qemu-system-x86_64}
PLUGIN=/data/determinism/vmarm/paper_trace.vmarm.so
LAUNCHER=${LAUNCHER:-/data/determinism/vmarm/guest_launcher_vmarm.exe}
FIXTURE=ops/qemu/build/validation_fixture.exe
BASE=${BASE:-/data/determinism/base_vmarm.qcow2}
NBD=/dev/nbd15
mkdir -p "$OUT"
chmod 775 "$OUT"; echo $PW | sudo -S -p '' chgrp malwarerun "$OUT"
rm -f "$OUT"/staged.qcow2 "$OUT"/work.qcow2 "$OUT"/trace.jsonl "$OUT"/meta.json "$OUT"/monitor.sock

echo "[cert] staging fixture as C:\\Panda\\sample.exe with the production launcher"
echo $PW | sudo -S -p '' env STAGE_BASE="$BASE" STAGE_OVERLAY=1 STAGE_LAUNCHER="$LAUNCHER" STAGE_NBD="$NBD" \
    bash ops/qemu/stage_sample.sh "$FIXTURE" "$OUT/staged.qcow2" 1800 2>&1 | tail -3

echo "[cert] adding the fixture's validation idle window"
echo $PW | sudo -S -p '' bash -c '
set -e
nbd='"$NBD"'; img='"$OUT"'/staged.qcow2; mnt=$(mktemp -d)
qemu-nbd --disconnect $nbd >/dev/null 2>&1 || true
qemu-nbd --connect=$nbd $img; sleep 1; partprobe $nbd 2>/dev/null || true; sleep 1
done_=0
for part in ${nbd}p1 ${nbd}p2 ${nbd}p3 ${nbd}p4; do
  [ -b $part ] || continue
  if mount -t ntfs-3g -o rw $part $mnt 2>/dev/null; then
    if [ -d $mnt/Panda ] && [ -f $mnt/Panda/sample.exe ]; then
      cp -f ops/qemu/fixture_idle_ms.txt $mnt/Panda/idle_ms.txt; sync
      echo "idle_ms.txt=$(cat $mnt/Panda/idle_ms.txt) sample=$(sha256sum $mnt/Panda/sample.exe | cut -c1-16) launcher=$(sha256sum $mnt/Panda/guest_launcher.exe | cut -c1-8)"
      done_=1
    fi
    umount $mnt
  fi
  [ $done_ = 1 ] && break
done
qemu-nbd --disconnect $nbd >/dev/null; rmdir $mnt
[ $done_ = 1 ]
'
echo $PW | sudo -S -p "" chmod 664 "$OUT/staged.qcow2"; echo $PW | sudo -S -p "" chgrp malwarerun "$OUT/staged.qcow2" || true

echo "[cert] tracing the fixture (cold boot, deterministic)"
uv run python ops/qemu/run_trace.py "$OUT/staged.qcow2" "$OUT/work.qcow2" "$OUT/trace.jsonl" \
    --meta "$OUT/meta.json" --log "$OUT/qemu.log" --monitor "$OUT/monitor.sock" \
    --host-timeout 14400 --no-start-seconds 3600 --guest-memory 4G \
    --qemu "$QEMU" --plugin "$PLUGIN" --confine --runas malwarerun \
    --guest-completion --deterministic --profile vmarm 2>&1 | tail -3 || true
python3 -c "
import json;m=json.load(open('$OUT/meta.json'));print('[cert] termination',m.get('paper_termination_reason'),'elapsed',round(m.get('elapsed_seconds') or 0))"

echo "[cert] validating channels"
set +e
uv run python ops/qemu/validate_fixture_trace.py "$OUT/trace.jsonl" "$OUT/backend_validation.candidate.json" \
    --meta "$OUT/meta.json" --qemu "$QEMU" --plugin "$PLUGIN" --launcher "$LAUNCHER" \
    --fixture "$FIXTURE" --ntdll "$RT/ntdll.dll" --profile-header ops/qemu/win10_profile.h > "$OUT/validate.out" 2>&1
rc=$?
python3 -c "
import json;d=json.load(open('$OUT/backend_validation.candidate.json'))
print('[cert] validated',d['validated'],'tiers',d['evidence'].get('certified_tiers'),'gaps',d['evidence'].get('tier_gaps'))
print('[cert] errors',d['errors'])
print('[cert] identity',json.dumps(d['backend_identity']))"
echo "[cert] validator rc=$rc"
