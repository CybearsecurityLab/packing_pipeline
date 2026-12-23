# Shared by recert_det.sh, recert_vmarm.sh and dismiss_test.sh; needs passwordless sudo.
# Results go to a new directory. Certified files and stamps are only read.
export PATH="$HOME/.local/bin:$PATH:/usr/sbin"
cd "${REPO:-/home/resbears/projects/corpus}"
RT=empirical_results/qemu_runtime
QEMU=${QEMU:-/data/qemu-runtime/det-fix/qemu-system-x86_64}
NBD=${NBD:-/dev/nbd15}
SCRATCH=${MALWARE_SCRATCH:-/data/malware_scratch}
die() { echo "[recert] $*" >&2; exit 1; }

begin() {  # <name>
  OUT=${OUT:-/data/recert/$1-$(date +%Y%m%d-%H%M%S)}
  [ ! -e "$OUT" ] || die "$OUT exists; choose a new OUT so no evidence is overwritten"
  case "$(realpath -m "$OUT")/" in /data/determinism/*|/data/malware_runtime/*) die "$OUT is inside the certified files" ;; esac
  for file in "$QEMU" "$PLUGIN" "$LAUNCHER" "$FIXTURE" "$BASE" "$RT/ntdll.dll"; do
    [ -f "$file" ] || die "missing $file"
  done
  python3 -c 'import hivex' 2>/dev/null || die "install python3-hivex"
  sudo -n true || die "passwordless sudo is needed for staging"
  mkdir -p "$OUT"
  RUN=$SCRATCH/$1-$$
  exec 9<>"$(python3 ops/qemu/runlock.py path)"
  flock -n 9 || die "another run holds the QEMU lock"
}

stage() {  # <file to add under C:\Panda> <its source>
  [ -b "$NBD" ] || sudo modprobe nbd max_part=16
  echo "[recert] staging $FIXTURE"
  sudo env STAGE_BASE="$BASE" STAGE_OVERLAY=1 STAGE_LAUNCHER="$LAUNCHER" STAGE_NBD="$NBD" \
    PATH="$PATH" bash ops/qemu/stage_sample.sh "$FIXTURE" "$OUT/staged.qcow2" 1800 > "$OUT/stage.log" 2>&1 \
    || { tail -5 "$OUT/stage.log" >&2; die "staging failed"; }
  sudo bash -s "$NBD" "$OUT/staged.qcow2" "$2" "$1" >> "$OUT/stage.log" 2>&1 <<'ROOT' || die "could not add $1; see $OUT/stage.log"
set -e
nbd=$1 image=$2 source=$3 name=$4
mnt=$(mktemp -d)
cleanup() { mountpoint -q "$mnt" && umount "$mnt"; qemu-nbd --disconnect "$nbd" >/dev/null; rmdir "$mnt"; }
device=/sys/block/${nbd#/dev/}
for _ in $(seq 60); do [ -e "$device/pid" ] || break; sleep 0.5; done
udevadm settle
qemu-nbd --connect="$nbd" "$image"
trap cleanup EXIT
for _ in $(seq 60); do
  [ "$(cat "$device/size")" = 0 ] || partprobe "$nbd" 2>/dev/null || true
  ls "$nbd"p* >/dev/null 2>&1 && break
  sleep 0.5
done
udevadm settle
for part in "$nbd"p*; do
  mount -t ntfs-3g "$part" "$mnt" 2>/dev/null || continue
  if [ -f "$mnt/Panda/sample.exe" ]; then cp "$source" "$mnt/Panda/$name"; sync; exit 0; fi
  umount "$mnt"
done
echo "no partition of $image holds Panda/sample.exe" >&2; lsblk "$nbd" >&2
exit 1
ROOT
  sudo chown "$(id -un):" "$OUT/staged.qcow2"
  chmod 644 "$OUT/staged.qcow2"
}

trace() {  # [run_trace.py options]
  echo "[recert] tracing in the sandbox (cold boot, deterministic; about 20-60 minutes)"
  mkdir -p "$RUN"
  uv run python ops/qemu/run_trace.py "$OUT/staged.qcow2" "$RUN/work.qcow2" "$RUN/trace.jsonl" \
    --meta "$OUT/meta.json" --log "$OUT/qemu.log" --monitor "$RUN/monitor.sock" \
    --host-timeout "${HOST_TIMEOUT:-28800}" --no-start-seconds "${NO_START_SECONDS:-7200}" \
    --guest-memory 4G --qemu "$QEMU" --plugin "$PLUGIN" --isolate --trace-tap \
    --guest-completion --deterministic "$@" > "$OUT/run_trace.log" 2>&1 || true
  [ -f "$OUT/meta.json" ] || { tail -5 "$OUT/run_trace.log" >&2; die "tracing failed"; }
  python3 -c '
import json, sys
m = json.load(open(sys.argv[1]))
print("[recert]", m.get("paper_termination_reason"), round(m.get("elapsed_seconds") or 0), "s", m.get("trace_sha256"))' "$OUT/meta.json"
}

finish() { rm -rf -- "$RUN" 2>/dev/null || sudo rm -rf -- "$RUN"; }

validate() {
  zstd -qdf "$RUN/trace.jsonl.zst" -o "$OUT/trace.jsonl"
  uv run python ops/qemu/validate_fixture_trace.py "$OUT/trace.jsonl" "$OUT/backend_validation.candidate.json" \
    --meta "$OUT/meta.json" --qemu "$QEMU" --plugin "$PLUGIN" --launcher "$LAUNCHER" \
    --fixture "$FIXTURE" --ntdll "$RT/ntdll.dll" --profile-header ops/qemu/win10_profile.h \
    > "$OUT/validate.out" 2>&1 || true
  finish
  python3 - "$OUT/backend_validation.candidate.json" "$STAMP" <<'PY'
import json, sys
new, stamp = (json.load(open(path)) for path in sys.argv[1:])
different = {k: (v, new["backend_identity"].get(k)) for k, v in stamp["backend_identity"].items()
             if new["backend_identity"].get(k) != v}
print("[recert] validated", new["validated"], "tiers", new["evidence"].get("certified_tiers"))
print("[recert] errors", new["errors"], "identity differences", different or "none")
raise SystemExit(0 if new["validated"] and not different else 1)
PY
}
