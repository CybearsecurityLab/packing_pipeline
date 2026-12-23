#!/bin/bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ops/isolation/install.sh --operator USER [options]
       sudo ops/isolation/install.sh --uninstall

  --operator USER      account that runs the campaign (gets one passwordless sudo rule)
  --scratch DIR        run directories (default /data/malware_scratch), mounted noexec
  --readable DIR       root holding QEMU, plugin, disks, snapshots (repeatable, default /data)
  --core FILE          paper_core binary (default classifier_rs/target/release/paper_core)
  --guest-memory-gb N  hard limit per QEMU (default 9)
  --tool-memory-gb N   hard limit per classifier or extractor (default 6)
  --python DIR         uv-managed Python 3.13 to copy (default: found through the operator's uv)
  --prefix DIR         install directory (default /usr/local/lib/corpus-sandbox)

Safe to run again; run it again after changing the classifier or these scripts. A run that
finds nothing to change leaves running guests alone; otherwise it refuses while any run.
USAGE
}

here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
repo=$(cd "$here/../.." && pwd)
prefix=/usr/local/lib/corpus-sandbox
python="" operator="" scratch=/data/malware_scratch core="" guest_gb=9 tool_gb=6 remove=0
readable=()
while [ $# -gt 0 ]; do
    case "$1" in
        --operator) operator=$2; shift 2 ;;
        --scratch) scratch=$2; shift 2 ;;
        --readable) readable+=("$2"); shift 2 ;;
        --core) core=$2; shift 2 ;;
        --guest-memory-gb) guest_gb=$2; shift 2 ;;
        --tool-memory-gb) tool_gb=$2; shift 2 ;;
        --python) python=$2; shift 2 ;;
        --prefix) prefix=$2; shift 2 ;;
        --uninstall) remove=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

group=corpusbox
profile=/etc/apparmor.d/corpus-sandbox
sudoers=/etc/sudoers.d/corpus-sandbox
sysctls=/etc/sysctl.d/60-corpus-sandbox.conf
slice=/etc/systemd/system/corpussandbox.slice
link=/usr/local/sbin/corpus-sandbox
cache=/var/cache/corpus-sandbox
changed=()

put() {
    local new
    new=$(mktemp "$2.XXXXXX")
    cat > "$new"
    chmod "$1" "$new"
    if cmp -s "$new" "$2" && [ "$(stat -c %a:%U "$2")" = "${1#0}:root" ]; then rm -f "$new"; return 1; fi
    mv "$new" "$2"
    changed+=("$2")
}

if [ "$remove" = 1 ]; then
    [ -x "$link" ] && "$link" stop-all || true
    for unit in /etc/systemd/system/*.mount; do
        grep -qs '^Description=corpus sandbox scratch' "$unit" || continue
        systemctl disable --now "$(basename "$unit")" || true
        rm -f "$unit"
    done
    [ -f "$profile" ] && apparmor_parser -R "$profile" || true
    rm -f "$profile" "$sudoers" "$sysctls" "$slice" "$link"
    [ -f "$prefix/corpus_sandbox.py" ] && rm -rf "$prefix"
    getent group "$group" >/dev/null && groupdel "$group"
    systemctl daemon-reload
    echo "removed; samples and results were left in place"
    exit 0
fi

id "$operator" >/dev/null 2>&1 || { echo "--operator must name an existing account" >&2; exit 2; }
[ "$(id -u "$operator")" -ne 0 ] || { echo "the operator must not be root" >&2; exit 2; }
[ ${#readable[@]} -gt 0 ] || readable=(/data)
core=${core:-$repo/classifier_rs/target/release/paper_core}
for path in "$scratch" "$prefix" "${readable[@]}"; do
    [[ $path =~ ^/[A-Za-z0-9_./-]+$ && $path != *..* ]] || { echo "unsupported path: $path" >&2; exit 2; }
done
[ -x "$core" ] || { echo "build the classifier first: $core is missing" >&2; exit 1; }
missing=()
for tool in systemd-run apparmor_parser zstd 7z ntfscat qemu-img xorriso visudo; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
[ ${#missing[@]} -eq 0 ] || {
    echo "missing: ${missing[*]}" >&2
    echo "apt install apparmor zstd p7zip-full ntfs-3g qemu-utils xorriso" >&2
    exit 1
}
if [ -z "$python" ]; then
    found=$(runuser -l "$operator" -c 'PATH=$HOME/.local/bin:$HOME/.cargo/bin:$PATH uv python find --managed-python 3.13') \
        || { echo "as $operator run: uv python install 3.13" >&2; exit 1; }
    python=$(dirname "$(dirname "$(readlink -f "$found")")")
fi
[ -x "$python/bin/python3.13" ] || { echo "no Python 3.13 in $python" >&2; exit 1; }
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] || { echo "AppArmor is off" >&2; exit 1; }
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] || { echo "cgroup v2 is required" >&2; exit 1; }

getent group "$group" >/dev/null || groupadd --system "$group"
id -nG "$operator" | tr ' ' '\n' | grep -qx "$group" || usermod -aG "$group" "$operator"

new=$(mktemp -d "$(dirname "$prefix")/.corpus-sandbox.XXXXXX")
trap 'rm -rf "$new"' EXIT
install -m 0755 "$here/corpus_sandbox.py" "$new/corpus_sandbox.py"
install -m 0644 "$here/guard.py" "$new/guard.py"
install -d -m 0755 "$new/runtime/empirical_types" "$new/runtime/ops"
install -m 0644 "$repo"/empirical_types/*.py "$new/runtime/empirical_types/"
install -m 0644 "$here/tool.py" "$repo/ops/qemu/trace_tap.py" "$repo/ops/qemu/evasion_analysis.py" "$new/runtime/ops/"
install -m 0755 "$core" "$new/runtime/paper_core"
install -d -m 0755 "$new/runtime/site"
cp -rL --no-preserve=ownership "$python" "$new/runtime/python"
"$new/runtime/python/bin/python3.13" -I "$here/fetch_wheels.py" "$repo/uv.lock" "$new/runtime/site" "$cache"
find "$new/runtime" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$new/runtime"
total_mb=$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
slice_mb=$((total_mb - 2048))
[ "$slice_mb" -gt 1024 ] || slice_mb=$((total_mb / 2))
python3 - "$new/sandbox.json" "$group" "$scratch" "$guest_gb" "$tool_gb" "${readable[@]}" <<'PY'
import json, sys
out, group, scratch, guest, tool, *readable = sys.argv[1:]
json.dump({
    "group": group, "scratch": [scratch], "readable": readable,
    "slice": "corpussandbox.slice", "apparmor": "corpus-sandbox",
    "limits": {
        "guest": {"memory_gb": float(guest), "tasks": 256, "cpu_percent": 300,
                  "file_gb": 100, "seconds": 172800},
        "tool": {"memory_gb": float(tool), "tasks": 128, "cpu_percent": 400,
                 "file_gb": 100, "seconds": 172800}}}, open(out, "w"), indent=2)
PY
chmod 0644 "$new/sandbox.json"
chmod 0755 "$new"
chown -R root:root "$new"
if diff -rq --no-dereference "$new" "$prefix" >/dev/null 2>&1 \
        && [ -z "$(find "$prefix" ! -type l \( ! -user root -o -perm /022 \) -print -quit)" ]; then
    rm -rf "$new"
else
    if [ -n "$(systemctl list-units --plain --no-legend 'corpus-sbx-*')" ]; then
        echo "samples are running; stop the campaign first, nothing was changed" >&2
        exit 1
    fi
    rm -rf "$prefix"
    mv "$new" "$prefix"
    changed+=("$prefix")
fi
trap - EXIT
[ "$(readlink "$link")" = "$prefix/corpus_sandbox.py" ] || ln -sfn "$prefix/corpus_sandbox.py" "$link"

rules=""
for path in "${readable[@]}"; do rules+="  $path/** mrixk,"$'\n'; done
rules+="  $prefix/** mrix,"$'\n'"  $scratch/** rwkl,"$'\n'"  deny $scratch/** mx,"$'\n'
awk -v rules="$rules" '/@ROOTS@/ {printf "%s", rules; next} {print}' "$here/corpus-sandbox.apparmor" \
    | put 0644 "$profile" || true
grep -q '^corpus-sandbox ' /sys/kernel/security/apparmor/profiles && [ "${changed[*]}" = "${changed[*]/$profile/}" ] \
    || apparmor_parser -r "$profile"

rule=$(printf '%s ALL=(root) NOPASSWD: %s' "$operator" "$link")
visudo -cqf - <<<"$rule"
put 0440 "$sudoers" <<<"$rule" || true

put 0644 "$slice" <<UNIT || true
[Unit]
Description=Untrusted corpus runs

[Slice]
MemoryMax=${slice_mb}M
MemorySwapMax=0
TasksMax=4096
UNIT

put 0644 "$sysctls" <<'CONF' || true
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.apparmor_restrict_unprivileged_userns = 1
kernel.core_pattern = |/bin/false
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
CONF
systemctl list-unit-files apport.service 2>/dev/null | grep -q '^apport' && systemctl disable --now apport.service >/dev/null 2>&1 || true
sysctl -q -p "$sysctls"

install -d -o "$operator" -g "$group" -m 0750 "$scratch"
mount_unit=$(systemd-escape -p --suffix=mount "$scratch")
put 0644 "/etc/systemd/system/$mount_unit" <<UNIT || true
[Unit]
Description=corpus sandbox scratch
RequiresMountsFor=$(dirname "$scratch")

[Mount]
What=$scratch
Where=$scratch
Type=none
Options=bind,nosuid,nodev,noexec

[Install]
WantedBy=multi-user.target
UNIT
[ ${#changed[@]} -eq 0 ] || systemctl daemon-reload
systemctl enable "$mount_unit" >/dev/null 2>&1
findmnt -no OPTIONS --target "$scratch" | grep -qw noexec || systemctl start "$mount_unit"
findmnt -no OPTIONS --target "$scratch" | grep -qw noexec || { echo "$scratch is not noexec" >&2; exit 1; }

if [ ${#changed[@]} -eq 0 ]; then echo "sandbox unchanged"; exit 0; fi
printf 'sandbox changed: %s\n' "${changed[*]}"
echo "If $operator was just added to group $group, log out and in once, then run:"
echo "  python3 ops/isolation/selftest.py"
