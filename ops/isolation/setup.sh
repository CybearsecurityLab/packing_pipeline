#!/bin/bash
# Set up the typer VM from start to end, or check it: sudo ops/isolation/setup.sh [--check]
# Reads /etc/corpus-typer.conf (see typer.conf.example). Every step looks first and only changes
# what is wrong, so a second run changes nothing. --check changes nothing at all and exits 1 if
# something would change. It never deletes samples, results or snapshots, and never starts a sample.
set -euo pipefail

here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
repo=$(cd "$here/../.." && pwd)
conf=${CORPUS_TYPER_CONF:-/etc/corpus-typer.conf}
check=0
case "${1:-}" in "") ;; --check) check=1 ;; *) sed -n 2,6p "$0"; exit 2 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -r "$conf" ] || { echo "copy $here/typer.conf.example to $conf and fill it in" >&2; exit 1; }
OPERATOR="" ADDRESS="" GATEWAY="" RESOLVER="" VLAN="" VLAN_PROTOCOL=802.1q MTU=1500 MAC="" ADMIN_NET=""
GUEST_MEMORY_GB=9 TOOL_MEMORY_GB=12
[ "$(stat -c %U "$conf")" = root ] && [ -z "$(find "$conf" -perm /022)" ] || { echo "$conf must belong to root" >&2; exit 1; }
. "$conf"
for name in OPERATOR ADDRESS GATEWAY ADMIN_NET; do
    [ -n "${!name}" ] || { echo "$name is not set in $conf" >&2; exit 1; }
done
home=$(getent passwd "$OPERATOR" | cut -d: -f6)
[ -n "$home" ] || { echo "no account $OPERATOR" >&2; exit 1; }

changes=0
note() { printf '%-10s %s\n' "$1" "$2"; }
ok() { note ok "$1"; }
stop() { note STOP "$1" >&2; exit 1; }
# need WHAT: true if this step should act; in --check it only reports
need() {
    changes=$((changes + 1))
    if [ "$check" = 1 ]; then note WOULD "$1"; return 1; fi
    note change "$1"
}
as_operator() { runuser -u "$OPERATOR" -- env -C "$repo" HOME="$home" PATH="$home/.local/bin:$home/.cargo/bin:/usr/bin:/bin" "$@"; }
online='needs the internet: run firewall.sh --admin NET --dns IP --web --keep, then setup.sh again; setup.sh closes it at the end'

. /etc/os-release
[ "$ID $VERSION_ID" = "ubuntu 24.04" ] || stop "made for Ubuntu 24.04, this is $PRETTY_NAME"
[ "$(findmnt -no TARGET --target /data)" = /data ] || stop "/data must be its own disk, mounted from /etc/fstab"
grep -qE '^[^#]+[[:space:]]/data[[:space:]]' /etc/fstab || stop "/data is not in /etc/fstab"
ok "Ubuntu 24.04, /data mounted"

wanted=(apparmor zstd p7zip-full ntfs-3g qemu-utils xorriso python3-hivex nftables rsync build-essential git gcc-mingw-w64-i686)
missing=()
for package in "${wanted[@]}"; do
    dpkg-query -W -f '${Status}' "$package" 2>/dev/null | grep -q 'ok installed' || missing+=("$package")
done
if [ ${#missing[@]} -eq 0 ]; then ok "packages"
elif need "install packages: ${missing[*]}"; then
    apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y "${missing[@]}" >/dev/null || stop "packages: $online"
fi

as_operator sh -c 'command -v uv' >/dev/null || stop "install uv as $OPERATOR (https://docs.astral.sh/uv/), then run this again"
if as_operator uv sync --offline --locked --check >/dev/null 2>&1; then ok "Python environment"
elif need "Python environment (uv sync)"; then
    as_operator uv sync --locked --quiet || stop "uv sync: $online"
fi

core=$repo/classifier_rs/target/release/paper_core
if [ -x "$core" ] && [ -z "$(find "$repo"/classifier_rs/{src,Cargo.toml,Cargo.lock} -newer "$core" -type f -print -quit)" ]; then
    ok "classifier"
elif need "build the classifier"; then
    as_operator sh -c 'command -v cargo' >/dev/null || stop "install Rust as $OPERATOR (https://rustup.rs), then run this again"
    build=(cargo build --quiet --release --locked --manifest-path "$repo/classifier_rs/Cargo.toml")
    as_operator "${build[@]}" --offline 2>/dev/null || as_operator "${build[@]}" || stop "classifier: $online"
    touch "$core"
fi

probe=$repo/ops/qemu/build/start_probe.exe
if [ "$probe" -nt "$repo/ops/qemu/start_probe.c" ]; then ok "start probe"
elif need "build the start probe"; then
    as_operator mkdir -p "$repo/ops/qemu/build"
    as_operator i686-w64-mingw32-gcc -O1 -static -o "$probe" "$repo/ops/qemu/start_probe.c"
fi

runtime=/data/qemu-runtime/det-fix
if [ -x $runtime/qemu-system-x86_64 ]; then ok "QEMU runtime copy"
elif need "QEMU runtime copy with repaired firmware links"; then
    [ -d /data/determinism/qemu-det-fix ] || stop "restore /data/determinism first, see docs/MIGRATION_HANDOFF.md"
    as_operator python3 "$repo/ops/qemu/copy_qemu_runtime.py" /data/determinism/qemu-det-fix $runtime
fi
if [ -x $runtime/qemu-system-x86_64 ]; then
    python3 - "$repo/ops/qemu/backend_validation.json" $runtime/qemu-system-x86_64 /data/determinism/paper_trace.final1.so <<'PY' \
        || stop "QEMU or the plugin is not the certified one; restore it, do not rebuild it"
import hashlib, json, sys
identity = json.load(open(sys.argv[1]))["backend_identity"]
for key, path in zip(("qemu_sha256", "plugin_sha256"), sys.argv[2:]):
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != identity[key]:
        sys.exit(f"{path} does not match {key}")
PY
    ok "QEMU and plugin are the certified ones"
fi
for file in /data/determinism/snap_quiet/booted.{qcow2,migstate}; do [ -s "$file" ] || stop "$file is missing; restore it"; done
ok "guest snapshot present"

# step TITLE COMMAND...: the command says "unchanged" when there was nothing to do
step() {
    local title=$1 out
    shift
    out=$("$@" 2>&1) || { echo "$out" >&2; stop "$title failed"; }
    if grep -q unchanged <<<"$out"; then ok "$title"; else changes=$((changes + 1)); note change "$title: $(tail -1 <<<"$out")"; fi
}
sandbox_ready() {
    [ -x /usr/local/sbin/corpus-sandbox ] && as_operator python3 - <<PY
import json, sys
sys.path.insert(0, "$here")
import sandbox
from pathlib import Path
found = sandbox.problems(Path("/data/malware_scratch"), Path("$core"))
limits = sandbox.config()["limits"]
sys.exit(bool(found) or (limits["guest"]["memory_gb"], limits["tool"]["memory_gb"]) != ($GUEST_MEMORY_GB, $TOOL_MEMORY_GB))
PY
}
if [ "$check" = 1 ]; then
    if sandbox_ready >/dev/null 2>&1; then ok "sandbox"; else need "install the sandbox" || true; fi
else
    step "sandbox" "$here/install.sh" --operator "$OPERATOR" --guest-memory-gb "$GUEST_MEMORY_GB" --tool-memory-gb "$TOOL_MEMORY_GB"
fi

# Background jobs that want the internet: useless behind the firewall, and noise in its log.
before=$changes
for unit in systemd-timesyncd.service unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer \
        fwupd-refresh.timer motd-news.timer update-notifier-download.timer ua-timer.timer; do
    case $(systemctl is-enabled "$unit" 2>/dev/null) in
        enabled) if need "turn off $unit"; then systemctl -q disable --now "$unit"; fi ;;
    esac
done
[ "$changes" != "$before" ] || ok "no background jobs that want the internet"

network=("$here/network.sh" --address "$ADDRESS" --gateway "$GATEWAY" --mtu "$MTU")
[ -z "$RESOLVER" ] || network+=(--dns "$RESOLVER")
[ -z "$VLAN" ] || network+=(--vlan "$VLAN" --vlan-protocol "$VLAN_PROTOCOL")
[ -z "$MAC" ] || network+=(--mac "$MAC")
if [ "$check" = 1 ]; then
    scratch=$(mktemp -d)
    mkdir -p "$scratch/etc/systemd/network" "$scratch/etc/netplan" "$scratch/etc/cloud/cloud.cfg.d"
    cp /etc/systemd/network/*.net* "$scratch/etc/systemd/network/" 2>/dev/null || true
    cp /etc/netplan/*.yaml "$scratch/etc/netplan/" 2>/dev/null || true
    cp /etc/cloud/cloud.cfg.d/99-corpus-no-network.cfg "$scratch/etc/cloud/cloud.cfg.d/" 2>/dev/null || true
    if NETWORK_ROOT=$scratch "${network[@]}" | grep -q unchanged; then ok "network"; else need "network files" || true; fi
    rm -rf "$scratch"
else
    step "network" "${network[@]}"
fi

python3 - "$ADMIN_NET" $(ss -Htn state established 'sport = :22' | awk '{print $4}') <<'PY' || stop "you are logged in from outside ADMIN_NET $ADMIN_NET; the firewall would lock you out"
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1])
peers = [ipaddress.ip_address(peer.rsplit(":", 1)[0].strip("[]").removeprefix("::ffff:")) for peer in sys.argv[2:]]
sys.exit(bool(peers) and not any(peer in net for peer in peers))
PY
if [ "$check" = 1 ]; then
    if "$here/firewall.sh" --admin "$ADMIN_NET" --print | cmp -s - /etc/corpus-firewall.nft \
            && systemctl -q is-active corpus-firewall.service && /usr/local/sbin/corpus-sandbox firewall; then ok "firewall"; else need "firewall" || true; fi
else
    step "firewall" "$here/firewall.sh" --admin "$ADMIN_NET" --keep
fi

if [ "$check" = 0 ]; then
    /usr/local/sbin/corpus-sandbox firewall || stop "the loaded firewall lets something through"
    result=$(as_operator python3 "$here/selftest.py" --qemu $runtime/qemu-system-x86_64 \
        --plugin /data/determinism/paper_trace.final1.so | tail -1) || stop "self-test: $result"
    ok "self-test: $result"
fi
if [ "$check" = 0 ]; then echo "$changes changed"; exit 0; fi
echo "$changes to change"
[ "$changes" = 0 ]
