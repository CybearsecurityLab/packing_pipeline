#!/bin/bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ops/isolation/network.sh --address CIDR|dhcp [--gateway IP] [--dns IP] [--mtu N] [--print]
       sudo ops/isolation/network.sh --undo

  --address CIDR  static address with prefix, for example 192.0.2.10/24, or dhcp
  --gateway IP    default gateway (needed with a static address)
  --dns IP        only resolver to use
  --mtu N         interface MTU (default 1500)
  --print         show the netplan file and stop
  --undo          bring the previous files back

Replaces every netplan file, including old static routes, and turns off cloud-init
networking and network time. Nothing changes until the next boot, so run it, shut the
VM down, move its network card and start it. Keep the Proxmox console at hand.
USAGE
}

root=${NETWORK_ROOT:-}
saved=$root/etc/netplan.before-corpus
cloud=$root/etc/cloud/cloud.cfg.d/99-corpus-no-network.cfg
address="" gateway="" dns="" mtu=1500 mode=stage
while [ $# -gt 0 ]; do
    case "$1" in
        --address) address=$2; shift 2 ;;
        --gateway) gateway=$2; shift 2 ;;
        --dns) dns=$2; shift 2 ;;
        --mtu) mtu=$2; shift 2 ;;
        --print) mode=print; shift ;;
        --undo) mode=undo; shift ;;
        *) usage >&2; exit 2 ;;
    esac
done
if [ "$mode" = undo ]; then
    [ -d "$saved" ] || { echo "nothing to undo" >&2; exit 1; }
    rm -f "$root"/etc/netplan/*.yaml "$cloud"
    mv "$saved"/*.yaml "$root/etc/netplan/"
    rmdir "$saved"
    [ -n "$root" ] || systemctl enable systemd-timesyncd.service
    echo "previous network files are back; reboot to use them"
    exit 0
fi
[[ $mtu =~ ^[0-9]+$ ]] && [ "$mtu" -ge 1280 ] && [ "$mtu" -le 9000 ] || { echo "bad MTU: $mtu" >&2; exit 2; }
ip='[0-9]{1,3}(\.[0-9]{1,3}){3}'
for value in "$gateway" "$dns"; do
    [[ -z $value || $value =~ ^$ip$ ]] || { echo "not an IPv4 address: $value" >&2; exit 2; }
done
if [ "$address" != dhcp ]; then
    [[ $address =~ ^$ip/[0-9]{1,2}$ && -n $gateway ]] || { usage >&2; exit 2; }
fi

config() {
    cat <<YAML
network:
  version: 2
  ethernets:
    corpus:
      match: {name: "e*"}
      mtu: $mtu
      link-local: []
      accept-ra: false
YAML
    if [ "$address" = dhcp ]; then
        echo "      dhcp4: true"
        [ -z "$dns" ] || echo "      dhcp4-overrides: {use-dns: false}"
    else
        echo "      dhcp4: false"
        echo "      addresses: [$address]"
        echo "      routes: [{to: default, via: $gateway}]"
    fi
    [ -z "$dns" ] || echo "      nameservers: {addresses: [$dns]}"
}

if [ "$mode" = print ]; then config; exit 0; fi
trial=$(mktemp -d)
trap 'rm -rf "$trial"' EXIT
mkdir -p "$trial/etc/netplan"
(umask 077; config > "$trial/etc/netplan/90-corpus.yaml")
netplan generate --root-dir "$trial"
if [ ! -d "$saved" ]; then
    mkdir -m 0700 "$saved"
    mv "$root"/etc/netplan/*.yaml "$saved/"
fi
install -m 0600 "$trial/etc/netplan/90-corpus.yaml" "$root/etc/netplan/90-corpus.yaml"
echo "network: {config: disabled}" > "$cloud"
[ -n "$root" ] || systemctl disable systemd-timesyncd.service
echo "staged for the next boot; the running network is unchanged"
