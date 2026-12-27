#!/bin/bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ops/isolation/network.sh --address CIDR --gateway IP [--vlan ID] [--vlan-protocol P]
                                     [--dns IP] [--mtu N] [--mac MAC] [--print]
       sudo ops/isolation/network.sh --undo

  --address CIDR     static address with prefix, for example 192.0.2.10/24
  --gateway IP       default gateway
  --vlan ID          the VM tags its own traffic with this VLAN; without it the card is used untagged
  --vlan-protocol P  802.1q (default) or 802.1ad
  --dns IP           resolver to configure; whether it can be reached is up to firewall.sh
  --mtu N            MTU of the interface with the address (default 1500)
  --mac MAC          network card (default: the only one)
  --print            show the files and stop
  --undo             bring the previous files back

Writes systemd-networkd files (netplan cannot do 802.1ad), moves every netplan file and old
networkd file aside, and turns off cloud-init networking. Nothing changes until the next boot.
A second run with the same values changes nothing. Keep the Proxmox console at hand.
USAGE
}

root=${NETWORK_ROOT:-}
saved=$root/etc/network.before-corpus
networkd=$root/etc/systemd/network
netplan=$root/etc/netplan
cloud=$root/etc/cloud/cloud.cfg.d/99-corpus-no-network.cfg
address="" gateway="" dns="" mtu=1500 vlan="" protocol=802.1q mac="" mode=stage
while [ $# -gt 0 ]; do
    case "$1" in
        --address) address=$2; shift 2 ;;
        --gateway) gateway=$2; shift 2 ;;
        --dns) dns=$2; shift 2 ;;
        --mtu) mtu=$2; shift 2 ;;
        --vlan) vlan=$2; shift 2 ;;
        --vlan-protocol) protocol=$2; shift 2 ;;
        --mac) mac=$2; shift 2 ;;
        --print) mode=print; shift ;;
        --undo) mode=undo; shift ;;
        *) usage >&2; exit 2 ;;
    esac
done
shopt -s nullglob
if [ "$mode" = undo ]; then
    [ -d "$saved" ] || { echo "nothing to undo" >&2; exit 1; }
    rm -f "$networkd"/*.network "$networkd"/*.netdev "$cloud"
    for file in "$saved"/netplan/*; do mv "$file" "$netplan/"; done
    for file in "$saved"/networkd/*; do mv "$file" "$networkd/"; done
    rm -rf "$saved"
    echo "previous network files are back; reboot to use them"
    exit 0
fi

ip='[0-9]{1,3}(\.[0-9]{1,3}){3}'
[[ $address =~ ^$ip/[0-9]{1,2}$ && $gateway =~ ^$ip$ ]] || { usage >&2; exit 2; }
[[ -z $dns || $dns =~ ^$ip$ ]] || { echo "not an IPv4 address: $dns" >&2; exit 2; }
[[ $mtu =~ ^[0-9]+$ ]] && [ "$mtu" -ge 1280 ] && [ "$mtu" -le 9000 ] || { echo "bad MTU: $mtu" >&2; exit 2; }
[[ -z $vlan || $vlan =~ ^[0-9]+$ && $vlan -ge 1 && $vlan -le 4094 ]] || { echo "bad VLAN: $vlan" >&2; exit 2; }
[[ $protocol = 802.1q || $protocol = 802.1ad ]] || { echo "bad VLAN protocol: $protocol" >&2; exit 2; }
if [ -z "$mac" ]; then
    cards=(/sys/class/net/*/device)
    [ ${#cards[@]} -eq 1 ] || { echo "${#cards[@]} network cards; name one with --mac" >&2; exit 2; }
    mac=$(cat "$(dirname "${cards[0]}")/address")
fi
[[ $mac =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || { echo "bad MAC: $mac" >&2; exit 2; }

trial=$(mktemp -d)
trap 'rm -rf "$trial"' EXIT
layer3() {
    printf '[Network]\nAddress=%s\n' "$address"
    [ -z "$dns" ] || echo "DNS=$dns"
    printf 'LinkLocalAddressing=no\nIPv6AcceptRA=no\n[Route]\nGateway=%s\nMetric=500\n' "$gateway"
}
if [ -n "$vlan" ]; then
    card_mtu=$((mtu + 4 > 1500 ? mtu + 4 : 1500))
    printf '[Match]\nMACAddress=%s\nType=ether\n[Network]\nVLAN=typer%s\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n[Link]\nMTUBytes=%s\n' \
        "$mac" "$vlan" "$card_mtu" > "$trial/20-typer-nic.network"
    printf '[NetDev]\nName=typer%s\nKind=vlan\nMTUBytes=%s\n[VLAN]\nId=%s\nProtocol=%s\n' \
        "$vlan" "$mtu" "$vlan" "$protocol" > "$trial/21-typer$vlan.netdev"
    { printf '[Match]\nName=typer%s\n' "$vlan"; layer3; } > "$trial/22-typer$vlan.network"
else
    { printf '[Match]\nMACAddress=%s\nType=ether\n' "$mac"; layer3; printf '[Link]\nMTUBytes=%s\n' "$mtu"; } \
        > "$trial/20-typer-nic.network"
fi
if [ "$mode" = print ]; then
    for file in "$trial"/*; do echo "# ${file##*/}"; cat "$file"; done
    exit 0
fi

same=1
[ -z "$(echo "$netplan"/*.yaml)" ] || same=0
[ "$(cat "$cloud" 2>/dev/null)" = "network: {config: disabled}" ] || same=0
present=("$networkd"/*.network "$networkd"/*.netdev)
staged=("$trial"/*)
[ ${#present[@]} -eq ${#staged[@]} ] || same=0
for file in "${staged[@]}"; do cmp -s "$file" "$networkd/${file##*/}" || same=0; done
if [ "$same" = 1 ]; then echo "network files unchanged"; exit 0; fi

if [ ! -d "$saved" ]; then
    mkdir -p -m 0700 "$saved" "$saved/netplan" "$saved/networkd"
    for file in "$netplan"/*.yaml; do cp -p "$file" "$saved/netplan/"; done
    for file in "${present[@]}"; do cp -p "$file" "$saved/networkd/"; done
fi
mkdir -p "$networkd" "$(dirname "$cloud")"
for file in "${staged[@]}"; do install -m 0644 "$file" "$networkd/${file##*/}"; done
for file in "${present[@]}"; do [ -e "$trial/${file##*/}" ] || rm -f "$file"; done
rm -f "$netplan"/*.yaml
echo "network: {config: disabled}" > "$cloud"
[ -n "$root" ] || systemctl -q enable systemd-networkd.service
echo "network files changed; used from the next boot, the running network is untouched"
