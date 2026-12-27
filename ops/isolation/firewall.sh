#!/bin/bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ops/isolation/firewall.sh --admin NET [--dns IP] [--ntp IP] [--nas IP] [--web] [--print|--keep]
       sudo ops/isolation/firewall.sh --remove

  --admin NET  network allowed to reach SSH, for example 192.0.2.0/24
  --dns IP     resolver this VM may use
  --ntp IP     time server this VM may use
  --nas IP     SMB server this VM may use; leave out while samples run
  --web        allow outgoing HTTP and HTTPS; for installs and updates only
  --print      show the rules and stop
  --keep       keep the rules across reboots; without it they are undone after 3 minutes

Apply once without --keep, open a second SSH session to prove you still get in, then use --keep.
USAGE
}

admin="" dns="" ntp="" nas="" web=0 mode=trial
while [ $# -gt 0 ]; do
    case "$1" in
        --admin) admin=$2; shift 2 ;;
        --dns) dns=$2; shift 2 ;;
        --ntp) ntp=$2; shift 2 ;;
        --nas) nas=$2; shift 2 ;;
        --web) web=1; shift ;;
        --print) mode=print; shift ;;
        --keep) mode=keep; shift ;;
        --remove) mode=remove; shift ;;
        *) usage >&2; exit 2 ;;
    esac
done
unit=/etc/systemd/system/corpus-firewall.service
rules=/etc/corpus-firewall.nft
if [ "$mode" = remove ]; then
    systemctl disable --now corpus-firewall.service 2>/dev/null || true
    nft delete table inet corpus 2>/dev/null || true
    rm -f "$unit" "$rules"
    systemctl daemon-reload
    exit 0
fi
for value in "$admin" "$dns" "$ntp" "$nas"; do
    [[ $value =~ ^[0-9./]*$ ]] || { echo "not an IPv4 address or network: $value" >&2; exit 2; }
done
[ -n "$admin" ] || { usage >&2; exit 2; }

ruleset() {
    cat <<NFT
table inet corpus
delete table inet corpus
table inet corpus {
    chain input {
        type filter hook input priority 0; policy drop;
        iif lo accept
        ct state established,related accept
        ct state invalid drop
        icmp type echo-request ip saddr $admin accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        ip saddr $admin tcp dport 22 accept
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
    chain output {
        type filter hook output priority 0; policy drop;
        meta skuid 61184-65519 counter log prefix "corpus-sandbox-out " flags skuid reject
        oif lo accept
        ct state established,related accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
        udp sport 68 udp dport 67 accept
        ip daddr $admin tcp sport 22 accept
$([ -z "$dns" ] || echo "        ip daddr $dns meta l4proto { tcp, udp } th dport 53 accept")
$([ -z "$ntp" ] || echo "        ip daddr $ntp udp dport 123 accept")
$([ -z "$nas" ] || echo "        ip daddr $nas tcp dport 445 accept")
$([ "$web" = 0 ] || echo "        tcp dport { 80, 443 } accept")
        limit rate 30/minute burst 30 packets log prefix "corpus-out " flags skuid
        counter reject with icmpx admin-prohibited
    }
}
NFT
}

if [ "$mode" = print ]; then ruleset; exit 0; fi
staged=$(mktemp)
trap 'rm -f "$staged"' EXIT
ruleset > "$staged"
nft -c -f "$staged"
systemctl stop corpus-firewall-undo.timer 2>/dev/null || true
if [ "$mode" = trial ]; then
    systemd-run --quiet --collect --unit=corpus-firewall-undo --on-active=180 /usr/sbin/nft delete table inet corpus
    nft -f "$staged"
    echo "active for 3 minutes; test a new SSH session, then repeat with --keep"
    exit 0
fi
staged_unit=$(mktemp)
trap 'rm -f "$staged" "$staged_unit"' EXIT
cat > "$staged_unit" <<UNIT
[Unit]
Description=Corpus VM firewall
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $rules
ExecStop=/usr/sbin/nft delete table inet corpus

[Install]
WantedBy=sysinit.target
UNIT
if cmp -s "$staged" "$rules" && cmp -s "$staged_unit" "$unit" && systemctl -q is-enabled corpus-firewall.service \
        && systemctl -q is-active corpus-firewall.service && nft list table inet corpus >/dev/null 2>&1; then
    echo "firewall unchanged"
    exit 0
fi
install -m 0644 "$staged" "$rules"
install -m 0644 "$staged_unit" "$unit"
systemctl daemon-reload
systemctl reenable corpus-firewall.service >/dev/null 2>&1
systemctl restart corpus-firewall.service
echo "active and kept across reboots"
