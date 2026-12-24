#!/bin/bash
# On the dev station: reboot the typer VM N times and check the firewall after each boot: reboot_proof.sh [N]
# Refuses while a campaign or a guest runs. Every line must read: firewall=active rules=closed cycles=0
# firewall_before_network=yes setup=[0 to change]
set -u
ssh malware-typer '! pgrep -f "malware_campaign.sh _[s]upervise" && ! pgrep qemu-system' >/dev/null || { echo "a campaign or guest is running, or the VM is not reachable" >&2; exit 1; }
for i in $(seq 1 ${1:-12}); do
  old=$(ssh malware-typer cat /proc/sys/kernel/random/boot_id)
  ssh malware-typer 'sudo -n systemctl reboot' 2>/dev/null
  for _ in $(seq 60); do sleep 4; new=$(ssh -o ConnectTimeout=4 malware-typer cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ -n "$new" ] && [ "$new" != "$old" ] && break; done
  ssh malware-typer 'for _ in $(seq 60); do s=$(systemctl is-system-running); [ "$s" != starting ] && [ "$s" != initializing ] && break; sleep 1; done
    fw=$(systemctl is-active corpus-firewall); h=$(sudo -n /usr/local/sbin/corpus-sandbox firewall 2>&1 && echo closed)
    cyc=$(sudo -n journalctl -b --no-pager | grep -ci "ordering cycle"); f=$(systemctl show -P ExecMainExitTimestampMonotonic corpus-firewall); n=$(systemctl show -P ActiveEnterTimestampMonotonic systemd-networkd)
    c=$(cd ~/projects/corpus && sudo -n ops/isolation/setup.sh --check | tail -1)
    echo "boot '$i' $(cut -c1-8 /proc/sys/kernel/random/boot_id) system=$s firewall=$fw rules=$h cycles=$cyc firewall_before_network=$([ $f -lt $n ] && echo yes || echo NO) setup=[$c]"'
done
