#!/bin/sh
ROOT=/data/packer_runs_1b
LOG=$ROOT/watchdog.log
while pgrep -f "run_packer_tier.sh" >/dev/null; do
  free=$(df --output=avail -B1G /data | tail -1 | tr -d ' ')
  if [ "$free" -lt 50 ]; then
    big=$(for c in $ROOT/*/; do echo "$(du -sb "$c" | cut -f1) $(basename "$c")"; done | sort -n | tail -1 | cut -d' ' -f2)
    echo "$(date -Is) free ${free}G < 50G: killing guests of $big" >> $LOG
    for p in $(pgrep -f "qemu-system-x86_64 -name paper.*runs_1b/$big/"); do kill -9 $p; done
    echo "$big" >> $ROOT/killed_for_disk.txt
    timeout 120 tail -f /dev/null
  fi
  timeout 30 tail -f /dev/null
done
