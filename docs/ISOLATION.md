# Isolation of malware runs

## What the old host gave, and what it did not

QEMU ran **in dom0**, Xen's privileged domain. Xen was there for DRAKVUF, the earlier backend. It never sat between QEMU and the host, so it contained nothing: an escape landed in the domain that controls the hypervisor.

| Layer | Old host | Plain QEMU on the new VM | With this sandbox |
|---|---|---|---|
| CPU | emulated (TCG), no KVM | same | same |
| Guest network | none (`-net none`) | same | same |
| Account | `malwarerun`, shared by all runs | none unless created | a new throwaway user per process group (`DynamicUser`) |
| Files | bubblewrap view | bubblewrap **fails** on Ubuntu 24.04 (AppArmor blocks unprivileged user namespaces) | empty root; only `/usr`, the named files and one writable directory |
| Host network | own namespace | same as the row above | own namespace, `AF_UNIX` sockets only, AppArmor, firewall |
| System calls | all allowed (this QEMU has no `-sandbox`) | all allowed | allowlist; no `io_uring`, `bpf`, `ptrace`, namespaces or mounts |
| Capabilities | none | none | none, `NoNewPrivileges` |
| Memory, tasks, time | none for QEMU | none | hard limits per run and for all runs together |
| Unzip, classifier, evasion analysis | ran as the operator, with NAS password and home readable | same | same sandbox as QEMU |
| Post-run guest disk (VM arm) | mounted **on the host as root** | same | read by user-space tools inside the sandbox |
| Around all of it | nothing | Proxmox KVM boundary | Proxmox KVM boundary |

QEMU's surface today: IDE disk, IDE CD-ROM, VGA and chipset emulation, one monitor socket, the trace FIFO, and the plugin. It has no network card, USB, shared folder or host device.

Adding QEMU's own `-sandbox` would need a new QEMU build, because this one was compiled without it. That changes the pinned hash and voids the certification. The system-call filter is therefore applied from outside.

## How a run works

1. **Fetch** (trusted, network): `ops/qemu/mirror_malware_local.py` copies password-protected zips to the local mirror.
2. **Run** (untrusted, no network): `label_malware_types.py run` never contacts the NAS. A missing zip becomes `failed:not_mirrored`.
3. For each sample, separate sandboxes unzip it, run QEMU, compress the trace, and classify it. The zip is opened only then. The scratch mount is `noexec`.
4. Each sandbox writes to its own directory. The runner opens results without following links, checks type and size, and deletes everything afterwards.

The first process in every sandbox is `guard.py`. It checks user, capabilities, system-call filter, AppArmor label, network and visible files, and starts the real command only if all are right. The runner refuses to start if the sandbox is missing, outdated, inactive, or cannot load QEMU's libraries (including those in `/usr/local/lib`).

`CORPUS_SANDBOX` is the one switch. Unset or `1` means required. `0` brings back the old bubblewrap path, for the old host only.

## Install

```bash
sudo apt install apparmor zstd p7zip-full ntfs-3g qemu-utils xorriso python3-hivex
uv python install 3.13
(cd classifier_rs && cargo build --release)
sudo ops/isolation/install.sh --operator resbears
# log out and in once
python3 ops/isolation/selftest.py --qemu /data/qemu-runtime/det-fix/qemu-system-x86_64 \
    --plugin /data/determinism/paper_trace.final1.so
```

Run the installer again after changing the classifier or anything in `ops/isolation`; until then the runner refuses to start. `--uninstall` removes it.

The runner also needs `MALWARE_TRACE_TAP=1`, `MALWARE_INCOMING` and `MALWARE_BOOTED_BASE`. Without a RAM snapshot, staging mounts guest disks on the host as root, so that path is refused.

Restored QEMU builds have lost their firmware links, because the archive stored each link as a small text file. Make a repaired runtime copy once and use it everywhere; the binary is identical, so its certified identity is too:

```bash
python3 ops/qemu/copy_qemu_runtime.py /data/determinism/qemu-det-fix /data/qemu-runtime/det-fix
```

To re-certify, install `python3-hivex` and run `ops/campaign_scripts/recert_det.sh` or `recert_vmarm.sh`. Both trace the fixture in the sandbox, write only to a new directory under `/data/recert`, and never change a stamp.

## Firewall inside the VM

```bash
sudo ops/isolation/firewall.sh --admin ADMIN_NET --dns RESOLVER          # 3-minute trial
sudo ops/isolation/firewall.sh --admin ADMIN_NET --dns RESOLVER --keep   # while samples run
```

No time server is needed. Guest time comes from the instruction count, and the VM reads its clock from Proxmox at boot. Reboot it before installs if the clock has drifted, because TLS checks dates.

Add `--nas IP` while mirroring and `--web` while installing, and drop both before running samples. Incoming traffic is SSH from the admin network only. Sandbox users are rejected first, even though they have no network to begin with. Outside the VM, block it from the management network, the NAS during runs, and other VMs.

## Moving the VM to another network

`network.sh` writes one netplan file for the next boot and removes all others, including old static routes. The rules in `firewall.sh` name no interface and do not depend on the MTU.

```bash
sudo ops/isolation/network.sh --address ADDRESS/24 --gateway GATEWAY --dns RESOLVER --mtu 1496
sudo ops/isolation/firewall.sh --admin ADMIN_NET --dns RESOLVER          # trial; test a second SSH login
sudo ops/isolation/firewall.sh --admin ADMIN_NET --dns RESOLVER --keep
sudo poweroff                                                            # then move the network card
```

If the VM does not come up, log in on the Proxmox console and run `network.sh --undo` or `firewall.sh --remove`. Installs and updates need `--web` and the same opening in the router.

## Accuracy after sandboxing

The sandbox does not change QEMU, the plugin, the snapshot, the launcher or any QEMU option that the guest can see. Only host file paths differ. With `--deterministic`, guest time comes from the instruction count and disk completions have a fixed virtual delay, so host speed does not reach the guest.

What can change is whether a run finishes: a memory limit or host timeout ends it early. That gives a `failed:` verdict, never a different Type. The CPU limit is three cores, above what one single-threaded guest uses.

Check it in this order, with benign inputs first:

1. **Certification fixture** (benign, known answer): its trace must match the stamp's expectations.
2. **Known answer**: re-run benign packed samples that already have a certified Type. Type, layers and frames must match.
3. **Repeat agreement**: run each sample twice (`MALWARE_REPS=2`). `events_sha256` in `rep_diag` must be equal. It ends at the stop marker. Do not use `trace_sha256` for this: it also covers what the guest did until the host stopped it.
4. **Old against new**: `python3 ops/isolation/compare_verdicts.py OLD_DIR NEW_DIR` lists every difference.

## Accuracy and speed measured on the new VM (December 2026)

32 vCPU, 128 GB RAM, sandbox on, benign packed samples only, compared with the old host's archive.

- **Labels:** 13 of 13 samples (TYPE_I to IV, V-F, VI-B, VI-F and one without unpacking) gave the archived Type, layers and frames in every run.
- **Events:** for the 12 samples at the 100M budget, every event counter equals the archive and both repetitions have the same `events_sha256`. Two of them reproduce the archived trace file byte for byte.
- **TYPE_V-F sample** (102M events, ends by idle): same executed blocks, 202 more writes than the archive. In 5 of 50 runs here it recorded 40 fewer writes than in the others. Type, layers and frames never changed. The cause of either difference is not known.
- **Whole-machine counters** differ slightly from the old host in runs that reach the guest budget, by the same amount in every run. The delivery CD tool version and the time zone are ruled out; the cause is not known. The archive itself varies in three launcher-marker counters for 58 of 207 payloads.
- **Cold boots do not repeat.** Two boots with the same disk and the same fixed start time gave different process ids and event counts. The cause was not isolated. Labels do not depend on it, because every sample resumes a saved RAM snapshot. The certification fixture does cold-boot, so judge it by its checks (`validated`, all tiers), never by its hash. A rebuilt snapshot is a different guest: keep the snapshot files, and re-check known answers after replacing one.
- **Speed:** 336 s for one guest at the 100M budget and 344 s for each of 24. The TYPE_V-F sample took 2,805 s with 16 guests, against 4,390 to 4,450 s on the old host.
- **Memory:** 3.7 to 4.2 GB per guest at the 100M budget, near 7 GB at the 1B budget and in cold boots.
- **Throughput:** about 60 to 95 samples/h with 16 guests at the 1B budget, scaled from the EMBER timings (mean 1,048 s per guest). Plan with 60.

## What remains

- A kernel bug reachable through the allowed system calls would reach the VM's kernel. The Proxmox boundary is then the last line. Keep the kernel updated and use nothing else on this VM.
- The operator account can use sudo and read `.env`. It handles only names, sizes and JSON from the sandbox, but it is trusted. Do not keep other credentials on this VM.
- Deleting a file does not erase its blocks. Put the scratch on an encrypted disk if that matters.
