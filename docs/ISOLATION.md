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

1. **Deliver** (trusted): the password-protected zips are streamed to `/data/malware_zips` over SSH, see [Sample delivery](#sample-delivery). The VM never contacts the NAS.
2. **Run** (untrusted, no network): `label_malware_types.py run` never contacts the NAS. A missing zip becomes `failed:not_mirrored`.
3. For each sample, separate sandboxes unzip it, run QEMU, compress the trace, and classify it. The zip is opened only then. The scratch mount is `noexec`.
4. Each sandbox writes to its own directory. The runner opens results without following links, checks type and size, and deletes everything afterwards.

The first process in every sandbox is `guard.py`. It checks user, capabilities, system-call filter, AppArmor label, network and visible files, and starts the real command only if all are right. The runner refuses to start if the sandbox is missing, outdated, inactive, or cannot load QEMU's libraries (including those in `/usr/local/lib`).

`CORPUS_SANDBOX` is the one switch. Unset or `1` means required. `0` brings back the old bubblewrap path, for the old host only.

## Set up or check the VM

One script does the whole setup on Ubuntu 24.04: packages, Python environment, classifier, QEMU copy, sandbox, network, firewall and self-test. Each step looks first and changes only what is wrong, so a second run changes nothing. It never starts a sample and never deletes samples, results or snapshots.

Before the first run: mount `/data` from `/etc/fstab`, restore `/data/determinism` and `/data/malware_runtime` (see [MIGRATION_HANDOFF.md](MIGRATION_HANDOFF.md)), and install `uv` and Rust for the operator.

```bash
sudo install -m 0644 ops/isolation/typer.conf.example /etc/corpus-typer.conf   # then fill it in
sudo ops/isolation/setup.sh --check    # only says what it would change; exit code 1 if anything
sudo ops/isolation/setup.sh
```

After the first run, log out and in once (new group) and reboot (network). Run it again after changing the classifier or anything in `ops/isolation`; until then the campaign refuses to start. It refuses to replace the sandbox while samples run, and refuses the firewall if your own login comes from outside `ADMIN_NET`.

The steps can also be run alone:

| Script | Does | Undo |
|---|---|---|
| `install.sh` | sandbox, AppArmor profile, limits, `noexec` scratch | `--uninstall` |
| `network.sh` | systemd-networkd files for the next boot | `--undo`, then reboot |
| `firewall.sh` | nftables rules; without `--keep` a 3-minute trial | `--remove` |
| `selftest.py` | 42 checks that the sandbox really confines | |

The installer keeps the two Python wheels it needs in `/var/cache/corpus-sandbox`, checked against `uv.lock`, so a reinstall works with the firewall closed.

Restored QEMU builds have lost their firmware links, because the archive stored each link as a small text file. `setup.sh` makes a repaired copy in `/data/qemu-runtime/det-fix` and checks QEMU and the plugin against the certified hashes. The binary is identical, so its certified identity is too.

To re-certify, run `ops/campaign_scripts/recert_det.sh` or `recert_vmarm.sh`. Both trace the fixture in the sandbox, write only to a new directory under `/data/recert`, and never change a stamp.

## Network and firewall

The VM has one card on the trunk and tags its own traffic: VLAN 30, 802.1ad, MTU 1496. Netplan cannot do 802.1ad, so `network.sh` writes systemd-networkd files.

| Direction | Allowed |
|---|---|
| In | SSH and ping from `ADMIN_NET` |
| Out | answers to those connections, nothing else |
| NAS | not reachable, and it stays that way |
| DNS | closed; no resolver is configured either |
| Time server | not needed |
| Sandbox users | rejected before every other rule, even though they have no network at all |

**Why no DNS:** guests have no network card, sandbox processes have an empty network namespace, and the runner contacts nobody.

**Why no time server:** guest time comes from the instruction count, and the VM reads its clock from Proxmox at boot. Reboot before installs if the clock has drifted, because TLS checks dates.

**Two barriers.** The router blocks this network as well: its rules for the NAS and for DNS from 10.0.3.0/24 are switched off, so only answers to SSH from the dev station pass. If the firewall inside the VM is missing, nothing is open to the outside.

**Watched during a campaign.** Every 5 seconds the runner asks the root-owned sandbox helper whether the loaded rules still let nothing out but SSH answers (`corpus-sandbox firewall`). It looks at the rules in the kernel, not at the service. If the table is gone, a rule was added, or the check itself fails:

1. All guests are stopped.
2. Samples in flight get no verdict.
3. The campaign waits, and `status` says so. Repair with `sudo ops/isolation/setup.sh`.
4. Once the rules are right again, it continues by itself and runs those samples from the start.

A campaign does not start without these rules either, also not while DNS, web or NAS access is open for an install.

Every rejected outgoing packet is counted and logged with the user that sent it. On an idle or working VM both counters stay at 0, so any other value deserves a look:

```bash
sudo nft list chain inet corpus output | grep counter
sudo journalctl -k | grep 'corpus-.*OUT='       # corpus-sandbox-out: from a sandbox; corpus-out: anything else
```

### Installs and updates

Stop the campaign first. The router must allow the same for that time: DNS (rule 33) and the web ports. Switch both off again afterwards.

```bash
sudo ops/isolation/firewall.sh --admin ADMIN_NET --dns RESOLVER --web --keep
sudo resolvectl dns typer30 RESOLVER         # until the next boot
# ... install ...
sudo ops/isolation/setup.sh                  # closes everything again
```

`setup.sh` turns off the automatic updates, because they cannot work behind this firewall. Update by hand between campaigns.

If the VM does not come up, log in on the Proxmox console and run `network.sh --undo` and reboot, or `firewall.sh --remove`.

## Sample delivery

Samples go NAS → controller → dev station (pipe only) → typer. They stay in their password-protected zips the whole way and are opened only in the typer's sandbox.

1. **Mount the share with UTF-8 names**, read-only, on the controller. Without `iocharset=utf8` Linux shows every character outside Latin-1 as `?` and cannot open those files; 120 samples looked missing for that reason. The option needs the kernel module `nls_utf8` (on Ubuntu in `linux-modules-extra-$(uname -r)`).

   ```bash
   sudo mount -t cifs //NAS/samples /mnt/qnap_utf8 -o ro,vers=3.0,iocharset=utf8,credentials=FILE
   ```

2. **Deliver and check** from the dev station. The script matches by exact name, streams what is missing or different, and compares SHA-256 file by file on both sides:

   ```bash
   ops/campaign_scripts/deliver_samples.sh CONTROLLER /mnt/qnap_utf8/loop_profiler_runs/malware_worklist.jsonl
   CHECK=1 REFERENCE=hashes.jsonl ops/campaign_scripts/deliver_samples.sh CONTROLLER WORKLIST   # compare only
   ```

   `REFERENCE` is a list of known hashes, one JSON `[zip_file, sha256]` per line; without it the controller reads every zip again. The worklist is copied last and only if every file is equal, so its presence means the delivery is complete.

Never match by `?` patterns, because several files share the same pattern. Never compare one checksum over the output of parallel jobs: its order is random, and equal files then look different.

`ops/qemu/mirror_malware_local.py` still copies straight from the NAS, but not from this VM.

## Running the campaign

All settings are in `ops/campaign_scripts/malware_campaign.sh`: certified lane, 1 repetition, 1 billion sample instructions, 16 guests. No `.env` is needed.

```bash
C=ops/campaign_scripts/malware_campaign.sh
$C prepare           # hash, size and kind of every sample, read in the sandbox; writes the lists
$C start pilot       # /data/malware_campaign/pilot.jsonl, 50 samples
$C start full        # everything, in a fixed random order
$C status full       # progress, outcomes, samples per hour, expected end, memory, disk
$C stop              # clean stop; "start" continues where it was, also after a reboot
$C report full       # every sample with its outcome and reason; disagreements with the packer table
$C labels full       # labels_full.csv: one row per sample, typed or not, with the reason
RERUN=1 $C start full   # once at the end: failed samples again
```

- **Order:** random with a fixed seed that depends only on the sample names, so a partial result is representative of the whole list.
- **Identity:** `zip_file` identifies a sample. Verdicts are named by its hash. Names from before December 2026 used the first 40 characters of the sample name; in this worklist 70 samples would have shared a file with another one.
- **Files that may not start:** the header is only a hint. A file whose sections end beyond the file, or whose header looks wrong, is a *suspect*. At the start of a run the guest's own Windows is asked about all suspects at once: `ops/qemu/start_probe.c` creates each process suspended, notes the error code and ends it, so none of the file's code runs. Files that Windows refuses end as `does_not_start:<Windows error>`; the others run normally. Every batch carries one file that must start and one that must fail; if either answer is wrong, the batch does not count. Answers are kept in `start_tests.jsonl` per guest image.
- **Cleaned worklist:** `$C clean` writes three new files next to the worklist, which itself is never changed: `.cleaned` (everything except defective files, with `start_check` = `header_ok`, `starts`, `pending` or a refusal), `.pending` (suspects without an answer yet) and `.excluded` (Windows calls the file itself defective, usually error 193; with reason, size, expected size and error code). A refusal that can depend on the guest, such as 14001, stays in `.cleaned` as `refused_by_this_guest:<code>`.
- **Duplicates:** `prepare` keeps one row per SHA-256 in `full.jsonl` and lists the others in `duplicates.jsonl`. The current worklist has none.
- **What a verdict checks:** the hash of the unpacked sample must equal the inventory, otherwise `failed:sha256_mismatch`.

Fetch results from the dev station. Treat them as untrusted data, because they come from the machine that ran the malware:

```bash
ops/campaign_scripts/pull_results.sh DEST    # small text files only; no links, samples or traces
```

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
