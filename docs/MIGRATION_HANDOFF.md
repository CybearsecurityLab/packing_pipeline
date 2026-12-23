# Handoff and restore guide: corpus analysis host ("debian", 10.100.99.69)

> **Update, 2026-12-23: the typer now runs on its own VM.** This file describes the old host and how
> to restore its data. For everything about running the typer, [ISOLATION.md](ISOLATION.md) is right
> where the two differ. What changed:
>
> | | Old host (below) | Now |
> |---|---|---|
> | Machine | `debian`, 10.100.99.69, Xen dom0, 352 GB | `malware-typer`, 10.0.3.10, Proxmox VM, 32 vCPU, 128 GB, 100 GB OS disk and about 920 GB `/data` |
> | System | Debian 12 | Ubuntu 24.04, no Xen |
> | Network | lab network, NAS and internet | VLAN 30 (802.1ad, MTU 1496); SSH in from 10.100.203.0/24; nothing out: no NAS, DNS or internet |
> | Setup | sections 3, 4 and 7 by hand | section 5 for the data, then `ops/isolation/setup.sh` |
> | Samples | read from the NAS | streamed to `/data/malware_zips` over SSH |
> | Containment | service account and bubblewrap | sandbox, required for every run |
> | QEMU path | `/data/determinism/qemu-det-fix` | `/data/qemu-runtime/det-fix`: same binary, repaired firmware links |
> | Settings | `.env` | `ops/campaign_scripts/malware_campaign.sh` |
> | Guests at once | 11 | 16 |
> | Classifier | up to 300 GB, nightly Rust | 12 GB limit, stable Rust |

Written 2026-12-09 when the vCenter cluster was decommissioned and work moved to Proxmox.
Audience: a new agent (Claude Code or human) rebuilding this machine from scratch.
Everything needed is in GitHub and in Box at `Box:vcenter_migration_2026-12-09/debian_corpus_host/`.
The source VM is deleted after this, so nothing on it can be recovered later.

This repo copy has the credentials removed. The Box copy has them in full.
Never commit it, or any of the secrets, to git.

---

## 0. TL;DR restore order

1. Create the Proxmox VM (section 3): 32 vCPU with CPU type `host`, 352+ GB RAM, a 250 GB OS disk and a 2 TB `/data` disk. Install Debian 12.
2. Create user `resbears` (<see Box handoff>, passwordless sudo). Install the packages (section 4).
3. Install rclone, restore `rclone.conf` from `01_secrets_env_keys_tokens.zip`, then download everything from Box (section 5).
4. Verify `SHA256SUMS.txt`, then extract every archive to `/` with its absolute paths kept (section 5).
5. Clone the repo from GitHub over the extracted copy, or check that the extracted `.git` matches origin (section 6).
6. Rebuild the toolchain: uv, Python venv, Rust nightly and `classifier_rs` (section 7).
7. Check the QEMU binary runs and that the plugin and snapshot identities match. Rebuild and recertify only if it doesn't run (section 8).
8. Run the smoke tests and one certified trace (section 9). Only then resume work (section 10).

---

## 1. What this machine was

| Item | Value |
|---|---|
| Hostname | `debian` |
| IP | 10.100.99.69/24 on `ens192` (vCenter VM). docker0 172.17.0.1 was unused. |
| OS | Debian GNU/Linux 12 (bookworm), kernel 6.1.0-27-amd64 |
| Virtualization | VMware VM (vCenter) running **Xen 4.19.2 as dom0**. Xen was built from source in `/opt/xen-4.19.2`. GRUB Xen cmdline: `dom0_mem=368640M,max:368640M dom0_max_vcpus=32 dom0_vcpus_pin=1 force-ept=1 ept=ad=0 hap_1gb=0 hap_2mb=0 altp2m=1 hpet=legacy-replacement smt=0` |
| CPU | Intel Xeon Silver 4316 @ 2.30 GHz, 32 vCPU. Under Xen PV, AVX/AVX2 are **hidden** from dom0. |
| RAM | 352 GB visible to dom0 (393 GB total in Xen) |
| Disks | `/` = sda1, 250 GB ext4. `/data` = sda3, 1.8 TB ext4, noatime, UUID 3870b78a-e1a4-4cb0-98af-f9e5e9ee071d. Swap partition plus a 34 GB `/data/swapfile`. |
| Main user | `resbears` (uid 1000), <see Box handoff>, sudo works without a password |
| Main repo | `/home/resbears/projects/corpus` -> https://github.com/CybearsecurityLab/packing_pipeline (private) |
| Submodule | `packers/` -> https://github.com/CybearsecurityLab/packers (private, Git LFS) |
| GitHub account | `AKOrojo`. The gh CLI token is in `~/.config/gh/hosts.yml`, scopes gist, read:org, repo. |
| NAS | SMB `//<NAS address, PACKER_NAS_SERVER in .env>/samples`, user `resbears`, password `<see Box handoff>`. **Not part of this VM.** It holds the malware sample sets (section 11). |

### Why Xen was there, and whether you need it

Xen and DRAKVUF (`/opt/drakvuf`, `/opt/pydrakvuf`, `/var/lib/drakrun`) were the **original** backend.
The current pipeline is **pure QEMU TCG emulation**: no KVM, no Xen, no nested virtualization. On Proxmox you do **not** need Xen.

You still need two Xen-era artefacts:
- the Windows kernel profile `/var/lib/drakrun/profiles/kernel.json`, which the plugin build reads (in `09_system_extra.zip`);
- the guest disk lineage, which ends in `/data/malware_runtime/base.qcow2`.

`label_malware_types.py` refuses to run on a Xen dom0 unless `MALWARE_ACCEPT_DOM0_RISK=1`. On a plain Proxmox guest the check doesn't fire, and the variable is harmless.

### Host quirk to forget, or watch for

AVX was hidden but glibc and coreutils still took AVX2 paths, so `wc`, and occasionally `pgrep | wc`, died with SIGILL. We counted with Python instead. On Proxmox with CPU type `host`, AVX is visible and this goes away.

---

## 2. Credentials and secrets

They are not in git. Every credential is written out verbatim in the Box copy of this file, `Box:vcenter_migration_2026-12-09/debian_corpus_host/00_HANDOFF_AND_RESTORE.md`, and the secret files are in `01_secrets_env_keys_tokens.zip` and `corpus.env` in the same Box folder.

---

## 3. Proxmox VM to create

> Written for the old memory needs. 128 GB is enough for 16 guests now; use Ubuntu 24.04. Keep CPU type `host` and `/data` at its path.

| Setting | Recommendation | Why |
|---|---|---|
| CPU | 32 vCPU, **type `host`** | QEMU was built with `-march=native` on an Ice Lake Xeon. `host` exposes the same ISA so the archived binaries run. A generic `x86-64-v2` type can SIGILL them. |
| RAM | 352 GB or more (384 GB ideal) | 11 guest slots × 4 GB, plus up to 21 classifiers capped at 48 GB each (RLIMIT_AS). The largest classifier jobs needed 192–300 GB alone. |
| Disk 1 | 250 GB, Debian root | Same as before. |
| Disk 2 | **2 TB or more**, mounted at `/data` (ext4, noatime) | Paths are absolute everywhere (qcow2 backing chains, `.env`, stamps). The data **must** live at `/data`. Campaigns generate up to about 1 TB of traces. |
| NIC | one, with access to the NAS <NAS address, PACKER_NAS_SERVER in .env> (or its replacement), GitHub and Box | |
| Nested virtualization | not needed | TCG only. |
| Swap | 32 GB or more | Before, there was a swap partition plus a 34 GB `/data/swapfile`. |

Install Debian 12 (bookworm), standard plus SSH. Create user `resbears` (uid 1000) with sudo and NOPASSWD (`echo 'resbears ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/resbears`).

---

## 4. Packages

> Now done by `ops/isolation/setup.sh`. The list below is for building QEMU or snapshots.

The exact original list is in `02_system_etc_root.zip`. `sysinfo/` (also uploaded) has `apt_manual.txt` (308 manually installed packages), `dpkg_selections.txt` and `dpkg_l.txt`. The quickest route on a fresh Debian 12:

```bash
sudo apt update
sudo xargs -a apt_manual.txt apt install -y --ignore-missing
# Minimum known to be needed if you'd rather go lean:
sudo apt install -y build-essential git git-lfs gh rclone p7zip-full zstd python3 python3-venv python3-pip \
  pkg-config libglib2.0-dev libpixman-1-dev ninja-build meson flex bison libslirp-dev libfdt-dev \
  libzstd-dev zlib1g-dev libcap-ng-dev libattr1-dev qemu-utils genisoimage xorriso libguestfs-tools \
  hivex smbclient cifs-utils jq
```

Tool versions that were in use:
- Python 3.11.2 (system), managed by **uv 0.11.28**: `curl -LsSf https://astral.sh/uv/install.sh | sh`
- Rust **nightly** rustc 1.102.0-nightly (2026-11-22), through rustup: `curl https://sh.rustup.rs -sSf | sh -s -- -y --default-toolchain nightly`
- gh CLI, rclone (any recent), 7-Zip (p7zip 16.02)

---

## 5. Download from Box and extract

Box folder: `Box:vcenter_migration_2026-12-09/debian_corpus_host/`

| File | Contents | Size (uncompressed) |
|---|---|---|
| `00_HANDOFF_AND_RESTORE.md` | this file | |
| `corpus.env` | a plain copy of `/home/resbears/projects/corpus/.env` | |
| `01_secrets_env_keys_tokens.zip` | .env files, rclone.conf, gh hosts.yml, Claude and Codex creds, .claude.json, .gitconfig, .gnupg, bash history, /etc/ssh, xrdp keys | small |
| `02_system_etc_root.zip` | full `/etc`, `/root` and `/boot/grub/grub.cfg` (reference) | ~ |
| `03_home_and_claude.zip.NNN` | all of `/home/resbears` except `projects/`, `.cache`, `.rustup`, the cargo registry and virtualenvs. Includes **`~/.claude` (memories, session transcripts, skills, plugins)**, `~/.codex`, `~/tools`, `.wine`, `.local`, and `Downloads/Win10_22H2_English_x64v1.iso` (the guest install ISO). | 10 GB |
| `04_projects.zip.NNN` | `/home/resbears/projects` including `.git`, the `packers` submodule, `empirical_results/` (minus raw traces), `.superpowers/` (gitignored scratch notes, ATTEMPTS.md) and untracked files | 17.5 GB |
| `05_vm_images.zip.NNN` | **Guest disks and snapshots**: every `*.qcow2` and `*.migstate` outside per-run work dirs. Includes `/data/malware_runtime/*`, `/data/determinism/base_*.qcow2`, all `/data/determinism/snap_*`, and `/data/packvm/*.qcow2`. | 60 GB |
| `06_qemu_builds.zip.NNN` | `/data/determinism/qemu-*` (patched sources **and** built binaries), `/data/determinism/vmarm/`, and every `paper_trace*.so` plugin build (including the certified `paper_trace.final1.so`) | 2 GB |
| `07_data_results.zip.NNN` | everything else under `/data` except raw traces and work disks: **EMBER verdicts** (`/data/ember2024/verdicts_1b`, `verdicts_vmarm`), logs, worklists, `failure_history*.tsv`, `/data/determinism/scripts`, the cert directories' metadata, packer run metadata (meta.json, classification.json, summaries), `neutral_payloads`, `benign_packed` | 6.8 GB |
| `08_opt.zip.NNN` | `/opt`: Xen 4.19.2 source and build, drakvuf, pydrakvuf | 6.4 GB |
| `09_system_extra.zip.NNN` | `/var/lib/drakrun` (**kernel profile and PDB cache**, drakrun volumes), `/etc/drakrun`, `/usr/local` (Xen and libvmi tools), `/var/log/xen` | 15.8 GB |
| `10_cert_traces.zip.NNN` | the backend **certification** traces and staged disks under `/data/determinism/cert*/` that the validation stamps point to | 9.9 GB |
| `EXCLUDED_FILES.tsv` | every file deliberately left out (size and path) | |
| `file_lists/*.list` | the exact file list behind each archive | |
| `SHA256SUMS.txt` | sha256 of every uploaded file | |
| `sysinfo/` | package lists, lscpu, fstab, partition table, systemd units, versions, git log | |

The `.zip.001`, `.zip.002`, … files are **raw 4 GB splits** of a single zip. 7-Zip reads them directly.

```bash
mkdir -p /data/restore && cd /data/restore
rclone copy "Box:vcenter_migration_2026-12-09/debian_corpus_host" . --transfers 4 -P
sha256sum -c SHA256SUMS.txt          # every line must say OK
# The archives store ABSOLUTE paths (7z -spf). Extract from / so files land where they were:
cd /
for z in /data/restore/01_*.zip /data/restore/02_*.zip; do sudo 7z x -spf -aoa "$z" -o/ ; done   # 02 = reference only, see below
for z in /data/restore/0[3-9]_*.zip.001 /data/restore/10_*.zip.001; do sudo 7z x -spf -aoa "$z" -o/ ; done
sudo chown -R resbears:resbears /home/resbears /data
```

**Do not blindly extract `02_system_etc_root.zip` over a fresh `/etc`.** Extract it to `/data/restore/old_etc` with `7z x 02_system_etc_root.zip -o/data/restore/old_root`, and copy only what you need: sudoers.d, fstab entries, grub only if you rebuild Xen, sshd host keys.

### What was NOT archived (regenerable), and how to get it back

From `EXCLUDED_FILES.tsv`, about 1.26 TB:
- **Raw traces**: `trace.jsonl`, `trace.jsonl.zst`, `vm.trace.*`, `*.trace.jsonl`, `dettrace.log`, and `.jsonl` files over 1 GB. That's 960 GB of `trace.jsonl` alone. Rerunning the run regenerates them: a rerun from the same snapshot gives the same events, apart from rare small differences in very long runs (see ISOLATION.md). The verdicts and classifications derived from them **are** archived.
- **Per-run disposable disks**: `work.qcow2`, `fixture.work.qcow2`, `run.qcow2`, `staged.qcow2` (except under `cert*`), `delivery.iso`.
- `/data/swapfile`, `.venv`, `.panda-venv`, `target/`, `__pycache__`, `~/.cache`, `~/.rustup`, the cargo registry, the agent git worktrees (their branches are on GitHub as `archive/*`).
- **EMBER raw feature dumps and the HF cache**, `/data/ember2024/raw` and `/data/ember2024/hf_cache` (65 GB). Re-download the HuggingFace dataset `joyce8/EMBER2024`. `/data/ember2024/download_win32.py` does this, and it is in `07_data_results`.
- **Malware binaries**: `/data/malware_zips` (33.8 GB, 44,740 zips), `/data/ember2024/binaries` (10.9 GB, 5,141 zips) and `/data/mb_batches`. These are **on the NAS** (section 11) and weren't put on Box.
- Dangling symlinks, listed in EXCLUDED_FILES.tsv with the suffix "(dangling symlink)".

---

## 6. Git

- Repo: https://github.com/CybearsecurityLab/packing_pipeline, branch `main`. At handoff the last commits were the migration commits on top of `8875d92`.
- Submodule `packers`: https://github.com/CybearsecurityLab/packers (Git LFS). Run `git submodule update --init` and `git -C packers lfs pull`.
- Archive branches pushed for safety:
  - `archive/speedups` (the `/data/determinism/wt-speed` worktree: plugin certification work);
  - `archive/worktree-agent-*` (4 old Claude agent worktrees);
  - `archive/stash-0-3a133e7` (the only stash: "WIP on main: 3a133e7 Document the per-packer run parameters…").
- Added at migration:
  - `ops/campaign_scripts/`: a copy of `/data/determinism/scripts` (all campaign driver scripts);
  - `ops/qemu_patches/qemu-*-src.patch`: the **uncommitted QEMU determinism modifications** in `/data/determinism/qemu-det{,-fix,-diag}-src` and `qemu-dbg-src`, against upstream QEMU `eca2c16212ef9dcb0871de39bb9d1c2efebe76be` (v11.1.0-rc0), including the new files `block/blkdet.c` and `include/block/blkdet.h`. `qemu-det-fix-src.patch` is the one behind the production binary.
  - `reports/` and `research_notes/`: the VM-detection evasion research report for QEMU TCG.
- Commit rules from the owner: **no `Co-Authored-By: Claude` or other attribution lines, and no code comments** unless asked. `docs/` is committed. `.superpowers/` is gitignored scratch.
- `.env` is gitignored. Never commit it.

To restore: either use the extracted `/home/resbears/projects/corpus` (it has `.git`), then `git fetch && git status`, or clone fresh and copy `.env` plus untracked results over it:

```bash
cd /home/resbears/projects
git clone --recurse-submodules https://github.com/CybearsecurityLab/packing_pipeline.git corpus
cd corpus && git -C packers lfs pull && cp /data/restore/corpus.env .env
```

The extracted copy is preferred, because `empirical_results/` and `.superpowers/` hold untracked data.

---

## 7. Toolchain rebuild

```bash
cd /home/resbears/projects/corpus
uv sync                                   # creates .venv from pyproject.toml + uv.lock
(cd classifier_rs && cargo build --release)   # produces classifier_rs/target/release/paper_core (used by packer-types classify-paper-trace)
uv run python -m pytest -q tests          # everything passes; two tests skip without a built classifier
```

---

## 8. QEMU, plugin, guest image: identities that matter

### Production backend (from `.env`)

```
MALWARE_QEMU=/data/determinism/qemu-det-fix/qemu-system-x86_64       # QEMU 11.0.90 (v11.1.0-rc0-dirty) + determinism patches
MALWARE_PLUGIN=/data/determinism/paper_trace.final1.so               # certified plugin, sha256 prefix 9b51dab0
MALWARE_INCOMING=/data/determinism/snap_quiet/booted.migstate        # booted guest RAM state ("quiet" guest)
MALWARE_BOOTED_BASE=/data/determinism/snap_quiet/booted.qcow2
MALWARE_TRACE_ARGS="--deterministic"                                 # icount shift=2, sleep=off profile
```

- VM arm (a second, "realistic" environment): plugin `/data/determinism/vmarm/paper_trace.vmarm.so`, snapshot `/data/determinism/snap_vmarm_quiet_dismiss/booted.{qcow2,migstate}`, launcher `guest_launcher_vmarm.dismiss.exe`.
- Guest: Windows 10 x64 22H2 (ISO archived), 2 vCPU, 4 GB, qemu64 CPU model, machine `pc-i440fx-5.2`, SeaBIOS, IDE disk and CD-ROM, no network. Samples are delivered on a CD/ISO and launched by the guest launcher service as `C:\Panda\sample.exe`. Defender is disabled offline in the image. VC++ 2010–2022 and DirectX 9–11 DLLs are preinstalled (`snap_redist` lineage).
- **qcow2 backing chains use absolute paths**:

  ```
  snap_quiet/booted.qcow2 -> base_quiet.qcow2 -> base_redist.qcow2 -> base_nodef.qcow2 -> /data/malware_runtime/base.qcow2
  snap_vmarm_quiet_dismiss/booted.qcow2 -> base_vmarm_quiet -> base_vmarm -> base_redist -> base_nodef -> /data/malware_runtime/base.qcow2
  ```

  Check with `qemu-img info --backing-chain -U /data/determinism/snap_quiet/booted.qcow2`. If you put files anywhere else, you must `qemu-img rebase -u -b <newpath> -F qcow2 …` every link. Just keep `/data`.
- **Certification is per exact binary hash.** `ops/qemu/backend_validation.json` (plus `.dismiss`, `.vmarm`, `.vmarm_dismiss`) pins the qemu, plugin, launcher, fixture, ntdll and kernel-profile hashes and the tracing parameters (icount_shift, icount_sleep, cpu_model, guest_smp). It also references the cert traces in `/data/determinism/cert_args/`, `cert_quiet_dismiss/`, `cert_vmarm4/` and `cert_vmarm_dismiss/`, which are restored from `10_cert_traces`. A run whose identity doesn't match is marked ineligible, and **everything silently comes back unresolved**. So:
  1. Use the archived binaries at their **original paths**. Don't rebuild the plugin (`-g` builds embed the path, so the sha changes).
  2. Check: `sha256sum /data/determinism/paper_trace.final1.so` must start with `9b51dab0`.
  3. Check QEMU runs: `/data/determinism/qemu-det-fix/qemu-system-x86_64 --version`. If it SIGILLs (a CPU without the build host's ISA), rebuild from `qemu-det-fix-src` with `cd /data/determinism/qemu-det-fix && ninja` (configure line below), then **recertify** with `ops/qemu/recertify_backend.sh` (see `docs/PACKER_RUN_PARAMETERS.md`, "Backend profiles").
     QEMU configure line:

     ```
     ../qemu-det-fix-src/configure --target-list=x86_64-softmmu --enable-plugins --disable-docs --disable-gtk --disable-sdl --disable-opengl --disable-spice --disable-vnc --disable-slirp --disable-curl --disable-gnutls --disable-libssh --disable-rdma --disable-cap-ng --disable-werror --enable-lto --disable-debug-info --extra-cflags='-O3 -march=native'
     ```

     A fresh source tree: `git clone https://gitlab.com/qemu-project/qemu.git && git checkout eca2c16212ef9dcb0871de39bb9d1c2efebe76be && git apply ops/qemu_patches/qemu-det-fix-src.patch`.
  4. The plugin build is `ops/qemu/build_plugin.sh`. It needs `KERNEL_PROFILE=/var/lib/drakrun/profiles/kernel.json` (from `09_system_extra`) and the QEMU build dir.
- Determinism background: see Claude memories `qemu-determinism-sources`, `qemu-icount-boot-lottery`, `quiet-guest-snapshot` and `defender-blocks-snapshot-delivery`. There were 6 host-time leaks fixed by the det build plus `blkdet`. Use `-icount shift=2`, never `shift=auto`.

---

## 9. Smoke checks after restore

```bash
cd /home/resbears/projects/corpus
sh ops/qemu/smoke_marker.sh                 # boots a 512-byte fixture, verifies the guest-marker path (seconds)
uv run packer-types --help                  # sanity check of the venv
# One real certified trace on a known sample, and compare its verdict with the archived one:
set -a; . ./.env; set +a
export MALWARE_WORKLIST=/data/ember2024/retry_mem_cert.jsonl MALWARE_VERDICTS=/tmp/verify_verdicts MALWARE_LOCAL_MIRROR=/data/ember2024/binaries
# (MALWARE_LOCAL_MIRROR needs the EMBER binaries back from the NAS first; see section 11)
uv run python ops/qemu/label_malware_types.py run
```

The verdict for `5869f52973…` should be `dynamic TYPE_VI-F`, matching `/data/ember2024/verdicts_1b`.

---

## 10. Project state at handoff (2026-12-09)

### Benign packer campaign: COMPLETE

105 of 105 conditions typed. Labels are in `manifest/type/empirical_types_*.yaml`, and the reports are in `docs/PACKER_TYPE_LABELS.md`, `docs/EMPIRICAL_TYPE_RESULTS.md` and `docs/PACKER_RELABEL_2026-11.md`. Per-packer budgets and parameters are in `docs/PACKER_RUN_PARAMETERS.md`.

### EMBER 2024 campaign: COMPLETE, no infrastructure failures left

- Driver: `/data/determinism/scripts/ember_gated.sh` (also in `ops/campaign_scripts/`). Log: `/data/ember2024/ember_gated.log`.
- Certified lane (1B instruction budget, trace tap), `/data/ember2024/verdicts_1b`, 5,080 samples:

  | Outcome | Samples |
  |---|---|
  | dynamic | 4,242 |
  | unresolved | 774 |
  | truncated image | 35 |
  | crashed | 22 |
  | would not launch | 7 |

- VM arm on the untyped samples, `/data/ember2024/verdicts_vmarm`, 690 samples:

  | Outcome | Samples |
  |---|---|
  | unresolved | 656 |
  | crashed | 23 |
  | dynamic | 11 |

  By arm comparison: genuine_no_unpacking 297, inconclusive 180, virtualization_suspected 157, evasion_confirmed 57.
- Four samples needed huge classifier memory (a hashbrown table at 2^31 buckets). They were finished one at a time with `MALWARE_CLASSIFY_MEM_GB=300`.
- The full narrative is in `docs/LESSONS_LEARNED_PACKER_CAMPAIGN.md` §§1–11. **Keep this doc updated with every new finding** (standing owner instruction).

### Malware campaign: full run NOT STARTED, waiting for the owner's go-ahead

> 2026-12-23: the samples are on the typer and a pilot was approved. Run it as in ISOLATION.md,
> "Running the campaign". The instructions below are the old way.

- Worklist: `empirical_results/malware/worklist.jsonl` (25,820 rows, all Win32 x86 packed). Sources are NAS `flat_zip_malware` (18,506) and `dike_dataset` (7,314).
- Copies for the loop-profiler agent are on the NAS at `//<NAS address, PACKER_NAS_SERVER in .env>/samples/loop_profiler_runs/malware_worklist.{next,arch,added_since_19144}.jsonl`.
- Run it the same way as EMBER: `label_malware_types.py run` with the `.env` settings. Use `ember_gated.sh` as the template for the certified lane, then a `--rerun-failed` pass (it only re-queues failures **at startup**), then the VM arm with `--from-untyped`. **Chain every follow-up step in one driver script.** EMBER sat idle for 41 h because nothing was chained after it.
- `.env` throughput settings: MALWARE_JOBS=32, GUEST_SLOTS=11, BOOT_SLOTS=11, CLASSIFY_SLOTS=21, CLASSIFY_MEM_GB=48, CLASSIFY_TIMEOUT=14400, REPS=1. That gives about 38–39 samples/h. CPU was about 75% used and RAM about 30%. About 14 guest slots would be about 25% faster, but the owner never approved it.

### Decisions still pending with the owner

1. Relabel VM-arm `evasion_confirmed` without any evasion signal as `environment_divergence`. These 57 are mostly NSIS and launch-context differences (`compare_arms.py`). It's computed from stored data, with no re-tracing.
2. Build a separate *debug* plugin to diagnose `mapped_file_failures` trace loss (about 2% of runs). The first replay sample is `3a03ef1bf1…`. Never change the certified plugin mid-campaign.
3. Start the malware campaign.

### Other open items

- Record per-sample Type distributions for the boundary packers (WinUpack, Amber).
- Fix the line endings of Themida's `custom_vms/*.vm` in the packers repo (`-text` gitattribute).

### Code changes from the last stretch, all on main

- `ops/qemu/run_trace.py` `_quit_and_wait` (commit 6f9ce94): after a QMP graceful quit, wait up to `PAPER_QUIT_FLUSH_SECONDS` (300) before terminate. This fixed lost summaries (rc -15).

---

## 11. Malware samples and the NAS

- NAS `//<NAS address, PACKER_NAS_SERVER in .env>/samples` (SMB, credentials in section 2) holds:
  - `flat_zip_malware/` (46,725 zips), mirrored locally in `/data/malware_zips`;
  - `ember2024_testset/binaries` (the 5,141 EMBER test zips, uploaded by `ops/qemu/mb_upload_nas.py`; see `/data/ember2024/uploaded.jsonl`);
  - `dike_dataset`;
  - `loop_profiler_runs/`.
- These were **not** copied to Box. If the NAS is also being decommissioned, copy them first (ask the owner).
- For the typer VM see ISOLATION.md, "Sample delivery": it cannot reach the NAS, and names with non-ASCII characters need a mount with `iocharset=utf8`. On a machine with NAS access, use `ops/qemu/mirror_malware_local.py` (to `/data/malware_zips`). For EMBER, copy `//<NAS address, PACKER_NAS_SERVER in .env>/samples/ember2024_testset/binaries` to `/data/ember2024/binaries`.
- Python SMB access uses `smbprotocol` / `smbclient` (`smbclient.register_session("<NAS address, PACKER_NAS_SERVER in .env>", username=..., password=...)`); see `empirical_types/nas.py`. Load creds with `set -a && source .env && set +a`.

---

## 12. Claude Code continuity

- `~/.claude` is restored from `03_home_and_claude`. The project memory lives at `~/.claude/projects/-home-resbears-projects-corpus/memory/` (index `MEMORY.md`, 17 memory files). The directory name encodes the project path, so **keep the repo at `/home/resbears/projects/corpus`** or the memories won't load. Session transcripts (`*.jsonl`) are in the same folder.
- Project instructions: `CLAUDE.md` in the repo (context-mode routing rules).
- Owner preferences (also in the memories): no Claude co-author or attribution in commits, no code comments, measure variance before claiming a fix, keep the lessons-learned doc updated, give hypotheses to the attempts log `.superpowers/ATTEMPTS.md` first. Treat the owner's email as private. Never store tokens the owner pastes in chat.
- Recurring 4-hour EMBER check-in: it was a session-only cron and dies with the old VM. Don't recreate it. EMBER is finished.
- Cross-session peer: a "loop-profiler" agent on another machine consumed the malware worklists on the NAS. Its archive is in `Box:loop_profiler_archive_20261209`. The sibling migration folder `Box:vcenter_migration_2026-12-09/` also holds other hosts' archives (ansible, fog, ml_compiled_malware…). They aren't part of this host.

---

## 13. Gotchas learned the hard way (short list; the full list is in the lessons doc and memories)

- **Orphaned QEMUs starve later boots.** Retry loops must `setsid` and kill the whole process group (memory `qemu-orphan-death-spiral`).
- Never rebuild a live plugin `.so` in place. Install by rename, or running QEMUs SIGBUS.
- `pgrep -f <script>` matches the launching shell's own command line. Wait on a PID (`kill -0 PID`) instead.
- `--rerun-failed` only re-queues failures at runner startup. Failures during a pass need a second pass.
- Classifier memory: `MALWARE_CLASSIFY_MEM_GB` is an RLIMIT_AS cap. Rare huge traces need 192–300 GB with `MALWARE_CLASSIFY_SLOTS=1`.
- The NSIS launch args `/S /NCRC` apply only when the file really contains the `\xef\xbe\xad\xdeNullsoftInst` block.
- Windows Defender in a base image hangs malware delivery. The images have it disabled offline.
- A snapshot taken right after boot is busy. Use the "quiet" snapshots (1 h post-boot).
