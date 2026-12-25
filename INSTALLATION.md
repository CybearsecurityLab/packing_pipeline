# Installation Guide

How to set up the machines that pack the corpus: `manifest/packer_corpus.yaml` has 107 packers, 77 command line packers with 218 modes and 30 GUI packers.

| Machine | Packs | Setup |
|---|---|---|
| **Windows 10/11 x64** (needed) | everything; PEzor through WSL | [`ops/setup_windows_packer.ps1`](ops/setup_windows_packer.ps1), sections 1 to 4 |
| **Linux, Ubuntu 26.04** (optional helper) | PEzor and the UPX ultra-brute modes, the slowest part of a full run | [`ops/setup_linux_packer.sh`](ops/setup_linux_packer.sh), section 5 |

Both scripts can be run again at any time. They skip what is finished, repair what is not, and end with a check of every part. To only check, use `-Check` (Windows) or `--check` (Linux).

GUI packers need real Windows with a desktop. Do not use Wine: nobody has checked that it gives the same files.

For the Linux QEMU host that labels Types I to VI, see [`docs/AUTOMATIC_LABELING.md`](docs/AUTOMATIC_LABELING.md).

---

## 1. Windows: What the Machine Needs

- **OS:** Windows 10 or 11 x64. The published corpus was packed on Windows 11 Pro.
- **Desktop:** a logged-in, unlocked session with a 1920x1080 screen at 100 % scaling. The 30 GUI packers drive real windows; leave mouse and keyboard alone while they run.
- **CPU / RAM:** at least 8 logical CPUs and 16 GB RAM. For a full run use 24 or more CPUs and 48 GB or more: UPX brute force, BeRo and Petite need up to 2.5 GB for one large file.
- **Disk:** at least 1 TB free for the 216 originals in all modes. A second volume is best; it may be mounted in a folder.
- **Virtualization:** nested virtualization switched on, only if PEzor runs in WSL on this machine.
- **Access:** a GitHub account that can read the private `packers` submodule.

---

## 2. Windows: Setup with the Script

1. **Exclude the folders in Defender first.** Defender deletes packed files and parts of the packers themselves, such as Hyperion's `aes10.dll`. In an elevated PowerShell:
   ```powershell
   New-Item -ItemType Directory -Force C:\work, D:\benign_packed | Out-Null
   Add-MpPreference -ExclusionPath C:\work, D:\benign_packed
   ```
2. **Install Git and clone.** `winget` is part of Windows ("App Installer" in the Microsoft Store if it is missing).
   ```powershell
   winget install --id Git.Git -e
   # open a new elevated PowerShell, then:
   git lfs install
   git clone --recurse-submodules https://github.com/CybearsecurityLab/packing_pipeline.git C:\work\packing_pipeline
   cd C:\work\packing_pipeline
   ```
3. **Run the setup script** in the elevated PowerShell:
   ```powershell
   powershell -ExecutionPolicy Bypass -File ops\setup_windows_packer.ps1 -PackedRoot D:\benign_packed
   ```
   If it asks for a restart (new WSL or .NET installation), restart and run the same command again.
4. **Do the manual parts** from section 4.

| Option | Meaning |
|---|---|
| `-PackedRoot <folder>` | Where packed files will go; gets a Defender exclusion. |
| `-SkipWsl` | No WSL and no PEzor here, because a Linux machine does PEzor (section 5). |
| `-WslMemoryGB <n>` | Memory for WSL if there is no `.wslconfig` yet. Default: half of the RAM, at least 8 GB. |
| `-Check` | Change nothing, only report. Exit code 0 means everything is in place, 1 that something is missing. |

---

## 3. Windows: What the Script Does, and How to Do It by Hand

| Part | Why | By hand |
|---|---|---|
| Defender exclusions | see above | `Add-MpPreference -ExclusionPath <folder>` |
| Long paths | deep folders with long program names | set `LongPathsEnabled` to 1 in `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem` |
| No sleep, no automatic updates | a restart kills jobs that have run for hours | `powercfg /change standby-timeout-ac 0`; set `NoAutoUpdate` to 1 in `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` |
| .NET Framework 3.5 | old GUI packers | `Enable-WindowsOptionalFeature -Online -FeatureName NetFx3 -All` |
| Scoop | installs the tools below | `irm https://get.scoop.sh -OutFile s.ps1; .\s.ps1 -RunAsAdmin` |
| Git, Git LFS, uv | code, packer programs, Python 3.13 | `scoop install git git-lfs uv` |
| Go 1.27.5, NASM 3.02 | `amber_v2.0` builds its start code with them | `scoop install go@1.27.5 nasm@3.02` |
| Visual C++ runtimes 2005 to 2022 | older packers do not start without them | `scoop bucket add extras`, then `scoop install vcredist2005` and so on: 2008, 2010, 2012, 2013, 2022 |
| NASM link | `amber_v2.0` ignores `PATH` and looks only in `%LOCALAPPDATA%\bin\NASM` | `New-Item -ItemType Junction "$env:LOCALAPPDATA\bin\NASM" -Target (scoop prefix nasm)` |
| Packer programs | private submodule in Git LFS | `git submodule update --init --recursive; git -C packers lfs pull` |
| Python environment | `.venv` from `uv.lock` | `uv sync` |
| WSL2 with `Ubuntu-26.04` | PEzor; the manifest calls this exact name, as `root` | `wsl --install -d Ubuntu-26.04` |
| PEzor in WSL | section 5 describes the parts | `wsl -d Ubuntu-26.04 -u root -- bash /mnt/c/work/packing_pipeline/ops/setup_linux_packer.sh --only pezor` |

Good to know:

- **Without Git LFS** the packers are short text files and none of them starts. The check finds this.
- **`amber_v2.0`** is older than Go modules; `utils/packer_runner.py` sets `GO111MODULE=off` for it.
- **Themida** needs CRLF line endings in `packers/themida/ThemidaDemo32_64/custom_vms/*.vm`; `wrapper/themida_gui.py` restores them before each start.
- **WSL memory:** PEzor needs about 60 MB of RAM for every MB of input, so 6 GB for 100 MB. The limit is `memory=` in `%USERPROFILE%\.wslconfig`; run `wsl --shutdown` after a change. The setup script never changes an existing file.
- **Folder mounts:** WSL cannot reach a volume mounted in a folder such as `C:\packed_disk`. The runner notices this and works in `<repo>\_temp_build` first.
- **Copies:** if `main.py copy-corpus` writes to another Windows folder, exclude that folder in Defender too.

---

## 4. Windows: Parts to Do by Hand

1. **Automatic login**, so that the desktop is there after a restart: Sysinternals Autologon, or `netplwiz`. Switch the screen lock off.
2. **Screen:** 1920x1080 at 100 %. On a VM without a monitor, set it in the VM's display settings, and do not use Remote Desktop during GUI runs: it changes the size and locks the desktop when it disconnects.
3. **Detectors**, section 6, only for `utils/pack_verifier.py`.

---

## 5. Linux: PEzor and UPX

Any x86-64 machine or VM with **Ubuntu 26.04** works. The full run used a VM with 16 cores, 24 GB RAM, 64 GB swap and a 300 GB disk. Other Ubuntu versions bring other compilers, and PEzor's files then contain other code; the check reports that as `MISSING clang` or `MISSING mingw gcc`.

### Setup

```bash
sudo apt-get update && sudo apt-get install -y git
sudo mkdir -p /srv/packing && sudo chown "$USER" /srv/packing
git clone https://github.com/CybearsecurityLab/packing_pipeline.git /srv/packing/code   # without the submodule: Linux does not need it
cd /srv/packing/code
sudo ops/setup_linux_packer.sh
```

This takes about 6 minutes on 16 cores, and about 20 seconds when run again.

| Option | Meaning |
|---|---|
| none | Install or repair everything, then check. |
| `--only pezor` | Only PEzor. WSL needs just this. |
| `--only upx` | Only UPX and `uv`. |
| `--check` | Change nothing, only check. |

A new cloud image updates itself at its first start, and logins can hang afterwards. Restart the machine once.

Swap for the largest inputs (PEzor needs 60 MB of RAM per MB of input):

```bash
sudo fallocate -l 64G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### What the script installs

| Part | Version | Where |
|---|---|---|
| clang, mingw-w64, CMake, Go, mono, wine64-tools | from Ubuntu 26.04 (clang 21.1, mingw gcc 13.2); clang and mingw are held, so that an update cannot change the output during a run | system |
| PEzor | commit `b4e5927` (3.3.0) | `/opt/PEzor` |
| donut, keystone, wclang, inline_syscall | commits `47758d7`, `0d9567f`, `8bbb475`, `2423854` | `/opt/PEzor/deps` |
| sgn | tag 2.0; later versions have other options than `PEzor.sh` passes | `/root/go/bin/sgn` |
| xortool | 1.1.0 | `/usr/local/bin` |
| UPX 3.95, 3.96, 4.2.4, 5.1.0 | official Linux releases, checked by SHA-256 | `packers/upx/linux/v*/upx` |
| uv | 0.14.0 | `/usr/local/bin/uv` |

PEzor's own `install.sh` is not used: it takes the newest version of most parts, and several no longer build together. The script sets `PIP_BREAK_SYSTEM_PACKAGES=1` (Ubuntu blocks system-wide `pip`) and `CMAKE_POLICY_VERSION_MINIMUM=3.5` (new CMake refuses the old project files of keystone and wclang).

### Same files as on Windows?

- **UPX:** yes, byte for byte. Checked on 25 Dec 2026 with 16 files over all four versions (`--brute`).
- **PEzor:** the same code and the same size. All sections match except the payload, which donut encrypts with a new random key every time, on Windows too. Checked with 6 files.
- The UPX program must be called `upx`: it starts its messages with its own name, and the manifest recognises refusals by `upx: `.

### Packing on Linux

Copy the originals to the machine, then run as `root` (PEzor and sgn live in root's folders). On Linux the runner takes `linux_binary_path` from the manifest and leaves out the WSL call. The options `--wsl-workers` and `--wsl-mem-budget-mb` set the limits for PEzor here too.

```bash
cd /srv/packing/code
RUN="uv run --no-project --with pyyaml,tqdm,numpy,requests,msgspec,psutil python utils/packer_runner.py"

# PEzor
sudo $RUN pezor --wsl-workers 8 --wsl-mem-budget-mb 21000 --min-free-gb 30 \
    --packed-root /srv/packing/packed_pezor --benign-dir /srv/packing/src/x86_216

# UPX ultra-brute, small files first, while the Windows machine starts with the large ones
sudo $RUN upx_v3.95 upx_v3.96 upx_v4.2.4 upx_v5.1.0 --smallest-first --workers 8 --mem-budget-mb 6000 --min-free-gb 30 \
    --cases UPX_V395_005_ULTRA_BRUTE UPX_V396_005_ULTRA_BRUTE UPX_V424_005_ULTRA_BRUTE UPX_006_ULTRA_BRUTE \
    --packed-root /srv/packing/packed_upx --benign-dir /srv/packing/src/x86_216
```

For runs that take hours, start them with `systemd-run --unit pack-pezor ...`, so that they survive a closed connection. The same command run again continues where the last one stopped.

### Bringing the files into the main corpus

Copy the packed folder, with its `_audit`, to the Windows machine. Then import it. Every file passes the SHA-256 gate again, and files that are already there are left out:

```powershell
.venv\Scripts\python.exe -X utf8 utils\import_corpus.py D:\from_linux\packed_pezor --packed-root D:\benign_packed --benign-dir benign_sources\x86_216
```

---

## 6. Detectors (Required for `utils/pack_verifier.py`)

`detectors/` is not committed. Place the Windows builds at these exact paths:

- `detectors/die_win64_portable_3.10_x64/diec.exe` (with `yara_rules/`) — [DIE-engine 3.10](https://github.com/horsicq/DIE-engine/releases/tag/3.10)
- `detectors/capa-v9.3.1-windows/capa.exe` — [capa v9.3.1](https://github.com/mandiant/capa/releases/tag/v9.3.1)
- `detectors/manalyze/manalyze.exe` — [Manalyze](https://github.com/JusticeRage/Manalyze/releases)

---

## 7. Environment Variables (Optional, for NAS Utilities)

Copy `.env.example` to `.env` if you use `utils/nas_cleanup.py` or NAS upload/download helpers. Never commit `.env`.

---

## 8. Verification

1. **Run the check of the setup script:** `ops\setup_windows_packer.ps1 -Check` or `sudo ops/setup_linux_packer.sh --check`.
2. **Check every packer binary exists:**
   ```powershell
   uv run python -c "import pathlib, yaml; c = yaml.safe_load(open('manifest/packer_corpus.yaml')); missing = [d['packer_name'] for d in c['definitions'] if not pathlib.Path(d['binary_path']).exists()]; print('Definitions:', len(c['definitions']), 'Missing:', missing)"
   ```
   Expected: `Definitions: 107 Missing: []`.
3. **Run the unit test suite:**
   ```powershell
   uv run python -m pytest -q tests/test_sha_gate.py tests/test_not_supported.py tests/test_base_gui.py tests/test_gui_runner.py tests/test_pack_all.py tests/test_appended_data.py tests/test_corpus_copy.py
   ```
4. **Run a small end-to-end trial** (CLI + GUI + SHA gate + size/failure reports) against a temporary folder of 3-5 small x86 `.exe` files:
   ```powershell
   uv run python main.py pack-all --benign-dir <trial-originals-dir> --packed-root <trial-output-dir> --workers 8 --gui-workers 4 --wsl-workers 1 --mem-budget-mb 24000
   ```
   Confirm `<trial-output-dir>/_audit/pack_all_summary.json`, `published_shas.jsonl`, `size_report.csv`, and (if any failures occurred) `failures.jsonl` are written.
