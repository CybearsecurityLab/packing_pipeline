# Installation Guide

This guide covers everything required to set up a Windows packing host (Windows 10/11 x64) for all 107 packers in `manifest/packer_corpus.yaml` (77 CLI packers across 218 modes, plus 30 GUI packers).

For the separate Linux QEMU empirical Type I-VI labeling host, see [`docs/AUTOMATIC_LABELING.md`](docs/AUTOMATIC_LABELING.md).

---

## 1. Host Requirements

- **OS:** Windows 10 or Windows 11 x64 with an **active interactive desktop session** (required for the 30 GUI packers, which drive real Windows dialogs and controls).
- **Display:** 1920x1080 at 100% scaling on the primary monitor. Keep the session unlocked and do not interact with the mouse/keyboard while GUI packing runs.
- **CPU / RAM:** At least 8 logical CPUs and 16 GB RAM (48+ GB RAM and 16-24 vCPUs recommended for full corpus runs with `--workers 16 --gui-workers 4`).
- **Disk:** At least 1 TB free for a full 216-original repack (a dedicated 2 TB volume mounted at a folder or drive letter is recommended).
- **Virtualization:** Nested virtualization / WSL2 enabled (only required for PEzor).

---

## 2. Windows Defender Exclusions (Required First)

Windows Defender quarantines packed outputs (Amber, Hyperion, PEzor, Obsidium, Eronona, kkrunchy, hXOR, PELock, etc.) and parts of the packer binaries themselves (for example Hyperion's `aes10.dll`). Add exclusions **before** cloning or packing:

```powershell
# Run in an elevated PowerShell prompt:
Add-MpPreference -ExclusionPath "<path-to-repo>"
Add-MpPreference -ExclusionPath "<path-to-packed-output-root>"
```

If you copy finished corpora to a local or network staging folder with `main.py copy-corpus`, exclude that destination folder on Windows too; otherwise Defender deletes `.part` files during read-back verification.

---

## 3. Core Tools: winget, Git + Git LFS, Scoop, and uv

1. **winget:** Included on modern Windows 10/11 ("App Installer" from Microsoft Store if missing). Verify with `winget --version`.
2. **Git & Git LFS:** Install Git for Windows and enable LFS **before** cloning. Without Git LFS, `packers/` checks out small text pointer files and every packer fails to start.
   ```powershell
   winget install --id Git.Git -e
   git lfs install
   ```
3. **Scoop (recommended for Go and NASM):**
   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
   Invoke-RestMethod -Uri https://get.scoop.sh | Invoke-Expression
   ```
4. **uv (Python environment manager):**
   ```powershell
   powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```

---

## 4. Clone the Repository and Pull Packer Binaries

The packer binaries live in the private `packers/` Git submodule (Git LFS). Authenticate with an account that can read it:

```powershell
git clone --recurse-submodules https://github.com/CybearsecurityLab/packing_pipeline.git
cd packing_pipeline
git submodule foreach git lfs pull
```

Already cloned without submodules or LFS?

```powershell
git submodule update --init --recursive
git submodule foreach git lfs pull
```

Create the Python virtual environment from `pyproject.toml` and `uv.lock`:

```powershell
uv sync
```

Note on **Themida** (`packers/themida/ThemidaDemo32_64/custom_vms/*.vm`): Themida requires CRLF line endings in its `.vm` files; the GUI wrapper (`wrapper/themida_gui.py`) restores CRLF automatically before launch.

---

## 5. Go and NASM (Required for `amber_v2.0`)

`amber_v2.0` compiles its runtime stub by invoking `nasm.exe` and `go build` (no C compiler is needed). Because the prebuilt `amber.exe` predates Go modules, `utils/packer_runner.py` sets `GO111MODULE=off` automatically for `amber_v2.0`.

1. Install Go and NASM via Scoop (the runner auto-detects `%USERPROFILE%\scoop\shims\go.exe`, `C:\Program Files\Go\bin`, and `C:\Go\bin`):
   ```powershell
   scoop install go nasm
   ```
2. `amber_v2.0` ignores `PATH` for NASM and looks only in `%LOCALAPPDATA%\bin\NASM\nasm.exe`. Create a directory junction pointing there:
   ```powershell
   New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\bin" | Out-Null
   New-Item -ItemType Junction "$env:LOCALAPPDATA\bin\NASM" -Target (scoop prefix nasm)
   ```

Verify:

```powershell
go version
& "$env:LOCALAPPDATA\bin\NASM\nasm.exe" -v
```

---

## 6. WSL2 and PEzor (Required for `pezor`)

PEzor runs inside WSL2 (`Ubuntu-26.04` as `root`) to compile its C++ loader stub. Other packers are native Windows binaries and do not need WSL.

1. Install WSL2 and the `Ubuntu-26.04` distribution (the manifest calls this exact distro name):
   ```powershell
   wsl --install -d Ubuntu-26.04
   # Reboot if prompted
   wsl --status   # Default Version must be 2
   ```
2. Configure `%USERPROFILE%\.wslconfig` so clang/donut builds do not OOM on large inputs (example for a 48 GB host):
   ```ini
   [wsl2]
   memory=20GB
   swap=8GB
   processors=16
   ```
   Apply changes with `wsl --shutdown`.
3. Install PEzor in `/opt/PEzor` inside `Ubuntu-26.04` as `root`:
   ```powershell
   wsl -d Ubuntu-26.04 -u root
   ```
   ```bash
   apt-get update && apt-get install -y git sudo
   git clone https://github.com/phra/PEzor.git /opt/PEzor && cd /opt/PEzor
   export PIP_BREAK_SYSTEM_PACKAGES=1 CMAKE_POLICY_VERSION_MINIMUM=3.5
   sed -i 's#^go install github.com/EgeBalci/sgn@latest#(git clone -b 2.0 https://github.com/EgeBalci/sgn.git /root/sgn \&\& cd /root/sgn \&\& go build -o /root/go/bin/sgn .)#' install.sh
   bash install.sh
   ```
   Why these flags are required:
   - `PIP_BREAK_SYSTEM_PACKAGES=1`: Ubuntu 26.04 otherwise blocks system-wide `pip3 install`.
   - `CMAKE_POLICY_VERSION_MINIMUM=3.5`: newer CMake rejects old keystone and wclang CMake files.
   - `sgn` tag `2.0`: newer `sgn` releases changed CLI flags in ways `PEzor.sh` does not pass.

Note on mounted folders: if `--packed-root` resides on a volume mounted in a directory (such as `C:\packed_disk`) rather than a drive letter, WSL cannot access it under `/mnt/c`. `utils/packer_runner.py` detects this automatically, stages WSL builds under `<repo>/_temp_build/`, and publishes the verified output through the SHA-256 gate into `--packed-root`.

---

## 7. Detectors (Required for `utils/pack_verifier.py`)

`detectors/` is not committed. Place the Windows builds at these exact paths:

- `detectors/die_win64_portable_3.10_x64/diec.exe` (with `yara_rules/`) — [DIE-engine 3.10](https://github.com/horsicq/DIE-engine/releases/tag/3.10)
- `detectors/capa-v9.3.1-windows/capa.exe` — [capa v9.3.1](https://github.com/mandiant/capa/releases/tag/v9.3.1)
- `detectors/manalyze/manalyze.exe` — [Manalyze](https://github.com/JusticeRage/Manalyze/releases)

---

## 8. Environment Variables (Optional, for NAS Utilities)

Copy `.env.example` to `.env` if you use `utils/nas_cleanup.py` or NAS upload/download helpers. Never commit `.env`.

---

## 9. Verification

1. **Check every packer binary exists:**
   ```powershell
   uv run python -c "import pathlib, yaml; c = yaml.safe_load(open('manifest/packer_corpus.yaml')); missing = [d['packer_name'] for d in c['definitions'] if not pathlib.Path(d['binary_path']).exists()]; print('Definitions:', len(c['definitions']), 'Missing:', missing)"
   ```
   Expected: `Definitions: 107 Missing: []`.
2. **Run the unit test suite:**
   ```powershell
   uv run python -m pytest -q tests/test_sha_gate.py tests/test_not_supported.py tests/test_base_gui.py tests/test_gui_runner.py tests/test_pack_all.py tests/test_appended_data.py tests/test_corpus_copy.py
   ```
3. **Run a small end-to-end trial** (CLI + GUI + SHA gate + size/failure reports) against a temporary folder of 3-5 small x86 `.exe` files:
   ```powershell
   uv run python main.py pack-all --benign-dir <trial-originals-dir> --packed-root <trial-output-dir> --workers 8 --gui-workers 4 --wsl-workers 1 --mem-budget-mb 24000
   ```
   Confirm `<trial-output-dir>/_audit/pack_all_summary.json`, `published_shas.jsonl`, `size_report.csv`, and (if any failures occurred) `failures.jsonl` are written.
