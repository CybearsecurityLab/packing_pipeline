# Packer Corpus Orchestrator

**Automated Framework for Generating Packed Executable Datasets**

This repository serves as the "Orchestrator" for the **Leal Security Lab** automated packing research project. It manages the acquisition of benign executable sources, the configuration of packer tools, and the automated generation of packed artifacts for malware analysis and evasion research.

## 📂 Repository Structure

The packer binaries live in a **Git submodule** (`packers/`, stored with **Git LFS**) to keep heavy data separate from the logic.

```text
packing_pipeline/
├── benign_sources/       # Input datasets, created by the downloader (not committed)
│   ├── x86/              # 32-bit payloads
│   └── manifest/         # JSON tracking files (processed_ids.json, x86.json)
├── packers/              # [Submodule, Git LFS] Packer binaries
│   └── exe32pack/
├── manifest/             # Configuration
│   └── packer_corpus.yaml # Main definition file for packers and test cases
├── utils/                # Python Automation Scripts
│   ├── benign_source_downloader.py
│   ├── packer_runner.py
│   └── update_manifest.py
├── pyproject.toml        # Dependency definitions
└── uv.lock               # Lockfile for reproducible builds
```

Note: `packed_sources/` (the generated output artifacts) is **not committed to this repo**; the runners create it locally.

# 🚀 Prerequisites & Installation

For the complete, current setup guide (including Windows Defender exclusions, Go/NASM, WSL2/PEzor, detectors, display settings, and verification), see **[`INSTALLATION.md`](INSTALLATION.md)**.

This framework is designed for Windows environments (required for winget and PE-specific packers).

## 1. Install winget (Windows Package Manager)

Most modern Windows 10/11 builds have this pre-installed.

- **Check if you have it:** Open PowerShell and type `winget`.
- **If missing:** Install the "App Installer" from the Microsoft Store.

## 2. Install uv (Fast Python Package Manager)

We use `uv` for extremely fast dependency management and script execution. Run the following command in PowerShell:
```powershell
powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
```

## 3. Install Go and NASM (required for amber v2.0)

amber v2.0 shells out to NASM and to `go build` to compile its runtime stub. It needs no C compiler. The prebuilt amber.exe predates Go modules (no `go.mod` in its tree), so Go 1.21+ must be told to use the legacy GOPATH build mode.

- **Recommended:** Install Go via Scoop (`scoop install go`) — the runner auto-detects `C:\Users\<you>\scoop\shims\go.exe`.
- **Manual:** Install Go from <https://go.dev/dl/> and ensure `go.exe` is on `PATH`.

The runner also sets `GO111MODULE=off` automatically for `amber_v2.0`, so you don't need to change your global Go config.

amber v2.0 ignores `PATH` for NASM and only looks at `%LOCALAPPDATA%\bin\NASM\nasm.exe`. Without it every job fails with "NASM location could not be detected". Install NASM with Scoop and link that folder to it:
```powershell
scoop install nasm
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\bin" | Out-Null
New-Item -ItemType Junction "$env:LOCALAPPDATA\bin\NASM" -Target (scoop prefix nasm)
```

Windows Defender deletes amber's build output, and also parts of other packers such as Hyperion's `aes10.dll`. The repository folder needs a Defender exclusion.

## 4. Clone the Repository

Install Git and Git LFS first: without LFS the packer binaries are checked out as small text pointer files and every packer fails to start. The `packers` submodule is private, so sign in with an account that can read it.
```powershell
git lfs install
git clone --recurse-submodules https://github.com/CybearsecurityLab/packing_pipeline.git
cd packing_pipeline
```

**Already cloned without submodules?** Run this to fix it:
```powershell
git submodule update --init --recursive
git submodule foreach git lfs pull
```

## 5. Install Dependencies

Initialize the environment and install dependencies defined in `pyproject.toml`.
```powershell
uv sync
```

## 6. Install WSL2 (required for PEzor)

PEzor shells into WSL2 to compile its C++ stub. Other packers are pure Windows binaries and don't need WSL.

```powershell
wsl --install -d Ubuntu-26.04
# Reboot if prompted
```

The manifest calls the distro by the exact name `Ubuntu-26.04`, as `root`, and `wrapper/pezor_wrap.sh` expects PEzor in `/opt/PEzor`. PEzor's own `install.sh` installs the toolchain (clang, mingw-w64, cmake, Go, mono) and builds donut, keystone, sgn and wclang. Open a root shell with `wsl -d Ubuntu-26.04 -u root` and run:
```bash
apt-get update && apt-get install -y git sudo
git clone https://github.com/phra/PEzor.git /opt/PEzor && cd /opt/PEzor
export PIP_BREAK_SYSTEM_PACKAGES=1 CMAKE_POLICY_VERSION_MINIMUM=3.5
sed -i 's#^go install github.com/EgeBalci/sgn@latest#(git clone -b 2.0 https://github.com/EgeBalci/sgn.git /root/sgn \&\& cd /root/sgn \&\& go build -o /root/go/bin/sgn .)#' install.sh
bash install.sh
```

- `PIP_BREAK_SYSTEM_PACKAGES=1`: Ubuntu 26.04 refuses system-wide `pip3 install` otherwise.
- `CMAKE_POLICY_VERSION_MINIMUM=3.5`: its CMake rejects the old keystone and wclang build files otherwise.
- sgn must be tag `2.0`. Current sgn is written in Rust or needs `-i` for the input file, which `PEzor.sh` does not pass.

Verify with `wsl --status` — you should see `Default Version: 2`.

## 7. Install the detectors (required for `utils/pack_verifier.py`)

`detectors/` is not committed. The verifier looks for these exact paths; a missing tool gives no verdict, and files without a full set of verdicts are never deleted:

- `detectors/die_win64_portable_3.10_x64/diec.exe`, plus its `yara_rules/` folder ([DIE-engine 3.10](https://github.com/horsicq/DIE-engine/releases/tag/3.10))
- `detectors/capa-v9.3.1-windows/capa.exe` ([capa v9.3.1](https://github.com/mandiant/capa/releases/tag/v9.3.1))
- `detectors/manalyze/manalyze.exe` ([Manalyze](https://github.com/JusticeRage/Manalyze/releases))

---

# 🛠️ Usage Guide

All scripts are located in the `utils/` folder. You should execute them from the project root using `uv run`.

## Phase 1: Acquire Data (Benign Sources)

This script queries the Winget API, downloads distinct executables, extracts them from installers/zips, and stores the 32-bit ones, without duplicates, in `benign_sources/x86`.
```powershell
uv run utils/benign_source_downloader.py
```

- **Configuration:** Adjust the `LIMIT` variable inside the script to change how many samples are fetched per run.
- **Manifests:** It automatically tracks downloaded IDs in `benign_sources/manifest/processed_ids.json` to avoid duplicates.

## Phase 2: Run Packing Experiments

This script reads `manifest/packer_corpus.yaml` and executes defined test cases against your benign sources.

### Basic Usage:
```powershell
# Syntax: uv run utils/packer_runner.py <packer_name> [options]

# Example: Run 'exe32pack' test cases
uv run utils/packer_runner.py exe32pack
```

### Advanced Usage (Size Filtering):

Some shareware packers (like evaluation versions) have strict file size limits. You can filter inputs automatically:
```powershell
# Only pack files smaller than 80KB
uv run utils/packer_runner.py exe32pack --max-size-kb 80
```

### Packers that write shared files

Hyperion writes the payload and its settings to fixed files in its own folder, and Obsidium 1.5.2 updates a database next to its project file. Parallel jobs would mix them up and produce samples with another program's payload. `private_copy` in `manifest/packer_corpus.yaml` names such a folder: every job then runs with its own copy below `_temp_build/`, which is removed when the job ends. Set it for any new packer that writes to its own folder.

`utils/hyperion_check.py` decrypts Hyperion 1.2 and 2.3.1 samples without running them and compares the payload with the originals:
```powershell
uv run python utils/hyperion_check.py packed_sources/hyperion_v1.2_1.2 packed_sources/hyperion_v2.3.1_2.3.1 --csv hyperion.csv
```

### Parallel jobs

`--workers N` packs N files at the same time (default 4, never more than logical CPUs). Every packer prints the number it really uses at the start:

| Packers | Parallel jobs |
|---|---|
| Most CLI packers | `--workers` |
| Upack | always 1: a second one on the same machine stops with `Another (Win)Upack is packing` and leaves its file unchanged |
| PEzor | `--wsl-workers` (default 1, at most 8), not `--workers` |
| GUI packers | `--gui-workers` (default 4) across different packers; UI clicks are serialized by `_INPUT_LOCK` while packing/watch phases overlap. One packer runs at most one file at a time |

`pack-all` runs several CLI packers side by side (`--packers-at-once`, together never more than `--workers` jobs), then runs distinct GUI packers side by side (`--gui-workers`). Test cases marked `slow` in the manifest, such as brute force modes, may take up to 72 hours per file; all others get a minute plus 30 s per MB.

Each packer mode starts with its largest files, so that no large file is left for the end. A memory budget can hold jobs back as well (`--mem-budget-mb`; PEzor always has one).

PEzor compiles C++ in WSL2 for every job. One job at a time is the fastest setting on a VM with 12 GB RAM: two together took 551 s for 14 files, one after the other 342 s.

## Phase 2b: Run GUI Packers

Some packers (Themida, MEW, tElock, Yoda's Crypter/Protector, ZProtect, …) are **GUI-only** and cannot be scripted through `packer_runner.py`. They are driven by GUI-automation wrappers in `wrapper/` (built on `pyautogui` / `win32gui`) and orchestrated by **`wrapper/gui_runner.py`**.

> ⚠️ **Run on an interactive Windows desktop.** These wrappers move the real mouse and keyboard and need a visible screen — they will **not** work headless, over SSH, or in CI. Don't touch the machine while a run is in progress.

Paths are resolved relative to the script, so run these from the project root:
```powershell
# Pack every compatible file in benign_sources/x86 with MEW
uv run python wrapper/gui_runner.py --packer mew

# Smoke-test on a single input first (recommended)
uv run python wrapper/gui_runner.py --packer mew --limit 1

# Pack one specific file
uv run python wrapper/gui_runner.py --packer mew --file "benign_sources\x86\example.exe"

# Run every GUI packer in sequence
uv run python wrapper/gui_runner.py --packer all
```

Output goes to `packed_sources/<packer>_<version>/` (e.g. `packed_sources/mew_1.1_SE/`). Already-packed inputs are skipped by default.

### Common options

| Flag | Description |
|------|-------------|
| `--packer <name>` | GUI packer to run (`mew`, `themida_v3.2.4.34`, …), or `all` for every one |
| `--file <path>` | Pack a single file instead of the whole batch |
| `--limit N` | Only process the first N files |
| `--dry-run` | List the files that would be packed, without packing |
| `--no-skip` | Re-pack files even if output already exists |
| `--recursive` | Scan sub-directories of the source dir |
| `--exclude <p1 p2>` | With `--packer all`, skip these packers |
| `--source-dir <dir>` | Input directory (default `benign_sources/x86`) |
| `--output-dir <dir>` | Override the output directory |
| `--list-packers` | List all GUI packers and their supported file types |
| `--packer-info <name>` | Show a packer's configurable options |

## Phase 2c: Run everything

```powershell
uv run python main.py pack-all --workers 16 --gui-workers 4 --wsl-workers 1 --mem-budget-mb 24000
```

This runs every CLI packer in parallel, then distinct GUI packers in parallel (with UI clicks serialized and watch phases overlapping). A failing file or packer does not stop the rest. Stop it with Ctrl+C and run the same command again to continue: existing samples and jobs the gate already rejected (or packers refused) in this run are skipped, failed jobs are retried. The summary per packer is printed and written to `packed_sources/_audit/pack_all_summary.json`, every failure reason is logged in `packed_sources/_audit/failures.jsonl`, and every size/memory-budget skip is logged with its reason in `packed_sources/_audit/skipped.jsonl`. `--min-free-gb` (default `100`) stops both stages cleanly if free disk space on `--packed-root` drops below the guard. It counts `Rejected` (the packer wrote a file, the SHA gate refused it) and `Not supported` (the packer itself refused the file) apart from `Failed` (the packer produced nothing usable). Failures and rejections make the exit code 1.

To run the CLI and GUI stages **at the same time** on one corpus (sharing `full_run.json` and the SHA gate lock), launch them separately:

```powershell
# CLI stage (can run headless or as a background Scheduled Task)
uv run python main.py pack-all --stage cli --benign-dir benign_sources/x86_216 --packed-root "C:\packed_disk\benign_packed_v2" --workers 10 --wsl-workers 1 --wsl-mem-budget-mb 16000 --mem-budget-mb 24000 --min-free-gb 100

# GUI stage (must run in an active interactive Windows desktop session)
uv run python main.py pack-all --stage gui --benign-dir benign_sources/x86_216 --packed-root "C:\packed_disk\benign_packed_v2" --gui-workers 4 --min-free-gb 100
```

### Checking status and resuming a run

All live state lives under `<packed_root>/_audit/`:

- `published_shas.jsonl` — one line per published output (count lines for total published samples so far).
- `report_cli.json` and `report_gui.json` — updated after each packer finishes; `"complete": true` marks a finished stage.
- `pack_all_summary.json` — combined summary written when a stage exits (`"complete": true` only when both stages finished).
- `failures.jsonl`, `not_supported.jsonl`, `skipped.jsonl` — append-only per-file reasons for every failure, packer refusal, and size/memory skip.
- `gui_logs/<packer>.log` — per-packer GUI wrapper logs when `--gui-workers > 1`.

Quick status one-liner on Windows (PowerShell):

```powershell
$A = "C:\packed_disk\benign_packed_v2\_audit"
"published: $((Get-Content $A\published_shas.jsonl -EA 0 | Measure-Object -Line).Lines)"
"not_supported: $((Get-Content $A\not_supported.jsonl -EA 0 | Measure-Object -Line).Lines)"
"skipped: $((Get-Content $A\skipped.jsonl -EA 0 | Measure-Object -Line).Lines)"
"failures: $((Get-Content $A\failures.jsonl -EA 0 | Measure-Object -Line).Lines)"
Get-ScheduledTask -TaskName pp_repack_* -EA 0 | Format-Table TaskName,State -AutoSize
```

To **resume** after Ctrl+C, logoff, low-disk pause, or reboot: re-run the **exact same command** (or start the same Scheduled Tasks again). `full_run.json` keeps `"complete": false` until both stages finish, so the resumed run reuses its original start timestamp, skips existing files plus jobs already rejected or refused in this run, and retries only unfinished or failed jobs.

To pack another set of originals into another folder or disk, add `--benign-dir` and `--packed-root`. Working files stay on the disk of `--packed-root`. The disk may be mounted in a folder instead of a drive letter; WSL cannot open such a folder, so WSL packers then work in `_temp_build/` of the project and the gate copies their output over and checks its SHA-256.

`copy-corpus` copies a finished corpus and checks every copy:

```bash
uv run python main.py pack-all --benign-dir benign_sources/x86_216 --packed-root "C:\packed_disk\packed_v2"
uv run python main.py copy-corpus "C:\packed_disk\packed_v2" "\\server\share\benign_packed_v2"
```

Each file is written as `.part`, read back without the file cache, compared with the SHA-256 the gate published and then renamed. The target must be empty or an earlier copy of the same corpus. Nothing there is overwritten or deleted, except the copied reports in `_audit/`. Run the same command again to continue; `--verify` reads all files at the target again. The exit code is 0 only when every file is there with the right SHA-256.

## Phase 4: Empirical Type I–VI collection

Type I–VI labels are assigned empirically from real dynamic traces. A label is
emitted only on exact consensus across ≥2 distinct payloads × 3 repetitions,
using the two-vCPU upstream-QEMU tracer with complete ordered
basic-block/write/IPC evidence and a passing eligibility gate. Backend details and validation status are in
[`ops/qemu/README.md`](ops/qemu/README.md); the collection workflow is in
[`docs/empirical_type_collection.md`](docs/empirical_type_collection.md).

### Certified deterministic backend

All labelling runs on one certified backend identity, recorded in
`ops/qemu/backend_validation.json` and checked before every label is issued:

| Component | Value |
|---|---|
| QEMU | `/data/determinism/qemu-det-build`, `-icount shift=2,sleep=off,det=on`, blkdet |
| Tracer plugin | `/data/determinism/paper_trace.final1.so` (sha256 `9b51dab0…`) |
| Guest | Windows 10 x64, Defender off, with VC++ 2010–2022 and DirectX 9–11 runtimes (`/data/determinism/snap_redist`), resumed per run, sample delivered on a CD |
| Launcher | `guest_launcher.delivery.exe` (sha256 `812b7303…`) |

Traces are byte-reproducible run to run. A run whose identity differs from the stamp is
never labelled. Recertify after changing any component with the channel fixture
(`ops/qemu/validate_fixture_trace.py`).

### Campaigns

| Corpus | Entry point | Scope |
|---|---|---|
| Benign packers | `ops/qemu/label_all.py` | 105 packer conditions, 2 payloads × 3 reps, exact consensus |
| EMBER 2024 test set | `ops/qemu/label_malware_types.py run` with `MALWARE_WORKLIST=/data/ember2024/worklist.jsonl` | 5,080 Win32 samples |
| Malware corpus | `ops/qemu/label_malware_types.py run` | 25,820 packed Win32 samples |

All three corpora are typed **dynamically only**. A static packer name never
assigns a Type; for malware samples whose static name maps to a labelled packer
family, that family's Type is kept as `static_family_type` purely for comparison.
Every run stops at the same bound: 100M sample instructions or a 20e9 guest-wide
instruction cap.

Campaign settings live in `.env` (`MALWARE_*`); packer settings are exported by
`LABEL_*` variables (`LABEL_QEMU`, `LABEL_PLUGIN`, `LABEL_TRACE_ARGS`,
`LABEL_INCOMING`, `LABEL_BOOTED_BASE`, `LABEL_WORKLIST`, `LABEL_LOCAL_MIRROR`,
`LABEL_RELABEL`, `LABEL_DONE_DIR`, `LABEL_RUNS_ROOT`, `LABEL_NO_GIT`,
`LABEL_ONLY`). Samples are read from local mirrors under `/data`
(`/data/benign_packed`, `/data/ember2024/binaries`, `/data/malware_zips`).
Guest and classification slots are separate (`MALWARE_GUEST_SLOTS`,
`MALWARE_CLASSIFY_SLOTS`); classification is the throughput bottleneck on large
traces.

Campaigns resume where they stopped: completed verdicts are kept and samples without a
verdict run. Pass `--rerun-failed` (or set `MALWARE_RERUN_FAILED=1` /
`LABEL_RERUN_FAILED=1`) to also re-queue failures: infrastructure outcomes such as
`failed:*`, `error:*`, `trace_oversize`, `sample_would_not_launch`, trace loss on every
rep, or a packer condition with any non-Type run. Re-queued verdicts are moved to a
`*.rerun-failed/` directory beside the originals, never deleted. Each malware verdict
records `guest_image`, a hash of the snapshot it ran on. EXEs whose section table is
larger than the file are skipped as `not_process_launchable:truncated_image`.

### VM arm

Samples and conditions the certified lane leaves without a Type are re-traced under
an anti-VM-hardened profile, `run_trace.py --profile vmarm`. It keeps qemu64's AMD
feature set and adds `hypervisor=off,tcg-cpuid=off`, a matching AMD brand string,
OEM-like SMBIOS types 0/1/2/3/4/17, ACPI OEM ids in place of BOCHS/BXPC, realistic
IDE disk and CD identify strings, a fixed RTC date, and the plugin's `evasion=on`
detector. The constants live in `ops/qemu/vm_profiles.py`, which both `run_trace.py`
and the snapshot builder read. The arm has its own backend identity (`profile` and
`machine_config_sha256`), stamp (`ops/qemu/backend_validation.vmarm.json`), guest
image and snapshot. A run never validates against the other arm's stamp. The default
`certified` profile produces exactly the certified command line.

| Step | Command |
|---|---|
| Snapshot | `SNAP_PROFILE=vmarm MALWARE_SUDO_PW=... bash ops/qemu/build_boot_snapshot.sh` (base.vmarm.qcow2 → booted.vmarm.{qcow2,migstate}, `guest_launcher_vmarm.exe`) |
| Malware / EMBER | `MALWARE_ARM=vmarm ... label_malware_types.py run --from-untyped empirical_results/malware/verdicts` → `verdicts_vmarm/` |
| Packer conditions | `LABEL_ARM=vmarm LABEL_INCOMING=... LABEL_BOOTED_BASE=... label_all.py` (only `<tag>.done` = UNRESOLVED) → `<tag>.vmarm.done` |
| One trace | `evasion_analysis.py trace.jsonl --meta meta.json [--windows windows.txt]`, then `compare_arms.py --certified DIRS --vmarm DIRS` |

`evasion_analysis.py` streams the trace and flags `evasion_suspected` with tiered
evidence. A high-tier check (hypervisor CPUID leaf, firmware-table query, VM registry
key, descriptor-table probe, VMware port, hypercall, VM-detection window title) flags
on its own. Medium- and low-tier checks flag only together with an outcome anomaly:
the sample exits, crashes or idles shortly after its last check. `compare_arms.py`
assigns `vm_arm_outcome`: `evasion_confirmed`, `virtualization_suspected`,
`genuine_no_unpacking` or `inconclusive`. VM-arm results are written to separate
fields: `vm_arm_outcome`, `vm_arm_type`, `evasion_suspected` and `evidence` in
malware verdicts, and a `vm_arm` block in packer manifests. They never overwrite the
certified label. `docs/EMPIRICAL_TYPE_LABELS.md` lists them in a separate VM-arm table.

---

# 🔒 SHA Quality Gate

Nothing enters `packed_sources/` except through `ShaGate.publish` in `utils/sha_gate.py`. The gate is always on and has no off switch. If it cannot open, take its lock or write its logs, nothing is published. GUI wrappers have no entry point of their own; run them through `wrapper/gui_runner.py`.

A finished file is rejected and deleted when:

| Code | Meaning |
|---|---|
| `PACK_INVALID_PE` | Not a valid PE file. |
| `PACK_FAILED_PASSTHROUGH` | Same bytes as the payload, or as the file the packer was given. |
| `PACK_OUTPUT_MATCHES_OTHER_INPUT` | Same bytes as any known unpacked payload. |
| `PACK_DUPLICATE_OUTPUT` | Same bytes as a published file, whatever its packer or test case. The first file stays. |
| `PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS` | Same bytes as a file made from a different payload. Both are invalid: the published one is logged as `flagged_for_removal`. |
| `PACK_IMPLAUSIBLE_SIZE` | Bigger than its payload allows: by default more than 1.1 x payload + 2 MiB. A packer that legitimately adds more gets an `output_size_limit` in its definition in `manifest/packer_corpus.yaml`; `loaded: true` measures against the size of the payload in memory, for packers that write out its uninitialised data. |
| `PACK_WRONG_PAYLOAD` | Holds content of a different payload: at least 4 parts of its overlay or resources, or at least 4 parts and 5 % of its program code. Only parts that occur in exactly one payload count, and code has the 5 % condition because libraries are shared: the Go stub of Amber v2.0 has a few parts in common with payloads written in Go. A fully compressed or encrypted sample has no such parts and passes; `payload_evidence` in the manifest row is then 0. |
| `PACK_SHA_GATE_ERROR` | The gate could not decide. |

`pack-all` ends with a size report per packer and writes `packed_sources/_audit/size_report.csv`. It can also check an existing corpus, read only; `--content` reads every sample and looks for parts of other payloads:

```bash
uv run python utils/size_report.py packed_sources benign_sources/x86 --content --csv sizes.csv
```

### Files a packer refuses

Some packers refuse some programs, for example signed files or files with exports. Such a job is counted as `not supported`, not as `failed`, but only when the packer prints a message listed for it under `not_supported_messages` in `manifest/packer_corpus.yaml`. `_audit/not_supported.jsonl` holds each refusal with the packer's own words. Timeouts and unlisted messages are failures. Three entries are crashes or exits of the packer itself, each reproduced by hand: kkrunchy and Petite 2.4 end with an access violation (`Exit Code 3221225477`), and Hyperion runs out of memory on files above about 100 MB because its assembler is a 32-bit program.

### Data appended to installers

Installers carry their files behind the last section of the program. Some packers copy this data, others drop it and leave only the installer's own code. The gate accepts both on purpose, because the corpus is for studying the packer and its unpacking code, not the payload: stripped installers stay in and are only marked. `published_shas.jsonl`, `manifest.jsonl` and `size_report.csv` record it per file, so that samples can be filtered later without packing again: `appended_size` is the size of the data in the original (without the certificate), and `appended_data` is one of:

| Value | Meaning |
|---|---|
| `none` | The original has no appended data. |
| `kept` | All of it is in the output, unchanged. That does not prove that the installer still finds it. |
| `dropped` | The output is less than half as big as this data compressed with LZMA, so it cannot hold it. |
| `unknown` | Neither is proven: the data may be compressed, encrypted or cut off, or is too short to recognise. |

`PACK_UNGATED_FILE` marks a file that a packer dropped into its output folder by itself; it is moved to `_quarantine/ungated/`. Re-running a job may replace its own file.

### State files (under `packed_sources/_audit/`)

| File | Purpose |
|---|---|
| `published_shas.jsonl` | Index of the files on disk, reconciled by `size` + `mtime_ns` at every launch and re-read under `gate.lock` before every decision, so parallel processes see each other's files. |
| `manifest.jsonl` | Append-only log, one row per decision. |
| `benign_shas.json` | SHA-256 of every known unpacked payload. |

`manifest.jsonl` rows hold `timestamp`, `pipeline` (`cli`/`gui`), `status` (`published`/`rejected`/`flagged_for_removal`), `reason`, `code`, `packer_dir`, `test_case`, `app` (output filename), `input_sha256` (the original payload), `output_sha256` (the packed file), `output_path` and `duplicate_of`. Samples packed before the gate existed have no row. Rows from before `test_case` and `duplicate_of` were added lack those two fields.

---

# 🧹 Corpus audit (`utils/nas_cleanup.py`)

`audit` applies the same rules to files that are already in the corpus. It reads the inventory, `benign_shas.json` and `manifest.jsonl`:

```powershell
# 1) Hash every .exe into _audit/nas_inventory.jsonl
uv run python utils/nas_cleanup.py inventory

# 2) Dry run: write _audit/audit_plan.csv (path, sha256, category, kept_path)
uv run python utils/nas_cleanup.py audit

# 3) Delete exactly what the reviewed CSV lists
uv run python utils/nas_cleanup.py audit --delete
```

| Category | Removed |
|---|---|
| `unpacked_payload` | Every copy. |
| `staging_file` | Files in `temp`, `temp_upx` or `_temp_build`, or named `tmp_input_*` or `stage_*`. |
| `invalid_pe` | Every copy. |
| `same_bytes_different_payloads` | Every copy. |
| `same_bytes_same_payload` | All but `kept_path`: the file with a published manifest row, then the first path. |

The audit refuses an inventory that was not completed. Files that are missing or have another size or time than in the inventory are counted and ignored: they are neither deleted nor kept as the copy of a duplicate.

`--delete` stops if the CSV no longer matches the inventory. It re-hashes each file immediately before removing it and first records it in `_audit/audit_deletions.jsonl`. Do not run it while packing. `--packed-root <dir>` selects another copy of the corpus.

The older `report`, `quarantine` and `delete-passthroughs` commands still move cross-packer duplicates and pass-throughs to `_quarantine/`.

---

# ⚙️ Configuration (packer_corpus.yaml)

The `manifest/packer_corpus.yaml` file is the source of truth for the experiment. It defines:

- **Packer Definitions:** Paths to binaries (in `packers/`), checksums, and metadata.
- **Test Cases:** Specific command-line arguments to run (e.g., "Maximum Compression", "Re-alignment").

### Example Entry:
```yaml
  - id: "EXE32PACK_001_DEFAULT"
    <<: *exe32pack_v142
    command_label: "Default Auto-Compression"
    cli_template: "{bin} /M:0 {in} {out}"
```

---

# ⚠️ Important Notes

## Antivirus Interference:

The `packed_sources/` directory will contain obfuscated binaries that will trigger Windows Defender or other AV solutions.

**Action:** Add a folder exclusion in Windows Security for your entire `packing_pipeline` directory.

## Git Submodules:

If you need to update the packers, go into `packers/`, pull changes, and then commit the new reference in the main repo.

---

# 🏷️ Automatic Empirical Type Labeling (Deep Packer Inspection)

Beyond *generating* the packed corpus, this repository now includes a subsystem
that assigns each packed sample its exact **Ugarte et al. Type I–VI** label
("SoK: Deep Packer Inspection") **empirically, from a real dynamic trace** — not
from static heuristics. A packed sample is executed inside an instrumented
Windows 10 guest under an upstream **QEMU 11 TCG plugin** that records every
executed basic block and memory store; the write→execute **layer-production
topology** is reconstructed and the Type is read off it. A label is emitted only
when a purpose-built certification fixture passes and, per condition, only on
**exact consensus** across `n = 3 executions × ≥2 distinct payloads`.

- **How to install & run it (all prerequisites, step by step):**
  [`docs/AUTOMATIC_LABELING.md`](docs/AUTOMATIC_LABELING.md)
- **The final packer → empirical Type document (generated):**
  [`docs/EMPIRICAL_TYPE_LABELS.md`](docs/EMPIRICAL_TYPE_LABELS.md)

Key components: `ops/qemu/` (QEMU build, `paper_trace.c` plugin, staging,
`run_trace.py`, `run_condition_matrix.py`, `cert_retry_loop.sh`),
`empirical_types/` (the paper's Section III-E classifier + `finalize`), and
`ops/qemu/backend_validation.json` (the certification stamp). Regenerate the
label document with `python3 ops/qemu/build_label_document.py`.

---

# 👥 Maintainers

**Leal Security Lab** (Baylor University)

**Current Maintainer:** Abanisenioluwa Kolawole Orojo
