"""
GUI Wrapper Runner
Scans benign_sources/x86 directory and runs appropriate GUI packers on compatible files
"""

import concurrent.futures
import contextlib
import hashlib
import os
import sys
import re
import shutil
import threading
import time
from pathlib import Path
from typing import List, Dict, Optional, Set
import argparse
import yaml
from tqdm import tqdm

# The script is commonly launched directly (`python wrapper/gui_runner.py`)
# which leaves the repo root off sys.path. Bootstrap it so the SHA gate
# shared with the CLI runner is importable.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from utils.binary_info import get_sha256
    from utils.cli_args import positive_int
    from utils.packer_runner import (
        assign_output_names,
        sanitize_filename,
        write_json_report,
    )
    from utils.payloads import job_stem
    from utils.sha_gate import GateError, ShaGate, UPACK_LOCK, file_lock, log_line, iter_samples
except ImportError:
    from binary_info import get_sha256
    from cli_args import positive_int
    from packer_runner import (
        assign_output_names,
        sanitize_filename,
        write_json_report,
    )
    from payloads import job_stem
    from sha_gate import GateError, ShaGate, UPACK_LOCK, file_lock, log_line, iter_samples

from base_gui import (
    LANE,
    PublishJob,
    BaseGUI,
    close_all_windows,
)
from asm_guard import AsmGuard
from alienyze_protector import AlienyzeProtector
from mew import Mew
from packman import Packman
from rlpack import RLPack
from ped import PEDiminisher
from shrinker import Shrinker
from upx_scrambler import (
    UpxScrambler304,
    UpxScrambler306,
    UpxScramblerRC1,
    UpxScramblerRC103,
    UpxScramblerRC105,
    UpxScramblerRC1b10,
)
from jdpack import JDPack
from npack import NPack
from nspack import NSpack
from wupack import WinUpack
from yoda_crypter import YodaCrypter
from yoda_crypter_v12 import YodaCrypterV12
from yoda_protector_v10 import YodaProtectorV10
from yoda_protector_v1012 import YodaProtectorV1012
from yoda_protector_v102 import YodaProtectorV102
from yoda_protector_v1032 import YodaProtectorV1032
from yoda_protector_v1033 import YodaProtectorV1033
from acprotect import ACProtect
from telock import Telock
from pelock import PELock
from armadillo import Armadillo
from themida_gui import ThemidaGUI
from zprotect_gui import ZProtectGUI

PACKER_FILE_SUPPORT: Dict[str, List[str]] = {
    "acprotect_std": [".exe"],
    "alienyze_protector": [".exe"],
    "armadillo": [".exe"],
    "asm_guard": [".exe"],
    "jdpack_v1.00": [".exe"],
    "mew": [".exe"],
    "npack_v1.1": [".exe"],
    "nspack_v3.7": [".exe"],
    "packman": [".exe"],
    "pe_diminisher": [".exe"],
    "pelock_v2.40": [".exe"],
    "rlpack": [".exe"],
    "shrinker_v3.4_demo": [".exe"],
    "telock_v0.98": [".exe"],
    "themida_v3.2.4.34": [".exe"],
    "upx_scrambler": [".exe"],
    "upx_scrambler_306": [".exe"],
    "upx_scrambler_rc1": [".exe"],
    "upx_scrambler_rc103": [".exe"],
    "upx_scrambler_rc105": [".exe"],
    "upx_scrambler_rc1b10": [".exe"],
    "winupack": [".exe"],
    "yoda_crypter_v1.2": [".exe"],
    "yoda_crypter_v1.3": [".exe"],
    "yoda_protector_v1.0": [".exe"],
    "yoda_protector_v1.01.2": [".exe"],
    "yoda_protector_v1.02": [".exe"],
    "yoda_protector_v1.03.2": [".exe"],
    "yoda_protector_v1.03.3": [".exe"],
    "zprotect": [".exe"],
}

PACKER_OPTIONS: Dict[str, Dict[str, str]] = {
    "asm_guard": {
        "max_compression": "maximum_instruction_compression",
        "junk_cpp": "add_junk_cpp_functions",
        "junk_partitions": "add_junk_partitions",
        "flood_mode": "enhanced_flood_mode",
        "different_types": "add_different_types",
    },
}


PACKER_DEFAULT_STATES: Dict[str, Dict[str, bool]] = {
    "acprotect_std": {},
    "alienyze_protector": {},
    "armadillo": {},
    "asm_guard": {
        "maximum_instruction_compression": False,
        "add_junk_cpp_functions": True,
        "add_junk_partitions": True,
        "enhanced_flood_mode": False,
        "add_different_types": False,
    },
    "jdpack_v1.00": {},
    "mew": {},
    "npack_v1.1": {},
    "nspack_v3.7": {},
    "packman": {},
    "pe_diminisher": {},
    "pelock_v2.40": {},
    "rlpack": {},
    "shrinker_v3.4_demo": {},
    "telock_v0.98": {},
    "themida_v3.2.4.34": {},
    "upx_scrambler": {},
    "upx_scrambler_306": {},
    "upx_scrambler_rc1": {},
    "upx_scrambler_rc103": {},
    "upx_scrambler_rc105": {},
    "upx_scrambler_rc1b10": {},
    "winupack": {},
    "yoda_crypter_v1.2": {},
    "yoda_crypter_v1.3": {},
    "yoda_protector_v1.0": {},
    "yoda_protector_v1.01.2": {},
    "yoda_protector_v1.02": {},
    "yoda_protector_v1.03.2": {},
    "yoda_protector_v1.03.3": {},
    "zprotect": {},
}

# Default packer to use
DEFAULT_PACKER = "all"
DEFAULT_GUI_WORKERS = 4

# Packers that must run alone (not alongside other GUI packers):
# - armadillo uses the Windows debugging API (DebugActiveProcess), which
#   triggers anti-debug checks in other GUI packers (e.g. Alienyze).
# - alienyze_protector runs an aggressive anti-debug scan on launch and aborts
#   if another protector/debugger process is active.
EXCLUSIVE_GUI_PACKERS = frozenset({"armadillo", "alienyze_protector"})
# Not in extra lanes: they need the shared mouse and keyboard, or allow one instance per machine.
LANE_ONE_PACKERS = EXCLUSIVE_GUI_PACKERS | {"acprotect_std", "mew", "packman", "zprotect", "winupack"}

# File with paths below the corpus folder, one per line, that another machine has already packed or that were refused for good.
_done = os.environ.get("PACK_DONE_LIST")
DONE_ELSEWHERE = frozenset(
    line.strip().replace("\\", "/").lower() for line in Path(_done).read_text(encoding="utf-8-sig").splitlines()
) if _done else frozenset()

ATTEMPTS = 3
AUTOMATION_FAILURES = ("file picker not found", "did not start protecting", "did not load the file", "packer hung", "packer crashed", "exited with code")

_THREAD_STATE = threading.local()
_cancel_event = threading.Event()
_low_disk_stopped = threading.Event()


class _StdoutRouter:
    """Route each worker thread's print() output to its own log file."""

    def __init__(self, fallback):
        self._fallback = fallback
        self._local = threading.local()

    def set_target(self, stream):
        self._local.target = stream

    def reset(self):
        self._local.target = None

    def _stream(self):
        return getattr(self._local, "target", None) or self._fallback

    def write(self, data):
        return self._stream().write(data)

    def flush(self):
        return self._stream().flush()

    def isatty(self):
        return self._stream().isatty()

    @property
    def encoding(self):
        return getattr(self._stream(), "encoding", "utf-8")


class GUIWrapperRunner:
    def __init__(
        self,
        source_dir: str,
        main_dir: str,
        yaml_path: str,
        sha_gate: ShaGate,
        packed_root: Optional[str] = None,
    ):
        """
        Initialize the GUI Wrapper Runner

        Args:
            source_dir: Directory containing files to pack (e.g., benign_sources/x86)
            main_dir: Main project directory
            yaml_path: Path to packer_corpus.yaml
            sha_gate: The gate every sample is published through.
            packed_root: Corpus folder (default: main_dir/packed_sources)
        """
        if sha_gate is None:
            raise GateError("GUIWrapperRunner needs a SHA gate")
        self.source_dir = Path(source_dir).resolve()
        self.main_dir = Path(main_dir).resolve()
        self.packed_root = Path(packed_root or self.main_dir / "packed_sources").resolve()
        self.yaml_path = Path(yaml_path).resolve()
        self.sha_gate = sha_gate
        self._report_lock = threading.Lock()
        self._failure_lock = threading.Lock()
        self._parallel = False
        self._real_stdout = sys.stdout
        self.min_free_gb = 0

        # One row per packer batch, accumulated across the whole run (including
        # partial rows recorded on Ctrl+C) and printed by print_final_report.
        self.report_rows = []
        self.report_json = None

        # Validate paths
        if not self.source_dir.exists():
            raise FileNotFoundError(f"Source directory not found: {self.source_dir}")
        if not self.yaml_path.exists():
            raise FileNotFoundError(f"YAML file not found: {self.yaml_path}")

        # Load YAML config for version lookups
        with open(self.yaml_path, "r") as f:
            self._config = yaml.safe_load(f)
        self._version_map = {}
        for defn in self._config.get("definitions", []):
            name = defn.get("packer_name", "").lower()
            version = defn.get("version", "unknown")
            self._version_map[name] = version

    @property
    def last_job_rejected(self) -> bool:
        return bool(getattr(_THREAD_STATE, "last_job_rejected", False))

    @last_job_rejected.setter
    def last_job_rejected(self, value: bool) -> None:
        _THREAD_STATE.last_job_rejected = bool(value)

    @property
    def last_job_error(self) -> Optional[str]:
        return getattr(_THREAD_STATE, "last_job_error", None)

    @last_job_error.setter
    def last_job_error(self, value: Optional[str]) -> None:
        _THREAD_STATE.last_job_error = value

    def _check_disk_space(self) -> bool:
        """Stop cleanly if free space on packed_root drops below min_free_gb."""
        if self.min_free_gb <= 0:
            return True
        try:
            free_gb = shutil.disk_usage(self.packed_root).free / (1024 ** 3)
        except OSError:
            return True
        if free_gb < self.min_free_gb:
            if not _low_disk_stopped.is_set():
                _low_disk_stopped.set()
                _cancel_event.set()
                tqdm.write(
                    f"[!] Low disk space on {self.packed_root}: {free_gb:.1f} GB free "
                    f"(< {self.min_free_gb} GB guard) — stopping cleanly.",
                    file=self._real_stdout,
                )
            return False
        return True

    def _record_failure(self, packer_name: str, app: str, reason: str) -> None:
        """Append one GUI failure record to <packed_root>/_audit/failures.jsonl."""
        audit_dir = self.packed_root / "_audit"
        try:
            audit_dir.mkdir(parents=True, exist_ok=True)
            row = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                "pipeline": "gui",
                "packer_dir": self.get_packer_directory_name(packer_name),
                "test_case": "",
                "app": app,
                "reason": str(reason).strip()[:500],
            }
            with self._failure_lock:
                log_line(audit_dir / "failures.jsonl", row)
        except OSError:
            pass

    def get_supported_extensions(self, packer_name: str) -> List[str]:
        """Get list of supported file extensions for a packer"""
        return PACKER_FILE_SUPPORT.get(packer_name, ["*"])

    def get_packer_options(self, packer_name: str) -> Dict[str, str]:
        """Get option name mappings for a packer"""
        return PACKER_OPTIONS.get(packer_name, {})

    def get_packer_defaults(self, packer_name: str) -> Dict[str, bool]:
        """Get default option states for a packer"""
        return PACKER_DEFAULT_STATES.get(packer_name, {})

    def get_packer_directory_name(self, packer_name: str) -> str:
        """
        Canonical ``<packer>_<safe_version>`` directory name used for the
        SHA gate's packer identity (independent of any --output-dir override).
        """
        version = self._version_map.get(packer_name.lower(), "unknown")
        # Sanitize version for filesystem (replace spaces, parens, etc.)
        safe_version = re.sub(r'[^\w\.\-]', '_', version).strip('_')
        return f"{packer_name}_{safe_version}"

    def get_output_directory(self, packer_name: str) -> Path:
        """
        Get the output directory for a packer's packed files

        Args:
            packer_name: Name of the packer

        Returns:
            Path: Output directory (e.g., main_dir/packed_sources/asm_guard_2.9.4)
        """
        dir_name = self.get_packer_directory_name(packer_name)
        output_dir = self.packed_root / dir_name
        output_dir.mkdir(parents=True, exist_ok=True)
        return output_dir

    def get_temp_directory(self, output_dir: Path) -> Path:
        """
        Get the temp directory inside the output directory for working copies

        Args:
            output_dir: The output directory

        Returns:
            Path: Temp directory (e.g., output_dir/temp)
        """
        temp_dir = output_dir / "temp"
        if LANE > 1:
            temp_dir = self.main_dir / "_temp_build" / output_dir.name
        temp_dir.mkdir(parents=True, exist_ok=True)
        return temp_dir

    def copy_to_temp(
        self, file_path: Path, output_dir: Path, name: Optional[str] = None
    ) -> Path:
        """
        Copy input file to temp directory inside output directory

        Args:
            file_path: Path to the original input file
            output_dir: The output directory
            name: Name for the copy, and so for the sample (default: input name)

        Returns:
            Path: Path to the copied file in temp directory
        """
        temp_dir = self.get_temp_directory(output_dir)
        temp_file = temp_dir / (name or file_path.name)

        print("[INFO] Copying input file to temp directory...")
        print(f"[INFO]   Source: {file_path}")
        print(f"[INFO]   Dest:   {temp_file}")

        try:
            shutil.copy2(file_path, temp_file)
        except OSError as e:
            if e.winerror in (32, 1224):
                # WinError 1224: file has a user-mapped section open (memory-mapped by OS).
                # WinError 32: sharing violation (file locked by another process).
                # Fall back to raw binary copy which bypasses this restriction.
                print(f"[WARNING] shutil.copy2 blocked (WinError {e.winerror}); using raw binary copy.")
                with open(file_path, "rb") as src, open(temp_file, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                shutil.copystat(file_path, temp_file)
            else:
                raise

        return temp_file

    def is_file_supported(self, file_path: Path, packer_name: str) -> bool:
        """Check if a file is supported by the specified packer"""
        supported = self.get_supported_extensions(packer_name)

        # "*" means all files are supported
        if "*" in supported:
            return True

        return file_path.suffix.lower() in [ext.lower() for ext in supported]

    # ========== DIRECTORY SNAPSHOT & CLEANUP ==========

    def snapshot_directory(self, directory: Path, recursive: bool = False) -> Set[Path]:
        """
        Take a snapshot of all files in a directory

        Args:
            directory: Directory to snapshot
            recursive: Whether to include subdirectories

        Returns:
            Set of absolute file paths
        """
        directory = Path(directory).resolve()

        if recursive:
            files = set(f.resolve() for f in directory.rglob("*") if f.is_file())
        else:
            files = set(f.resolve() for f in directory.glob("*") if f.is_file())

        print(f"[SNAPSHOT] Captured {len(files)} files in {directory}")
        return files

    # ========== SCANNING & PACKING ==========

    def scan_source_directory(
        self, packer_name: str = "asm_guard", recursive: bool = False
    ) -> List[Path]:
        """
        Scan source directory for files compatible with the specified packer

        Args:
            packer_name: Name of the packer to filter by
            recursive: Whether to scan subdirectories

        Returns:
            List of compatible file paths
        """
        print(f"\n[INFO] Scanning directory: {self.source_dir}")
        print(f"[INFO] Packer: {packer_name}")
        print(
            f"[INFO] Supported extensions: {self.get_supported_extensions(packer_name)}"
        )

        if recursive:
            all_files = sorted(self.source_dir.rglob("*"))
        else:
            all_files = sorted(self.source_dir.glob("*"))

        # Filter to only files (not directories)
        all_files = [f for f in all_files if f.is_file()]

        # Filter by supported extensions
        compatible_files = [
            f for f in all_files if self.is_file_supported(f, packer_name)
        ]

        print(f"[INFO] Total files found: {len(all_files)}")
        print(f"[INFO] Compatible files: {len(compatible_files)}")

        return compatible_files

    def build_packer_config(
        self,
        packer_name: str,
        check_options: Optional[List[str]] = None,
        uncheck_options: Optional[List[str]] = None,
    ) -> Optional[Dict[str, bool]]:
        """
        Build configuration dict for a packer from check/uncheck lists
        """
        if not check_options and not uncheck_options:
            return None

        name_map = self.get_packer_options(packer_name)
        if not name_map:
            print(f"[WARNING] No options defined for packer: {packer_name}")
            return None

        config = {}

        if check_options:
            for short_name in check_options:
                if short_name in name_map:
                    config[name_map[short_name]] = True
                else:
                    print(f"[WARNING] Unknown option '{short_name}' for {packer_name}")

        if uncheck_options:
            for short_name in uncheck_options:
                if short_name in name_map:
                    config[name_map[short_name]] = False
                else:
                    print(f"[WARNING] Unknown option '{short_name}' for {packer_name}")

        return config if config else None

    def run_npack(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run nPack wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = NPack(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("npack_v1.1")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_nspack(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run NSpack wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = NSpack(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("nspack_v3.7")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_jdpack(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run JDPack wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = JDPack(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("jdpack_v1.00")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_asm_guard(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run ASM Guard wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = AsmGuard(str(self.yaml_path), str(self.main_dir))

            # Determine click mode - default to "all" (check all boxes)
            click_mode = packer_config if packer_config else "all"

            # Use packer-specific output directory if not specified
            if output_dir is None:
                output_dir = self.get_output_directory("asm_guard")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=click_mode,
                file_path=str(file_path.resolve()),  # Always use absolute path
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_alienyze_protector(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Alienyze Protector wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = AlienyzeProtector(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("alienyze_protector")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_mew(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run MEW wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = Mew(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("mew")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_packman(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Packman wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = Packman(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("packman")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_rlpack(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run RLPack wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = RLPack(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("rlpack")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_pe_diminisher(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run PE Diminisher wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = PEDiminisher(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("pe_diminisher")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_shrinker(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run shrinker wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = Shrinker(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("shrinker_v3.4_demo")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run UPX Scrambler wrapper on a single file.
        The wrapper handles UPX pre-packing internally via packer_runner.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScrambler304(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler_306(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run UPX Scrambler 3.06 wrapper on a single file."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScrambler306(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler_306")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler_rc1(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run UPX Scrambler RC1 wrapper on a single file."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScramblerRC1(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler_rc1")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler_rc103(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run UPX Scrambler RC1.03 wrapper on a single file."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScramblerRC103(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler_rc103")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler_rc105(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run UPX Scrambler RC1.05 wrapper on a single file."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScramblerRC105(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler_rc105")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_upx_scrambler_rc1b10(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run UPX Scrambler RC1b10 wrapper on a single file."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = UpxScramblerRC1b10(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("upx_scrambler_rc1b10")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_winupack(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run WinUpack wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = WinUpack(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("winupack")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_crypter(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Crypter wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaCrypter(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_crypter_v1.3")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_crypter_v12(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Crypter v1.2 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaCrypterV12(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_crypter_v1.2")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_protector_v10(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Protector v1.0 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaProtectorV10(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_protector_v1.0")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_protector_v1012(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Protector v1.01.2 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaProtectorV1012(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_protector_v1.01.2")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_protector_v102(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Protector v1.02 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaProtectorV102(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_protector_v1.02")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_protector_v1032(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Protector v1.03.2 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaProtectorV1032(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_protector_v1.03.2")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_yoda_protector_v1033(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Yoda's Protector v1.03.3 wrapper on a single file.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = YodaProtectorV1033(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("yoda_protector_v1.03.3")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback

            traceback.print_exc()
            return False

    def run_telock(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Telock wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = Telock(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("telock_v0.98")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_acprotect(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run ACProtect wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = ACProtect(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("acprotect_std")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_pelock(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run PELock wrapper on a single file
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = PELock(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("pelock_v2.40")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode=packer_config if packer_config else "all",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_armadillo(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Armadillo wrapper - launch, wait 60 seconds, close.
        Armadillo is GUI-only; no CLI scripting is possible.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = Armadillo(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("armadillo")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode="none",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_themida(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """
        Run Themida wrapper - launch, wait 60 seconds, close.
        Themida is GUI-only; no CLI scripting is possible.
        """
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = ThemidaGUI(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("themida_v3.2.4.34")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                click_mode="none",
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_zprotect(
        self,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Run ZProtect v1.4.2.0 GUI wrapper."""
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {file_path.name}")
        print(f"{'=' * 60}")

        try:
            wrapper = ZProtectGUI(str(self.yaml_path), str(self.main_dir))

            if output_dir is None:
                output_dir = self.get_output_directory("zprotect")

            print(f"[INFO] Output directory: {output_dir}")

            success = wrapper.run(
                file_path=str(file_path.resolve()),
                output_dir=str(output_dir),
            )
            return success

        except Exception as e:
            print(f"[ERROR] Failed to process {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
            return False

    def run_packer(
        self,
        packer_name: str,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
        output_name: Optional[str] = None,
        attempt: int = 1,
    ) -> bool:
        """
        Run the specified packer on a file

        The input file is first copied to a temp directory inside the output
        directory, and the packer operates on that copy.
        """
        packer_specs = {
            "acprotect_std": (ACProtect, None),
            "alienyze_protector": (AlienyzeProtector, None),
            "armadillo": (Armadillo, "none"),
            "asm_guard": (AsmGuard, None),
            "jdpack_v1.00": (JDPack, None),
            "mew": (Mew, None),
            "npack_v1.1": (NPack, None),
            "nspack_v3.7": (NSpack, None),
            "packman": (Packman, None),
            "pe_diminisher": (PEDiminisher, None),
            "pelock_v2.40": (PELock, None),
            "rlpack": (RLPack, None),
            "shrinker_v3.4_demo": (Shrinker, None),
            "telock_v0.98": (Telock, None),
            "themida_v3.2.4.34": (ThemidaGUI, "none"),
            "upx_scrambler": (UpxScrambler304, None),
            "upx_scrambler_306": (UpxScrambler306, None),
            "upx_scrambler_rc1": (UpxScramblerRC1, None),
            "upx_scrambler_rc103": (UpxScramblerRC103, None),
            "upx_scrambler_rc105": (UpxScramblerRC105, None),
            "upx_scrambler_rc1b10": (UpxScramblerRC1b10, None),
            "winupack": (WinUpack, None),
            "yoda_crypter_v1.2": (YodaCrypterV12, None),
            "yoda_crypter_v1.3": (YodaCrypter, None),
            "yoda_protector_v1.0": (YodaProtectorV10, None),
            "yoda_protector_v1.01.2": (YodaProtectorV1012, None),
            "yoda_protector_v1.02": (YodaProtectorV102, None),
            "yoda_protector_v1.03.2": (YodaProtectorV1032, None),
            "yoda_protector_v1.03.3": (YodaProtectorV1033, None),
            "zprotect": (ZProtectGUI, None),
        }

        self.last_job_rejected = False
        self.last_job_error = None
        if packer_name not in packer_specs:
            print(f"[ERROR] Unknown packer: {packer_name}")
            print(f"[INFO] Available packers: {list(packer_specs.keys())}")
            self.last_job_error = f"Unknown packer: {packer_name}"
            return False

        wrapper_cls, fixed_mode = packer_specs[packer_name]
        if LANE > 1 and (wrapper_cls.ONE_LANE or not wrapper_cls.DIRECT):
            self.last_job_error = f"{packer_name} runs only in lane 1 (one instance, or the shared mouse and keyboard)"
            print(f"[ERROR] {self.last_job_error}")
            return False

        if output_dir is None:
            output_dir = self.get_output_directory(packer_name)

        # Copy input file to temp directory inside output directory.
        # The packer sees a short plain name: most of these old programs cannot open a file with, for example, a Chinese name.
        sample = output_name or file_path.name
        if packer_name.startswith("upx_scrambler"):
            sample = sanitize_filename(sample)
        plain = job_stem(sample)
        temp_file = self.copy_to_temp(file_path, output_dir, plain + Path(sample).suffix)

        input_sha = self.sha_gate.add_input(file_path)
        staged_sha = get_sha256(temp_file)
        if staged_sha != input_sha:
            print(f"[ERROR] Working copy is not the payload: {temp_file}")
            self.last_job_error = "Working copy SHA-256 differs from payload"
            self._record_failure(packer_name, sample, self.last_job_error)
            return False
        samples_before = set(iter_samples(output_dir.resolve()))

        wrapper = wrapper_cls(str(self.yaml_path), str(self.main_dir))
        click_mode = fixed_mode if fixed_mode is not None else (
            packer_config if packer_config else "all"
        )
        print(f"\n{'=' * 60}")
        print(f"PROCESSING: {sample}")
        print(f"{'=' * 60}")
        print(f"[INFO] Output directory: {output_dir}")

        try:
            with PublishJob(
                self.sha_gate,
                packer_dir=self.get_packer_directory_name(packer_name),
                app=sample,
                input_sha256=input_sha,
                staged_sha256=staged_sha,
                names=(plain, Path(sample).stem),
            ) as job:
                try:
                    wrapper.run(
                        click_mode=click_mode,
                        file_path=str(temp_file.resolve()),
                        output_dir=str(output_dir),
                    )
                except Exception as e:
                    wrapper.last_error = f"{type(e).__name__}: {e}"
                    print(f"[ERROR] Failed to process {sample}: {e}")
                    import traceback
                    traceback.print_exc()
        finally:
            try:
                wrapper.close_application()
            except Exception as e:
                print(f"[WARNING] Failed to close {wrapper.__class__.__name__}: {e}")
            for path in self.sha_gate.quarantine_ungated(output_dir, samples_before):
                print(f"[WARNING] File bypassed the gate, quarantined or flagged: {path}")

        self.last_job_rejected = job.result is not None and not job.result.accepted
        accepted = job.result is not None and job.result.accepted
        if not accepted and not self.last_job_rejected:
            reason = wrapper.last_error or "packer finished without producing a valid output"
            # The packer said nothing: a window, a dialog or a click got lost, which has nothing to do with the file.
            if attempt < ATTEMPTS and not _cancel_event.is_set() and (
                not wrapper.last_error or any(t in reason for t in AUTOMATION_FAILURES)
            ):
                print(f"[INFO] Attempt {attempt} of {ATTEMPTS} did not get through ({reason}); starting anew")
                return self.run_packer(packer_name, file_path, packer_config, output_dir, output_name=output_name, attempt=attempt + 1)
            self.last_job_error = reason
            self._record_failure(packer_name, sample, reason)
        return accepted

    def run_single(
        self,
        packer_name: str,
        file_path: Path,
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
    ) -> bool:
        """Pack one file, then remove the working copies left in temp/."""
        if output_dir is None:
            output_dir = self.get_output_directory(packer_name)
        claim = self._claim(output_dir, file_path.name)
        if claim is None:
            print(f"[ERROR] Another runner works on {packer_name}: {file_path.name}")
            return False
        try:
            with claim:
                success = self.run_packer(
                    packer_name,
                    file_path,
                    packer_config=packer_config,
                    output_dir=output_dir,
                )
        finally:
            shutil.rmtree(self.get_temp_directory(output_dir), ignore_errors=True)
        self._record_report_row(
            packer_name, {file_path.name: success}, [],
            rejected_files=[file_path.name] if self.last_job_rejected else [])
        return success

    def _claim(self, output_dir: Path, name: str):
        """This job for this process alone, as an open context manager; None if another process has it.

        The operating system frees the claim when a process ends, however it ends.
        """
        folder = self.packed_root / "_audit" / "claims"
        folder.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(f"{output_dir.name}/{name}".lower().encode("utf-8")).hexdigest()[:24]
        held = contextlib.ExitStack()
        try:
            held.enter_context(file_lock(folder / f"{key}.lock", 0))
            if output_dir.name.lower().startswith("winupack"):
                held.enter_context(file_lock(folder / UPACK_LOCK, 0))
        except GateError:
            held.close()
            return None
        return held

    def is_already_packed(
        self, file_path: Path, packer_name: str, output_dir: Optional[Path] = None
    ) -> bool:
        """
        Check if a file has already been packed (output exists in output_dir)

        Matches the exact names the wrappers produce: the input name (UPX
        Scrambler sanitizes it first), "<stem>_protected" (ASM Guard, Themida),
        "<stem>.zp" (ZProtect) and "<stem>.alien" (Alienyze).
        """
        if output_dir is None:
            output_dir = self.get_output_directory(packer_name)
        stems = {file_path.stem, Path(sanitize_filename(file_path.name)).stem}
        return any(
            f"{output_dir.name}/{stem}{suffix}{file_path.suffix}".lower() in DONE_ELSEWHERE
            or (output_dir / f"{stem}{suffix}{file_path.suffix}").is_file()
            for stem in stems
            for suffix in ("", "_protected", ".zp", ".alien")
        )

    def run_batch(
        self,
        packer_name: str = "asm_guard",
        packer_config: Optional[Dict[str, bool]] = None,
        output_dir: Optional[Path] = None,
        recursive: bool = False,
        dry_run: bool = False,
        limit: Optional[int] = None,
        skip_existing: bool = True,
    ) -> Dict[str, bool]:
        """
        Run packer on all compatible files in the source directory

        Args:
            packer_name: Name of the packer to use
            packer_config: Packer-specific configuration
            output_dir: Directory to save packed files (if None, uses default)
            recursive: Whether to scan subdirectories
            dry_run: If True, only list files without processing
            limit: Maximum number of files to process (None = all)
            skip_existing: If True, skip files that are already packed

        Returns:
            Dict mapping filename to success status
        """
        # Get compatible files
        files = self.scan_source_directory(packer_name, recursive)

        if not files:
            print("[WARNING] No compatible files found!")
            self._record_report_row(packer_name, {}, [], note="no compatible files")
            return {}

        # Use packer-specific output directory if not specified
        if output_dir is None:
            output_dir = self.get_output_directory(packer_name)

        # A recursive scan can return several payloads with one name.
        output_names = assign_output_names(
            files, root=self.source_dir, sanitize=False
        )

        # Filter out already packed files
        if skip_existing:
            files_to_process = []
            skipped_files = []

            for f in files:
                if self.is_already_packed(
                    f.with_name(output_names[f]), packer_name, output_dir
                ):
                    skipped_files.append(f)
                elif self.sha_gate.earlier_rejection(
                    self.get_packer_directory_name(packer_name), "", output_names[f]
                ):
                    skipped_files.append(f)
                else:
                    files_to_process.append(f)

            if skipped_files:
                print(f"\n[INFO] Skipping {len(skipped_files)} already packed files:")
                for f in skipped_files[:10]:
                    print(f"  - {f.name}")
                if len(skipped_files) > 10:
                    print(f"  ... and {len(skipped_files) - 10} more")

            files = files_to_process
        files = sorted(files, key=lambda f: f.stat().st_size)  # a huge file must not hold up the lane
        if LANE > 1:  # start further on: after 1/2, 1/4, 1/8 ... of the list
            start = len(files) >> (LANE - 1)
            files = files[start:] + files[:start]

        if limit:
            files = files[:limit]
            print(f"[INFO] Limited to first {limit} files")

        if not files:
            print("[INFO] All files already packed! Nothing to do.")
            self._record_report_row(
                packer_name, {}, skipped_files, note=""
            )
            return {}

        # Print file list
        print(f"\n{'=' * 60}")
        print(f"FILES TO PROCESS ({len(files)} files)")
        print(f"{'=' * 60}")
        print(f"[INFO] Output directory: {output_dir}")
        for i, f in enumerate(files, 1):
            print(f"  {i:3d}. {f.name}")

        if dry_run:
            print("\n[DRY RUN] No files will be processed")
            self._record_report_row(packer_name, {}, [], note="dry run")
            return {f.name: None for f in files}

        # Prime the SHA gate with the input batch BEFORE any wrapper call so
        # an output cannot equal an input that hasn't been packed yet. The
        # individual run_packer() call still re-hashes the per-file temp
        # copy (which may differ when --no-skip overrides existing outputs),
        # so the gate's input set is authoritative.
        self.sha_gate.prime_inputs(files)

        # ========== SNAPSHOT SOURCE DIRECTORY BEFORE PROCESSING ==========
        print("\n[INFO] Taking snapshot of source directory before processing...")
        original_files = self.snapshot_directory(self.source_dir, recursive=recursive)

        # Process each file
        results = {}
        rejected = []
        skipped = skipped_files if skip_existing else []
        file_bar = tqdm(
            files,
            total=len(files),
            unit="file",
            desc=f"[{packer_name}] Files",
            position=1,
            leave=False,
            disable=self._parallel,
        )
        try:
            for i, file_path in enumerate(file_bar, 1):
                if _cancel_event.is_set() or not self._check_disk_space():
                    break
                file_bar.set_postfix_str(file_path.name)
                if skip_existing and self.is_already_packed(
                    file_path.with_name(output_names[file_path]), packer_name, output_dir
                ):
                    skipped.append(file_path)  # another lane was faster
                    continue

                claim = self._claim(output_dir, output_names[file_path])
                if claim is None:
                    skipped.append(file_path)  # another lane works on it
                    continue
                try:
                    with claim:
                        if skip_existing and self.is_already_packed(
                            file_path.with_name(output_names[file_path]), packer_name, output_dir
                        ):
                            skipped.append(file_path)  # finished just before the claim
                            continue
                        success = self.run_packer(
                            packer_name,
                            file_path,
                            packer_config=packer_config,
                            output_dir=output_dir,
                            output_name=output_names[file_path],
                        )
                except Exception as e:
                    print(f"[ERROR] {file_path.name}: {type(e).__name__}: {e}")
                    self._record_failure(
                        packer_name, output_names[file_path], f"{type(e).__name__}: {e}"
                    )
                    success = False
                results[output_names[file_path]] = success
                if self.last_job_rejected:
                    rejected.append(output_names[file_path])
                elif not success and self._parallel:
                    reason = self.last_job_error or "failed"
                    tqdm.write(
                        f"[-] {packer_name} {output_names[file_path]}: {reason}",
                        file=self._real_stdout,
                    )

                # Brief pause between files
                if i < len(files) and not _cancel_event.is_set():
                    time.sleep(2)
        finally:
            file_bar.close()
            # Always run on the way out — including a Ctrl+C mid-batch — so an
            # interrupted run still contributes its partial counts to the final
            # report and never leaves working copies behind.
            self._record_report_row(
                packer_name, results, skipped, rejected_files=rejected)

            # ========== DELETE TEMP DIRECTORY ==========
            temp_dir = self.get_temp_directory(output_dir)
            if temp_dir.exists():
                import shutil

                shutil.rmtree(temp_dir, ignore_errors=True)
                print(f"[INFO] Deleted temp directory: {temp_dir}")

        # Print per-packer summary (full runs only; Ctrl+C unwinds to the final
        # report instead).
        self.print_summary(results, skipped, rejected)

        return results

    def print_summary(
        self, results: Dict[str, bool], skipped_files: List[Path] = None, rejected_files=()
    ):
        """Print processing summary"""
        print(f"\n{'=' * 60}")
        print("BATCH PROCESSING SUMMARY")
        print(f"{'=' * 60}")

        successful = sum(1 for v in results.values() if v is True)
        failed = sum(1 for v in results.values() if v is False) - len(rejected_files)
        dry_run_skipped = sum(1 for v in results.values() if v is None)
        already_packed = len(skipped_files) if skipped_files else 0
        total = len(results) + already_packed

        for filename, status in results.items():
            if status is True:
                status_str = "✓ SUCCESS"
            elif filename in rejected_files:
                status_str = "✗ REJECTED"
            elif status is False:
                status_str = "✗ FAILED"
            else:
                status_str = "○ DRY RUN"
            print(f"  {status_str}  {filename}")

        # List skipped (already packed) files
        if skipped_files:
            print("\n  SKIPPED (already packed):")
            for f in skipped_files:
                print(f"    ○ {f.name}")

        # List failed files explicitly
        failed_files = [name for name, status in results.items() if status is False
                        and name not in rejected_files]
        if failed_files:
            print("\n  FAILED FILES:")
            for name in failed_files:
                print(f"    ✗ {name}")

        print(f"\n  Total:         {total}")
        print(f"  Successful:    {successful}")
        print(f"  Rejected:      {len(rejected_files)}")
        print(f"  Failed:        {failed}")
        print(f"  Already packed:{already_packed}")
        if dry_run_skipped:
            print(f"  Dry run:       {dry_run_skipped}")
        print(f"{'=' * 60}")

    def _record_report_row(self, packer_name, results, skipped_files, note="", rejected_files=()):
        """Append one packer's outcome to self.report_rows for the final report.

        Counts only completed files (True/False); dry-run placeholders (None)
        are ignored. Safe to call from a finally block on Ctrl+C, where results
        holds only the files finished before the interrupt.
        """
        rejected = len(rejected_files)
        successful = sum(1 for v in results.values() if v is True)
        failed = sum(1 for v in results.values() if v is False) - rejected
        already = len(skipped_files) if skipped_files else 0
        processed = sum(1 for v in results.values() if v is not None)
        with self._report_lock:
            self.report_rows.append(
                {
                    "packer": packer_name,
                    "packed": successful,
                    "rejected": rejected,
                    "failed": failed,
                    "skipped": already,
                    "total": processed + already,
                    "note": note,
                }
            )
            write_json_report(self.report_json, self.report_rows, complete=False)

    def print_final_report(self):
        """Print an aggregated summary of every packer batch and write it to file.

        Mirrors the packer_runner report: a per-packer table with totals, plus a
        callout of packers that failed without packing anything and a list of
        packers that never ran. Written to packed_sources/gui_packing_report.txt,
        overwritten each run.
        """
        rows = self.report_rows
        executed = [r for r in rows if not r.get("note")]
        not_run = [r for r in rows if r.get("note")]

        lines = []
        lines.append("=" * 72)
        lines.append("FINAL GUI PACKING REPORT")
        lines.append("=" * 72)

        if not executed and not not_run:
            lines.append("No GUI packing was performed.")
            lines.append("=" * 72)
        else:
            if executed:
                name_w = max(max(len(r["packer"]) for r in executed), len("Packer"))

                header = (
                    f"{'Packer':<{name_w}}  {'Packed':>6}  {'Skipped':>7}  {'Rejected':>8}  "
                    f"{'Failed':>6}  {'Total':>6}"
                )
                lines.append(header)
                lines.append("-" * len(header))

                tot_packed = tot_skipped = tot_rejected = tot_failed = tot_total = 0
                for r in executed:
                    lines.append(
                        f"{r['packer']:<{name_w}}  {r['packed']:>6}  {r['skipped']:>7}  "
                        f"{r['rejected']:>8}  {r['failed']:>6}  {r['total']:>6}"
                    )
                    tot_packed += r["packed"]
                    tot_skipped += r["skipped"]
                    tot_rejected += r["rejected"]
                    tot_failed += r["failed"]
                    tot_total += r["total"]

                lines.append("-" * len(header))
                lines.append(
                    f"{'TOTALS':<{name_w}}  {tot_packed:>6}  {tot_skipped:>7}  "
                    f"{tot_rejected:>8}  {tot_failed:>6}  {tot_total:>6}"
                )

                # Surface packers that produced nothing new but had failures.
                problem = [
                    r for r in executed
                    if r["failed"] + r["rejected"] > 0 and r["packed"] == 0
                ]
                if problem:
                    lines.append("")
                    lines.append("[!] Packers that packed 0 files and had failures or rejections:")
                    for r in problem:
                        lines.append(
                            f"    - {r['packer']}: {r['failed']} failed, "
                            f"{r['rejected']} rejected of {r['total']}"
                        )
            else:
                lines.append("No packers produced output.")

            # Packers that never ran (no targets, dry run, already packed, etc.).
            if not_run:
                lines.append("")
                lines.append(f"[i] Packers not run ({len(not_run)}):")
                for r in not_run:
                    lines.append(f"    - {r['packer']}: {r['note']}")

            lines.append("=" * 72)

        report_text = "\n".join(lines)
        print("\n" + report_text)

        # Persist to packed_sources, overwriting any previous report.
        try:
            out_dir = self.packed_root
            out_dir.mkdir(parents=True, exist_ok=True)
            report_path = out_dir / ("gui_packing_report.txt" if LANE == 1 else f"gui_packing_report_lane{LANE}.txt")
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report_text + "\n")
            print(f"\n[*] Report written to: {report_path}")
        except Exception as e:
            print(f"[!] Warning: could not write report file: {e}")


def build_packer_argparser(packer_name: str, parser: argparse.ArgumentParser):
    """Add packer-specific arguments to the parser"""
    options = PACKER_OPTIONS.get(packer_name, {})

    if not options:
        return

    option_choices = list(options.keys())

    parser.add_argument(
        "--check",
        nargs="+",
        choices=option_choices,
        metavar="OPTION",
        help=f"Set these options to ENABLED. Choices: {', '.join(option_choices)}",
    )

    parser.add_argument(
        "--uncheck",
        nargs="+",
        choices=option_choices,
        metavar="OPTION",
        help=f"Set these options to DISABLED. Choices: {', '.join(option_choices)}",
    )


def print_packer_info(packer_name: str):
    """Print detailed info about a packer's options"""
    print(f"\n{'=' * 60}")
    print(f"PACKER: {packer_name}")
    print(f"{'=' * 60}")

    extensions = PACKER_FILE_SUPPORT.get(packer_name, ["*"])
    ext_str = ", ".join(extensions) if extensions != ["*"] else "ALL FILES"
    print(f"\nSupported file types: {ext_str}")

    options = PACKER_OPTIONS.get(packer_name, {})
    defaults = PACKER_DEFAULT_STATES.get(packer_name, {})

    if options:
        print("\nAvailable options:")
        for short_name, full_name in options.items():
            default_state = defaults.get(full_name, False)
            state_str = "CHECKED" if default_state else "UNCHECKED"
            print(f"  {short_name:20s} -> {full_name}")
            print(f"  {'':20s}    Default: {state_str}")
    else:
        print("\nNo configurable options defined.")

    print(f"{'=' * 60}")


def main():
    parser = argparse.ArgumentParser(
        description="GUI Wrapper Runner - Batch process files with GUI packers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Process all compatible files in x86 directory with ASM Guard
  # Output goes to ../packed_sources/asm_guard/
  python gui_wrapper_runner.py
  
  # Dry run - list files without processing
  python gui_wrapper_runner.py --dry-run
  
  # Process only first 5 files
  python gui_wrapper_runner.py --limit 5
  
  # Process single file
  python gui_wrapper_runner.py --file "C:\\path\\to\\file.exe"
  
  # Use custom options (packer-specific)
  python gui_wrapper_runner.py --check max_compression --uncheck junk_cpp
  
  # Specify custom output directory
  python gui_wrapper_runner.py --output-dir "C:\\custom\\output"
  
  # Scan subdirectories recursively
  python gui_wrapper_runner.py --recursive
  
  # Show info about a specific packer
  python gui_wrapper_runner.py --packer-info asm_guard

  # List all available packers
  python gui_wrapper_runner.py --list-packers
  
  # Re-process all files (don't skip existing)
  python gui_wrapper_runner.py --no-skip
        """,
    )

    parser.add_argument(
        "--packer",
        nargs="+",
        default=[DEFAULT_PACKER],
        metavar="PACKER",
        choices=list(PACKER_FILE_SUPPORT.keys()) + ["all"],
        help=f"One or more packers (space-separated), or 'all' to run every "
        f"GUI packer (default: {DEFAULT_PACKER}). Example: "
        f"--packer upx_scrambler_rc1 telock_v0.98 winupack",
    )

    parser.add_argument(
        "--exclude",
        nargs="+",
        default=None,
        metavar="PACKER",
        choices=list(PACKER_FILE_SUPPORT.keys()),
        help="Packer(s) to skip when --packer all is used (space-separated list)",
    )

    parser.add_argument(
        "--source-dir",
        type=str,
        default="../benign_sources/x86",
        help="Source directory containing files",
    )

    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Directory to save packed files (default: ../packed_sources/<packer>/)",
    )

    parser.add_argument(
        "--packed-root",
        type=str,
        default=None,
        help="Corpus folder to write (default: ../packed_sources)",
    )

    parser.add_argument(
        "--file",
        type=str,
        default=None,
        help="Process a single file instead of batch",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List files without processing",
    )

    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Scan subdirectories recursively",
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of files to process",
    )

    parser.add_argument(
        "--list-packers",
        action="store_true",
        help="List available packers and their supported file types",
    )

    parser.add_argument(
        "--packer-info",
        type=str,
        metavar="PACKER",
        help="Show detailed info about a specific packer's options",
    )

    parser.add_argument(
        "--no-skip",
        action="store_true",
        help="Process all files even if already packed",
    )

    parser.add_argument(
        "--gui-timeout",
        type=int,
        default=BaseGUI.EXTRA_LONG_TIMEOUT,
        metavar="SECONDS",
        help=f"Max seconds to wait for a single file to finish packing "
        f"(default: {BaseGUI.EXTRA_LONG_TIMEOUT}). Raise this for large "
        f"inputs (e.g. --gui-timeout 1500 for 60+ MB files).",
    )

    parser.add_argument(
        "--workers",
        type=positive_int,
        default=DEFAULT_GUI_WORKERS,
        help=f"Different GUI packers that run side by side (default: {DEFAULT_GUI_WORKERS}). "
        "UI interaction is serialized while packing/watch phases overlap.",
    )
    parser.add_argument(
        "--min-free-gb",
        type=int,
        default=100,
        help="Stop cleanly when free disk space on --packed-root drops below GB (default: 100, 0 to disable).",
    )
    parser.add_argument(
        "--skip-rejected-since",
        metavar="UTC_TIMESTAMP",
        help="Do not repeat jobs the SHA gate rejected since this time.",
    )
    parser.add_argument(
        "--report-json", metavar="PATH", help="Also write the results as JSON."
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print wrapper logs directly to the console even when running packers in parallel.",
    )

    # Add packer-specific options for default packer
    build_packer_argparser(DEFAULT_PACKER, parser)

    args = parser.parse_args()

    # List packers and exit
    if args.list_packers:
        print("\n" + "=" * 60)
        print("AVAILABLE PACKERS AND SUPPORTED FILE TYPES")
        print("=" * 60)
        for packer, extensions in PACKER_FILE_SUPPORT.items():
            ext_str = ", ".join(extensions) if extensions != ["*"] else "ALL FILES"
            print(f"  {packer:20s} : {ext_str}")
        print("=" * 60)
        print("\nUse --packer-info <n> for detailed options")
        return 0

    # Show packer info and exit
    if args.packer_info:
        if args.packer_info not in PACKER_FILE_SUPPORT:
            print(f"[ERROR] Unknown packer: {args.packer_info}")
            print(f"[INFO] Available: {list(PACKER_FILE_SUPPORT.keys())}")
            return 1
        print_packer_info(args.packer_info)
        return 0

    # Determine paths
    script_dir = Path(__file__).parent.resolve()
    main_dir = script_dir.parent

    # Source directory - resolve to absolute. A relative path is tried
    # against, in order: the wrapper/ script dir (so the default
    # "../benign_sources/x86" keeps resolving exactly as before), then the
    # current working directory (what the user naturally types from the
    # project root, e.g. "benign_sources/x86"), then the project root.
    # First existing match wins; otherwise fall back to the script-relative
    # form so the error message shows a sensible path.
    raw_src = Path(args.source_dir)
    if raw_src.is_absolute():
        source_dir = raw_src.resolve()
    else:
        candidates = [script_dir / raw_src, Path.cwd() / raw_src, main_dir / raw_src]
        source_dir = next(
            (c.resolve() for c in candidates if c.exists()),
            (script_dir / raw_src).resolve(),
        )

    # Output directory (if specified via CLI)
    output_dir = Path(args.output_dir).resolve() if args.output_dir else None
    packed_root = Path(args.packed_root or main_dir / "packed_sources").resolve()
    if output_dir is not None and output_dir == packed_root:
        parser.error(
            "--output-dir must not be the packed_sources root: every packer would "
            "write flat into it, so samples lose their packer attribution and "
            "collide on the input filename. Pass a per-packer subdirectory, or "
            "omit --output-dir to use packed_sources/<packer>/."
        )

    yaml_path = main_dir / "manifest" / "packer_corpus.yaml"

    # --packer is a list (nargs="+"). Normalize it into the concrete run
    # list: "all" (alone or mixed in) expands to every GUI packer minus
    # --exclude; otherwise take the names given, de-duplicated in order.
    requested = args.packer
    if "all" in requested:
        packers_to_run = list(PACKER_FILE_SUPPORT.keys())
        if args.exclude:
            excluded = set(args.exclude)
            packers_to_run = [p for p in packers_to_run if p not in excluded]
            print(
                f"[INFO] Excluding {len(excluded)} packer(s): "
                f"{', '.join(sorted(excluded))}"
            )
    else:
        seen = set()
        packers_to_run = []
        for p in requested:
            if p not in seen:
                seen.add(p)
                packers_to_run.append(p)
    multi_run = len(packers_to_run) > 1

    # Override the per-file packing timeout for every wrapper at once. Every
    # wrapper reads self.EXTRA_LONG_TIMEOUT at call time, so setting the base
    # class attribute here propagates to all of them (e.g. 62 MB inputs need
    # more than the 500s default to finish scrambling).
    if args.gui_timeout != BaseGUI.EXTRA_LONG_TIMEOUT:
        print(
            f"[INFO] Per-file packing timeout: {args.gui_timeout}s "
            f"(default {BaseGUI.EXTRA_LONG_TIMEOUT}s)"
        )
    BaseGUI.EXTRA_LONG_TIMEOUT = args.gui_timeout
    for slow in (AsmGuard, PELock, ThemidaGUI):  # they have a longer limit of their own
        slow.EXTRA_LONG_TIMEOUT = max(slow.EXTRA_LONG_TIMEOUT, args.gui_timeout)

    print(f"Script directory: {script_dir}")
    print(f"Main directory: {main_dir}")
    print(f"Source directory: {source_dir}")
    print(f"YAML path: {yaml_path}")
    if output_dir:
        print(f"Output directory (CLI): {output_dir}")
    elif multi_run:
        print(f"Packers: {', '.join(packers_to_run)}")
    else:
        print(f"Output directory: {packed_root / packers_to_run[0]} (default)")

    # Instantiate the SHA gate once for the entire --packer all run so
    # state (input SHAs, published output SHAs) is shared across every
    # GUI packer in this process.
    try:
        sha_gate = ShaGate(
            packed_root, pipeline="gui", benign_dir=source_dir,
            skip_rejected_since=args.skip_rejected_since,
        )
    except Exception as e:
        print(f"[ERROR] SHA gate failed to open, nothing was packed: {type(e).__name__}: {e}")
        return 2

    try:
        with file_lock(packed_root / "_audit" / ("gui.lock" if LANE == 1 else f"gui_lane{LANE}.lock"), 0):
            return _run(args, sha_gate, packers_to_run, source_dir, output_dir,
                        main_dir, yaml_path)
    except GateError:
        print("[ERROR] Another GUI packing run is active on this corpus.")
        return 2


def _run(args, sha_gate, packers_to_run, source_dir, output_dir, main_dir, yaml_path):
    multi_run = len(packers_to_run) > 1
    runner = None
    try:
        runner = GUIWrapperRunner(
            source_dir=str(source_dir),
            main_dir=str(main_dir),
            yaml_path=str(yaml_path),
            sha_gate=sha_gate,
            packed_root=args.packed_root,
        )
        runner.report_json = args.report_json
        runner.min_free_gb = max(0, int(getattr(args, "min_free_gb", 0)))
        _cancel_event.clear()
        _low_disk_stopped.clear()

        # Build packer-specific config from args. Per-packer options only
        # make sense for a single packer; a multi-packer run uses defaults.
        packer_config = None
        if not multi_run:
            packer_config = runner.build_packer_config(
                packers_to_run[0],
                check_options=getattr(args, "check", None),
                uncheck_options=getattr(args, "uncheck", None),
            )

        # Multi-packer mode — run distinct GUI packers side by side (up to --workers).
        if multi_run:
            all_packers = [p for p in packers_to_run if LANE == 1 or p not in LANE_ONE_PACKERS]
            if len(all_packers) < len(packers_to_run):
                print(f"[INFO] Lane {LANE} leaves to lane 1: {sorted(LANE_ONE_PACKERS & set(packers_to_run))}")
            if not all_packers:
                return 1
            any_failed = False
            lanes = min(getattr(args, "workers", DEFAULT_GUI_WORKERS), len(all_packers))
            _cancel_event.clear()

            if args.file:
                file_path = Path(args.file).resolve()
                if not file_path.exists():
                    print(f"[ERROR] File not found: {file_path}")
                    return 1
            else:
                file_path = None

            real_stdout = sys.stdout
            router = None
            log_dir = runner.packed_root / "_audit" / "gui_logs"
            if lanes > 1:
                runner._parallel = True
                runner._real_stdout = real_stdout
                print(
                    f"[*] Running {len(all_packers)} GUI packers with {lanes} parallel lane(s) "
                    "(UI clicks serialized; watch phases overlap)"
                )
                if not getattr(args, "verbose", False):
                    log_dir.mkdir(parents=True, exist_ok=True)
                    router = _StdoutRouter(real_stdout)
                    sys.stdout = router

            def _run_packer_lane(packer_name: str) -> bool:
                if _cancel_event.is_set():
                    return True
                log_handle = None
                try:
                    if router is not None:
                        log_handle = (log_dir / (packer_name + ("" if LANE == 1 else f"_lane{LANE}") + ".log")).open(
                            "a", encoding="utf-8", errors="replace"
                        )
                        router.set_target(log_handle)
                    else:
                        tqdm.write(f"\n{'#' * 60}", file=real_stdout)
                        tqdm.write(f"PACKER: {packer_name}", file=real_stdout)
                        tqdm.write(f"{'#' * 60}", file=real_stdout)
                    if file_path is not None:
                        if args.dry_run:
                            print(f"[DRY RUN] {packer_name}: {file_path}")
                            return True
                        return runner.run_single(packer_name, file_path)
                    results = runner.run_batch(
                        packer_name=packer_name,
                        packer_config=None,
                        output_dir=None,
                        recursive=args.recursive,
                        dry_run=args.dry_run,
                        limit=args.limit,
                        skip_existing=not args.no_skip,
                    )
                    return not any(v is False for v in results.values())
                except Exception as e:
                    tqdm.write(
                        f"[ERROR] {packer_name} aborted: {type(e).__name__}: {e}",
                        file=real_stdout,
                    )
                    runner._record_failure(
                        packer_name, "-", f"aborted: {type(e).__name__}: {e}"
                    )
                    runner._record_report_row(
                        packer_name, {}, [], note=f"aborted: {type(e).__name__}: {e}"
                    )
                    return False
                finally:
                    if router is not None:
                        router.reset()
                    if log_handle is not None:
                        log_handle.close()

            order = {p: idx for idx, p in enumerate(all_packers)}
            parallel_packers = [p for p in all_packers if p not in EXCLUSIVE_GUI_PACKERS]
            exclusive_packers = [p for p in all_packers if p in EXCLUSIVE_GUI_PACKERS]
            packer_bar = tqdm(
                total=len(all_packers),
                unit="packer",
                desc="Packers completed",
                position=0,
                leave=True,
                file=real_stdout,
            )
            try:
                if lanes == 1:
                    for packer_name in all_packers:
                        packer_bar.set_postfix_str(packer_name)
                        if not _run_packer_lane(packer_name):
                            any_failed = True
                        packer_bar.update(1)
                else:
                    if parallel_packers:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=lanes) as executor:
                            running = {
                                executor.submit(_run_packer_lane, p): p for p in parallel_packers
                            }
                            try:
                                for future in concurrent.futures.as_completed(running):
                                    packer_name = running[future]
                                    try:
                                        ok = future.result()
                                    except Exception as e:
                                        tqdm.write(
                                            f"[ERROR] {packer_name} aborted: {type(e).__name__}: {e}",
                                            file=real_stdout,
                                        )
                                        ok = False
                                    if not ok:
                                        any_failed = True
                                    packer_bar.set_postfix_str(packer_name)
                                    packer_bar.update(1)
                            except KeyboardInterrupt:
                                _cancel_event.set()
                                executor.shutdown(wait=False, cancel_futures=True)
                                raise
                    for packer_name in exclusive_packers:
                        if _cancel_event.is_set():
                            break
                        packer_bar.set_postfix_str(f"{packer_name} (exclusive)")
                        if not _run_packer_lane(packer_name):
                            any_failed = True
                        packer_bar.update(1)
            finally:
                if router is not None:
                    sys.stdout = real_stdout
                packer_bar.close()

            with runner._report_lock:
                runner.report_rows.sort(key=lambda r: order.get(r["packer"], 999))
            stopped_low_disk = _low_disk_stopped.is_set()
            write_json_report(args.report_json, runner.report_rows, complete=not stopped_low_disk)
            if stopped_low_disk:
                return 3
            return 1 if any_failed else 0

        # Single-packer mode
        single_packer = packers_to_run[0]

        # Single file mode
        if args.file:
            file_path = Path(args.file).resolve()
            if not file_path.exists():
                print(f"[ERROR] File not found: {file_path}")
                return 1
            if args.dry_run:
                print(f"[DRY RUN] {single_packer}: {file_path}")
                return 0

            success = runner.run_single(
                single_packer,
                file_path,
                packer_config=packer_config,
                output_dir=output_dir,
            )
            return 0 if success else 1

        # Batch mode
        results = runner.run_batch(
            packer_name=single_packer,
            packer_config=packer_config,
            output_dir=output_dir,
            recursive=args.recursive,
            dry_run=args.dry_run,
            limit=args.limit,
            skip_existing=not args.no_skip,
        )

        if _low_disk_stopped.is_set():
            return 3
        # Return non-zero if any failed
        if any(v is False for v in results.values()):
            return 1
        return 0

    except KeyboardInterrupt:
        # Ctrl+C: tear down every packer GUI we launched so none are left open,
        # then fall through to the finally below which prints the partial report.
        print("\n\n[!] Interrupted by user (Ctrl+C) — shutting down...")
        close_all_windows()
        return 130
    except FileNotFoundError as e:
        print(f"[ERROR] {e}")
        return 1
    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")
        import traceback

        traceback.print_exc()
        return 1
    finally:
        # Always print the aggregated report — on success, error, or Ctrl+C —
        # provided the runner got far enough to exist.
        if runner is not None:
            runner.print_final_report()


if __name__ == "__main__":
    sys.exit(main())
