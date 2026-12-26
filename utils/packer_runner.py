import argparse
import atexit
import contextlib
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import yaml
import collections
import concurrent.futures
import threading
import time
from multiprocessing import cpu_count
from tqdm import tqdm
import hashlib
import re

try:
    from .binary_info import get_sha256, is_pe_file
    from .cli_args import positive_int
    from .not_supported import PREFIX as UNSUPPORTED_PREFIX, NotSupported
    from .fileops import copy_scratch, remove_file, replace_file, retry_locked
    from .payloads import STAGING_DIRS, job_stem, sanitize_filename
    from .sha_gate import INVALID_PE, GateError, GateResult, ShaGate, UPACK_LOCK, file_lock, log_line, iter_samples
except ImportError:  # direct-script launch (e.g. `python utils/packer_runner.py`)
    from binary_info import get_sha256, is_pe_file
    from cli_args import positive_int
    from not_supported import PREFIX as UNSUPPORTED_PREFIX, NotSupported
    from fileops import copy_scratch, remove_file, replace_file, retry_locked
    from payloads import STAGING_DIRS, job_stem, sanitize_filename
    from sha_gate import INVALID_PE, GateError, GateResult, ShaGate, UPACK_LOCK, file_lock, log_line, iter_samples

# Inputs include non-ASCII filenames (e.g. CJK installer names). When stdout is
# redirected to a file on Windows it defaults to cp1252, so printing a failure
# line for such a file raises UnicodeEncodeError -- and because that fires inside
# the failure-reporting path, it aborts the whole batch. Force UTF-8 with a
# replacement fallback so no log line can ever kill the run.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

# Set when Ctrl+C is pressed; workers check this and bail out immediately.
_cancel_event = threading.Event()


class MemoryGate:
    """Admission control by estimated RAM, for packers whose per-job memory
    scales with input size (e.g. PEzor: donut embeds the whole input PE as a
    C++ string literal, so clang's peak RSS grows ~linearly with input size).

    A fixed worker count can't model this: 8 tiny inputs fit easily, but two
    large inputs can exhaust the WSL VM and crash it (host-level
    Wsl/Service/E_UNEXPECTED). Instead, each job estimates its peak RSS from the
    input size and reserves that from a shared budget; jobs block until their
    reservation fits. Small jobs run many-wide, large jobs self-serialize, and a
    job whose estimate alone exceeds the budget is skipped as unpackable here.
    """

    def __init__(self, budget_mb, floor_mb, per_input_mb, skip_oversize=True, shared=None):
        self.shared = shared
        self.skip_oversize = skip_oversize
        self.budget_mb = float(budget_mb)
        self.floor_mb = float(floor_mb)
        self.per_input_mb = float(per_input_mb)
        self._available = float(budget_mb)
        self._cv = threading.Condition()

    def estimate_mb(self, size_bytes):
        return self.floor_mb + self.per_input_mb * (size_bytes / 1048576.0)

    def fits(self, est_mb):
        """True if a job this large can ever run (estimate <= whole budget)."""
        return not self.skip_oversize or est_mb <= self.budget_mb

    def acquire(self, est_mb):
        # A single job may reserve up to the entire budget (runs alone).
        est_mb = min(est_mb, self.budget_mb)
        with self._cv:
            # Wait until enough budget frees up. A job needing the whole budget
            # waits for everything else to finish; this never deadlocks because
            # every acquired reservation is always released.
            while self._available < est_mb:
                self._cv.wait()
            self._available -= est_mb
        if self.shared:
            self.shared.acquire(est_mb)
        return est_mb

    def release(self, est_mb):
        if self.shared:
            self.shared.release(min(est_mb, self.shared.budget_mb))
        with self._cv:
            self._available += est_mb
            self._cv.notify_all()


# One entry per running packer, set in run_packing (None: no memory limit).
_mem_gates = {}
# Limits for all packers that run side by side, set in main.
_job_slots = None
_shared_memory = None
_shared_inputs = None
_side_by_side = False
_not_supported = NotSupported()
_failure_log_lock = threading.Lock()
_skipped_log_lock = threading.Lock()
_min_free_gb = 0
_low_disk_stopped = threading.Event()


class JobSlots:
    """The jobs that may run together. A slow job, such as a brute force mode that works for hours, starts only when no
    fast job waits, and while any packer has fast cases left a sixth of the places stays free of slow ones."""

    def __init__(self, count, fast_packers=()):
        self._free, self._all = count, count
        self._fast_packers, self._slow_running = set(fast_packers), 0
        self._lock = threading.Lock()
        self._waiting = {False: collections.deque(), True: collections.deque()}   # slow -> an Event per waiting job

    def _hand_out(self):
        """Wake exactly the jobs that may start: thousands wait, and waking them all for every place took all the time."""
        while self._free:
            limit = self._all - max(1, self._all // 6) if self._fast_packers else self._all
            if self._waiting[False]:
                slow = False
            elif self._waiting[True] and self._slow_running < max(1, limit):
                slow = True
            else:
                return
            self._free -= 1
            self._slow_running += slow
            self._waiting[slow].popleft().set()

    @contextlib.contextmanager
    def job(self, slow):
        slow, turn = bool(slow), threading.Event()
        with self._lock:
            self._waiting[slow].append(turn)
            self._hand_out()
        turn.wait()
        try:
            yield
        finally:
            with self._lock:
                self._free += 1
                self._slow_running -= slow
                self._hand_out()

    def fast_cases_done(self, packer):
        with self._lock:
            self._fast_packers.discard(packer)
            self._hand_out()


class SharedInputs:
    """One read-only working copy per payload for packers that only read their input (UPX with -o), as hard links:
    thousands of full copies kept the disk busy. The copy is looked at after every job, so a change cannot go unnoticed."""

    def __init__(self, folder):
        self._folder, self._lock, self._known = folder, threading.Lock(), {}
        os.makedirs(folder, exist_ok=True)

    @staticmethod
    def _state(path):
        st = os.stat(path)
        return st.st_size, st.st_mtime_ns

    def link(self, source, sha, destination):
        with self._lock:
            if sha not in self._known:
                master = os.path.join(self._folder, f"{sha}_{os.getpid()}.exe")
                shutil.copyfile(source, master)
                self._known[sha] = (master, self._state(master))
            os.link(self._known[sha][0], destination)

    def unchanged(self, sha):
        with self._lock:
            if sha not in self._known:   # another job of this moment has found the change
                return False
            master, state = self._known[sha]
            try:
                if self._state(master) == state:
                    return True
            except OSError:
                pass
            del self._known[sha]   # the next job gets a new one
            _silent_remove(master)
            return False


def _disk_free_gb(path):
    target = path if os.path.exists(path) else os.path.dirname(os.path.abspath(path))
    while target and not os.path.exists(target):
        parent = os.path.dirname(target)
        if parent == target:
            break
        target = parent
    return shutil.disk_usage(target or ".").free / (1024 ** 3)


STAGING_MIN_FREE_GB = 20


def _check_disk_space(path, minimum=None):
    """Stop cleanly if free space on the volume of ``path`` drops below ``_min_free_gb`` (or ``minimum``)."""
    if _min_free_gb <= 0:
        return True
    limit = _min_free_gb if minimum is None else min(minimum, _min_free_gb)
    try:
        free_gb = _disk_free_gb(path)
    except OSError:
        return True
    if free_gb < limit:
        if not _low_disk_stopped.is_set():
            _low_disk_stopped.set()
            _cancel_event.set()
            tqdm.write(
                f"[!] Low disk space on {path}: {free_gb:.1f} GB free "
                f"(< {limit} GB guard) — stopping cleanly."
            )
        return False
    return True


def _record_skipped(packer_dir, test_case, app, reason):
    """Append one size/budget skip record to <packed_root>/_audit/skipped.jsonl."""
    if not PACKED_OUTPUT_DIR:
        return
    audit_dir = os.path.join(PACKED_OUTPUT_DIR, "_audit")
    try:
        os.makedirs(audit_dir, exist_ok=True)
        row = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
            "pipeline": "cli",
            "packer_dir": packer_dir,
            "test_case": test_case,
            "app": app,
            "reason": str(reason).strip()[:500],
        }
        with _skipped_log_lock:
            log_line(pathlib.Path(audit_dir) / "skipped.jsonl", row)
    except OSError:
        pass


def _record_failure(output_dir, packer_dir, test_case, app, reason):
    """Append one failure record to <packed_root>/_audit/failures.jsonl."""
    if not PACKED_OUTPUT_DIR:
        return
    audit_dir = os.path.join(PACKED_OUTPUT_DIR, "_audit")
    try:
        os.makedirs(audit_dir, exist_ok=True)
        row = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
            "pipeline": "cli",
            "packer_dir": packer_dir,
            "test_case": test_case,
            "app": app,
            "reason": str(reason).strip()[:500],
        }
        with _failure_log_lock:
            log_line(pathlib.Path(audit_dir) / "failures.jsonl", row)
    except OSError:
        pass

# --- DIALOG KILLER (Windows only) ---
if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32

    _EnumWindows = user32.EnumWindows
    _GetClassNameW = user32.GetClassNameW
    _PostMessageW = user32.PostMessageW
    _GetWindowThreadProcessId = user32.GetWindowThreadProcessId

    _WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    _WM_CLOSE = 0x0010

    # --- Process-tree introspection (used to scope the dialog killer) ---
    kernel32 = ctypes.windll.kernel32
    _CreateToolhelp32Snapshot = kernel32.CreateToolhelp32Snapshot
    _Process32First = kernel32.Process32First
    _Process32Next = kernel32.Process32Next
    _CloseHandle = kernel32.CloseHandle
    _TH32CS_SNAPPROCESS = 0x00000002
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_char * 260),
        ]

    def _build_parent_map():
        """Snapshot all processes and return a {pid: (parent_pid, program)} map."""
        parents = {}
        snap = _CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap == _INVALID_HANDLE_VALUE:
            return parents
        try:
            entry = _PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32)
            ok = _Process32First(snap, ctypes.byref(entry))
            while ok:
                parents[entry.th32ProcessID] = (
                    entry.th32ParentProcessID,
                    entry.szExeFile.decode("mbcs", "replace").lower())
                ok = _Process32Next(snap, ctypes.byref(entry))
        finally:
            _CloseHandle(snap)
        return parents

    def _window_owned_by_tree(hwnd, parents, root_pid, program):
        """True if ``program``, started below root_pid, or its child owns hwnd."""
        pid = wintypes.DWORD(0)
        _GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        cur = pid.value
        if not cur:
            return False
        return started_by(cur, parents, root_pid, program)

def started_by(pid, parents, root_pid, program):
    """True if ``pid`` is ``program`` or its descendant, below ``root_pid``."""
    seen, found = set(), False
    while pid and pid not in seen:
        if pid == root_pid:
            return found
        seen.add(pid)
        parent, name = parents.get(pid, (0, ""))
        found = found or name == program.lower()
        pid = parent
    return False


# Packer-specific settings
SECONDS_PER_MB = 30
SLOW_CASE_TIMEOUT = 72 * 3600
DEFAULT_WORKERS = 4

PACKER_SETTINGS = {
    # The readme forbids packing several files at the same time: a second Upack
    # leaves its file unchanged.
    "upack": {
        "use_dialog_killer": False,
        "timeout": 60,
        "max_workers": 1,
    },
    "exe32pack": {
        "use_dialog_killer": True,
        "timeout": 30,
        # Above that it shows a message box and leaves an almost unchanged copy.
        "max_input_kb": 80,
    },
    "upx": {
        "use_dialog_killer": False,
        "timeout": 1000,
    },
    "eronona": {
        "use_dialog_killer": False,
        "timeout": 60,
    },
    "amber_v2.0": {
        "use_dialog_killer": False,
        "timeout": 600,
    },
    "fsg_v1.3": {
        "use_dialog_killer": False,
        # FSG v1.33 packs the file in place, closes its window by itself and
        # always ends with exit code 0xFFFFFFFF. So a changed input file means
        # success, but only if FSG ended by itself: stopped at a time limit it
        # leaves an unfinished file (it needs about 6 s per MB).
        "timeout": 60,
        "success_by_hash": True,
    },
    "pezor": {
        "use_dialog_killer": False,
        "timeout": 600,
        # PEzor shells into WSL2 and compiles C++ per job; donut embeds the whole
        # input PE as a string literal, so clang's peak RSS scales ~linearly with
        # input size (measured ~60 + 57*input_MB; 100 MB input -> ~5.8 GB). A flat
        # worker count can't model this -- two large inputs at once exhaust the
        # WSL VM and crash it (host-level Wsl/Service/E_UNEXPECTED). Gate jobs by
        # estimated RAM instead. Budget stays under the VM's ~9.3 GB usable so the
        # VM never OOMs. max_workers is just an upper ceiling on wsl.exe launches;
        # the memory gate is the real throttle. wsl_workers is the default for
        # --wsl-workers. One job at a time is the fastest on a VM with 12 GB:
        # two together took 551 s for 14 files, one after the other 342 s.
        "max_workers": 8,
        "wsl_workers": 1,
        "mem_budget_mb": 7500,
        "mem_floor_mb": 250,
        "mem_per_input_mb": 60,
    },
    # Default for unknown packers
    "_default": {
        "use_dialog_killer": False,
        "timeout": 60,
    },
}


DEFAULT_MEM_FLOOR_MB = 150
DEFAULT_MEM_PER_INPUT_MB = 5   # measured 25 Dec 2026: UPX up to 4.3, MoleBox 1 to 2


# Global verbosity flag. When False (default) we only show progress bars,
# failures, the active packer, and its test cases. When True we print everything.
VERBOSE = False


def vlog(msg):
    """Print only when --verbose is set (uses tqdm.write so bars stay intact)."""
    if VERBOSE:
        tqdm.write(msg)


def get_packer_settings(packer_name):
    return PACKER_SETTINGS.get(packer_name.lower(), PACKER_SETTINGS["_default"])


def job_timeout(settings, size, slow=False):
    """Seconds one job may take: the packer's limit plus time for large files.

    A test case marked ``slow`` in the manifest, such as a brute force mode, can
    work for hours on one large file.
    """
    if slow:
        return SLOW_CASE_TIMEOUT
    return settings["timeout"] + size / 1048576 * SECONDS_PER_MB


def effective_workers(settings, workers, wsl_workers=None):
    """``(jobs that really run in parallel, what limits them)`` for one packer."""
    reasons = []
    if "wsl_workers" in settings:
        workers = wsl_workers or settings["wsl_workers"]
        reasons.append("--wsl-workers")
    for limit, reason in ((settings.get("max_workers"), "limit of this packer"),
                          (cpu_count(), "logical CPUs")):
        if limit and workers > limit:
            reasons.append(f"{workers} requested, {reason}: {limit}")
            workers = limit
    return max(workers, 1), "; ".join(reasons)


def largest_first(jobs):
    """A large file that starts last keeps one worker busy while the rest wait."""
    return sorted(jobs, key=lambda job: -os.path.getsize(job[0]))


def smallest_first(jobs):
    """For a second machine that works on the same list from the other end."""
    return largest_first(jobs)[::-1]


_job_order = largest_first


def _silent_remove(path):
    """Best-effort file removal that never raises."""
    if not path:
        return
    try:
        remove_file(path)
    except OSError:
        pass


def _maybe_success_by_hash(
    packer_settings,
    pre_hash,
    staging_path,
    output_behavior,
):
    """True if a packer that always ends with an error code has changed its input file (see FSG in PACKER_SETTINGS)."""
    if not packer_settings or not packer_settings.get("success_by_hash"):
        return False
    if output_behavior != "in_place" or not pre_hash:
        return False
    try:
        if not os.path.exists(staging_path):
            return False
        with open(staging_path, "rb") as f:
            post_hash = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return False
    return post_hash != pre_hash and is_pe_file(staging_path)


def _kill_process_tree(proc):
    """Kill a subprocess together with everything it spawned."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_command(command, *, timeout, input=None, **popen_kwargs):
    """subprocess.run(check=True, capture_output=True) that kills the whole
    process tree on timeout, so an orphaned child can neither keep the output
    pipes open nor keep writing to the staged file."""
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE if input is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **popen_kwargs,
    )
    try:
        stdout, stderr = proc.communicate(input=input, timeout=timeout)
    except BaseException:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=10)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        raise
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(
            proc.returncode, command, output=stdout, stderr=stderr
        )
    return subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)


def _keep_staged(*, source, destination, **_job):
    """Stand-in for ShaGate.publish for files that are not samples.

    Only accepts destinations directly in a staging folder, which no part of
    the pipeline treats as corpus content. Folders further up do not count:
    the whole project may live below a folder called Temp.
    """
    folder = os.path.basename(os.path.dirname(os.path.abspath(destination)))
    if folder.lower() not in STAGING_DIRS:
        raise GateError(f"not a staging folder: {destination}")
    if not is_pe_file(source):
        return GateResult(False, INVALID_PE, INVALID_PE, None, None)
    replace_file(source, destination)
    return GateResult(True, "", "", None, None)


def list_samples(output_dir):
    """Samples below output_dir, for ShaGate.quarantine_ungated()."""
    return set(iter_samples(os.path.realpath(output_dir)))


def assign_output_names(paths, root=None, sanitize=True):
    """Map each source path to an output filename that no other source uses.

    Distinct inputs can share an output name: "a b.exe" and "a_b.exe" sanitize
    to one name, and generic payloads such as "setup.exe" exist in several
    folders. One input per name keeps it (preferring the one whose real name
    is already the sanitized one, then input order); the others get a hash of
    their path below ``root`` appended.
    """
    groups = {}
    for path in paths:
        original = os.path.basename(path)
        safe = sanitize_filename(original)
        groups.setdefault(safe.lower(), []).append((path, original, safe))
    result = {}
    for members in groups.values():
        members.sort(key=lambda m: m[1] != m[2])
        for n, (path, original, safe) in enumerate(members):
            name = safe if sanitize else original
            if len(members) > 1 and (n > 0 or original != safe):
                rel = os.path.relpath(path, root) if root else str(path)
                digest = hashlib.md5(
                    rel.replace("\\", "/").encode("utf-8")
                ).hexdigest()[:8]
                stem, ext = os.path.splitext(name)
                name = f"{stem}_{digest}{ext}"
            result[path] = name
    return result


def dialog_killer(stop_event, program):
    """Background thread that auto-closes packer error/nag dialog boxes.

    It only closes dialogs of ``program`` when this process started it, so it
    never touches other applications or a packer that runs side by side.
    Hidden dialogs count too: without a desktop session they are never visible.
    """
    if os.name != "nt":
        return

    closed_count = [0]
    root_pid = os.getpid()
    parents_holder = {"map": {}}

    def enum_callback(hwnd, _):
        class_name = ctypes.create_unicode_buffer(256)
        _GetClassNameW(hwnd, class_name, 256)

        # #32770 is the Windows dialog box class
        if class_name.value != "#32770":
            return True

        if _window_owned_by_tree(hwnd, parents_holder["map"], root_pid, program):
            _PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            closed_count[0] += 1
        return True

    callback = _WNDENUMPROC(enum_callback)

    while not stop_event.is_set():
        # Refresh the PID->parent snapshot once per sweep (not per window).
        parents_holder["map"] = _build_parent_map()
        _EnumWindows(callback, 0)
        time.sleep(0.05)  # Check every 50ms

    if closed_count[0] > 0:
        vlog(f"[*] Dialog killer closed {closed_count[0]} popup(s)")


REJECTED_PREFIX = "Rejected by the SHA gate: "

# --- CONFIGURATION ---
# Anchor all paths to the project root (parent of this script's dir) so the
# runner works regardless of the current working directory it is launched from.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
BENIGN_SOURCE_DIR = os.path.join(PROJECT_ROOT, "benign_sources")
PACKED_OUTPUT_DIR = os.path.join(PROJECT_ROOT, "packed_sources")
YAML_CONFIG_FILE = os.path.join(PROJECT_ROOT, "manifest", "packer_corpus.yaml")

# UPDATED: Enforce strict x86 mapping
ARCH_MAP = {
    "PE32": ["x86"],
    "PE32+": [],  # Disabled x64
    "PE64": [],  # Disabled x64
    "BOTH": ["x86"],  # Only take the x86 portion
}


def load_yaml(path):
    if not os.path.exists(path):
        print(f"[!] Error: Configuration file '{path}' not found.")
        sys.exit(1)
    with open(path, "r") as f:
        return for_this_system(yaml.safe_load(f))


def for_this_system(config, windows=os.name == "nt"):
    """The manifest describes a Windows host. On Linux, use the Linux programs and leave out the WSL call."""
    if not windows:
        for case in config.get("test_cases") or []:
            case["binary_path"] = case.get("linux_binary_path", case.get("binary_path"))
            command = case.get("cli_template") or ""
            if _is_wsl(command):
                case["cli_template"] = command.split(" -- ", 1)[1]
    return config


def get_targets(supported_arch):
    if isinstance(supported_arch, list):
        requested_archs = supported_arch
    else:
        requested_archs = [supported_arch]

    target_folders = set()
    for arch in requested_archs:
        folders = ARCH_MAP.get(arch, [])
        if folders:
            target_folders.update(folders)

    targets = []
    for folder in target_folders:
        search_path = os.path.join(BENIGN_SOURCE_DIR, folder)
        if os.path.exists(search_path):
            for f in os.listdir(search_path):
                full_path = os.path.join(search_path, f)
                # Skip already-packed files
                if ".packed" in f.lower():
                    continue
                if os.path.isfile(full_path) and f.lower().endswith(".exe"):
                    targets.append(full_path)
    return targets


# --- SHORT PATH FOR UNICODE FILENAMES ---
if os.name == "nt":
    _GetShortPathNameW = ctypes.windll.kernel32.GetShortPathNameW
    _GetShortPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _GetShortPathNameW.restype = wintypes.DWORD


def get_short_path(path):
    """Convert a path to its Windows 8.3 short form (ASCII-safe)."""
    if os.name != "nt":
        return path

    try:
        path.encode("ascii")
        return path
    except UnicodeEncodeError:
        pass

    # Must exist for GetShortPathName to work
    if not os.path.exists(path):
        return path

    buf_size = _GetShortPathNameW(path, None, 0)
    if buf_size == 0:
        return path

    buf = ctypes.create_unicode_buffer(buf_size)
    _GetShortPathNameW(path, buf, buf_size)
    return buf.value


def to_wsl_path(win_path):
    """Convert a Windows path to WSL path format."""
    # Normalize to absolute path
    abs_path = os.path.abspath(win_path)
    # Convert C:\Users\... to /mnt/c/Users/...
    if len(abs_path) >= 2 and abs_path[1] == ":":
        drive = abs_path[0].lower()
        rest = abs_path[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return abs_path.replace("\\", "/")


def _behind_mounted_folder(path):
    """True if ``path`` is on a volume mounted in a folder such as C:\\disk.

    WSL reaches only drive letters: such a folder is an I/O error below /mnt/c.
    """
    path = os.path.abspath(path)
    while not os.path.ismount(path):
        path = os.path.dirname(path)
    return os.path.dirname(path) != path


# "temp" with --cases, so that such a run and one of the whole packer never share working files.
_staging_name = "_temp_build"


def staging_dir(output_dir, for_wsl=False):
    """Folder for the working files of the jobs that publish into ``output_dir``."""
    if for_wsl and _behind_mounted_folder(output_dir):
        key = hashlib.sha256(os.path.abspath(output_dir).lower().encode()).hexdigest()[:12]
        return os.path.join(PROJECT_ROOT, "_temp_build", key)
    return os.path.join(output_dir, _staging_name)


def _is_wsl(cmd_template):
    return cmd_template.split()[:1] == ["wsl"]


def _definition(config, packer_name):
    return next(
        (
            p
            for p in config.get("definitions", [])
            if p["packer_name"].lower() == packer_name.lower()
        ),
        None,
    )


def _copy_writable(source, destination):
    shutil.copyfile(source, destination)
    os.chmod(destination, 0o755)


def _private_copy(definition, local_temp, *paths):
    """Give one job its own copy of the folder a packer writes shared files into.

    Returns the copy (None without a ``private_copy`` folder in the manifest)
    and ``paths``, with those inside that folder moved to the copy.
    """
    folder = (definition or {}).get("private_copy")
    if not folder:
        return None, list(paths)
    folder = os.path.abspath(os.path.join(PROJECT_ROOT, folder))
    copy = os.path.join(
        os.path.abspath(local_temp), "own_" + sanitize_filename(definition["packer_name"])
    )
    shutil.copytree(folder, copy, copy_function=_copy_writable)
    moved = []
    for path in paths:
        relative = os.path.relpath(os.path.abspath(path), folder) if path else ".."
        inside = relative.split(os.sep)[0] != ".."
        moved.append(os.path.join(copy, relative) if inside else path)
    return copy, moved


def _wait_until_unused(folder, timeout):
    """Wait until no program in ``folder`` runs any more.

    Hyperion 2.3.1 exits while its assembler still writes the output. A running
    program cannot be opened for writing.
    """
    programs = [
        os.path.join(root, name)
        for root, _dirs, files in os.walk(folder)
        for name in files
        if name.lower().endswith(".exe")
    ]
    deadline = time.monotonic() + timeout
    while programs:
        try:
            with open(programs[-1], "r+b"):
                programs.pop()
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
    return True


def _remove_private_copy(folder):
    if os.name == "nt" and not _wait_until_unused(folder, 0):
        try:
            subprocess.run(
                [
                    "powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith("
                    "$env:PRIVATE_COPY, 'OrdinalIgnoreCase') } | "
                    "ForEach-Object { taskkill /PID $_.Id /T /F }",
                ],
                env={**os.environ, "PRIVATE_COPY": folder + os.sep},
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        retry_locked(shutil.rmtree, folder)
    except OSError as e:
        tqdm.write(f"    [!] Warning: Could not remove {folder}: {e}")


def pack_single_file(args):
    """Pack one file and publish it through the SHA gate.

    ``args`` is the 11 job fields, the gate, and optionally the packer
    directory name and the output filename. Without a gate nothing runs.
    """
    if len(args) < 12 or args[11] is None:
        raise GateError("pack_single_file needs a SHA gate")
    sha_gate, *names = args[11:]
    with _job_slots.job(args[5] >= SLOW_CASE_TIMEOUT) if _job_slots else contextlib.nullcontext():
        ok, message = _pack(args[:11], names, sha_gate.publish, sha_gate)
        if ok or message.startswith(("Skipped", "Cancelled", REJECTED_PREFIX, UNSUPPORTED_PREFIX)):
            return ok, message
        output_dir = os.path.normpath(args[1])
        packer_dir = names[0] if names else os.path.basename(output_dir)
        test_case = os.path.basename(output_dir)
        app = names[1] if len(names) > 1 else sanitize_filename(os.path.basename(args[0]))
        reason = _not_supported.reason(args[10], message)
        if reason:
            _not_supported.record(packer_dir, test_case, app, reason)
            return False, UNSUPPORTED_PREFIX + reason
        _record_failure(output_dir, packer_dir, test_case, app, message)
        return ok, message


def pack_intermediate(args):
    """Run a packer whose output is the input of another packer.

    ``args`` is the 11 job fields; the output folder must be a staging folder.
    """
    return _pack(args, [], _keep_staged, None)


def _pack(args, names, publish, sha_gate):
    if _cancel_event.is_set():
        return False, "Cancelled"

    (
        src_path,
        output_dir,
        packer_bin,
        cmd_template,
        max_size_kb,
        timeout,
        output_behavior,
        dependencies,
        config,
        project_file,
        packer_name,
    ) = args
    packer_dir_name = names[0] if names else os.path.basename(
        os.path.normpath(output_dir)
    )

    filename = os.path.basename(src_path)
    safe_filename = names[1] if len(names) > 1 else sanitize_filename(filename)
    dst_path = os.path.join(output_dir, safe_filename)

    # Per-packer settings (timeout, success_by_hash, etc.). The
    # hash-based success fallback for hang-on-dialog packers (FSG) is
    # gated on this lookup.
    pk_settings = get_packer_settings(packer_name)

    if max_size_kb > 0:
        file_size_kb = os.path.getsize(src_path) / 1024
        if file_size_kb > max_size_kb:
            reason = f"Too large for --max-size-kb: {file_size_kb:.1f} KB > {max_size_kb} KB"
            if sha_gate is not None:
                test_id = os.path.basename(os.path.normpath(output_dir))
                _record_skipped(packer_dir_name, test_id, safe_filename, reason)
            return False, f"Skipped ({reason})"

    if os.path.exists(dst_path):
        return False, "Skipped (Exists)"

    if sha_gate is not None:
        test_id = os.path.basename(os.path.normpath(output_dir))
        code = sha_gate.earlier_rejection(packer_dir_name, test_id, safe_filename)
        if code:
            return False, f"Skipped (Rejected earlier in this run: {code})"
        reason = _not_supported.known(packer_dir_name, test_id, safe_filename)
        if reason:
            return False, UNSUPPORTED_PREFIX + reason

    # Estimate this job's peak RAM (for packers with a memory gate). Inputs whose
    # estimate alone exceeds the whole budget can't run on this VM -> record and skip.
    gate = _mem_gates.get(packer_name.lower())
    est_mb = 0.0
    if gate is not None:
        est_mb = gate.estimate_mb(os.path.getsize(src_path))
        if not gate.fits(est_mb):
            size_mb = os.path.getsize(src_path) / 1048576.0
            reason = (
                f"Too large for memory budget: {size_mb:.1f} MB input "
                f"-> ~{est_mb:.0f} MB RAM > {gate.budget_mb:.0f} MB budget"
            )
            if sha_gate is not None:
                test_id = os.path.basename(os.path.normpath(output_dir))
                _record_skipped(packer_dir_name, test_id, safe_filename, reason)
            return False, f"Skipped ({reason})"

    if not _check_disk_space(PACKED_OUTPUT_DIR or output_dir) or (
            _is_wsl(cmd_template) and not _check_disk_space(PROJECT_ROOT, STAGING_MIN_FREE_GB)):
        return False, "Cancelled"

    # Short, ASCII-safe, per-job-unique stem. Short names keep legacy packers
    # happy; the unique suffix means a packer that drops output into its own CWD
    # writes a unique name there instead of a shared "in.packed.exe" that
    # parallel workers would otherwise fight over.
    stem = job_stem(safe_filename)

    # Use the stem (not the human filename) for the _temp_build subdir too, so the
    # ENTIRE staged path is [a-z0-9_]-safe. PEzor passes this path through
    # wsl.exe -> bash, where shell metacharacters in the name corrupt it:
    # "Batch File Split & Join" backgrounds the command at '&' (exit 127);
    # "Rocks'n'Diamonds" has its quotes eaten by bash -> "RocksnDiamonds", a path
    # that doesn't exist -> broken symlink / donut "File not found".
    local_temp = os.path.join(staging_dir(output_dir, _is_wsl(cmd_template)), stem)
    try:
        retry_locked(shutil.rmtree, local_temp)
    except OSError:
        pass
    if os.path.exists(local_temp):
        return False, f"Failed to clear stale temp dir: {local_temp}"
    os.makedirs(local_temp)

    current_input = src_path

    if dependencies:
        for dep_name in dependencies:
            dep_def = _definition(config, dep_name)
            dep_test_cases = [
                t
                for t in config.get("test_cases", [])
                if t["packer_name"].lower() == dep_name.lower()
            ]

            if not dep_def or not dep_test_cases:
                return False, f"Dependency or test case not found for: {dep_name}"

            dep_case = next(
                (t for t in dep_test_cases if "DEFAULT" in t["id"]), dep_test_cases[0]
            )

            # --- FIX: Use a safe local path for the dependency stage ---
            # This prevents the "FileNotFound" error by avoiding long absolute paths with spaces
            dep_stage_path = os.path.abspath(
                os.path.join(local_temp, f"stage_{dep_name}.exe")
            )

            # Create a local temporary copy of the current_input so the packer is
            # working on a local file, not a deep-pathed source file. It lives in
            # the per-job temp dir: an unpacked copy left in output_dir would be
            # counted as a packed sample.
            temp_local_input = os.path.abspath(
                os.path.join(local_temp, f"tmp_input_{dep_name}.exe")
            )
            shutil.copy2(current_input, temp_local_input)

            script_dir = os.path.dirname(os.path.abspath(__file__))
            project_root = os.path.abspath(os.path.join(script_dir, ".."))
            raw_dep_bin = dep_case["binary_path"]
            if raw_dep_bin.startswith("./"):
                raw_dep_bin = raw_dep_bin[2:]
            dep_bin = os.path.abspath(os.path.join(project_root, raw_dep_bin))

            try:
                dep_copy, (dep_bin,) = _private_copy(dep_def, local_temp, dep_bin)
            except (OSError, shutil.Error) as e:
                return False, f"Stage failed ({dep_name}): {e}"

            # Build command using the local temp input
            dep_raw_template = dep_case["cli_template"]
            dep_cmd_parts = dep_raw_template.split()
            dep_command = []

            for part in dep_cmd_parts:
                # We use get_short_path to further protect against path issues
                new_part = (
                    part.replace("{bin}", get_short_path(dep_bin))
                    .replace("{in}", get_short_path(temp_local_input))
                    .replace("{out}", get_short_path(dep_stage_path))
                    .replace("{python}", sys.executable)
                )
                dep_command.append(new_part)

            try:
                # Handle in_place for dependencies
                if dep_def.get("output_behavior") == "in_place":
                    shutil.copy2(temp_local_input, dep_stage_path)
                    dep_command = [
                        p.replace(
                            get_short_path(temp_local_input),
                            get_short_path(dep_stage_path),
                        )
                        for p in dep_command
                    ]

                _run_command(
                    dep_command,
                    timeout=timeout,
                    cwd=os.path.dirname(dep_bin),
                )
                if dep_copy and not _wait_until_unused(dep_copy, timeout):
                    return False, f"Dependency {dep_name}: Timeout"

                current_input = dep_stage_path
            except subprocess.CalledProcessError as e:
                return False, f"Dependency {dep_name} failed: {e.stderr.decode()}"
            except Exception as e:
                return False, f"Stage failed ({dep_name}): {str(e)}"
            finally:
                if dep_copy:
                    _remove_private_copy(dep_copy)

    # --- Create local temp for intermediate files and Safe Input Copy ---
    # Each job gets its OWN subdir so parallel workers never collide on shared
    # temp names. A clobbered/removed input is what produced the "Permission
    # denied" failures under --workers > 1.
    safe_input_name = stem + ".exe"
    safe_input_path = os.path.join(local_temp, safe_input_name)

    _silent_remove(safe_input_path)

    # Copy from current_input, not src_path: when this packer has dependencies
    # (e.g. hackupx depends on upx), current_input points at the last stage's
    # output. Using src_path here would silently discard the dependency chain
    # and feed the packer the original unpacked file.
    shared_sha = None
    try:
        if _shared_inputs and current_input == src_path and re.match(r"upx_v\d", packer_name) and output_behavior == "explicit":
            shared_sha = sha_gate.add_input(src_path)
            _shared_inputs.link(src_path, shared_sha, safe_input_path)
        else:
            copy_scratch(current_input, safe_input_path)
    except OSError as e:
        return False, f"Failed to create temp input copy: {e}"

    # Hash before the packer runs: it may modify its input copy, and with a
    # dependency stage that copy is not the payload at all.
    payload_sha = staged_sha = None
    if sha_gate is not None:
        try:
            payload_sha = sha_gate.add_input(src_path)
            staged_sha = get_sha256(safe_input_path)
        except OSError as e:
            return False, f"Failed to hash input: {e}"
        if not dependencies and staged_sha != payload_sha:
            return False, "Staged input is not the payload"

    def deliver(produced, success_message):
        result = publish(
            source=produced,
            destination=dst_path,
            packer_dir=packer_dir_name,
            app=safe_filename,
            input_sha256=payload_sha,
            staged_sha256=staged_sha,
        )
        if result.accepted:
            return True, success_message
        return False, f"{REJECTED_PREFIX}{result.message}"

    try:
        private_copy, (packer_bin, project_file) = _private_copy(
            _definition(config, packer_name), local_temp, packer_bin, project_file
        )
    except (OSError, shutil.Error) as e:
        return False, f"Failed to copy the packer folder: {e}"

    # Everything is produced inside local_temp and only moved to dst_path on a
    # verified success, so a crash mid-pack can never leave a partial dst_path
    # that a later run would wrongly skip as "Exists".
    staging_out = os.path.join(local_temp, "out_" + stem + ".exe")
    temp_amber_output = os.path.join(local_temp, f"{stem}_packed.exe")  # Amber style
    temp_suffix_output = os.path.join(local_temp, f"{stem}.packed.exe")  # Eronona style
    cwd_suffix_output = os.path.join(
        os.path.dirname(packer_bin), f"{stem}.packed.exe"
    )
    _silent_remove(cwd_suffix_output)
    if os.path.exists(cwd_suffix_output):
        return False, f"Failed to remove stale output: {cwd_suffix_output}"

    pack_env = os.environ.copy()
    pack_env["TEMP"] = os.path.abspath(local_temp)
    pack_env["TMP"] = os.path.abspath(local_temp)

    # amber v2.0 shells out to `go build` to compile a runtime stub. The prebuilt
    # amber.exe is from the GOPATH era (no go.mod); Go 1.21+ defaults to module
    # mode outside GOPATH and refuses the build. GO111MODULE=off restores the
    # legacy behavior so v2.0's stub compiles. The Go toolchain must also be on
    # PATH -- prefer Scoop's shim, then fall back to other common installs.
    if packer_name.lower() == "amber_v2.0":
        pack_env["GO111MODULE"] = "off"
        go_path_candidates = [
            os.path.join(os.path.expanduser("~"), "scoop", "shims"),
            r"C:\Program Files\Go\bin",
            r"C:\Go\bin",
        ]
        existing = pack_env.get("PATH", "")
        prepend = []
        for p in go_path_candidates:
            if os.path.isdir(p) and any(f.lower() == "go.exe" for f in os.listdir(p)):
                prepend.append(p)
        pack_env["PATH"] = ";".join(prepend + [existing]) if prepend else existing

    # In-place packers modify a single file (named via {in} or {out}). Stage that
    # file inside local_temp so dst_path stays untouched until success.
    staged_pre_hash = None
    if output_behavior == "in_place":
        try:
            copy_scratch(safe_input_path, staging_out)
        except OSError as e:
            return False, f"Failed to setup in-place file: {e}"
        # Capture the SHA-256 of the staged input BEFORE invoking the packer
        # so the post-failure check can detect that in-place packing actually
        # happened even when the subprocess times out (FSG v1.33 hangs on a
        # "compression ratio" dialog and never exits cleanly).
        try:
            with open(staging_out, "rb") as _f:
                staged_pre_hash = hashlib.sha256(_f.read()).hexdigest()
        except OSError:
            staged_pre_hash = None
        if staged_sha is not None and staged_pre_hash != staged_sha:
            return False, "Staged in-place file is not the payload"

    # --- Robust Command Construction ---
    raw_parts = cmd_template.split()
    command_list = []
    is_wsl_command = raw_parts[0].lower() == "wsl" if raw_parts else False

    # Shell scripts invoked by WSL (e.g. PEzor's pezor_wrap.sh) can't tolerate
    # Windows-style CRLF line endings -- bash on Linux reads the \r as part of
    # the token, silently corrupting keywords like `if`/`fi`/`then` and failing
    # with "unexpected end of file from 'if' command". Strip CRs at the source
    # path before WSL sees the file. No-op for non-shell-script packers.
    if is_wsl_command and packer_bin.lower().endswith((".sh", ".bash")):
        try:
            with open(packer_bin, "rb") as f:
                content = f.read()
            if b"\r\n" in content:
                with open(packer_bin, "wb") as f:
                    f.write(content.replace(b"\r\n", b"\n"))
        except OSError as e:
            return False, f"Failed to normalize shell script line endings: {e}"

    # Prepare values for substitution
    # Use short paths for Windows binaries to avoid space issues
    val_bin = packer_bin
    if is_wsl_command:
        val_bin = to_wsl_path(packer_bin)

    # In-place packers operate on the staged file, so {in} points at it too;
    # otherwise {in} is the (read-only) input copy.
    in_source = staging_out if output_behavior == "in_place" else safe_input_path
    val_in = get_short_path(os.path.abspath(in_source))
    if is_wsl_command:
        val_in = to_wsl_path(val_in)

    # Direct-output packers ({out}) write to the staging path, never dst_path.
    val_out = os.path.abspath(staging_out)
    if output_behavior != "explicit_absolute":
        val_out = get_short_path(val_out)
    if is_wsl_command:
        val_out = to_wsl_path(val_out)

    val_python = sys.executable
    val_project = get_short_path(os.path.abspath(project_file)) if project_file else ""

    for part in raw_parts:
        # Use simple substitution to preserve flags attached to placeholders
        # e.g., "-f{in}" -> "-fC:\path\to\in.exe"
        new_part = part
        if "{python}" in new_part:
            new_part = new_part.replace("{python}", val_python)

        if "{bin}" in new_part:
            new_part = new_part.replace("{bin}", val_bin)

        if "{project}" in new_part:
            new_part = new_part.replace("{project}", val_project)

        if "{in}" in new_part:
            new_part = new_part.replace("{in}", val_in)

        if "{out}" in new_part:
            new_part = new_part.replace("{out}", val_out)

        command_list.append(new_part)

    # Reserve this job's estimated RAM before launching the heavy subprocess so
    # concurrent jobs never collectively exceed the budget (released in finally).
    gate_held = 0.0
    if gate is not None:
        if _cancel_event.is_set():
            return False, "Cancelled"
        gate_held = gate.acquire(est_mb)

    try:
        if _cancel_event.is_set():
            return False, "Cancelled"

        # cwd = packer binary's directory. Hyperion (v1.2 and v2.3.1) shells out
        # to Fasm\FASM.EXE with relative paths under Src\FasmContainer32\, so it
        # MUST run from its own dir or it fails with "Could not open output file
        # Src\FasmContainer32\infile.asm". Don't change this without re-testing
        # hyperion on at least one small sample.
        cwd = os.path.dirname(packer_bin)

        most_kb = pk_settings.get("max_input_kb")
        if most_kb and os.path.getsize(safe_input_path) // 1024 > most_kb:
            return False, f"Error: source files are limited to {most_kb}KB in the evaluation edition"

        # DEBUG: Uncomment the next line to see exactly what runs
        # print(f"DEBUG EXECUTING: {command_list}")

        started = time.monotonic()
        result = _run_command(
            command_list,
            text=True,
            encoding="mbcs" if os.name == "nt" else "utf-8",
            errors="replace",
            timeout=timeout,
            env=pack_env,
            cwd=cwd,
            input="\n\n",
        )
        if private_copy and not _wait_until_unused(
            private_copy, timeout - (time.monotonic() - started)
        ):
            return False, "Timeout (a program started by the packer still runs)"

        if shared_sha and not _shared_inputs.unchanged(shared_sha):
            return False, "The packer changed its input file"

        # --- POST-PROCESSING ---
        # Locate the produced artifact (depends on the packer's output style) and
        # move it into place only now that packing has succeeded. Checking
        # staging_out first covers explicit/in-place packers; the suffix names
        # cover Amber/Eronona; the CWD path is the legacy fallback.
        produced = next(
            (
                p
                for p in (
                    staging_out,
                    temp_amber_output,
                    temp_suffix_output,
                    cwd_suffix_output,
                )
                if os.path.exists(p)
            ),
            None,
        )

        combined_output = (
            f"STDOUT: {result.stdout.strip()} | STDERR: {result.stderr.strip()}"
        )
        if produced:
            # Some in-place packers (e.g. Upack) print an error and exit 0
            # without modifying the file. Check for a listed refusal message
            # before handing the untouched file to the SHA gate.
            if (
                output_behavior == "in_place"
                and staged_pre_hash
                and os.path.abspath(produced) == os.path.abspath(staging_out)
                and _not_supported.reason(packer_name, combined_output)
                and get_sha256(produced) == staged_pre_hash
            ):
                return False, f"Failed (Unchanged) - {combined_output}"
            return deliver(produced, "Packed")

        return (
            False,
            f"Failed (No Output) - Behavior: {output_behavior} | {combined_output}",
        )

    except subprocess.TimeoutExpired:
        return False, "Timeout (possible stuck dialog)"

    except subprocess.CalledProcessError as e:
        out = e.stdout.strip() if e.stdout else ""
        err = e.stderr.strip() if e.stderr else ""
        if _maybe_success_by_hash(
            pk_settings, staged_pre_hash, staging_out, output_behavior,
        ):
            return deliver(staging_out, "Packed (detected via hash change after non-zero exit)")
        return False, f"Exit Code {e.returncode} - STDOUT: {out} | STDERR: {err}"

    except Exception as e:
        if _maybe_success_by_hash(
            pk_settings, staged_pre_hash, staging_out, output_behavior,
        ):
            return deliver(staging_out, "Packed (detected via hash change after exception)")
        return False, f"Exception: {str(e)}"

    finally:
        if gate is not None and gate_held:
            gate.release(gate_held)
        # Clean artifacts that live OUTSIDE local_temp (which the caller wipes
        # per test case): the CWD fallback drop.
        _silent_remove(cwd_suffix_output)
        if private_copy:
            _remove_private_copy(private_copy)


def run_packing(
    packer_name_input,
    max_size_kb=0,
    config=None,
    workers=1,
    wsl_workers=None,
    mem_budget_mb=None,
    wsl_mem_budget_mb=None,
    *,
    sha_gate,
    only_case=None,
):
    if sha_gate is None:
        raise GateError("run_packing needs a SHA gate")
    if config is None:
        config = load_yaml(YAML_CONFIG_FILE)

    definitions = config.get("definitions", [])
    packer_def = next(
        (
            p
            for p in definitions
            if p["packer_name"].lower() == packer_name_input.lower()
        ),
        None,
    )

    if not packer_def:
        print(f"[!] Packer definition not found for: {packer_name_input}")
        return []

    pk_settings = get_packer_settings(packer_name_input)

    workers, limit = effective_workers(pk_settings, workers, wsl_workers)
    print(f"[*] {packer_name_input}: {workers} parallel job(s)" + (f" ({limit})" if limit else ""))

    # If the packer's per-job memory scales with input size, install a memory
    # gate so concurrency is throttled by estimated RAM rather than thread count.
    own_budget = pk_settings.get("mem_budget_mb")
    memory = None
    if own_budget:
        if wsl_mem_budget_mb and "wsl_workers" in pk_settings:
            own_budget = wsl_mem_budget_mb
        memory = MemoryGate(
            budget_mb=min(own_budget, mem_budget_mb or own_budget),
            floor_mb=pk_settings.get("mem_floor_mb", 0),
            per_input_mb=pk_settings.get("mem_per_input_mb", 0),
            shared=_shared_memory,
        )
        cap_mb = memory.budget_mb - memory.floor_mb
        cap_in = cap_mb / memory.per_input_mb if memory.per_input_mb else 0
        print(
            f"[*] Memory gate for '{packer_name_input}': budget "
            f"{memory.budget_mb:.0f} MB, est ~{memory.floor_mb:.0f}"
            f"+{memory.per_input_mb:.0f}*input_MB; inputs over "
            f"~{cap_in:.0f} MB are skipped (need more RAM than the VM has)"
        )
    elif mem_budget_mb:
        memory = MemoryGate(
            budget_mb=mem_budget_mb,
            floor_mb=DEFAULT_MEM_FLOOR_MB,
            per_input_mb=DEFAULT_MEM_PER_INPUT_MB,
            skip_oversize=False,
            shared=_shared_memory,
        )
    _mem_gates[packer_name_input.lower()] = memory

    # Check if 'CLI' is in the tags
    tags = packer_def.get("tags", [])
    if "CLI" not in tags:
        print(f"[*] Skipping '{packer_name_input}' - Not a CLI tool (Tags: {tags})")
        return []
    # ----------------------------------

    selected_tests = []
    for case in config.get("test_cases", []):
        if case.get("packer_name", "").lower() == packer_name_input.lower() and only_case in (None, case["id"]):
            selected_tests.append(case)
    selected_tests.sort(key=lambda case: bool(case.get("slow")))  # the fast ones first

    if not selected_tests:
        print(f"[!] No test cases found for packer: '{packer_name_input}'")
        return []

    # Per-test-case stats collected for the final report (used in 'all' mode).
    report_rows = []

    tqdm.write(f"[*] Found {len(selected_tests)} test cases for '{packer_name_input}'")

    # Get packer-specific settings
    settings = get_packer_settings(packer_name_input)

    # Only start dialog killer if needed
    stop_event = None
    killer_thread = None
    if settings["use_dialog_killer"]:
        stop_event = threading.Event()
        killer_thread = threading.Thread(
            target=dialog_killer,
            args=(stop_event, os.path.basename(selected_tests[0]["binary_path"])),
            daemon=True,
        )
        killer_thread.start()

    try:
        case_bar = tqdm(
            selected_tests,
            total=len(selected_tests),
            unit="case",
            desc=f"[{packer_name_input}] Test cases",
            position=1,
            leave=False,
            disable=_side_by_side,
        )
        for test_case in case_bar:
            test_id = test_case["id"]
            case_bar.set_postfix_str(test_id)
            if test_case.get("slow") and _job_slots:
                _job_slots.fast_cases_done(packer_name_input.lower())

            script_dir = os.path.dirname(os.path.abspath(__file__))
            project_root = os.path.abspath(os.path.join(script_dir, ".."))
            raw_bin_path = test_case["binary_path"]
            if raw_bin_path.startswith("./"):
                raw_bin_path = raw_bin_path[2:]
            packer_bin = os.path.join(project_root, raw_bin_path)

            if not os.path.exists(packer_bin):
                tqdm.write(f"    [!] Error: Packer binary not found at: {packer_bin}")
                report_rows.append(
                    {
                        "packer": packer_name_input,
                        "test_id": test_id,
                        "packed": 0,
                        "skipped": 0,
                        "rejected": 0,
                        "failed": 0,
                        "total": 0,
                        "note": "packer binary not found",
                    }
                )
                continue

            # Include version in directory name (e.g., upx_5.1.0/TEST_ID)
            version = packer_def.get("version", "unknown")
            # Sanitize version for filesystem (replace spaces, parens, etc.)
            safe_version = re.sub(r'[^\w\.\-]', '_', version).strip('_')
            packer_dir_name = f"{packer_name_input}_{safe_version}"
            output_dir = os.path.join(PACKED_OUTPUT_DIR, packer_dir_name, test_id)
            os.makedirs(output_dir, exist_ok=True)

            targets = get_targets(test_case.get("supported_input_arch", "PE32"))
            if not targets:
                tqdm.write(
                    f"    [!] No targets found for case {test_id} (Checking x86 only)"
                )
                report_rows.append(
                    {
                        "packer": packer_name_input,
                        "test_id": test_id,
                        "packed": 0,
                        "skipped": 0,
                        "rejected": 0,
                        "failed": 0,
                        "total": 0,
                        "note": "no x86 targets",
                    }
                )
                continue

            # Prime the SHA gate with the input batch BEFORE submitting any
            # jobs so an output cannot equal an input that hasn't been
            # packed yet. Repeated calls are no-ops on duplicates.
            sha_gate.prime_inputs(targets)
            samples_before = list_samples(output_dir)

            # Get the behavior from the definition (defaults to explicit)
            output_behavior = packer_def.get("output_behavior", "explicit")
            dependencies = packer_def.get("dependencies", [])

            # Resolve project_file if present. Prefer the test case's own
            # project_file (lets different test cases drive different project
            # profiles, e.g. Obsidium short vs long .opf), falling back to the
            # packer definition's default.
            raw_project = test_case.get("project_file") or packer_def.get("project_file", "")
            if raw_project:
                if raw_project.startswith("./"):
                    raw_project = raw_project[2:]
                project_file_path = os.path.join(project_root, raw_project)
            else:
                project_file_path = ""

            vlog(f"\n--- Case: {test_id} (Workers: {workers}) ---")

            output_names = assign_output_names(targets, root=BENIGN_SOURCE_DIR)

            jobs = []
            for src in targets:
                jobs.append(
                    (
                        src,
                        output_dir,
                        packer_bin,
                        test_case["cli_template"],
                        max_size_kb,
                        job_timeout(settings, os.path.getsize(src), test_case.get("slow")),
                        output_behavior,
                        dependencies,
                        config,
                        project_file_path,
                        packer_name_input,
                        sha_gate,
                        packer_dir_name,
                        output_names[src],
                    )
                )

            success_count = 0
            skipped_count = 0
            rejected_count = 0
            failed_count = 0
            unsupported_count = 0

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    try:
                        future_to_file = {
                            executor.submit(pack_single_file, job): job[0] for job in _job_order(jobs)
                        }

                        with tqdm(
                            total=len(jobs),
                            unit="file",
                            desc=f"  └─ Packing [{test_id}]",
                            position=2,
                            leave=False,
                            disable=_side_by_side,
                        ) as pbar:
                            for future in concurrent.futures.as_completed(future_to_file):
                                fname = os.path.basename(future_to_file[future])
                                try:
                                    success, msg = future.result()
                                    if success:
                                        success_count += 1
                                    elif msg.startswith("Skipped") or msg == "Cancelled":
                                        skipped_count += 1
                                        vlog(f"[~] {packer_name_input} {test_id} {fname}: {msg}")
                                    elif msg.startswith(UNSUPPORTED_PREFIX):
                                        unsupported_count += 1
                                        vlog(f"[~] {packer_name_input} {test_id} {fname}: {msg}")
                                    elif msg.startswith(REJECTED_PREFIX):
                                        rejected_count += 1
                                        tqdm.write(f"[-] {packer_name_input} {test_id} {fname}: {msg}")
                                    else:
                                        failed_count += 1
                                        tqdm.write(f"[-] {packer_name_input} {test_id} {fname}: {msg}")
                                except Exception as exc:
                                    failed_count += 1
                                    tqdm.write(f"[x] Exception processing {packer_name_input} {test_id} {fname}: {exc}")

                                pbar.update(1)
                    except KeyboardInterrupt:
                        _cancel_event.set()
                        executor.shutdown(wait=False, cancel_futures=True)
                        tqdm.write("\n[!] Interrupted — cancelling remaining jobs...")
                        raise
            finally:
                # Clean up _temp_build directory
                temp_build_dir = staging_dir(output_dir, _is_wsl(test_case["cli_template"]))
                if os.path.exists(temp_build_dir):
                    try:
                        retry_locked(shutil.rmtree, temp_build_dir)
                    except Exception as e:
                        tqdm.write(f"    [!] Warning: Could not remove temp dir: {e}")
                for path in sha_gate.quarantine_ungated(output_dir, samples_before):
                    tqdm.write(f"    [!] File bypassed the gate, quarantined or flagged: {path}")

            tqdm.write(
                f"    Result: {packer_name_input} {test_id}: "
                f"{success_count}/{len(targets)} packed.")

            report_rows.append(
                {
                    "packer": packer_name_input,
                    "test_id": test_id,
                    "packed": success_count,
                    "skipped": skipped_count,
                    "rejected": rejected_count,
                    "failed": failed_count,
                    "not_supported": unsupported_count,
                    "total": len(targets),
                    "note": "",
                }
            )

        case_bar.close()

    finally:
        if stop_event:
            stop_event.set()

        if killer_thread:
            killer_thread.join(timeout=1)

    return report_rows


def write_json_report(path, rows, complete):
    """Write the per-case rows for a caller such as `main.py pack-all`."""
    if not path:
        return
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"complete": complete, "rows": rows}, f, ensure_ascii=False, indent=1)
    replace_file(tmp, path)


def print_final_report(rows):
    """Print an aggregated summary after an 'all' run and write it to a file.

    The report is written to packed_sources/packing_report.txt and overwritten
    on every run.
    """
    executed = [r for r in rows if not r.get("note")]
    not_run = [r for r in rows if r.get("note")]

    lines = []
    lines.append("=" * 72)
    lines.append("FINAL PACKING REPORT")
    lines.append("=" * 72)

    if not executed and not not_run:
        lines.append("No CLI packing was performed (no matching test cases ran).")
        lines.append("=" * 72)
    else:
        if executed:
            name_w = max(max(len(r["packer"]) for r in executed), len("Packer"))
            case_w = max(max(len(r["test_id"]) for r in executed), len("Test Case"))

            header = (
                f"{'Packer':<{name_w}}  {'Test Case':<{case_w}}  "
                f"{'Packed':>6}  {'Skipped':>7}  {'Rejected':>8}  {'Failed':>6}  {'No supp.':>8}  {'Total':>6}"
            )
            lines.append(header)
            lines.append("-" * len(header))

            tot_packed = tot_skipped = tot_rejected = tot_failed = tot_total = 0
            tot_unsupported = 0
            for r in executed:
                lines.append(
                    f"{r['packer']:<{name_w}}  {r['test_id']:<{case_w}}  "
                    f"{r['packed']:>6}  {r['skipped']:>7}  {r['rejected']:>8}  "
                    f"{r['failed']:>6}  {r.get('not_supported', 0):>8}  {r['total']:>6}"
                )
                tot_packed += r["packed"]
                tot_skipped += r["skipped"]
                tot_rejected += r["rejected"]
                tot_failed += r["failed"]
                tot_unsupported += r.get("not_supported", 0)
                tot_total += r["total"]

            lines.append("-" * len(header))
            lines.append(
                f"{'TOTALS':<{name_w}}  {'':<{case_w}}  "
                f"{tot_packed:>6}  {tot_skipped:>7}  {tot_rejected:>8}  "
                f"{tot_failed:>6}  {tot_unsupported:>8}  {tot_total:>6}"
            )

            # Surface packers/cases that produced nothing new but had failures.
            problem_cases = [
                r for r in executed
                if r["failed"] + r["rejected"] > 0 and r["packed"] == 0
            ]
            if problem_cases:
                lines.append("")
                lines.append("[!] Test cases that packed 0 files and had failures or rejections:")
                for r in problem_cases:
                    lines.append(
                        f"    - {r['packer']} / {r['test_id']}: "
                        f"{r['failed']} failed, {r['rejected']} rejected of {r['total']}"
                    )
            lines.append("")
            lines.append("No supp.: the packer itself refuses the file, see _audit/not_supported.jsonl")
        else:
            lines.append("No test cases produced output.")

        # Cases that never ran (missing binary, no x86 targets, etc.).
        if not_run:
            lines.append("")
            lines.append(f"[i] Cases not run ({len(not_run)}):")
            for r in not_run:
                lines.append(
                    f"    - {r['packer']} / {r['test_id']}: {r['note']}"
                )

        lines.append("=" * 72)

    report_text = "\n".join(lines)
    print("\n" + report_text)

    # Persist to packed_sources, overwriting any previous report.
    try:
        os.makedirs(PACKED_OUTPUT_DIR, exist_ok=True)
        report_path = os.path.join(PACKED_OUTPUT_DIR, "packing_report.txt")
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_text + "\n")
        print(f"\n[*] Report written to: {os.path.abspath(report_path)}")
    except Exception as e:
        print(f"[!] Warning: could not write report file: {e}")


def main():
    global VERBOSE, PACKED_OUTPUT_DIR, BENIGN_SOURCE_DIR, SLOW_CASE_TIMEOUT
    parser = argparse.ArgumentParser(description="Multi-threaded packer runner.")
    parser.add_argument(
        "packer_names",
        nargs="*",
        default=["all"],
        metavar="PACKER",
        help="One or more packer names (e.g. 'upx_v5.1.0 amber_v3.0 hxor_packer'), "
        "or 'all'. Defaults to 'all' when omitted.",
    )
    parser.add_argument(
        "--max-size-kb", type=int, default=0, help="Skip files larger than KB."
    )
    parser.add_argument(
        "--workers",
        type=positive_int,
        default=DEFAULT_WORKERS,
        help=f"Files packed at the same time (default: {DEFAULT_WORKERS}). Never more "
        "than logical CPUs; some packers allow only one.",
    )
    parser.add_argument(
        "--wsl-workers",
        type=positive_int,
        default=None,
        help="The same for packers that run in WSL (PEzor; default: 1). They "
        "ignore --workers.",
    )
    parser.add_argument(
        "--packers-at-once",
        type=positive_int,
        default=None,
        help="Packers that run side by side (default: as many as --workers). Together "
        "they never run more jobs than --workers.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run pack verification after packing to delete unverified samples.",
    )
    parser.add_argument(
        "--verify-dry-run",
        action="store_true",
        help="Run pack verification in dry-run mode (report only, no deletes).",
    )
    parser.add_argument(
        "--mem-budget-mb",
        type=positive_int,
        default=None,
        help="Limit the estimated RAM of all parallel jobs together. Also "
        "lowers the PEzor budget when smaller.",
    )
    parser.add_argument(
        "--wsl-mem-budget-mb",
        type=positive_int,
        default=None,
        help="RAM that PEzor jobs may use together (default: 7500). Files that need "
        "more are skipped; WSL itself gets half of the RAM unless .wslconfig says else.",
    )
    parser.add_argument(
        "--packed-root", metavar="DIR", default=PACKED_OUTPUT_DIR,
        help="Corpus folder to write (default: packed_sources).",
    )
    parser.add_argument(
        "--benign-dir", metavar="DIR",
        default=os.path.join(BENIGN_SOURCE_DIR, "x86"),
        help="Folder with the originals (default: benign_sources/x86).",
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
        "--cases", nargs="+", metavar="ID",
        help="Only these test cases of the named packers, side by side, instead of one after the other. They may run "
        "beside a run of the whole packer that has not reached them yet.",
    )
    parser.add_argument(
        "--smallest-first", action="store_true",
        help="Start with the small files: for a second machine that helps with the same list from the other end.",
    )
    parser.add_argument(
        "--slow-hours", type=float, default=SLOW_CASE_TIMEOUT / 3600, metavar="HOURS",
        help="Time limit for one job of a test case marked slow, such as a brute force mode (default: %(default)g).",
    )
    parser.add_argument(
        "--report-json", metavar="PATH", help="Also write the results as JSON."
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print everything. Without it: only progress bars, failures, "
        "the active packer, and its test cases.",
    )

    args = parser.parse_args()
    if not args.slow_hours > 0:
        parser.error("--slow-hours must be above 0")
    SLOW_CASE_TIMEOUT = args.slow_hours * 3600
    VERBOSE = args.verbose
    PACKED_OUTPUT_DIR = os.path.abspath(args.packed_root)
    benign_dir = os.path.abspath(args.benign_dir)
    if not os.path.isdir(benign_dir):
        parser.error(f"no such folder: {benign_dir}")
    BENIGN_SOURCE_DIR, benign_name = os.path.split(benign_dir)
    ARCH_MAP["PE32"] = [benign_name]
    main_config = load_yaml(YAML_CONFIG_FILE)

    all_defs = main_config.get("definitions", [])

    # Resolve the requested packer name(s) into a concrete run list. 'all'
    # (alone or mixed in) expands to every defined packer; otherwise we take the
    # names as given, de-duplicating while preserving order and dropping any that
    # don't exist in the manifest (with a warning).
    requested = args.packer_names
    if any(p.lower() == "all" for p in requested):
        packers = sorted({d["packer_name"] for d in all_defs})
        print(f"=== RUNNING ALL PACKERS: {', '.join(packers)} ===")
    else:
        known = {d["packer_name"].lower(): d["packer_name"] for d in all_defs}
        packers = []
        seen = set()
        for p in requested:
            key = p.lower()
            if key in seen:
                continue
            seen.add(key)
            if key not in known:
                print(f"[!] Unknown packer '{p}' - skipping (not in manifest).")
                continue
            packers.append(known[key])
        if not packers:
            print("[!] No valid packers to run. Use 'all' or a name from the manifest.")
            sys.exit(1)
        print(f"=== RUNNING PACKERS: {', '.join(packers)} ===")

    packer_bar = tqdm(
        total=len(packers),
        unit="packer",
        desc="Packers completed",
        position=0,
        leave=True,
    )
    # Instantiate the SHA gate once per top-level process so state (input
    # SHAs, published output SHAs) is shared across every packer in an
    # 'all' run. The constructor reconciles the on-disk cache so re-runs
    # do not re-hash the existing ~30k corpus.
    try:
        sha_gate = ShaGate(
            PACKED_OUTPUT_DIR,
            pipeline="cli",
            benign_dir=benign_dir,
            hash_workers=args.workers,
            skip_rejected_since=args.skip_rejected_since,
        )
    except Exception as e:
        packer_bar.close()
        print(f"[!] SHA gate failed to open, nothing was packed: {type(e).__name__}: {e}")
        sys.exit(2)

    global _shared_inputs, _job_slots, _shared_memory, _side_by_side, _not_supported, _min_free_gb, _job_order
    _job_order = smallest_first if args.smallest_first else largest_first
    lanes = min(args.packers_at_once or args.workers, args.workers, len(packers))
    _side_by_side = lanes > 1
    _min_free_gb = max(0, int(args.min_free_gb))
    _low_disk_stopped.clear()
    fast_packers = {c["packer_name"].lower() for c in main_config.get("test_cases", []) if not c.get("slow")}
    _job_slots = JobSlots(min(args.workers, cpu_count() or args.workers), fast_packers & {p.lower() for p in packers})
    if args.mem_budget_mb:
        _shared_memory = MemoryGate(args.mem_budget_mb, 0, 0, skip_oversize=False)
    _not_supported = NotSupported(
        main_config.get("not_supported_messages"),
        os.path.join(PACKED_OUTPUT_DIR, "_audit", "not_supported.jsonl"),
        args.skip_rejected_since,
    )
    _cancel_event.clear()
    print(f"[*] {lanes} packer(s) side by side, together at most {args.workers} jobs")

    units = [(p, None) for p in packers]
    if args.cases:
        global _staging_name
        _staging_name = "temp"
        units = [(p, c["id"]) for p in packers for c in main_config.get("test_cases", [])
                 if c.get("packer_name", "").lower() == p.lower() and c["id"] in args.cases]
        missing = set(args.cases) - {case for _p, case in units}
        if missing:
            parser.error(f"not in the manifest for these packers: {', '.join(sorted(missing))}")
        # A packer with its own limit of parallel jobs keeps it only if its cases run one after the other.
        limited = any({"max_workers", "wsl_workers"} & set(get_packer_settings(p)) for p in packers)
        lanes = 1 if limited else min(args.workers, len(units))
        _side_by_side = lanes > 1
        packer_bar.reset(total=len(units))

    claims = pathlib.Path(PACKED_OUTPUT_DIR) / "_audit" / "claims"
    claims.mkdir(parents=True, exist_ok=True)
    inputs = pathlib.Path(PACKED_OUTPUT_DIR) / "_audit" / "inputs" / str(os.getpid())
    _shared_inputs = SharedInputs(str(inputs))
    atexit.register(shutil.rmtree, str(inputs), ignore_errors=True)

    def run_one(p, case):
        try:
            # Two processes on one packer would delete each other's working folders.
            with contextlib.ExitStack() as held:
                held.enter_context(file_lock(claims / f"cli_{p.lower()}{'__' + case.lower() if case else ''}.lock", 0))
                if p.lower() == "upack":  # one Upack or WinUpack per machine; a WinUpack job takes minutes
                    held.enter_context(file_lock(claims / UPACK_LOCK, 6 * 3600))
                return run_packing(
                    p,
                    args.max_size_kb,
                    main_config,
                    args.workers,
                    wsl_workers=args.wsl_workers,
                    mem_budget_mb=args.mem_budget_mb,
                    wsl_mem_budget_mb=args.wsl_mem_budget_mb,
                    sha_gate=sha_gate,
                    only_case=case,
                )
        except Exception as e:
            tqdm.write(f"[!] {p} aborted: {type(e).__name__}: {e}")
            return [{
                "packer": p, "test_id": "-", "packed": 0, "skipped": 0, "rejected": 0,
                "failed": 0, "total": 0, "note": f"aborted: {type(e).__name__}: {e}",
            }]
        finally:
            _job_slots.fast_cases_done(p.lower())

    all_results = []
    order = {p: n for n, p in enumerate(packers)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=lanes) as executor:
        running = {executor.submit(run_one, p, case): p for p, case in units}
        try:
            for future in concurrent.futures.as_completed(running):
                packer_bar.set_postfix_str(running[future])
                packer_bar.update(1)
                all_results.extend(future.result() or [])
                all_results.sort(key=lambda r: order[r["packer"]])
                write_json_report(args.report_json, all_results, complete=False)
        except KeyboardInterrupt:
            _cancel_event.set()
            executor.shutdown(wait=False, cancel_futures=True)
            tqdm.write("\n[!] Interrupted, waiting for the running jobs to stop...")
            raise
    packer_bar.close()
    stopped_low_disk = _low_disk_stopped.is_set()
    write_json_report(args.report_json, all_results, complete=not stopped_low_disk)
    print_final_report(all_results)
    if stopped_low_disk:
        sys.exit(3)

    # Post-packing verification
    if args.verify or args.verify_dry_run:
        print("\n" + "=" * 50)
        print("POST-PACKING VERIFICATION")
        print("=" * 50)
        from pack_verifier import verify_directory
        packed_dir = os.path.abspath(PACKED_OUTPUT_DIR)
        if os.path.exists(packed_dir):
            verify_directory(packed_dir, dry_run=args.verify_dry_run)
        else:
            print(f"[!] No packed output directory found at: {packed_dir}")


if __name__ == "__main__":
    main()
