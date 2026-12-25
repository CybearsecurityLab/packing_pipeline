"""
Base GUI Wrapper - Abstract class for GUI automation

This abstract class provides common functionality for automating
GUI-based packer applications on Windows.
"""

import copy
import ctypes
import functools
import os
import yaml
import time
import hashlib
import threading
from pathlib import Path
from abc import ABC, abstractmethod
import subprocess
import pygetwindow as gw
import win32api
import win32event
import win32gui
import win32process
import win32service
import win32file
import pywintypes
from screeninfo import get_monitors
import win32con


# --- GLOBAL INPUT LOCK ---
# GUI automation is driven via pyautogui: real mouse clicks at absolute screen
# coordinates, real keystrokes, and window.activate() to bring a window to the
# foreground. A desktop has exactly one cursor, one keyboard focus, and one
# foreground window, so no two packers can *interact* at the same instant — one
# packer's clicks would land in another's window.
#
# This lock serializes the interaction phase (launch → fill fields → click)
# while leaving the long, no-input watch phase (file-lock polling) free to
# overlap across packers. Wrappers acquire it at launch and release it when they
# enter their watch loop. It is an RLock so a single worker re-acquiring is safe;
# it must only ever be released by the worker thread that holds it.
_INPUT_LOCK = threading.RLock()


def enum_windows(callback):
    """EnumWindows of this thread's desktop. It fails when a window closes meanwhile; callers look again anyway."""
    try:
        win32gui.EnumWindows(callback, None)
    except pywintypes.error:
        pass


# --- HIDDEN DESKTOPS ---
# A wrapper with DIRECT = True sends its clicks and texts as messages to its own windows. It needs neither the mouse nor
# the focus, so its packer gets a desktop of its own, where no other window can disturb it or be disturbed by it.
_thread_desktop = threading.local()

# Several runners may work on the same packers, each started from its own copy of wrapper/, utils/, manifest/ and packers/
# (a wrapper ends every process started from its packer folder). PACK_LANE=2, 3, ... gives them their own desktops,
# working folders, logs and starting points in the file list. Only for wrappers with DIRECT = True.
LANE = int(os.environ.get("PACK_LANE", "1"))

# Window packers need little CPU but need it at once. A scheduled task starts everything below normal, where they would
# queue behind the command line packers that fill every core, and take minutes to open a window.
# Not higher than normal: Themida protects on all cores and would shut out Windows' own services, the login included.
WINDOW_PACKER_PRIORITY = 0x20  # NORMAL_PRIORITY_CLASS



def use_desktop(name):
    """Windows calls of this thread see only the windows of this desktop from now on."""
    if getattr(_thread_desktop, "name", "default") == name:
        return
    if name == "default":
        desktop = win32service.OpenDesktop(name, 0, False, win32con.GENERIC_ALL)
    else:
        desktop = win32service.CreateDesktop(name, 0, win32con.GENERIC_ALL, None)
    desktop.SetThreadDesktop()
    _thread_desktop.name, _thread_desktop.handle = name, desktop


class DesktopProcess:
    """A process on a given desktop, with the methods of Popen that the wrappers use."""

    def __init__(self, exe, desktop, arguments=(), priority=WINDOW_PACKER_PRIORITY):
        info = win32process.STARTUPINFO()
        info.lpDesktop = "winsta0\\" + desktop
        self._handle, thread, self.pid, _ = win32process.CreateProcess(
            None, subprocess.list2cmdline([str(exe), *map(str, arguments)]), None, None, False, priority, None, str(Path(exe).parent), info
        )
        thread.Close()
        self.returncode = None

    def poll(self):
        if self.returncode is None and win32event.WaitForSingleObject(self._handle, 0) == win32event.WAIT_OBJECT_0:
            self.returncode = win32process.GetExitCodeProcess(self._handle)
        return self.returncode

    def wait(self, timeout=None):
        win32event.WaitForSingleObject(self._handle, win32event.INFINITE if timeout is None else int(timeout * 1000))
        if self.poll() is None:
            raise subprocess.TimeoutExpired(str(self.pid), timeout)
        return self.returncode

    def terminate(self):
        if self.poll() is None:
            win32process.TerminateProcess(self._handle, 1)

    kill = terminate


# --- ACTIVE WRAPPER REGISTRY ---
# Every wrapper registers itself the moment it launches a packer process and
# deregisters when it closes. A run can therefore sweep this set on Ctrl+C and
# terminate any packer process/window still open, so an interrupted run never
# leaves orphaned packer GUIs littering the desktop.
_ACTIVE_WRAPPERS = set()
_ACTIVE_WRAPPERS_LOCK = threading.Lock()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_CURRENT_JOB = threading.local()


class PublishJob:
    """One payload being packed by one GUI packer."""

    def __init__(self, gate, *, packer_dir, app, input_sha256, staged_sha256, names=None):
        """names: (stem the packer works with, stem of the sample), when they differ."""
        self._gate = gate
        self._names = names
        self._job = {
            "packer_dir": packer_dir,
            "app": app,
            "input_sha256": input_sha256,
            "staged_sha256": staged_sha256,
        }
        self.result = None

    def __enter__(self):
        _CURRENT_JOB.job = self
        return self

    def __exit__(self, *_exc):
        _CURRENT_JOB.job = None

    def publish(self, source, destination):
        destination = Path(destination)
        if self._names and destination.name.lower().startswith(self._names[0].lower()):
            destination = destination.with_name(self._names[1] + destination.name[len(self._names[0]):])
        self.result = self._gate.publish(
            source=source, destination=destination, **self._job
        )
        return self.result


def close_all_windows():
    """Terminate every packer process/window currently registered as active.

    Best-effort: each close is guarded so one failure can't stop the rest. Safe
    to call from a Ctrl+C handler — it iterates a snapshot, so close_application
    deregistering as it goes can't disturb the iteration.
    """
    with _ACTIVE_WRAPPERS_LOCK:
        active = list(_ACTIVE_WRAPPERS)
    if active:
        print(f"\n[INFO] Closing {len(active)} open packer window(s)...")
    for wrapper in active:
        try:
            wrapper.close_application()
        except Exception as e:
            print(f"[WARNING] Failed to close {wrapper.__class__.__name__}: {e}")


def _foreground_pid():
    hwnd = win32gui.GetForegroundWindow()
    return win32process.GetWindowThreadProcessId(hwnd)[1] if hwnd else 0


def _activate_holding_alt(window):
    user32 = ctypes.windll.user32
    user32.keybd_event(win32con.VK_MENU, 0, 0, 0)
    try:
        window.activate()
    finally:
        user32.keybd_event(win32con.VK_MENU, 0, win32con.KEYEVENTF_KEYUP, 0)


def _activate_after_restore(window):
    win32gui.ShowWindow(window._hWnd, win32con.SW_MINIMIZE)
    time.sleep(0.2)
    win32gui.ShowWindow(window._hWnd, win32con.SW_RESTORE)
    time.sleep(0.2)
    window.activate()


SHELL_OVERLAYS = ("searchhost.exe", "searchapp.exe", "startmenuexperiencehost.exe",
                  "shellexperiencehost.exe")


def _activate_after_closing_overlay(window):
    """An open Search or Start panel keeps the focus until its process ends.

    Windows starts these processes again by itself, with the panel closed.
    """
    pid = _foreground_pid()
    if os.path.basename(_process_image(pid) or "").lower() in SHELL_OVERLAYS:
        print("[INFO] Closing the Windows Search or Start panel")
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
        time.sleep(1)
    window.activate()


def activate_window(window):
    """Bring a window to the foreground, or raise RuntimeError.

    Windows refuses SetForegroundWindow (error code 0) while another window,
    such as the taskbar, holds the foreground lock. A held ALT key lifts the
    lock; minimizing and restoring the window is the next fallback, closing an
    open Search or Start panel the last one.
    """
    target_pid = win32process.GetWindowThreadProcessId(window._hWnd)[1]
    error = None
    for activate in (
        lambda w: w.activate(),
        _activate_holding_alt,
        _activate_after_restore,
        _activate_after_closing_overlay,
    ):
        try:
            activate(window)
        except Exception as e:
            error = e
        for _ in range(5):
            if _foreground_pid() == target_pid:
                return
            time.sleep(0.1)
    holder = win32gui.GetWindowText(win32gui.GetForegroundWindow())
    raise RuntimeError(
        f"Could not focus window '{window.title}', "
        f"foreground is '{holder}' ({error})"
    )


def _process_image(pid):
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    handle = ctypes.c_void_p(handle)
    try:
        size = ctypes.c_ulong(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(size)
        ):
            return buffer.value
        return None
    finally:
        kernel32.CloseHandle(handle)


@functools.lru_cache(maxsize=None)
def _real_path(path):
    """Asked for every process several times a second by every lane, so the answer is kept."""
    return os.path.normcase(os.path.realpath(path))


@functools.lru_cache(maxsize=None)
def _packer_definitions(yaml_path, _mtime_ns):
    with open(yaml_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f).get("definitions", [])


def processes_running_from(directory, recursive=True):
    """PIDs whose executable lies in `directory` (or below it when recursive)."""
    root_dir = _real_path(str(directory))
    root = root_dir + os.sep
    found = []
    for pid in win32process.EnumProcesses():
        image = _process_image(pid) if pid else None
        if not image:
            continue
        real_image = _real_path(image)
        if recursive:
            if real_image.startswith(root):
                found.append(pid)
        elif os.path.dirname(real_image) == root_dir:
            found.append(pid)
    return found


class BaseGUI(ABC):
    """
    Abstract base class for GUI automation wrappers.

    Provides common functionality for:
    - Window management (launch, find, close)
    - Coordinate-based clicking
    - File picker automation
    - File operations and monitoring
    - Configuration management

    Subclasses must implement packer-specific UI interactions.
    """

    # Common window patterns to exclude when finding the main window
    EXCLUDE_WINDOW_PATTERNS = [
        "visual studio code",
        "vscode",
        "explorer",
        "program manager",
        "chrome",
        "firefox",
        "notepad++",
        "cmd",
        "powershell",
        "python",
    ]

    # Whether kill_leftover_processes() also kills executables in subdirectories
    # of the packer's folder. Set False when sibling versions live in subdirs.
    KILL_SUBDIRS = True

    # Common file picker window title patterns
    FILE_PICKER_PATTERNS = [
        "Open file or project",
        "Open",
        "Browse",
        "Select File",
        "Choose File",
    ]

    PRIORITY = WINDOW_PACKER_PRIORITY  # of the packer process
    ONE_LANE = False  # True: the packer allows one instance per machine
    REFUSALS = ("already packed", "error while acces", "already running")  # in small letters
    NOT_A_PICKER = ()  # titles of other dialogs of the packer that can be open at that time

    ERROR_DIALOG_PATTERNS = [
        "access violation",
        "fatal",
        "internal error",
        "unhandled exception",
        "runtime error",
    ]

    SHORT_TIMEOUT = 5
    LONG_TIMEOUT = 60  # for a window to open; slow when many packers start at once
    # Longest time for one file. A last pass over the files that failed can raise it.
    EXTRA_LONG_TIMEOUT = int(os.environ.get("PACK_GUI_TIMEOUT", 500))
    CHECK_INTERVAL = 3
    IDLE_LIMIT = 60  # a packer that neither computes, reads nor writes for so long is not working any more
    DIRECT = False  # clicks and texts go as messages to the windows; see HIDDEN DESKTOPS

    def __init__(self, yaml_path, main_dir):
        """
        Initialize the GUI wrapper.

        Args:
            yaml_path: Path to the packer configuration YAML
            main_dir: Main directory for the project
        """
        self.yaml_path = yaml_path
        self.main_dir = Path(main_dir)
        self.packer_info = None
        self.process = None
        self.window = None
        self.window_pid = None
        self.last_error = None
        # Whether this instance currently holds the global input lock.
        self._holds_input = False
        self._launched_at = 0
        self._input_state = None  # size and time of the input before packing
        self._usage = None  # (time, processor seconds, bytes) of the packer when it last did something

    # ========== INPUT SERIALIZATION ==========

    def acquire_input(self):
        """Acquire the global input lock for the interaction phase.

        Idempotent per instance: calling it again while already held is a no-op,
        so re-entrant interaction steps don't stack acquisitions.
        """
        if self.DIRECT:
            use_desktop("pack_" + self.get_packer_name() + ("" if LANE == 1 else f"_{LANE}"))
            return
        use_desktop("default")
        if not self._holds_input:
            _INPUT_LOCK.acquire()
            self._holds_input = True

    def release_input(self):
        """Release the global input lock, allowing another packer to interact.

        Minimizes this packer's window before releasing the lock so watching
        packers do not sit over the center of the screen and intercept clicks
        meant for the next packer.
        Idempotent: safe to call even if the lock is not held (e.g. from the
        close/cleanup safety net after the watch method already released it).
        Must be called from the same worker thread that acquired the lock.
        """
        if self._holds_input:
            hwnd = getattr(self.window, "_hWnd", None)
            if hwnd:
                try:
                    if win32gui.IsWindow(hwnd):
                        win32gui.ShowWindow(hwnd, win32con.SW_MINIMIZE)
                except Exception:
                    pass
            try:
                _INPUT_LOCK.release()
            except RuntimeError:
                return  # Ctrl+C: the main thread closes the packer of a worker, which releases its lock itself
            self._holds_input = False

    # ========== ABSTRACT METHODS (must be implemented by subclasses) ==========

    @abstractmethod
    def get_packer_name(self) -> str:
        """
        Return the name of the packer (e.g., 'asm_guard', 'themida').

        Returns:
            str: Packer name as it appears in the YAML configuration
        """
        pass

    @abstractmethod
    def run(self, click_mode="all", file_path=None, output_dir=None) -> bool:
        """
        Main execution flow for the packer.

        This method should orchestrate the entire packing process:
        1. Load configuration
        2. Launch application
        3. Find window
        4. Interact with UI controls
        5. Process the file
        6. Wait for completion
        7. Cleanup

        Args:
            click_mode: Configuration mode (e.g., 'all', 'none', dict, list)
            file_path: Path to the input file
            output_dir: Directory to move final output to (optional)

        Returns:
            bool: True if successful, False otherwise
        """
        pass

    # ========== CONFIGURATION MANAGEMENT ==========

    def load_packer_info(self):
        """
        Load packer configuration from YAML.

        Returns:
            bool: True if packer found in YAML, False otherwise
        """
        packer_name = self.get_packer_name()
        print(f"[INFO] Loading packer configuration for '{packer_name}' from YAML...")

        for packer in _packer_definitions(str(self.yaml_path), os.stat(self.yaml_path).st_mtime_ns):
            if packer.get("packer_name") == packer_name:
                self.packer_info = copy.deepcopy(packer)
                print(
                    f"[SUCCESS] Found {packer_name} v{packer.get('version', 'unknown')}"
                )
                print(f"[INFO] Binary path: {packer['binary_path']}")
                return True

        print(f"[ERROR] {packer_name} not found in YAML definitions")
        return False

    def get_exe_path(self):
        """
        Get the full path to the packer executable.

        Returns:
            Path: Full path to the executable

        Raises:
            ValueError: If packer info not loaded
            FileNotFoundError: If executable doesn't exist
        """
        if not self.packer_info:
            raise ValueError("Packer info not loaded")

        relative_path = self.packer_info["binary_path"].lstrip("./")
        exe_path = self.main_dir / relative_path

        if not exe_path.exists():
            raise FileNotFoundError(f"Executable not found at: {exe_path}")

        return exe_path

    # ========== FILE PATH UTILITIES ==========

    def extract_app_name(self, file_path):
        """
        Extract application name from file path.

        Args:
            file_path: Full path to file

        Returns:
            str: Filename only
        """
        return Path(file_path).name

    def get_output_path(self, input_file_path, output_suffix="_packed"):
        """
        Generate output path in main_dir/wrapper/.

        Args:
            input_file_path: Path to input file
            output_suffix: Suffix to add before extension (default: "_packed")

        Returns:
            Path: Output file path
        """
        app_name = self.extract_app_name(input_file_path)
        name_parts = Path(app_name)
        output_name = f"{name_parts.stem}{output_suffix}{name_parts.suffix}"
        return self.get_output_directory() / output_name

    def get_output_directory(self):
        """
        Get the wrapper output directory.

        Returns:
            Path: Output directory path (creates if doesn't exist)
        """
        output_dir = self.main_dir / "wrapper"
        output_dir.mkdir(parents=True, exist_ok=True)
        return output_dir

    # ========== WINDOW MANAGEMENT ==========

    def launch_application(self, shell=False, arguments=()):
        """
        Launch the packer GUI application.

        Args:
            shell (bool): Whether to use the shell as the executable program. Defaults to False.
            arguments: Command line arguments, DIRECT only.

        Returns:
            bool: True if launched successfully
        """
        # Acquire the global input lock before the window appears. This is the
        # universal first interaction step for every wrapper, so holding from
        # here covers launch + all subsequent clicks/keystrokes. The lock is
        # released later by the wrapper's watch method (or the close/cleanup
        # safety net below).
        self.acquire_input()

        exe_path = self.get_exe_path()
        print(f"\n[INFO] Launching application: {exe_path}")

        # Launch GUI application without capturing output
        # This prevents issues with Windows GUI apps
        win32process.SetPriorityClass(win32api.GetCurrentProcess(), WINDOW_PACKER_PRIORITY)
        self.kill_leftover_processes()  # an earlier file may have ended with its window open
        self._launched_at = time.time()
        if self.DIRECT:
            self.process = DesktopProcess(exe_path, _thread_desktop.name, arguments, self.PRIORITY)
        else:
            self.process = subprocess.Popen(
                str(exe_path), cwd=exe_path.parent, shell=shell, creationflags=self.PRIORITY)

        # Register so a Ctrl+C sweep can find and close this window even if the
        # wrapper is aborted mid-interaction before it reaches close_application.
        with _ACTIVE_WRAPPERS_LOCK:
            _ACTIVE_WRAPPERS.add(self)

        print(f"[SUCCESS] Process started with PID: {self.process.pid}")
        print("[INFO] Waiting for GUI window to appear...")
        time.sleep(2)

        return True

    def launch_detached(self, wait_seconds=4):
        """Launch via 'cmd /c start' while still acquiring the input lock and registering."""
        if self.DIRECT:
            return self.launch_application()
        self.acquire_input()
        exe_path = self.get_exe_path()
        print(f"\n[INFO] Launching application via cmd start: {exe_path}")
        self._launched_at = time.time()
        self.process = subprocess.Popen(
            f'cmd /c start "" "{exe_path}"',
            cwd=str(exe_path.parent),
            shell=True,
        )
        with _ACTIVE_WRAPPERS_LOCK:
            _ACTIVE_WRAPPERS.add(self)
        print("[INFO] Waiting for GUI window to appear...")
        time.sleep(wait_seconds)
        return True

    def own_pids(self):
        """Return PIDs belonging to this packer instance."""
        pids = set()
        if self.process:
            pids.add(self.process.pid)
        if self.window_pid:
            pids.add(self.window_pid)
        if self.packer_info:
            try:
                pids.update(
                    processes_running_from(
                        self.get_exe_path().parent, recursive=self.KILL_SUBDIRS
                    )
                )
            except Exception:
                pass
        return pids

    # ========== IS THE PACKER WORKING? ==========

    def _read_usage(self):
        cpu = data = faults = 0
        for pid in self.own_pids():
            try:
                handle = win32api.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
                times = win32process.GetProcessTimes(handle)
                io = win32process.GetProcessIoCounters(handle)
                faults += win32process.GetProcessMemoryInfo(handle)["PageFaultCount"]
                handle.Close()
            except pywintypes.error:
                continue
            cpu += (times["KernelTime"] + times["UserTime"]) / 1e7
            data += io["ReadTransferCount"] + io["WriteTransferCount"]
        return cpu, data, faults

    def idle_seconds(self):
        """Seconds since the packer last computed (over 3% of a CPU), read or wrote. Call it at every check.

        Page faults count as well: some packers map their files into memory, which shows in no I/O counter.
        """
        now, (cpu, data, faults) = time.time(), self._read_usage()
        last = self._usage
        if (last is None or data != last[2] or abs(cpu - last[1]) > 0.03 * (now - last[0])
                or abs(faults - last[3]) > 20 * (now - last[0])):
            self._usage = now, cpu, data, faults
        return now - self._usage[0]

    @staticmethod
    def _state(path):
        info = os.stat(path)
        return info.st_size, info.st_mtime_ns

    def is_done(self, path, unlocked_checks):
        """The unlocked output is complete: written since the launch, and the packer at rest."""
        idle = self.idle_seconds()
        written = os.path.getmtime(path) > self._launched_at or self._input_state not in (None, self._state(path))
        return written and (idle >= self.IDLE_LIMIT or unlocked_checks >= 3 and idle >= 4 * self.CHECK_INTERVAL)

    def _print_windows(self):
        pids = self.own_pids()

        def show(hwnd, _):
            if win32gui.IsWindowVisible(hwnd) and win32process.GetWindowThreadProcessId(hwnd)[1] in pids:
                texts = [t for t in map(win32gui.GetWindowText, self._children(hwnd)) if t]
                print(f"[INFO] Open window: {win32gui.GetWindowText(hwnd)!r} {texts[:12]}")
            return True

        enum_windows(show)

    def _box_texts(self):
        """What the packer says in boxes beside its main window: the reason, in its own words."""
        pids, main, found = self.own_pids(), getattr(self.window, "_hWnd", None), []

        def look(hwnd, _):
            if hwnd != main and win32gui.IsWindowVisible(hwnd) and win32process.GetWindowThreadProcessId(hwnd)[1] in pids:
                found.extend(t.strip() for t in map(win32gui.GetWindowText, (hwnd, *self._children(hwnd))) if len(t.strip()) > 3)
            return True

        enum_windows(look)
        return " / ".join(dict.fromkeys(found))[:400]

    def refusal(self):
        """Text of an open box in which the packer refuses the file, or None."""
        pids, found = self.own_pids(), []

        def look(hwnd, _):
            if win32gui.IsWindowVisible(hwnd) and win32process.GetWindowThreadProcessId(hwnd)[1] in pids:
                texts = [win32gui.GetWindowText(h) for h in (hwnd, *self._children(hwnd))]
                found.extend(t for t in texts if any(r in t.lower() for r in self.REFUSALS))
            return True

        enum_windows(look)
        return found[0] if found else None

    def is_stuck(self):
        """The packer refused the file or does nothing any more. Call it at every check."""
        refused = self.refusal()
        if refused:
            self.last_error = f"packer refused the file: {refused}"
            print(f"\n[ERROR] {self.last_error}")
            return True
        code = self.process.poll() if self.process else None
        if code is not None and code & 0xC0000000 == 0xC0000000:
            self.last_error = f"packer crashed: {code & 0xFFFFFFFF:#x}"
            print(f"\n[ERROR] {self.last_error}")
            return True
        if self.idle_seconds() < self.IDLE_LIMIT:
            return False
        print(f"\n[ERROR] The packer has done nothing for {self.IDLE_LIMIT}s; giving up.")
        said = self._box_texts()
        self.last_error = f"packer stopped with a message: {said}" if said else f"packer hung: idle for {self.IDLE_LIMIT}s"
        self._print_windows()
        return True

    # ========== MESSAGES TO THE PACKER'S WINDOWS ==========

    @staticmethod
    def _command(button):
        """Press a button the way Windows reports it to the dialog."""
        parent = win32gui.GetParent(button)
        win32gui.PostMessage(parent, win32con.WM_COMMAND, win32gui.GetDlgCtrlID(button) & 0xFFFF, button)

    def _children(self, hwnd):
        found = []

        def collect(child, _):
            if win32gui.IsWindowVisible(child):
                found.append(child)
            return True

        try:
            win32gui.EnumChildWindows(hwnd, collect, None)
        except pywintypes.error:
            pass
        return found

    def _text(self, hwnd):
        """Text of a control, edit fields of other programs included."""
        length = win32gui.SendMessageTimeout(hwnd, win32con.WM_GETTEXTLENGTH, 0, 0, win32con.SMTO_NORMAL, 20000)[1]
        buffer = ctypes.create_unicode_buffer(length + 1)
        ctypes.windll.user32.SendMessageTimeoutW(
            ctypes.c_void_p(hwnd), win32con.WM_GETTEXT, ctypes.c_size_t(length + 1), buffer, win32con.SMTO_NORMAL, 20000, None)
        return buffer.value

    def _press(self, control, x=0.5, y=0.5, hold=0):
        """Mouse click as messages to exactly this control, at a share of its size.

        hold: seconds between press and release. Themida's toolbar drops a held button, because the real mouse is
        elsewhere; ASM Guard ignores a click without a pause.
        """
        left, top, right, bottom = win32gui.GetWindowRect(control)
        point = win32api.MAKELONG(int((right - left) * x), int((bottom - top) * y))
        for message, keys in ((win32con.WM_MOUSEMOVE, 0), (win32con.WM_LBUTTONDOWN, win32con.MK_LBUTTON)):
            if hold:
                win32gui.SendMessageTimeout(control, message, keys, point, win32con.SMTO_NORMAL, 20000)
            else:
                win32gui.PostMessage(control, message, keys, point)
        time.sleep(hold)
        win32gui.PostMessage(control, win32con.WM_LBUTTONUP, 0, point)  # may open a dialog, so do not wait

    def wait_until(self, check, timeout):
        """True as soon as check() is true; a window that closes or does not answer meanwhile counts as not yet."""
        deadline = time.time() + timeout
        while True:
            try:
                if check():
                    return True
            except pywintypes.error:
                pass
            if time.time() >= deadline:
                return False
            time.sleep(0.5)

    def _click_message(self, x, y):
        """Click at client coordinates of the window: the smallest control there, frames left out."""
        window = self.window._hWnd
        point = win32gui.ClientToScreen(window, (x, y))
        best = None
        for child in self._children(window):
            left, top, right, bottom = win32gui.GetWindowRect(child)
            button = "button" in win32gui.GetClassName(child).lower()
            if button and win32gui.GetWindowLong(child, win32con.GWL_STYLE) & 0xF == win32con.BS_GROUPBOX:
                continue
            if left <= point[0] < right and top <= point[1] < bottom:
                area = (right - left) * (bottom - top)
                if best is None or area < best[0]:
                    best = area, child, button
        if best and best[2]:
            self._command(best[1])
            return
        target = best[1] if best else window
        place = win32api.MAKELONG(*win32gui.ScreenToClient(target, point))
        win32gui.PostMessage(target, win32con.WM_LBUTTONDOWN, win32con.MK_LBUTTON, place)
        win32gui.PostMessage(target, win32con.WM_LBUTTONUP, 0, place)

    def click_button(self, text, description=""):
        """DIRECT only: press the button with this text ('&' ignored)."""
        deadline = time.time() + self.LONG_TIMEOUT
        while time.time() < deadline:
            for child in self._children(self.window._hWnd):
                if win32gui.GetWindowText(child).replace("&", "") == text:
                    print(f"\n[ACTION] Pressing button '{text}' {description}")
                    self._command(child)
                    return True
            time.sleep(0.2)
        print(f"[ERROR] No button '{text}'")
        return False

    def set_text(self, control, text, timeout=None):
        """DIRECT only: put a text into an edit field and read it back."""
        if os.path.isfile(text):
            self._input_state = self._state(text)
        deadline = time.time() + (timeout or self.IDLE_LIMIT)
        while time.time() < deadline:  # a dialog that is still loading does not answer
            try:
                win32gui.SendMessageTimeout(control, win32con.WM_SETTEXT, 0, text, win32con.SMTO_NORMAL, 20000)
                if win32gui.SendMessageTimeout(control, win32con.WM_GETTEXTLENGTH, 0, 0, win32con.SMTO_NORMAL, 20000)[1] == len(text):
                    return True
            except pywintypes.error:
                pass
            time.sleep(0.5)
        return False

    def press_enter(self, window):
        """Accept a dialog: its default button."""
        hwnd = window._hWnd
        if self.DIRECT:
            for child in self._children(hwnd):
                if win32gui.GetWindowText(child).replace("&", "").lower() in ("ok", "yes"):
                    self._command(child)
                    return
            reply = win32gui.SendMessageTimeout(hwnd, win32con.DM_GETDEFID, 0, 0, win32con.SMTO_NORMAL, 20000)[1]
            button = reply & 0xFFFF if reply >> 16 & 0xFFFF == win32con.DC_HASDEFID else win32con.IDOK
            win32gui.PostMessage(hwnd, win32con.WM_COMMAND, button, 0)
            return
        import pyautogui

        activate_window(window)
        time.sleep(0.2)
        pyautogui.press("enter")

    def _choose_file_message(self, file_path):
        picker = self.find_file_picker_window(timeout=self.IDLE_LIMIT)  # slow when many packers open one at once
        if not picker:
            self._print_windows()
            return False
        hwnd = picker._hWnd
        # File name field: 1148 in the current dialog, 1152 in the old one.
        fields = [
            c for c in self._children(hwnd)
            if win32gui.GetClassName(c) == "Edit" and win32gui.GetDlgCtrlID(c) in (1148, 1152, 1001)
        ]
        full_path = str(Path(file_path).resolve())
        if not fields or not self.set_text(fields[0], full_path):
            print("[ERROR] The file name field does not take the path")
            return False
        deadline = time.time() + self.IDLE_LIMIT  # a dialog that got stuck stays so; the runner starts the packer anew
        while time.time() < deadline:
            # OK before the dialog has finished loading makes it drop the folder and say "File not found".
            # Close that message and give the full path again.
            try:
                last_popup = ctypes.windll.user32.GetLastActivePopup
                last_popup.restype = ctypes.c_void_p
                message = last_popup(ctypes.c_void_p(hwnd))
                if message and message != hwnd:
                    win32gui.PostMessage(message, win32con.WM_COMMAND, win32con.IDOK, 0)
                    win32gui.PostMessage(message, win32con.WM_CLOSE, 0, 0)
                    self.wait_until(lambda: win32gui.IsWindowEnabled(hwnd), 10)
                if win32gui.IsWindowEnabled(hwnd) and self.set_text(fields[0], full_path):
                    win32gui.PostMessage(hwnd, win32con.WM_COMMAND, win32con.IDOK, 0)
            except pywintypes.error:
                pass  # closing, or too busy to answer
            again = time.time() + 10
            while time.time() < again:
                if not win32gui.IsWindow(hwnd) or not win32gui.IsWindowVisible(hwnd):
                    print("[SUCCESS] File chosen")
                    return True
                time.sleep(0.2)
        print("[ERROR] The file dialog does not close")
        self._print_windows()
        return False

    def find_own_window(
        self, title_substring=None, class_name=None, exact_title=None, timeout=SHORT_TIMEOUT
    ):
        """Return a visible window owned by this packer matching the filters, or None."""
        deadline = time.time() + max(0, timeout)
        while True:
            pids = self.own_pids()
            found = []

            def collect(hwnd, _):
                try:
                    if not win32gui.IsWindowVisible(hwnd):
                        return True
                    _, pid = win32process.GetWindowThreadProcessId(hwnd)
                    if pids and pid not in pids:
                        return True
                    if class_name and win32gui.GetClassName(hwnd) != class_name:
                        return True
                    title = win32gui.GetWindowText(hwnd)
                    if exact_title is not None:
                        if title.strip().lower() != exact_title.lower():
                            return True
                    elif title_substring is not None:
                        if title_substring.lower() not in title.lower():
                            return True
                    else:
                        if not title:
                            return True
                    if any(p in title.lower() for p in self.EXCLUDE_WINDOW_PATTERNS):
                        return True
                    found.append(hwnd)
                except Exception:
                    pass
                return True

            enum_windows(collect)
            if found:
                return gw.Win32Window(found[0])
            if time.time() >= deadline:
                return None
            time.sleep(0.2)

    def center_window_on_monitor(self, monitor_number=0):
        """
        Move and center the window on a specific monitor.
        """
        if self.DIRECT:
            return True
        try:
            if not self.window:
                print("[ERROR] No window available")
                return False

            hwnd = self.window._hWnd

            monitors = get_monitors()
            if monitor_number >= len(monitors):
                print(f"[WARNING] Monitor {monitor_number} not found, using primary")
                monitor_number = 0

            monitor = monitors[monitor_number]

            # Get window dimensions
            rect = win32gui.GetWindowRect(hwnd)
            window_width = rect[2] - rect[0]
            window_height = rect[3] - rect[1]

            # Calculate centered position
            new_x = monitor.x + (monitor.width - window_width) // 2
            new_y = monitor.y + (monitor.height - window_height) // 2

            # Move the window
            win32gui.SetWindowPos(
                hwnd,
                win32con.HWND_TOP,
                new_x,
                new_y,
                window_width,
                window_height,
                win32con.SWP_SHOWWINDOW,
            )

            print(f"[SUCCESS] Window centered on monitor {monitor_number}")
            return True

        except Exception as e:
            print(f"[ERROR] Failed to center window: {e}")
            return False

    def find_window(self, window_title=None, timeout=LONG_TIMEOUT):
        """
        Find the packer window by title or process ID.

        Args:
            window_title (str, optional): Specific title to search for.
                                        If None, searches by self.process.pid.
            timeout (int): Maximum seconds to wait for window.

        Returns:
            bool: True if window found
        """
        search_type = (
            f"title '{window_title}'" if window_title else f"PID {self.process.pid}"
        )
        print(f"\n[INFO] Searching for application window by {search_type}...")

        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                windows = []

                def enum_windows_callback(hwnd, results):
                    if win32gui.IsWindowVisible(hwnd):
                        title = win32gui.GetWindowText(hwnd)
                        if not title:
                            return True

                        # Logic branch: search by Title or PID
                        if window_title:
                            if window_title.lower() in title.lower():
                                results.append((hwnd, title))
                        elif self.process:
                            _, window_pid = win32process.GetWindowThreadProcessId(hwnd)
                            if window_pid == self.process.pid:
                                results.append((hwnd, title))
                    return True

                enum_windows(lambda h, _: enum_windows_callback(h, windows))

                # Process found windows
                for hwnd, title in windows:
                    title_lower = title.lower()

                    # Check exclusions
                    if any(p in title_lower for p in self.EXCLUDE_WINDOW_PATTERNS):
                        print(
                            f"[DEBUG] Excluding window '{title}' (matches exclusion pattern)"
                        )
                        continue

                    print(f"[SUCCESS] Found window: '{title}' (HWND: {hwnd})")

                    # Wrap the exact handle: a title lookup matches substrings
                    # and can return another application's window.
                    self.window = gw.Win32Window(hwnd)
                    self._record_window_pid(hwnd)
                    return True

            except Exception as e:
                print(f"[DEBUG] Error during window search: {e}")

            time.sleep(0.5)

        print(f"[ERROR] Window matching {search_type} not found within timeout")
        return False

    def find_process_window(self, class_name, timeout=SHORT_TIMEOUT):
        """Return the visible window of the launched process with this class."""
        deadline = time.time() + timeout
        while True:
            found = []

            def collect(hwnd, _):
                if (
                    win32gui.IsWindowVisible(hwnd)
                    and win32gui.GetClassName(hwnd) == class_name
                    and win32process.GetWindowThreadProcessId(hwnd)[1]
                    == self.process.pid
                ):
                    found.append(hwnd)
                return True

            enum_windows(collect)
            if found:
                return gw.Win32Window(found[0])
            if time.time() >= deadline:
                return None
            time.sleep(0.2)

    def find_control(self, control_id):
        """Return the visible child control of the window with this ID."""
        found = []

        def collect(hwnd, _):
            if (
                win32gui.GetDlgCtrlID(hwnd) == control_id
                and win32gui.IsWindowVisible(hwnd)
            ):
                found.append(hwnd)
            return True

        win32gui.EnumChildWindows(self.window._hWnd, collect, None)
        return found[0] if found else None

    def click_control(self, control_id, description=""):
        """Click the centre of a child control; layout and DPI do not matter."""
        import pyautogui

        try:
            if not self.DIRECT:
                activate_window(self.window)
            control = self.find_control(control_id)
            if not control:
                print(f"[ERROR] Control {control_id} not found: {description}")
                return False
            left, top, right, bottom = win32gui.GetWindowRect(control)
            print(f"\n[ACTION] Clicking control {control_id}: {description}")
            if self.DIRECT:
                self._command(control)
                return True
            pyautogui.click((left + right) // 2, (top + bottom) // 2)
            time.sleep(0.1)
            return True
        except Exception as e:
            print(f"[ERROR] Click on control {control_id} failed: {e}")
            return False

    def close_application(self, SHORT_TIMEOUT=SHORT_TIMEOUT):
        """
        Close the packer application.
        """
        print("[INFO] Closing application...")

        # Deregister first: once we've decided to close, this wrapper should no
        # longer be a target for a concurrent close_all_windows sweep.
        with _ACTIVE_WRAPPERS_LOCK:
            _ACTIVE_WRAPPERS.discard(self)

        # Safety net: ensure the input lock is freed on every exit path, even if
        # the wrapper raised before reaching its watch method.
        self.release_input()

        try:
            if self.process:
                self.process.terminate()
                self.process.wait(timeout=SHORT_TIMEOUT)
                print("[INFO] Application terminated gracefully")
        except Exception as e:
            print(f"[WARNING] Graceful termination failed: {e}")
            try:
                if self.process:
                    self.process.kill()
                    print("[INFO] Application force killed")
            except Exception as e2:
                print(f"[ERROR] Could not kill application: {e2}")

        self.kill_leftover_processes()
        self.process = None
        self.window = None
        self.window_pid = None

    def kill_leftover_processes(self):
        """Kill packer processes the launched one left behind.

        Some packers relaunch themselves, so ending the started PID leaves
        their real window open.
        """
        if not self.packer_info:
            return
        try:
            for pid in processes_running_from(
                self.get_exe_path().parent, recursive=self.KILL_SUBDIRS
            ):
                print(f"[INFO] Ending leftover packer process {pid}")
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True
                )
            deadline = time.time() + 30  # some packers refuse to start while an old instance is still ending
            while time.time() < deadline and processes_running_from(
                self.get_exe_path().parent, recursive=self.KILL_SUBDIRS
            ):
                time.sleep(0.2)
        except Exception as e:
            print(f"[WARNING] Could not end leftover packer processes: {e}")

    # ========== ERROR / CRASH DIALOG HANDLING ==========

    def _record_window_pid(self, hwnd):
        """Record the PID that owns the located GUI window."""
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            self.window_pid = pid
        except Exception:
            self.window_pid = None

    def find_error_dialog(self, patterns=None, timeout=SHORT_TIMEOUT):
        """Return the hwnd of a fatal crash popup owned by this packer, or None.

        Polls up to `timeout` seconds; read-only, so safe under parallelism
        without the input lock.
        """
        patterns = [p.lower() for p in (patterns or self.ERROR_DIALOG_PATTERNS)]
        deadline = time.time() + max(0, timeout)
        while True:
            hwnd = self._scan_process_dialogs(patterns)
            if hwnd:
                return hwnd
            if time.time() >= deadline:
                return None
            time.sleep(0.3)

    def _scan_process_dialogs(self, patterns_lower):
        """One pass over owned #32770 dialogs; return the first matching hwnd."""
        acceptable = set()
        if self.process:
            acceptable.add(self.process.pid)
        if self.window_pid:
            acceptable.add(self.window_pid)

        matches = []

        def _collect(hwnd, _):
            try:
                if not win32gui.IsWindowVisible(hwnd):
                    return True
                if win32gui.GetClassName(hwnd) != "#32770":
                    return True
                _, pid = win32process.GetWindowThreadProcessId(hwnd)
                if acceptable and pid not in acceptable:
                    return True

                texts = [win32gui.GetWindowText(hwnd)]

                def _child(child_hwnd, _unused):
                    texts.append(win32gui.GetWindowText(child_hwnd))
                    return True

                win32gui.EnumChildWindows(hwnd, _child, None)
                blob = " ".join(t for t in texts if t).lower()
                if any(p in blob for p in patterns_lower):
                    matches.append(hwnd)
            except Exception:
                pass
            return True

        try:
            enum_windows(_collect)
        except Exception:
            pass
        return matches[0] if matches else None

    def dismiss_dialog(self, hwnd):
        """Best-effort close of a popup dialog via WM_CLOSE."""
        try:
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
            time.sleep(0.3)
            return True
        except Exception as e:
            print(f"[WARNING] Could not dismiss error dialog: {e}")
            return False

    def _get_client_area_info(self, window_or_title):
        """
        Get client area information for a window handle or title.

        Args:
            window_or_title: HWND int, window object with _hWnd, or window title

        Returns:
            tuple: (client_width, client_height, client_point) or None on failure
        """
        try:
            if isinstance(window_or_title, int):
                hwnd = window_or_title
            elif hasattr(window_or_title, "_hWnd"):
                hwnd = window_or_title._hWnd
            else:
                hwnd = win32gui.FindWindow(None, window_or_title)
            client_rect = win32gui.GetClientRect(hwnd)
            _, _, client_width, client_height = client_rect
            client_point = win32gui.ClientToScreen(hwnd, (0, 0))
            return client_width, client_height, client_point
        except Exception as e:
            print(f"[WARNING] Could not get client area details: {e}")
            return None

    def get_window_dimensions(self):
        """
        Get and print window dimensions.

        Returns:
            dict: Window dimension information or None
        """
        if not self.window:
            print("[ERROR] No window found")
            return None

        print("\n" + "=" * 60)
        print("WINDOW DIMENSIONS")
        print("=" * 60)

        print("\n[FULL WINDOW] (includes title bar and borders)")
        print(f"  Left:   {self.window.left}")
        print(f"  Top:    {self.window.top}")
        print(f"  Width:  {self.window.width}")
        print(f"  Height: {self.window.height}")
        print(f"  Right:  {self.window.left + self.window.width}")
        print(f"  Bottom: {self.window.top + self.window.height}")

        client_info = self._get_client_area_info(self.window.title)
        if client_info:
            client_width, client_height, client_point = client_info
            hwnd = win32gui.FindWindow(None, self.window.title)
            window_rect = win32gui.GetWindowRect(hwnd)
            win_left, win_top, _, _ = window_rect

            print("\n[CLIENT AREA] (actual usable space, excludes borders)")
            print(f"  Width:  {client_width}")
            print(f"  Height: {client_height}")
            print(f"  Screen Position: {client_point}")

            print("\n[CHROME SIZES]")
            print(f"  Title bar height: {client_point[1] - win_top}px")
            print(f"  Border width:     {client_point[0] - win_left}px")

        print("\n" + "=" * 60)

        return {
            "full_window": {
                "left": self.window.left,
                "top": self.window.top,
                "width": self.window.width,
                "height": self.window.height,
            }
        }

    # ========== COORDINATE-BASED CLICKING ==========

    def click_at_percent(self, x_percent, y_percent, description="", track_state=None):
        """
        Click at a position specified as percentage of window dimensions.

        This is the core method for GUI interaction. Uses percentage-based
        coordinates (0.0 to 1.0) for resolution independence.

        Args:
            x_percent: X position as percentage (0.0 to 1.0)
            y_percent: Y position as percentage (0.0 to 1.0)
            description: Description of what is being clicked
            track_state: Optional state variable name to toggle (for checkboxes)

        Returns:
            bool: True if click successful

        Raises RuntimeError when the window is open but cannot get the focus:
        the keys that follow would go to another window.
        """
        if not self.window:
            print("[ERROR] No window found")
            return False

        if self.DIRECT:
            try:
                width, height, _ = self._get_client_area_info(self.window._hWnd)
                print(f"\n[ACTION] Clicking: {description} ({x_percent:.0%}, {y_percent:.0%})")
                self._click_message(int(width * x_percent), int(height * y_percent))
                return True
            except (TypeError, pywintypes.error) as e:
                print(f"[ERROR] Click failed: {e}")
                return False

        try:
            activate_window(self.window)
        except RuntimeError:
            if win32gui.IsWindow(self.window._hWnd):
                raise
            print("[ERROR] Click failed: the window is closed")
            return False

        try:
            import pyautogui

            time.sleep(0.2)

            client_info = self._get_client_area_info(self.window._hWnd)
            if not client_info:
                return False

            client_width, client_height, client_point = client_info
            abs_x = client_point[0] + int(client_width * x_percent)
            abs_y = client_point[1] + int(client_height * y_percent)

            if description:
                print(f"\n[ACTION] Clicking: {description}")
            print(f"  Position: {x_percent * 100:.1f}% x, {y_percent * 100:.1f}% y")
            print(f"  Client area: {client_width}x{client_height}")
            print(f"  Absolute coords: ({abs_x}, {abs_y})")

            # Handle state tracking if provided (useful for checkboxes)
            if track_state and hasattr(self, track_state):
                old_state = getattr(self, track_state)
                print(f"  Current state: {'☑ CHECKED' if old_state else '☐ UNCHECKED'}")

            pyautogui.click(abs_x, abs_y)
            time.sleep(0.1)

            # Toggle state if tracking
            if track_state and hasattr(self, track_state):
                setattr(self, track_state, not getattr(self, track_state))
                new_state = getattr(self, track_state)
                print(f"  New state: {'☑ CHECKED' if new_state else '☐ UNCHECKED'}")

            print("[+] Click successful")
            return True

        except Exception as e:
            print(f"[ERROR] Click failed: {e}")
            return False

    # ========== FILE PICKER AUTOMATION ==========

    def find_file_picker_window(self, timeout=IDLE_LIMIT):
        """
        Find the Windows Explorer/File Picker window.

        Prefers a visible #32770 dialog owned by this packer's process so
        parallel GUI packers cannot match each other's windows.

        Args:
            timeout: Maximum seconds to wait

        Returns:
            Window object or None
        """
        print("\n[INFO] Searching for file picker window...")
        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                pids = self.own_pids()
                own_dialogs = []
                any_dialogs = []

                def _collect(hwnd, _):
                    try:
                        if not win32gui.IsWindowVisible(hwnd):
                            return True
                        if win32gui.GetClassName(hwnd) != "#32770":
                            return True
                        title = win32gui.GetWindowText(hwnd)
                        if not title or title in self.NOT_A_PICKER:
                            return True
                        _, pid = win32process.GetWindowThreadProcessId(hwnd)
                        matches_pat = any(
                            p.lower() in title.lower()
                            for p in self.FILE_PICKER_PATTERNS
                        )
                        if pids and pid in pids:
                            if matches_pat:
                                own_dialogs.insert(0, (hwnd, title))
                            elif (
                                not self.window
                                or hwnd != getattr(self.window, "_hWnd", None)
                            ):
                                own_dialogs.append((hwnd, title))
                        elif matches_pat:
                            any_dialogs.append((hwnd, title))
                    except Exception:
                        pass
                    return True

                enum_windows(_collect)
                if own_dialogs:
                    hwnd, title = own_dialogs[0]
                    print(f"[SUCCESS] Found file picker: '{title}'")
                    return gw.Win32Window(hwnd)
                if any_dialogs:
                    hwnd, title = any_dialogs[0]
                    print(f"[SUCCESS] Found file picker: '{title}'")
                    return gw.Win32Window(hwnd)

                for title in gw.getAllTitles():
                    if not title:
                        continue
                    if any(p in title.lower() for p in self.EXCLUDE_WINDOW_PATTERNS):
                        continue
                    if any(
                        p.lower() in title.lower() for p in self.FILE_PICKER_PATTERNS
                    ):
                        print(f"[SUCCESS] Found file picker: '{title}'")
                        return gw.getWindowsWithTitle(title)[0]
            except Exception as e:
                print(f"[DEBUG] Error during file picker search: {e}")

            time.sleep(0.2)

        print("[ERROR] File picker window not found within timeout")
        return None

    def paste_file_path_in_picker(self, file_path, app_name):
        """
        Navigate to directory and enter filename in file picker.

        Uses clipboard-based input to support Unicode/special characters.

        Args:
            file_path: Full path to the file
            app_name: Filename to enter in the picker

        Returns:
            bool: True if successful
        """
        if self.DIRECT:
            return self._choose_file_message(file_path)
        try:
            import pyautogui
            import pyperclip

            time.sleep(0.5)

            picker_window = self.find_file_picker_window()
            if not picker_window:
                print("[ERROR] Could not find file picker window")
                return False

            print(f"\n[INFO] Activating file picker window: '{picker_window.title}'")
            activate_window(picker_window)
            time.sleep(0.3)

            # Enter the FULL absolute path directly into the File name field.
            # The Windows common Open dialog resolves a full path in one atomic
            # action: it navigates to the directory AND selects the file. This
            # avoids the timing race of a separate folder-navigation step, where
            # the filename could be entered before navigation finished.
            full_path = str(Path(file_path).resolve())
            print(f"[INFO] Focusing file name field...")
            pyautogui.hotkey("alt", "n")
            time.sleep(0.2)
            pyautogui.hotkey("ctrl", "a")
            time.sleep(0.1)

            # Paste full path using clipboard (supports Unicode/special chars)
            print(f"[INFO] Pasting full path: {full_path}")
            pyperclip.copy(full_path)
            pyautogui.hotkey("ctrl", "v")
            time.sleep(0.3)

            # Submit with Enter (opens directly without needing the Open button)
            print("[INFO] Submitting path with Enter...")
            pyautogui.press("enter")
            time.sleep(0.5)

            print("[SUCCESS] Full file path entered and submitted")
            return True

        except Exception as e:
            print(f"[ERROR] Failed to paste file path: {e}")
            return False

    # ========== FILE OPERATIONS ==========

    def is_file_locked(self, file_path):
        """
        Check if a file is locked (being read from OR written to by another process).

        Uses exclusive access check - fails if ANY process has ANY handle open.

        Args:
            file_path: Path to the file

        Returns:
            bool: True if locked (read OR write), False if completely available
        """
        try:
            # Try to open with EXCLUSIVE access (dwShareMode=0)
            # This fails if ANY other process has the file open for ANY reason
            handle = win32file.CreateFile(
                str(file_path),
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,  # <-- KEY: No sharing allowed (not even read)
                None,
                win32file.OPEN_EXISTING,
                win32file.FILE_ATTRIBUTE_NORMAL,
                None,
            )
            win32file.CloseHandle(handle)
            return False  # Got exclusive access = file is FREE

        except pywintypes.error:
            # ERROR_SHARING_VIOLATION (32) or ERROR_LOCK_VIOLATION (33)
            return True  # File is LOCKED
        except Exception:
            return True  # Assume locked if check fails

    def move_protected_file_to_output(
        self, protected_file_path, output_dir=None, max_retries=5, retry_delay=2
    ):
        """
        Publish the protected file through the SHA gate of the current job.

        Args:
            protected_file_path: Path to the protected file
            output_dir: Destination directory

        Returns:
            str: Final file path, or None if nothing was published
        """
        if not protected_file_path:
            return None

        source = Path(protected_file_path)
        if not source.exists():
            print(f"[ERROR] Protected file not found: {source}")
            return None

        job = getattr(_CURRENT_JOB, "job", None)
        if job is None or output_dir is None:
            print(
                "[ERROR] Not published: GUI packers only publish through "
                "wrapper/gui_runner.py"
            )
            return None

        for attempt in range(max_retries):
            if not self.is_file_locked(source):
                break
            print(
                f"  [Attempt {attempt + 1}/{max_retries}] File still locked, "
                f"waiting {retry_delay}s..."
            )
            time.sleep(retry_delay)
        else:
            print(f"[ERROR] File still locked after {max_retries} attempts")
            return None

        destination = Path(output_dir) / source.name
        result = job.publish(source, destination)
        if not result.accepted:
            print(f"[REJECTED] {result.message}")
            return None
        print(f"[SUCCESS] Published: {destination}")
        return str(destination)

    def cleanup_on_failure(self, input_file_path):
        """
        Clean up after a failed or timed out operation.

        Subclasses can override this to add packer-specific cleanup.

        Args:
            input_file_path: Path to the input file
        """
        print("\n[INFO] Cleaning up after failure...")
        # Free the input lock first in case close_application is overridden
        # without calling super().
        self.release_input()
        self.close_application()
