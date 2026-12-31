"""
ASM Guard GUI Automation Wrapper - Using Base GUI Wrapper
"""

import ctypes
import time
import pywintypes
from ctypes import wintypes
import win32con
import win32gui
import win32ui
from pathlib import Path
from base_gui import BaseGUI


class _ProcessEntry(ctypes.Structure):  # PROCESSENTRY32W
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260)]


def _processes():
    """(parent PID, program name) of every running process."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = kernel32.Process32NextW.argtypes = wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)
    kernel32.CloseHandle.argtypes = wintypes.HANDLE,
    snapshot = kernel32.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if snapshot in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    found, entry = [], _ProcessEntry(dwSize=ctypes.sizeof(_ProcessEntry))
    try:
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            found.append((entry.th32ParentProcessID, entry.szExeFile))
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return found


class AsmGuard(BaseGUI):
    """
    Wrapper for ASM Guard GUI automation using the BaseGUIWrapper.

    This implementation provides:
    - Checkbox state management
    - Protection process automation
    - File cleanup (*.asmg files)
    - State-aware checkbox configuration
    """

    # ASM Guard specific checkbox defaults
    DEFAULT_CHECKBOX_STATES = {
        "maximum_instruction_compression": False,
        "add_junk_cpp_functions": True,
        "add_junk_partitions": True,
        "enhanced_flood_mode": False,
        "add_different_types": False,
    }

    # Short name to full name mapping
    NAME_MAP = {
        "max_compression": "maximum_instruction_compression",
        "junk_cpp": "add_junk_cpp_functions",
        "junk_partitions": "add_junk_partitions",
        "flood_mode": "enhanced_flood_mode",
        "different_types": "add_different_types",
    }

    # Checkbox click positions (x_percent, y_percent)
    CHECKBOX_POSITIONS = {
        "maximum_instruction_compression": (0.08, 0.18),
        "add_junk_cpp_functions": (0.08, 0.23),
        "add_junk_partitions": (0.08, 0.28),
        "enhanced_flood_mode": (0.08, 0.33),
        "add_different_types": (0.08, 0.38),
    }

    CHECKBOX_TEXTS = {
        "maximum_instruction_compression": "Maximum instruction compression",
        "add_junk_cpp_functions": "Add junk C/C++ functions",
        "add_junk_partitions": "Add junk partitions",
        "enhanced_flood_mode": "Enhanced flood mode",
        "add_different_types": "Add different types",
    }

    DIRECT = True
    # Starts and works slowly while many window packers share one Windows session.
    LONG_TIMEOUT = 900
    EXTRA_LONG_TIMEOUT = max(1800, BaseGUI.EXTRA_LONG_TIMEOUT)  # also ends its UPX: a file that is not packed by then counts as failed
    NO_COMPRESSOR_LIMIT = 600  # its log says "compression" but no UPX runs any more

    def __init__(self, yaml_path, main_dir):
        """Initialize ASM Guard wrapper with checkbox states"""
        super().__init__(yaml_path, main_dir)
        self.checkbox_states = self.DEFAULT_CHECKBOX_STATES.copy()

    def get_packer_name(self):
        """Return the packer name for YAML lookup"""
        return "asm_guard"

    # ========== CHECKBOX MANAGEMENT ==========

    def get_checkbox_state(self, checkbox_name):
        """Get the current tracked state of a checkbox"""
        return self.checkbox_states.get(checkbox_name)

    def print_checkbox_states(self):
        """Print current state of all checkboxes"""
        print("\n" + "=" * 60)
        print("CURRENT CHECKBOX STATES")
        print("=" * 60)
        for name, state in self.checkbox_states.items():
            print(f"  {name:40s} {'☑ CHECKED' if state else '☐ UNCHECKED'}")
        print("=" * 60)

    def toggle_checkbox(self, checkbox_name):
        """
        Toggle any checkbox by name.

        Args:
            checkbox_name: Full checkbox name (e.g., 'maximum_instruction_compression')
                          or short name (e.g., 'max_compression')

        Returns:
            bool: True if successful
        """
        # Resolve short name to full name if needed
        full_name = self.NAME_MAP.get(checkbox_name, checkbox_name)

        if full_name not in self.CHECKBOX_POSITIONS:
            print(f"[ERROR] Unknown checkbox: {checkbox_name}")
            return False

        x_percent, y_percent = self.CHECKBOX_POSITIONS[full_name]
        description = full_name.replace("_", " ").title()

        # Use custom click logic for checkbox state tracking
        return self._click_checkbox(x_percent, y_percent, description, full_name)

    def _control(self, text):
        return next((h for h in self._children(self.window._hWnd) if win32gui.GetWindowText(h) == text), None)

    def _is_checked(self, box):
        """A checked box is filled blue. The program draws its boxes itself, so BM_GETCHECK always says no."""
        _, _, width, height = win32gui.GetClientRect(box)
        window_dc = win32gui.GetDC(box)
        source = win32ui.CreateDCFromHandle(window_dc)
        memory, bitmap = source.CreateCompatibleDC(), win32ui.CreateBitmap()
        try:
            bitmap.CreateCompatibleBitmap(source, width, height)
            memory.SelectObject(bitmap)
            if not ctypes.windll.user32.PrintWindow(ctypes.c_void_p(box), ctypes.c_void_p(memory.GetSafeHdc()), 3):
                raise RuntimeError("Checkbox cannot be read")
            pixels = [memory.GetPixel(x, y) for x in range(2, min(16, width)) for y in range(2, height - 2)]
        finally:
            memory.DeleteDC()
            source.DeleteDC()
            win32gui.ReleaseDC(box, window_dc)
            win32gui.DeleteObject(bitmap.GetHandle())
        blue = sum((p >> 16 & 255) > (p & 255) + 60 for p in pixels)
        return blue > 0.2 * len(pixels)

    def _click_checkbox(self, _x, _y, description, checkbox_name):
        """Press a checkbox and read back that it changed."""
        box = self._control(self.CHECKBOX_TEXTS[checkbox_name])
        wanted = not self.checkbox_states[checkbox_name]
        if not box:
            print(f"[ERROR] Checkbox not found: {description}")
            return False
        if self._is_checked(box) != wanted:
            win32gui.PostMessage(box, win32con.BM_CLICK, 0, 0)
        if not self.wait_until(lambda: self._is_checked(box) == wanted, 60):
            print(f"[ERROR] Checkbox did not change: {description}")
            return False
        self.checkbox_states[checkbox_name] = wanted
        print(f"[ACTION] {description}: {'checked' if wanted else 'unchecked'}")
        return True

    def ensure_checkbox_state(self, checkbox_name, desired_state):
        """
        Ensure a checkbox is in the desired state.

        Args:
            checkbox_name: Checkbox name (short or full)
            desired_state: True for checked, False for unchecked

        Returns:
            bool: True if successful
        """
        # Resolve short name to full name if needed
        full_name = self.NAME_MAP.get(checkbox_name, checkbox_name)

        current_state = self.checkbox_states.get(full_name)

        if current_state is None:
            print(f"[ERROR] Unknown checkbox: {checkbox_name}")
            return False

        if current_state == desired_state:
            state_str = "CHECKED" if desired_state else "UNCHECKED"
            print(f"[INFO] {full_name} already {state_str}, skipping")
            return True

        return self.toggle_checkbox(full_name)

    def ensure_checked(self, checkbox_name):
        """Ensure a checkbox is checked"""
        return self.ensure_checkbox_state(checkbox_name, True)

    def ensure_unchecked(self, checkbox_name):
        """Ensure a checkbox is unchecked"""
        return self.ensure_checkbox_state(checkbox_name, False)

    def set_checkbox_configuration(self, config):
        """
        Set multiple checkboxes to specific states.

        Args:
            config: Dict mapping checkbox names to desired states

        Returns:
            dict: Results of configuration
        """
        print("\n" + "=" * 60)
        print(f"CONFIGURING CHECKBOXES ({len(config)} items)")
        print("=" * 60)

        results = {}
        for checkbox_name, desired_state in config.items():
            # Resolve short name to full name
            full_name = self.NAME_MAP.get(checkbox_name, checkbox_name)
            results[full_name] = self.ensure_checkbox_state(full_name, desired_state)

        # Summary
        print("\n" + "=" * 60)
        print("CONFIGURATION SUMMARY")
        print("=" * 60)
        successful = sum(1 for v in results.values() if v)

        for name, status in results.items():
            status_str = "✓ SUCCESS" if status else "✗ FAILED"
            # Get desired state from config (handle both short and full names)
            desired_state = config.get(name) or config.get(
                next((k for k, v in self.NAME_MAP.items() if v == name), None)
            )
            state_str = "CHECKED" if desired_state else "UNCHECKED"
            print(f"  {name:40s} → {state_str:10s} {status_str}")

        print(f"\n  Total: {successful}/{len(results)} successful")
        print("=" * 60)

        return results

    def set_all_checked(self):
        """Ensure all checkboxes are checked"""
        return self.set_checkbox_configuration(
            {name: True for name in self.checkbox_states}
        )

    def set_all_unchecked(self):
        """Ensure all checkboxes are unchecked"""
        return self.set_checkbox_configuration(
            {name: False for name in self.checkbox_states}
        )

    # ========== UI INTERACTION METHODS ==========

    def click_folder_finder(self):
        """Press the button beside the file name, the only one without letters in its text."""
        button = next((h for h in self._children(self.window._hWnd)
                       if ".BUTTON." in win32gui.GetClassName(h) and "\u25cf" in win32gui.GetWindowText(h)), None)
        if not button:
            return False
        win32gui.PostMessage(button, win32con.BM_CLICK, 0, 0)
        return True

    def _file_loaded(self, file_path):
        return any(file_path.name.lower() in self._text(h).lower() for h in self._children(self.window._hWnd)
                   if ".EDIT." in win32gui.GetClassName(h))

    def _log_text(self):
        log = next((h for h in self._children(self.window._hWnd) if ".RICHEDIT" in win32gui.GetClassName(h)), None)
        try:
            return self._text(log) if log else ""
        except pywintypes.error:
            return ""

    def click_protect_application(self):
        """Press PROTECT THE APPLICATION until the program's log changes, which it does as soon as it starts."""
        button = self._control("PROTECT THE APPLICATION")
        log = next((h for h in self._children(self.window._hWnd) if ".RICHEDIT" in win32gui.GetClassName(h)), None)
        if not button or not log:
            return False
        before = self._text(log)
        for attempt in range(1, 11):
            try:
                self._press(button, hold=0.3)
            except pywintypes.error:
                pass  # too busy to answer; the log shows whether the press arrived
            print(f"[ACTION] PROTECT THE APPLICATION pressed ({attempt})")
            if self.wait_until(lambda: self._text(log) != before, 30):
                return True
        self.last_error = "ASM Guard did not start protecting"
        self._print_windows()
        return False

    # ========== PROTECTION PROCESS METHODS ==========
    def cleanup_asmg_files(self, directory):
        """
        Delete .asmg files created by ASM Guard.

        Args:
            directory: Directory to clean up

        Returns:
            list: List of deleted file paths
        """
        directory = Path(directory)
        deleted_files = []

        print(f"\n[INFO] Cleaning up .asmg files in: {directory}")

        # Find all .asmg files
        asmg_files = list(directory.glob("*.asmg"))

        if not asmg_files:
            print("[INFO] No .asmg files found")
            return deleted_files

        for asmg_file in asmg_files:
            try:
                asmg_file.unlink()
                deleted_files.append(str(asmg_file))
                print(f"  [DELETED] {asmg_file.name}")
            except Exception as e:
                print(f"  [ERROR] Failed to delete {asmg_file.name}: {e}")

        print(f"[INFO] Cleaned up {len(deleted_files)} .asmg file(s)")
        return deleted_files

    def cleanup_on_failure(self, input_file_path):
        """
        Clean up after a failed or timed out protection attempt.

        Args:
            input_file_path: Path to the input file
        """
        print("\n[INFO] Cleaning up after failure...")

        input_path = Path(input_file_path)

        # Clean up .asmg files
        self.cleanup_asmg_files(input_path.parent)

        # Clean up partial _protected.exe if it exists
        protected_name = f"{input_path.stem}_protected{input_path.suffix}"
        protected_path = input_path.parent / protected_name

        if protected_path.exists():
            try:
                protected_path.unlink()
                print(f"[DELETED] Partial protected file: {protected_path.name}")
            except Exception as e:
                print(f"[WARNING] Could not delete partial file: {e}")

        # Close the GUI application
        self.close_application()

    # ========== MAIN EXECUTION ==========

    def run(self, click_mode="all", file_path=None, output_dir=None):
        """
        Main execution flow for ASM Guard automation.

        Args:
            click_mode: 'all', 'none', or dict with desired checkbox states
            file_path: Path to the input file
            output_dir: Directory to copy final output to (optional)

        Returns:
            bool: True if successful
        """
        print("\n" + "=" * 60)
        print("ASM GUARD WRAPPER - Checkbox Automation")
        print("=" * 60)

        # Track input file for cleanup purposes
        input_file = None

        try:
            # Step 1: Load configuration
            if not self.load_packer_info():
                return False

            # Step 2: Launch application
            if not self.launch_application():
                return False

            # Step 3: Find main window (skip the splash titled plain "ASM Guard")
            if not self.find_window(window_title="ASM Guard 2.", timeout=self.LONG_TIMEOUT):
                print("[ERROR] Could not find ASM Guard main window within timeout")
                self.last_error = "ASM Guard main window did not open"
                self.close_application()
                return False

            # Step 4: Wait for window to fully load
            print("\n[INFO] Waiting for window to fully load...")
            time.sleep(2)

            # Step 5: Get dimensions
            self.get_window_dimensions()

            # Step 6: Show initial checkbox states
            print("\n" + "=" * 60)
            print("INITIAL CHECKBOX STATES (defaults when app opens)")
            print("=" * 60)
            for name, state in self.checkbox_states.items():
                print(f"  {name:40s} {'☑ CHECKED' if state else '☐ UNCHECKED'}")
            print("=" * 60)

            # Step 7: Click the file finder
            print("\n[INFO] Clicking file finder...")
            if not self.click_folder_finder():
                print("[ERROR] Failed to click file finder")
                self.last_error = "ASM Guard file finder click failed"
                self.close_application()
                return False

            # Step 8: Handle file path - ALWAYS USE ABSOLUTE PATH
            if file_path is None:
                print("[ERROR] No file path provided")
                self.close_application()
                return False

            # Resolve to absolute path immediately
            input_file = Path(file_path).resolve()
            app_name = input_file.name

            print(f"\n[INFO] Input file: {app_name}")
            print(f"[INFO] Input directory: {input_file.parent}")
            if output_dir:
                print(f"[INFO] Output will be moved to: {output_dir}")

            # Step 9: Paste the ACTUAL file path into the file picker
            print(f"\n[INFO] Preparing to paste file path...")
            for _ in range(5):  # a click before the program has finished loading is lost
                if self.find_file_picker_window(timeout=60):
                    break
                self.click_folder_finder()
            if not self.paste_file_path_in_picker(str(input_file), app_name):
                print("[ERROR] Failed to select file in picker")
                self.last_error = "ASM Guard file picker not found or failed"
                self.cleanup_on_failure(str(input_file))
                return False

            if not self.wait_until(lambda: self._file_loaded(input_file), self.LONG_TIMEOUT):
                self.last_error = "ASM Guard did not load the file"
                print(f"[ERROR] {self.last_error}")
                self._print_windows()
                self.cleanup_on_failure(str(input_file))
                return False

            # Step 10: Configure checkboxes based on mode
            results = self._apply_click_mode(click_mode)

            if not all(results.values()):
                self.last_error = "ASM Guard options could not be set"
                self.cleanup_on_failure(str(input_file))
                return False

            # Step 11: Show final states
            if results:
                self.print_checkbox_states()

            # Step 12: Start protection
            print("\n[INFO] Starting protection process...")
            time.sleep(0.3)
            if not self.click_protect_application():
                print("[ERROR] Failed to click PROTECT THE APPLICATION button")
                self.cleanup_on_failure(str(input_file))
                return False

            print("[INFO] Protection process initiated!")
            print("[INFO] Waiting for packing to complete...")
            time.sleep(5)

            # Step 13: Wait for completion
            protected_file = self.wait_for_protection_complete(str(input_file))

            if protected_file:
                # Step 14: Clean up .asmg files in the INPUT directory
                self.cleanup_asmg_files(input_file.parent)

                # Step 15: Move to output directory (if specified)
                final_path = self.move_protected_file_to_output(
                    protected_file, output_dir
                )

                if final_path:
                    print(f"\n" + "=" * 60)
                    print("PROTECTION COMPLETE")
                    print("=" * 60)
                    print(f"  Input:  {input_file}")
                    print(f"  Output: {final_path}")
                    print("=" * 60)

                # Close application after success
                self.close_application()
                print("\n[SUCCESS] Automation complete!")
                return True
            else:
                # TIMEOUT - cleanup and close
                print("[ERROR] Protection process timed out!")
                self.cleanup_on_failure(str(input_file))
                return False

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}")
            import traceback

            traceback.print_exc()

            # Cleanup on any exception
            if input_file:
                self.cleanup_on_failure(str(input_file))
            else:
                self.close_application()

            return False

    def _apply_click_mode(self, click_mode):
        """Apply checkbox configuration based on click_mode"""
        if click_mode == "all":
            print("\n[INFO] Setting ALL checkboxes to CHECKED...")
            return self.set_all_checked()
        elif click_mode == "none":
            print("\n[INFO] Skipping checkbox configuration (mode: none)")
            return {}
        elif isinstance(click_mode, dict):
            print(f"\n[INFO] Applying custom configuration...")
            return self.set_checkbox_configuration(click_mode)
        elif isinstance(click_mode, list):
            print(f"\n[INFO] Setting selected checkboxes to CHECKED: {click_mode}")
            config = {self.NAME_MAP.get(item, item): True for item in click_mode}
            return self.set_checkbox_configuration(config)
        else:
            print(f"\n[WARNING] Unknown click_mode: {click_mode}")
            return {}

    def _last_line(self):
        return next((line.strip() for line in reversed(self._log_text().splitlines()) if line.strip()), "")

    def _compressor_runs(self):
        """Its last step is a renamed UPX (asmg-compiler.dll, --ultra-brute), a process of its own that can need hours for a large file."""
        return any(parent == self.process.pid and name.lower().startswith("asmg-compiler") for parent, name in _processes())

    def wait_for_protection_complete(self, input_file_path, check_interval=15):
        """
        Wait for the protection process to complete with stability verification.
        Targets the '{stem}_protected{suffix}' file naming convention.
        """
        # Interaction is complete; release the input lock so other packers can
        # interact while this one watches its output file.
        self.release_input()
        timeout = self.EXTRA_LONG_TIMEOUT
        input_path = Path(input_file_path)

        # Define the expected output path
        protected_name = f"{input_path.stem}_protected{input_path.suffix}"
        protected_path = input_path.parent / protected_name

        # Stability settings
        stable_count = 0
        check_interval = self.CHECK_INTERVAL

        print("\n[INFO] Waiting for protection to complete...")
        print(f"[INFO] Watching for: {protected_path}")
        print(f"[INFO] Interval: {check_interval}s | Timeout: {timeout}s")

        start_time = time.time()

        # Initial buffer to let the packer start creating the new file
        time.sleep(10)

        compressing = start_time
        while time.time() - start_time < timeout:
            elapsed = int(time.time() - start_time)

            if protected_path.exists():
                current_size = protected_path.stat().st_size

                if self.is_file_locked(str(protected_path)):
                    # File is still being written to; reset counter
                    if stable_count > 0:
                        print(
                            f"  [{elapsed}s] Lock reappeared! Resetting stability counter."
                        )

                    stable_count = 0
                    print(f"  [{elapsed}s] Writing... {current_size:,} bytes")
                else:
                    # File is unlocked; increment stability counter
                    stable_count += 1
                    print(
                        f"  [{elapsed}s] File unlocked. Verification {stable_count}..."
                    )

                    # Its window redraws all the time, so it never looks at rest. Its log says when it is finished.
                    if "is protected and saved as" in self._log_text():
                        print(
                            f"\n[SUCCESS] Protection complete and verified stable! ({elapsed}s)"
                        )
                        print(f"[INFO] Output file: {protected_path}")
                        print(f"[INFO] Final size: {current_size:,} bytes")
                        return str(protected_path)
            else:
                if self.process.poll() is not None:
                    print(f"\n[ERROR] ASM Guard exited before creating {protected_path.name}")
                    self.last_error = "ASM Guard exited without producing output"
                    return None
                # File hasn't been created yet
                print(
                    f"  [{elapsed}s] Processing (waiting for file creation)...",
                    end="\r",
                )
                stable_count = 0

            if self.is_stuck():
                break
            if "error occurred while trying to resume the build" in self._log_text():
                # Its random mutation failed and it gave up after its own repeats. Another start may succeed.
                self.last_error = "ASM Guard gave up: failed to mutate"
                break
            if self._compressor_runs() or "compression process has begun" not in self._last_line():
                compressing = time.time()
            elif time.time() - compressing > self.NO_COMPRESSOR_LIMIT:
                self.last_error = "ASM Guard's own UPX ended without a result (it refuses .NET programs, for example) and ASM Guard waits for ever"
                break
            time.sleep(check_interval)

        self.last_error = self.last_error or f"ASM Guard did not finish; its last message: {self._last_line()}"
        print(f"\n[ERROR] {self.last_error}")
        return None
