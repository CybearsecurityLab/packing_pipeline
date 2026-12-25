"""
PELock GUI Automation Wrapper - Using Base GUI Wrapper
"""

import time
import traceback
from pathlib import Path
import pygetwindow as gw
import win32gui
import win32process
from base_gui import BaseGUI, _sha256_file, enum_windows


MAIN_WINDOW = "PELock Demo"
DEMO_BOX = "Demo version"
LANGUAGE_PICKER = "Please select language file"


class PELock(BaseGUI):
    """
    Wrapper for PELock GUI automation.

    UI Flow:
        1. Launch PELock.exe — it immediately opens a Windows Explorer file picker
        2. Navigate the file picker to the target file and confirm
        3. Find the main PELock window
        4. Wait 60 seconds for processing
        5. Close the application
    """

    DIRECT = True

    # On a full machine it needs up to 5 minutes and more to open its window. It computes for about a minute, where this
    # helps, and then waits for minutes for something else in Windows, where only patience does. It uses less than one core.
    PRIORITY = 0x80  # HIGH_PRIORITY_CLASS

    # Starts and works slowly while many window packers share one Windows session.
    LONG_TIMEOUT = 300
    EXTRA_LONG_TIMEOUT = max(1800, BaseGUI.EXTRA_LONG_TIMEOUT)

    NOT_A_PICKER = (DEMO_BOX,)
    DEMO_BOX_SECONDS = 8  # the box normally closes by itself

    # Extra file picker patterns PELock may use
    FILE_PICKER_PATTERNS = BaseGUI.FILE_PICKER_PATTERNS + [
        "Ouvrir",  # French
        "Abrir",  # Spanish
        "Öffnen",  # German
    ]

    def __init__(self, yaml_path, main_dir):
        super().__init__(yaml_path, main_dir)

    def get_packer_name(self):
        return "pelock_v2.40"

    def _own_window(self, title):
        """Visible window of the launched process whose title starts with ``title``."""
        found = []

        def collect(hwnd, _):
            if (
                win32gui.IsWindowVisible(hwnd)
                and win32gui.GetWindowText(hwnd).startswith(title)
                and win32process.GetWindowThreadProcessId(hwnd)[1] == self.process.pid
            ):
                found.append(hwnd)
            return True

        enum_windows(collect)
        return found[0] if found else None

    def wait_until_usable(self, timeout=900):
        """Wait for the main window to accept clicks.

        A modal demo box keeps it disabled at first. Keys go only to a window of
        PELock: a blind Enter opened the Start menu when the taskbar had focus.
        """

        deadline = time.time() + timeout
        close_box_at = None
        while time.time() < deadline:
            picker = self._own_window(LANGUAGE_PICKER)
            box = self._own_window(DEMO_BOX)
            main = self._own_window(MAIN_WINDOW)
            if picker:
                self.press_enter(gw.Win32Window(picker))
            elif box:
                close_box_at = close_box_at or time.time() + self.DEMO_BOX_SECONDS
                if time.time() >= close_box_at:
                    print("[INFO] Closing the demo box...")
                    self.dismiss_dialog(box)
            elif main and win32gui.IsWindowEnabled(main):
                self.window = gw.Win32Window(main)
                self._record_window_pid(main)
                return True
            time.sleep(0.5)
        self._print_windows()
        return False

    def wait_for_protection_complete(self, input_file: Path, sha_before: str) -> str | None:
        """Release the input lock and watch until PELock modifies and releases the file."""
        self.release_input()
        deadline = time.time() + self.EXTRA_LONG_TIMEOUT
        check_interval = 3
        required_stable = 3
        stable = 0
        changed = False
        start = time.time()
        time.sleep(5)
        while time.time() < deadline:
            elapsed = int(time.time() - start)
            if input_file.exists() and not self.is_file_locked(str(input_file)):
                if not changed:
                    try:
                        changed = _sha256_file(input_file) != sha_before
                    except OSError:
                        changed = False
                if changed:
                    stable += 1
                    print(f"  [{elapsed}s] Output changed & unlocked ({stable}/{required_stable})")
                    if stable >= required_stable:
                        return str(input_file)
                elif self.process and self.process.poll() is not None:
                    print(f"  [{elapsed}s] PELock exited without modifying the file")
                    self.last_error = "PELock exited without modifying the file"
                    return None
            else:
                stable = 0
            if not changed and self.is_stuck():
                return None
            time.sleep(check_interval)
        self.last_error = f"PELock timed out after {int(time.time() - start)}s"
        return None

    def run(self, click_mode="all", file_path=None, output_dir=None):
        """
        Main execution flow for PELock.

        UI Flow:
            1. Launch PELock — language file picker appears
            2. Press Enter to accept default language file
            3. Find main PELock window
            4. Click "Add File" button at (0.1, 0.8) — opens Windows Explorer
            5. Navigate file picker to target PE file and confirm
            6. Wait 60 seconds
            7. Close

        Args:
            click_mode: Unused, kept for interface consistency
            file_path: Path to the input file
            output_dir: Directory to move final output to (optional)

        Returns:
            bool: True if successful, False otherwise
        """
        input_file = None

        try:
            print("\n" + "=" * 60)
            print("PELock GUI AUTOMATION")
            print("=" * 60)

            # Step 1: Load packer info from YAML
            if not self.load_packer_info():
                print("[ERROR] Failed to load packer info from YAML")
                return False

            if not file_path:
                print("[ERROR] No file path provided")
                return False

            input_file = Path(file_path).resolve()
            print(f"\n[INFO] File: {input_file}")

            # Step 2: Launch application
            print("\n[INFO] Launching PELock...")
            if not self.launch_application():
                print("[ERROR] Failed to launch application")
                return False

            # Step 3-4: Get past the start-up boxes to the main window
            if not self.wait_until_usable():
                print("[ERROR] Could not find PELock window")
                return False

            print(f"\n[SUCCESS] PELock launched successfully!")
            print(f"[INFO] Window title: {self.window.title}")

            # Step 5: Center window on monitor
            time.sleep(0.3)
            self.center_window_on_monitor(monitor_number=0)

            # Step 6: Click "Remove All" button at (0.6, 0.85) to clear any previous files
            time.sleep(0.5)
            self.click_at_percent(0.6, 0.9, "Remove All button")
            time.sleep(0.5)

            # Step 7: Click "Add File" button at (0.1, 0.85) to open Windows Explorer
            self.click_at_percent(0.1, 0.85, "Add File button")
            time.sleep(1.0)

            # Step 7: Navigate the file picker to the target PE file
            app_name = self.extract_app_name(str(input_file))
            if not self.paste_file_path_in_picker(str(input_file), app_name):
                print("[ERROR] Failed to select file in picker")
                self.close_application()
                return False

            print("[SUCCESS] File loaded!")

            # Step 8: Click "Protect File" button at (0.25, 0.85)
            sha_before = _sha256_file(input_file)
            time.sleep(0.5)
            self.click_at_percent(0.25, 0.85, "Protect File button")
            print("[INFO] Protection initiated!")

            # Step 9: Release input lock and wait for PELock to modify & unlock the file
            packed_file = self.wait_for_protection_complete(input_file, sha_before)
            if not packed_file:
                self.close_application()
                return False

            # Step 10: Move output if specified
            if output_dir:
                final_path = self.move_protected_file_to_output(
                    packed_file, output_dir
                )
                if final_path:
                    print(f"\n{'=' * 60}")
                    print("PACKING COMPLETE")
                    print(f"{'=' * 60}")
                    print(f"  Input:  {input_file}")
                    print(f"  Output: {final_path}")
                    print(f"{'=' * 60}")

            # Step 11: Close application
            self.close_application()
            print("\n[SUCCESS] Automation complete!")
            return True

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}")
            traceback.print_exc()
            if input_file:
                self.cleanup_on_failure(str(input_file))
            else:
                self.close_application()
            return False
