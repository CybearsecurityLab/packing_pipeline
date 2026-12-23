"""
Themida GUI Wrapper - Launch, fill filenames, click Protect, watch output, close.

Themida is GUI-only with no CLI interface. This wrapper:
  1. Launches Themida.exe
  2. Finds the main window
  3. Pastes Input / Output Filename into the Application Information panel
  4. Clicks the Protect toolbar button
  5. Watches the output file until it is written and stable
  6. Moves the output to the configured output directory
  7. Closes the application
"""

import subprocess
import time
import traceback
import pyautogui
import pyperclip
import win32gui
from pathlib import Path
from base_gui import BaseGUI, activate_window

# Window title fragment to locate the main Themida window
WINDOW_TITLE = "Themida x86"
STARTUP_TIMEOUT = 90

# --- Percentage-based coordinates within the client area ---
# Derived from screenshot: 1196×955 window, title bar ~30px

# Application Information panel fields (right panel)
INPUT_FILENAME_FIELD_X = 0.61
INPUT_FILENAME_FIELD_Y = 0.38
OUTPUT_FILENAME_FIELD_X = 0.61
OUTPUT_FILENAME_FIELD_Y = 0.41

# Protect is the last button of the left toolbar, whose width is fixed
PROTECT_BTN_X = 0.88


def restore_crlf(directory):
    """Give Themida's custom VM files their CRLF line endings back.

    The packers repository stores them with LF. Themida checks each file at
    start and stops with "... is corrupted. Please, reinstall it again".
    """
    for path in sorted(Path(directory).rglob("*.vm")):
        data = path.read_bytes()
        fixed = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        if fixed != data:
            path.write_bytes(fixed)


class ThemidaGUI(BaseGUI):
    """
    Wrapper for Themida GUI packer (v3.2.4.34 Demo).

    Flow:
        1. Load config / launch
        2. Find & centre window
        3. Fill Input Filename + Output Filename fields
        4. Click Protect
        5. Wait for output file to appear and stabilise
        6. Move output to output_dir
        7. Close
    """

    def get_packer_name(self) -> str:
        return "themida_v3.2.4.34"

    # ------------------------------------------------------------------ #
    #  Fill Application Information fields                                 #
    # ------------------------------------------------------------------ #

    def fill_application_info(self, file_path: str, output_path: str) -> bool:
        """
        Navigate entirely by keyboard — no coordinate clicks.

        Tab order on the Application Information panel:
          focus → Application field
          Tab×1 → Input Filename text
          Tab×1 → ... (browse input)
          Tab×1 → ↺ refresh
          Tab×1 → Output Filename text

        So: Tab×1 → Input, Tab×3 more → Output.
        """
        if not self.window:
            print("[ERROR] No window available for field input")
            return False

        try:
            activate_window(self.window)
            time.sleep(0.4)

            # --- Tab×2 to Input Filename (no focus → Application → Input) ---
            print("\n[ACTION] Tabbing to Input Filename field (Tab×2)...")
            for _ in range(2):
                pyautogui.press("tab")
                time.sleep(0.2)
            pyautogui.hotkey("ctrl", "a")
            pyperclip.copy(str(file_path))
            pyautogui.hotkey("ctrl", "v")
            time.sleep(0.4)
            print(f"  Pasted: {file_path}")

            # --- Tab×2 to Output Filename ---
            print("\n[ACTION] Tabbing to Output Filename field (Tab×2)...")
            for _ in range(2):
                pyautogui.press("tab")
                time.sleep(0.2)
            pyautogui.hotkey("ctrl", "a")
            pyperclip.copy(str(output_path))
            pyautogui.hotkey("ctrl", "v")
            time.sleep(0.4)
            print(f"  Pasted: {output_path}")

            return True

        except Exception as e:
            print(f"[ERROR] fill_application_info failed: {e}")
            return False

    # ------------------------------------------------------------------ #
    #  Force-close entire Themida process tree                             #
    # ------------------------------------------------------------------ #

    def close_application(self, SHORT_TIMEOUT=BaseGUI.SHORT_TIMEOUT):
        """
        Override base close: kill the full Themida process tree via taskkill.
        Base terminate() only kills the launched PID; Themida spawns children
        during protection that must also be killed.
        """
        print("[INFO] Closing Themida (taskkill /F /IM Themida.exe /T)...")
        try:
            subprocess.run(
                ["taskkill", "/F", "/IM", "Themida.exe", "/T"],
                capture_output=True,
            )
        except Exception as e:
            print(f"[WARNING] taskkill failed: {e}")
        super().close_application(SHORT_TIMEOUT)

    # ------------------------------------------------------------------ #
    #  Click Protect                                                        #
    # ------------------------------------------------------------------ #

    def main_toolbar_rect(self):
        """Screen rectangle of the toolbar with New, Open, Save and Protect."""
        bars = []

        def collect(hwnd, _):
            if win32gui.GetClassName(hwnd) == "TdxBarControl":
                bars.append(win32gui.GetWindowRect(hwnd))
            return True

        win32gui.EnumChildWindows(self.window._hWnd, collect, None)
        if not bars:
            raise RuntimeError("Themida toolbar not found")
        return min(bars)

    def click_protect(self) -> bool:
        """Click the Protect button in the Themida toolbar."""
        if not self.window:
            print("[ERROR] No window to click Protect on")
            return False
        try:
            activate_window(self.window)
            time.sleep(0.3)
            left, top, right, bottom = self.main_toolbar_rect()
            pyautogui.click(
                left + int((right - left) * PROTECT_BTN_X), (top + bottom) // 2
            )
            time.sleep(0.5)
            print("[ACTION] Protect clicked")
            return True
        except Exception as e:
            print(f"[ERROR] click_protect failed: {e}")
            return False

    # ------------------------------------------------------------------ #
    #  Dismiss DEMO Warning dialog                                         #
    # ------------------------------------------------------------------ #

    def dismiss_warning_dialog(self, timeout: int = 15) -> bool:
        """
        Wait for the Themida DEMO 'Warning' dialog and dismiss it via Enter.

        Themida shows this dialog after clicking Protect:
            'This application will be protected with some DEMO restrictions'
        The OK button is the default focused control, so pressing Enter suffices.
        """
        import pygetwindow as gw

        print("\n[INFO] Waiting for Warning dialog...")
        start = time.time()
        while time.time() - start < timeout:
            try:
                matches = gw.getWindowsWithTitle("Warning")
                if matches:
                    dialog = matches[0]
                    print(f"[SUCCESS] Found Warning dialog: '{dialog.title}'")
                    activate_window(dialog)
                    time.sleep(0.3)
                    pyautogui.press("enter")
                    time.sleep(0.3)
                    print("[ACTION] Warning dialog dismissed (Enter)")
                    return True
            except Exception:
                pass
            time.sleep(0.3)

        print("[WARNING] Warning dialog not found within timeout — continuing anyway")
        return False

    # ------------------------------------------------------------------ #
    #  Wait for output file to appear and stabilise                        #
    # ------------------------------------------------------------------ #

    def wait_for_protection_complete(self, output_path: str) -> str | None:
        """
        Poll the output file until it exists and is no longer locked.

        Strategy (mirrors armadillo.py):
          - Give Themida an initial buffer to start writing
          - Poll every CHECK_INTERVAL seconds
          - Require REQUIRED_STABLE_CHECKS consecutive unlocked polls
          - Bail out after EXTRA_LONG_TIMEOUT seconds total

        Returns the output path string on success, None on timeout.
        """
        # Interaction is complete; release the input lock so other packers can
        # interact while this one watches its output file.
        self.release_input()
        timeout = self.EXTRA_LONG_TIMEOUT  # 500 s
        check_interval = 5  # seconds between polls
        required_stable_checks = 4
        stable_count = 0

        output_file = Path(output_path)

        print("\n[INFO] Waiting for Themida protection to complete...")
        print(f"[INFO] Watching: {output_file}")
        print(f"[INFO] Stability: {required_stable_checks} consecutive unlocked checks")
        print(f"[INFO] Interval: {check_interval}s | Timeout: {timeout}s")

        # Give Themida time to start the protection pass
        time.sleep(10)

        start_time = time.time()
        while time.time() - start_time < timeout:
            elapsed = int(time.time() - start_time)

            if output_file.exists():
                current_size = output_file.stat().st_size

                if self.is_file_locked(str(output_file)):
                    if stable_count > 0:
                        print(
                            f"  [{elapsed}s] Lock reappeared — resetting stability counter."
                        )
                    stable_count = 0
                    print(f"  [{elapsed}s] Writing... {current_size:,} bytes")
                else:
                    stable_count += 1
                    print(
                        f"  [{elapsed}s] Unlocked. "
                        f"Stability {stable_count}/{required_stable_checks}..."
                    )
                    if stable_count >= required_stable_checks:
                        print(
                            f"\n[SUCCESS] Protection complete and stable! ({elapsed}s)"
                        )
                        print(f"[INFO] Output: {output_file} ({current_size:,} bytes)")
                        return str(output_file)
            else:
                print(f"  [{elapsed}s] Output file not yet found, waiting...")
                stable_count = 0

            time.sleep(check_interval)

        print(f"\n[ERROR] Timeout after {timeout}s — protection did not complete.")
        return None

    # ------------------------------------------------------------------ #
    #  Main run flow                                                        #
    # ------------------------------------------------------------------ #

    def run(self, click_mode="all", file_path=None, output_dir=None) -> bool:
        """
        Full Themida automation: launch → fill fields → protect → watch → move → close.
        """
        print("\n" + "=" * 60)
        print("THEMIDA WRAPPER - Launch / Fill / Protect / Watch / Close")
        print("=" * 60)

        try:
            # Step 1: Load configuration
            if not self.load_packer_info():
                return False

            restore_crlf(self.get_exe_path().parent / "custom_vms")

            # Step 2: Launch application
            if not self.launch_application():
                return False

            # Step 3: Find main window
            if not self.find_window(
                window_title=WINDOW_TITLE, timeout=STARTUP_TIMEOUT
            ):
                print("[ERROR] Could not find the Themida main window")
                self.close_application()
                return False
            self.center_window_on_monitor(monitor_number=0)
            time.sleep(0.5)

            # Step 4: Build output path and fill fields
            if not file_path:
                print("[ERROR] No input file provided")
                self.close_application()
                return False

            input_path = Path(file_path).resolve()
            output_path = input_path.with_name(
                input_path.stem + "_protected" + input_path.suffix
            )
            output_path.unlink(missing_ok=True)

            if not self.fill_application_info(str(input_path), str(output_path)):
                self.cleanup_on_failure(str(input_path))
                return False

            # Step 5: Click Protect and dismiss the DEMO warning dialog
            if not self.click_protect():
                self.cleanup_on_failure(str(input_path))
                return False

            self.dismiss_warning_dialog()
            if not self.find_process_window("TfrmProtect", timeout=30):
                print("[ERROR] Themida did not open its Protect window")
                self.cleanup_on_failure(str(input_path))
                return False

            # Step 6: Wait for output file to stabilise
            protected_file = self.wait_for_protection_complete(str(output_path))

            if protected_file:
                # Step 7: Move to final output directory
                final_path = self.move_protected_file_to_output(
                    protected_file, output_dir
                )
                if not final_path:
                    self.cleanup_on_failure(str(input_path))
                    return False
                print(f"\n{'=' * 60}")
                print("PROTECTION COMPLETE")
                print(f"{'=' * 60}")
                print(f"  Input:  {input_path}")
                print(f"  Output: {final_path}")
                print(f"{'=' * 60}")
                self.close_application()
                print("\n[SUCCESS] Themida automation complete!")
                return True
            else:
                print("[ERROR] Protection timed out or failed")
                self.cleanup_on_failure(str(input_path))
                return False

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}")
            traceback.print_exc()
            if file_path:
                self.cleanup_on_failure(str(Path(file_path).resolve()))
            else:
                self.close_application()
            return False
