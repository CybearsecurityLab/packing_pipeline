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

import time
import traceback
import pywintypes
import win32con
import win32gui
from pathlib import Path
from base_gui import BaseGUI

# Window title fragment to locate the main Themida window
WINDOW_TITLE = "Themida x86"
STARTUP_TIMEOUT = 900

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

    DIRECT = True
    # Starts and works slowly while many window packers share one Windows session.
    LONG_TIMEOUT = 900
    EXTRA_LONG_TIMEOUT = max(1800, BaseGUI.EXTRA_LONG_TIMEOUT)

    def get_packer_name(self) -> str:
        return "themida_v3.2.4.34"

    # ------------------------------------------------------------------ #
    #  Fill Application Information fields                                 #
    # ------------------------------------------------------------------ #

    def _crashed(self):
        """Themida shows the box of its crash reporter."""
        return self.find_process_window("madExceptWndClass", timeout=0) is not None

    def _wait_until_built(self):
        """Wait until Themida has finished building its window.

        The window shows long before that. Themida crashes when it gets a text meanwhile.
        """
        deadline, last, calm = time.time() + self.LONG_TIMEOUT, None, 0
        while time.time() < deadline and calm < 6:
            started = time.time()
            try:
                win32gui.SendMessageTimeout(self.window._hWnd, win32con.WM_NULL, 0, 0, win32con.SMTO_NORMAL, 20000)
                now = (len(self._children(self.window._hWnd)), len(self._name_fields()))
            except pywintypes.error:
                now = None
            splash = self.find_process_window("TfrStartupSplash", timeout=0)
            quick = time.time() - started < 2
            calm = calm + 1 if now and now[1] == 2 and now == last and quick and not splash else 0
            last = now
            if self._crashed():
                return False
            time.sleep(1)
        return calm >= 6

    def open_and_fill(self, input_path, output_path):
        """Start Themida and enter both names; start it again when it crashes meanwhile."""
        for attempt in range(1, 4):
            if not self.launch_application():
                return False
            deadline, found = time.time() + STARTUP_TIMEOUT, False
            while not found and time.time() < deadline and self.process.poll() is None and not self._crashed():
                found = self.find_window(window_title=WINDOW_TITLE, timeout=15)
            if not found:
                self.last_error = "Themida main window did not open"
            elif self._wait_until_built() and self.fill_application_info(input_path, output_path) and not self._crashed():
                return True
            elif self._crashed():
                self.last_error = "Themida crashed while starting"
            print(f"[ERROR] {self.last_error or 'Themida was not ready in time'} (attempt {attempt})")
            self._print_windows()
            self.close_application()
        return False

    def _name_fields(self):
        """The input and the output field: second and third text field of the panel from the top."""
        fields = [h for h in self._children(self.window._hWnd) if win32gui.GetClassName(h) == "TcxCustomInnerTextEdit"]
        fields.sort(key=lambda h: win32gui.GetWindowRect(h)[1])
        return fields[1:3]

    def _input_accepted(self):
        labels = [self._text(h) for h in self._children(self.window._hWnd) if win32gui.GetClassName(h) == "TcxLabel"]
        return not any("not found" in t.lower() for t in labels)

    def fill_application_info(self, file_path: str, output_path: str) -> bool:
        """Write both names into their own fields and read them back.

        Pasting them one after the other was wrong: a slow Themida pasted only
        when the clipboard already held the output name, so both fields got it.
        """
        if not self.wait_until(lambda: len(self._name_fields()) == 2, self.LONG_TIMEOUT):
            print("[ERROR] Themida shows no file name fields")
            return False
        names = (str(file_path), str(output_path))
        for field, name in zip(self._name_fields(), names):
            if not self.set_text(field, name, self.LONG_TIMEOUT):
                print(f"[ERROR] The field does not take the name: {name}")
                return False
        time.sleep(1)
        if tuple(map(self._text, self._name_fields())) != names or not self.wait_until(self._input_accepted, 60):
            self.last_error = "Themida did not take the file names"
            print(f"[ERROR] {self.last_error}")
            return False
        print(f"[SUCCESS] Input: {file_path}\n[SUCCESS] Output: {output_path}")
        return True

    def refusal(self):
        """The error line of the Protect window, or None."""
        box = self.find_process_window("TfrmProtect", timeout=0)
        for control in self._children(box._hWnd) if box else ():
            for line in self._text(control).splitlines():
                if line.strip().startswith("ERROR"):
                    return line.strip()
        return None


    # ------------------------------------------------------------------ #
    #  Click Protect                                                        #
    # ------------------------------------------------------------------ #

    def click_protect(self) -> bool:
        """Press Protect, the last button of the toolbar with New, Open and Save, until Themida reacts."""
        bars = [h for h in self._children(self.window._hWnd) if win32gui.GetClassName(h) == "TdxBarControl"]
        if not bars:
            print("[ERROR] Themida toolbar not found")
            return False
        self._press(min(bars, key=win32gui.GetWindowRect), PROTECT_BTN_X)
        print("[ACTION] Protect pressed")
        return True

    # ------------------------------------------------------------------ #
    #  Dismiss DEMO Warning dialog                                         #
    # ------------------------------------------------------------------ #

    def dismiss_warning_dialog(self, timeout: int = 180) -> bool:
        """
        Wait for the Themida DEMO 'Warning' dialog and dismiss it via Enter.

        Themida shows this dialog after clicking Protect:
            'This application will be protected with some DEMO restrictions'
        The OK button is the default focused control, so pressing Enter suffices.
        """
        print("\n[INFO] Waiting for Warning dialog...")
        dialog = self.find_own_window(title_substring="Warning", timeout=timeout)
        if dialog:
            print(f"[SUCCESS] Found Warning dialog: '{dialog.title}'")
            self.press_enter(dialog)
            time.sleep(0.3)
            print("[ACTION] Warning dialog dismissed (Enter)")
            return True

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
                        box = self.find_process_window("TfrmProtect", timeout=0)
                        print("[INFO] Themida says:", [self._text(h)[-300:] for h in self._children(box._hWnd)] if box else "")
                        return str(output_file)
            else:
                print(f"  [{elapsed}s] Output file not yet found, waiting...")
                stable_count = 0
                if self._crashed():
                    self.last_error = "Themida crashed while protecting"
                    return None
                if self.is_stuck():
                    return None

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

            # Step 2: Build output path, start Themida, fill fields
            if not file_path:
                print("[ERROR] No input file provided")
                self.close_application()
                return False

            input_path = Path(file_path).resolve()
            output_path = input_path.with_name(
                input_path.stem + "_protected" + input_path.suffix
            )
            output_path.unlink(missing_ok=True)

            if not self.open_and_fill(str(input_path), str(output_path)):
                self.cleanup_on_failure(str(input_path))
                return False

            # Step 5: Click Protect and dismiss the DEMO warning dialog
            if not self.click_protect():
                self.cleanup_on_failure(str(input_path))
                return False

            for _ in range(3):  # a press can be lost while Themida is busy
                if self.dismiss_warning_dialog() or self.find_process_window("TfrmProtect", timeout=0):
                    break
                self.click_protect()
            if not self.find_process_window("TfrmProtect", timeout=self.LONG_TIMEOUT):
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
