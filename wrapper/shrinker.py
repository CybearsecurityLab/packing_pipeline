"""
Shrinker (Shrink32) GUI Automation Wrapper - Using Base GUI Wrapper
"""

import time
import win32gui
from pathlib import Path
from base_gui import BaseGUI, _sha256_file
import traceback


class Shrinker(BaseGUI):
    """
    Wrapper for Shrinker (Shrink32) GUI automation using the BaseGUIWrapper.

    Shrinker is a legacy packer by Blink Inc.
    Output behavior is in-place (modifies the input file directly).
    """

    DIRECT = True

    def __init__(self, yaml_path, main_dir):
        """Initialize Shrinker wrapper"""
        super().__init__(yaml_path, main_dir)

    def get_packer_name(self):
        """Return the packer name for YAML lookup"""
        return "shrinker_v3.4_demo"

    def open_main_window(self):
        """Dismiss the modal welcome box and take the main form as window."""
        welcome = self.find_process_window("TAboutBox", timeout=self.LONG_TIMEOUT)
        if welcome:
            self.press_enter(welcome)
            time.sleep(0.5)
        self.window = self.find_process_window(
            "TMainForm", timeout=self.LONG_TIMEOUT
        )
        if not self.window:
            print("[ERROR] Could not find the Shrinker main window")
            return False
        self._record_window_pid(self.window._hWnd)
        print(f"[SUCCESS] Shrinker ready: {self.window.title}")
        return True

    def refusal(self):
        """A box with OK alone is a refusal, for example 1012 "Unable to compress"; one with Cancel asks to overwrite the file."""
        box = self.find_process_window("TMessageForm", timeout=0)
        if not box:
            return None
        if "Cancel" in map(win32gui.GetWindowText, self._children(box._hWnd)):
            print("[INFO] Shrinker asks to overwrite the file: OK")
            self.press_enter(box)
            return None
        return "Shrinker shows a warning, for example 1011 (savings not significant) or 1012 (unable to compress)"

    def refused(self, file_path, sha_before):
        """True when a warning box is open and the file did not change."""
        return bool(
            self.find_process_window("TMessageForm", timeout=2)
            and not self.is_file_locked(str(file_path))
            and _sha256_file(file_path) == sha_before
        )

    def wait_for_packing_complete(self, input_file_path):
        """
        Wait for in-place packing to complete with stability verification.

        Shrinker modifies the input file in-place, so we watch the input file
        for lock release. Requires N consecutive unlocked checks to confirm completion.

        Args:
            input_file_path: Path to the file being packed

        Returns:
            str: Path to packed file if successful, None otherwise
        """
        # Interaction is complete; release the input lock so other packers can
        # interact while this one watches its output file.
        self.release_input()
        timeout = self.EXTRA_LONG_TIMEOUT
        input_path = Path(input_file_path)
        check_interval = self.CHECK_INTERVAL

        stable_count = 0

        print("\n[INFO] Waiting for packing to complete...")
        print(f"[INFO] Watching: {input_path}")
        print(f"[INFO] Interval: {check_interval}s | Timeout: {timeout}s")

        start_time = time.time()

        # Initial buffer to let Shrinker start its work
        time.sleep(10)

        while time.time() - start_time < timeout:
            elapsed = int(time.time() - start_time)

            if input_path.exists():
                current_size = input_path.stat().st_size

                if self.is_file_locked(str(input_path)):
                    if stable_count > 0:
                        print(
                            f"  [{elapsed}s] Lock reappeared! Resetting stability counter."
                        )
                    stable_count = 0
                    print(f"  [{elapsed}s] Packing... {current_size:,} bytes")
                else:
                    stable_count += 1
                    print(
                        f"  [{elapsed}s] File unlocked. Verification {stable_count}..."
                    )

                    if self.is_done(input_path, stable_count):
                        print(
                            f"\n[SUCCESS] Packing complete and verified stable! ({elapsed}s)"
                        )
                        print(f"[INFO] Output file: {input_path}")
                        print(f"[INFO] Final size: {current_size:,} bytes")
                        return str(input_path)
            else:
                print(f"  [{elapsed}s] File not found, waiting...")
                stable_count = 0

            if self.is_stuck():
                return None
            time.sleep(check_interval)

        print(f"\n[ERROR] Timeout after {timeout}s waiting for stable packing completion")
        return None

    def run(self, click_mode="all", file_path=None, output_dir=None):
        """
        Main execution flow for Shrinker.

        Step 1: Just open the application and find the window.

        Args:
            click_mode: Configuration mode
            file_path: Path to the input file
            output_dir: Directory to move final output to (optional)

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            # Step 1: Load packer info from YAML
            print("\n" + "=" * 60)
            print("SHRINKER GUI AUTOMATION")
            print("=" * 60)

            if not self.load_packer_info():
                print("[ERROR] Failed to load packer info from YAML")
                return False

            # Step 2: Launch application
            print("\n[INFO] Launching Shrinker...")
            if not self.launch_application():
                print("[ERROR] Failed to launch application")
                return False

            if not self.open_main_window():
                return False

            # Step 4: Center window on primary monitor
            time.sleep(0.3)
            self.center_window_on_monitor(monitor_number=1)

            # Step 5: Get window dimensions for mapping UI coordinates
            self.get_window_dimensions()

            # Step 6: Click input file button to open file picker
            time.sleep(0.5)
            self.click_at_percent(0.05, 0.05, "Input file button")

            if not file_path:
                print("[ERROR] No file_path provided")
                return False
            if not self.paste_file_path_in_picker(file_path, Path(file_path).name):
                return False

            # Step 7: Click compress button
            time.sleep(0.5)
            sha_before = _sha256_file(file_path)
            self.click_at_percent(0.40, 0.05, "Compress button")
            print("[INFO] Compression initiated!")

            warning = self.find_process_window("TMessageForm", timeout=self.IDLE_LIMIT)
            if not warning:
                print("[ERROR] Shrinker did not ask to overwrite the file")
                return False
            self.press_enter(warning)
            print("[INFO] Overwrite confirmation sent")
            time.sleep(1)
            if self.refused(file_path, sha_before):
                print(
                    "[ERROR] Shrinker showed a warning and left the file "
                    "unchanged, for example 1011: savings were not significant"
                )
                self.last_error = "Shrinker warning: file not compressed (e.g. 1011 savings not significant)"
                self.close_application()
                return False

            # Step 9: Wait for packing to complete (file lock watch)
            if file_path:
                input_file = Path(file_path).resolve()
                packed_file = self.wait_for_packing_complete(str(input_file))

                if packed_file:
                    # Step 10: Move to output directory if specified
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
                else:
                    print("[ERROR] Packing process failed or timed out!")
                    self.close_application()
                    return False
            else:
                print("[ERROR] No file_path provided")
                self.close_application()
                return False

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}")
            traceback.print_exc()
            if file_path:
                self.cleanup_on_failure(str(Path(file_path).resolve()))
            else:
                self.close_application()
            return False
