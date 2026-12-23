"""
nPack GUI Automation Wrapper
"""

import time
import traceback
from pathlib import Path
from base_gui import BaseGUI
import pyautogui
import win32gui
import pygetwindow as gw


class NPack(BaseGUI):
    """
    Wrapper for nPack v1.1 GUI automation.

    1. Launch nPack.exe
    2. Find main window
    3. Click Open button (0.1, 0.8) → Windows Explorer file picker
    4. Select input file
    5. Click Compress button (0.3, 0.8)
    6. Watch file for lock release (packing complete)
    7. Move output, close application
    """

    def __init__(self, yaml_path, main_dir):
        super().__init__(yaml_path, main_dir)

    def get_packer_name(self) -> str:
        return "npack_v1.1"

    def wait_for_packing_complete(self, input_file_path):
        """
        Watch the input file for lock release after nPack finishes writing.
        Requires 5 consecutive unlocked checks before declaring success.
        """
        # Interaction is complete; release the input lock so other packers can
        # interact while this one watches its output file.
        self.release_input()
        timeout = self.EXTRA_LONG_TIMEOUT
        input_path = Path(input_file_path)
        check_interval = self.LONG_TIMEOUT
        required_stable_checks = 5
        stable_count = 0

        print("\n[INFO] Waiting for packing to complete...")
        print(f"[INFO] Watching: {input_path}")
        print(f"[INFO] Stability requirement: {required_stable_checks} consecutive unlocked checks")
        print(f"[INFO] Interval: {check_interval}s | Timeout: {timeout}s")

        start_time = time.time()
        time.sleep(10)
        missing_count = 0
        max_missing_checks = 6

        while time.time() - start_time < timeout:
            elapsed = int(time.time() - start_time)

            error_dialog = self.find_error_dialog(timeout=0)
            if error_dialog:
                print(f"\n[ERROR] nPack reported a fatal error dialog at {elapsed}s; aborting.")
                self.dismiss_dialog(error_dialog)
                return None

            if input_path.exists():
                missing_count = 0
                current_size = input_path.stat().st_size

                if self.is_file_locked(str(input_path)):
                    if stable_count > 0:
                        print(f"  [{elapsed}s] Lock reappeared! Resetting stability counter.")
                    stable_count = 0
                    print(f"  [{elapsed}s] Packing... {current_size:,} bytes")
                else:
                    stable_count += 1
                    print(f"  [{elapsed}s] File unlocked. Verification {stable_count}/{required_stable_checks}...")
                    if stable_count >= required_stable_checks:
                        print(f"\n[SUCCESS] Packing complete and verified stable! ({elapsed}s)")
                        print(f"[INFO] Output file: {input_path}")
                        print(f"[INFO] Final size: {current_size:,} bytes")
                        return str(input_path)
            else:
                missing_count += 1
                print(f"  [{elapsed}s] File not found ({missing_count}/{max_missing_checks}), waiting...")
                stable_count = 0
                if missing_count >= max_missing_checks:
                    print(f"\n[ERROR] Input file missing for ~{missing_count * check_interval}s — packer likely crashed; aborting.")
                    return None

            time.sleep(check_interval)

        print(f"\n[ERROR] Timeout after {timeout}s waiting for stable packing completion")
        return None

    def run(self, click_mode="all", file_path=None, output_dir=None) -> bool:
        """
        Main execution flow for nPack.

        1. Launch nPack.exe
        2. Find main window
        3. Click Open button (0.1, 0.8) → Windows Explorer file picker
        4. Select input file
        5. Click Compress button (0.3, 0.8)
        6. Watch file for lock release (packing complete)
        7. Move output, close application
        """
        input_file = None

        try:
            print("\n" + "=" * 60)
            print("NPACK GUI AUTOMATION")
            print("=" * 60)

            if not self.load_packer_info():
                print("[ERROR] Failed to load packer info from YAML")
                return False

            if not file_path:
                print("[ERROR] No file path provided")
                return False

            input_file = Path(file_path).resolve()

            # Step 1: Launch nPack
            print("\n[INFO] Launching nPack...")
            if not self.launch_application():
                print("[ERROR] Failed to launch application")
                return False

            # Step 2: Find main window
            if not self.find_window(timeout=self.LONG_TIMEOUT):
                print("[ERROR] Could not find nPack main window")
                self.close_application()
                return False

            self.center_window_on_monitor(monitor_number=0)
            print(f"[INFO] nPack window found: '{self.window.title}'")
            time.sleep(0.5)

            # Step 3: Click Open button → launches Windows Explorer file picker
            self.click_at_percent(0.1, 0.8, "Open button")
            time.sleep(1)

            # Step 4: Select file via picker
            app_name = input_file.name
            if not self.paste_file_path_in_picker(str(input_file), app_name):
                print("[ERROR] Failed to select file in picker")
                self.close_application()
                return False

            time.sleep(1)

            # Step 5: Click Compress button
            self.click_at_percent(0.3, 0.8, "Compress button")
            time.sleep(1)
            print("[INFO] Compression initiated!")

            error_dialog = self.find_error_dialog(timeout=self.SHORT_TIMEOUT)
            if error_dialog:
                print(
                    "[ERROR] nPack reported a fatal internal error "
                    "(access violation) on Compress; treating as failure."
                )
                self.dismiss_dialog(error_dialog)
                self.close_application()
                return False

            # Step 6: Watch file for lock release
            packed_file = self.wait_for_packing_complete(str(input_file))

            if packed_file:
                final_path = self.move_protected_file_to_output(packed_file, output_dir)
                if final_path:
                    print(f"\n{'=' * 60}")
                    print("PACKING COMPLETE")
                    print(f"{'=' * 60}")
                    print(f"  Input:  {input_file}")
                    print(f"  Output: {final_path}")
                    print(f"{'=' * 60}")
                self.close_application()
                print("\n[SUCCESS] nPack automation complete!")
                return True
            else:
                print("[ERROR] Packing process failed or timed out!")
                self.close_application()
                return False

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}")
            traceback.print_exc()
            if input_file:
                self.cleanup_on_failure(str(input_file))
            else:
                self.close_application()
            return False
