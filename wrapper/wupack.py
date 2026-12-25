"""
WinUpack GUI Automation Wrapper - Using Base GUI Wrapper
"""

import time
import pywintypes
from pathlib import Path
from base_gui import BaseGUI
import traceback


class WinUpack(BaseGUI):
    """
    Wrapper for WinUpack 0.39 GUI automation using the BaseGUIWrapper.

    WinUpack is a GUI frontend for the Upack PE compressor.
    Output behavior is in-place (modifies the input file directly).
    """

    DIRECT = True
    ONE_LANE = True  # a second Upack on the machine says "Another (Win)Upack is packing"
    REFUSALS = (*BaseGUI.REFUSALS, "is packing")

    def __init__(self, yaml_path, main_dir):
        """Initialize WinUpack wrapper"""
        super().__init__(yaml_path, main_dir)

    def get_packer_name(self):
        """Return the packer name for YAML lookup"""
        return "winupack"

    def wait_for_packing_complete(self, input_file_path):
        """
        Wait for in-place packing to complete with stability verification.

        WinUpack modifies the input file in-place, so we watch the input
        file for lock release. Requires N consecutive unlocked checks.

        Args:
            input_file_path: Path to the file being packed (in-place)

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

        # Initial buffer to let the packer start its work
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

            try:
                status = self.find_control(1009)
                said = self._text(status) if status else ""
            except pywintypes.error:  # the window has just closed; is_stuck tells why
                said = ""
            if "ERROR" in said:
                self.last_error = f"packer refused the file: {said}"
                print(f"\n[ERROR] {self.last_error}")
                return None

            question = self.find_own_window(exact_title="WinUpackE", timeout=0)
            if question and any("backup" in self._text(c) for c in self._children(question._hWnd)):  # "Overwrite backup?": the backup is our own working copy
                print("[INFO] Answering the backup question with yes")
                self.press_enter(question)

            if self.is_stuck():
                return None
            time.sleep(check_interval)

        print(f"\n[ERROR] Timeout after {timeout}s waiting for stable packing completion")
        return None

    def run(self, click_mode="all", file_path=None, output_dir=None):
        """
        Main execution flow for WinUpack.

        Opens the application, pastes the input file path, tabs 12 times
        to reach the Pack button, triggers packing, and watches the file.

        Args:
            click_mode: Configuration mode (unused for now)
            file_path: Path to the input file
            output_dir: Directory to move final output to (optional)

        Returns:
            bool: True if successful, False otherwise
        """
        input_file = None

        try:
            print("\n" + "=" * 60)
            print("WINUPACK GUI AUTOMATION")
            print("=" * 60)

            # Step 1: Load packer info from YAML
            if not self.load_packer_info():
                print("[ERROR] Failed to load packer info from YAML")
                return False

            # Step 2: Launch application
            print("\n[INFO] Launching WinUpack...")
            if not self.launch_application():
                print("[ERROR] Failed to launch application")
                return False

            # Step 3: Find the window
            if not self.find_window():
                print("[WARNING] Could not find window by PID, trying title search...")
                if not self.find_window(window_title="upack"):
                    print("[ERROR] Could not find WinUpack window")
                    return False

            print("\n[SUCCESS] WinUpack launched successfully!")
            print(f"[INFO] Window title: {self.window.title}")

            # Step 4: Center window on monitor 0
            time.sleep(0.3)
            self.center_window_on_monitor(monitor_number=0)

            print("\n[SUCCESS] WinUpack opened and centered on monitor 1!")

            # Step 5: Enter the input file path
            if file_path:
                input_file = Path(file_path).resolve()
                print(f"\n[INFO] Pasting input file path: {input_file}")
                field = self.find_control(1001)
                if not field or not self.set_text(field, str(input_file)):
                    print("[ERROR] The file name field does not take the path")
                    self.close_application()
                    return False
                print("[SUCCESS] Input file path pasted!")
            else:
                print("[ERROR] No file path provided")
                self.close_application()
                return False

            # Step 6: Start packing
            self.click_button("Pack!")
            print("[SUCCESS] Pack button pressed!")

            # Step 8: Wait for packing to complete (file lock watch)
            packed_file = self.wait_for_packing_complete(str(input_file))

            if packed_file:
                # Step 9: Move to output directory if specified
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

                self.close_application()
                print("\n[SUCCESS] Automation complete!")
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
