"""
Themida wrapper: protects through Themida's own command line.

"Themida.exe /protect <project> /inputfile <in> /outputfile <out>" (help file, "Protecting through the command
line"). themida_default.tmd is the project that Themida 3.2.4.34 saved with all options left at their defaults,
so the result is the same as from its window. The window itself is not used: on a busy machine it takes minutes to
open, loses clicks and crashes when it gets a text too early.

Themida still opens message boxes, so it runs on its own hidden desktop and stays with the window packers.
"""

import time
import traceback
from pathlib import Path

import win32gui
from base_gui import BaseGUI

PROJECT = Path(__file__).with_name("themida_default.tmd")

# Exit codes from the help file
EXIT_CODES = {
    1: "project file does not exist or is invalid",
    2: "file to protect cannot be opened",
    3: "file already protected",
    4: "error in inserted SecureEngine macros",
    5: "internal protection error",
    6: "cannot write protected file to disk",
    7: "error while opening or reading the splash file",
}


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
    """Themida v3.2.4.34 Demo."""

    DIRECT = True
    EXTRA_LONG_TIMEOUT = max(3600, BaseGUI.EXTRA_LONG_TIMEOUT)

    def get_packer_name(self) -> str:
        return "themida_v3.2.4.34"

    def _box_text(self):
        """Texts of a message box or of the crash reporter, or None. A box waits for a click that never comes."""
        for name in ("#32770", "madExceptWndClass"):
            box = self.find_process_window(name, timeout=0)
            if box:
                try:
                    return " ".join([box.title, *(self._text(h) for h in self._children(box._hWnd))]).strip()
                except win32gui.error:
                    continue  # the box closed by itself
        return None

    def _protect(self, input_path, output_path) -> bool:
        if not self.launch_application(
            arguments=("/protect", PROJECT, "/inputfile", input_path, "/outputfile", output_path)
        ):
            return False
        started = time.time()
        while self.process.poll() is None:
            box = self._box_text()
            if box:
                self.last_error = f"Themida stopped with a message: {box}"
                return False
            if time.time() - started > self.EXTRA_LONG_TIMEOUT:
                self.last_error = f"Themida not finished after {self.EXTRA_LONG_TIMEOUT}s"
                return False
            time.sleep(1)
        code = self.process.returncode
        print(f"[INFO] Themida ended with code {code} after {int(time.time() - started)}s")
        if code != 0:
            self.last_error = f"Themida: {EXIT_CODES.get(code, f'exit code {code}')}"
        elif not output_path.is_file():
            self.last_error = "Themida reported success but wrote no file"
        return not self.last_error

    def run(self, click_mode="all", file_path=None, output_dir=None) -> bool:
        """Protect one file and hand the result over for publishing."""
        if not file_path:
            print("[ERROR] No input file provided")
            return False
        input_path = Path(file_path).resolve()
        output_path = input_path.with_name(input_path.stem + "_protected" + input_path.suffix)
        done = False
        try:
            if not self.load_packer_info():
                return False
            restore_crlf(self.get_exe_path().parent / "custom_vms")
            output_path.unlink(missing_ok=True)
            self.last_error = None
            if self._protect(input_path, output_path):
                done = bool(self.move_protected_file_to_output(str(output_path), output_dir))
        except Exception as e:
            self.last_error = f"unexpected error: {e}"
            traceback.print_exc()
        if done:
            self.close_application()
            print("[SUCCESS] Themida finished")
        else:
            print(f"[ERROR] {self.last_error or 'not published'}")
            self.cleanup_on_failure(str(input_path))
            output_path.unlink(missing_ok=True)
        return done
