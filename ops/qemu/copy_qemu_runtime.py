"""Copy a QEMU build into a small runtime directory, repairing links lost by a zip archive.

copy_qemu_runtime.py BUILD_DIR NEW_DIR

The binary is copied byte for byte, so its certified identity is unchanged. BUILD_DIR is
only read. Firmware that the archive stored as a text file holding the link's target is
replaced by the target itself.
"""

from __future__ import annotations

import filecmp
import shutil
import sys
from pathlib import Path

BINARY = "qemu-system-x86_64"
FIRMWARE = Path("qemu-bundle/usr/local/share/qemu")


def real_file(path: Path) -> Path:
    if path.is_symlink() or path.stat().st_size > 4096:
        return path.resolve(strict=True)
    try:
        text = path.read_bytes().decode()
    except UnicodeDecodeError:
        return path
    if not text.startswith("/") or "\n" in text or "\0" in text:
        return path
    target = Path(text)
    if not target.is_file():
        raise SystemExit(f"{path} points to {target}, which is missing")
    return target


def main() -> int:
    build, output = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).absolute()
    if output.exists():
        raise SystemExit(f"{output} already exists")
    (output / FIRMWARE).mkdir(parents=True)
    shutil.copy2(build / BINARY, output / BINARY)
    if not filecmp.cmp(build / BINARY, output / BINARY, shallow=False):
        raise SystemExit("the copied binary differs")
    count = repaired = 0
    for path in sorted((build / FIRMWARE).iterdir()):
        if path.is_dir():
            continue
        source = real_file(path)
        repaired += source != path and not path.is_symlink()
        shutil.copyfile(source, output / FIRMWARE / path.name)
        count += 1
    print(f"{output}: {count} firmware files, {repaired} repaired")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
