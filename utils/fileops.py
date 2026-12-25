"""File operations that wait out short-lived Windows locks.

A virus scanner, an SMB client or another process of the pipeline can hold a
file open for a moment. Windows then refuses to replace, move or delete it.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import time

LOCK_ERRORS = frozenset({5, 32, 33})
RETRY_SECONDS = 5.0


def retry_locked(operation, *args, **kwargs):
    """Call ``operation``, repeating it for a while if the file is in use."""
    deadline = time.monotonic() + RETRY_SECONDS
    delay = 0.02
    while True:
        try:
            return operation(*args, **kwargs)
        except OSError as e:
            if getattr(e, "winerror", None) not in LOCK_ERRORS:
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 0.5)


def replace_file(source, destination) -> None:
    retry_locked(os.replace, source, destination)


def remove_file(path) -> None:
    """Delete ``path``; a missing file is fine."""
    try:
        retry_locked(os.unlink, path)
    except FileNotFoundError:
        pass


def copy_scratch(source, destination) -> None:
    """Copy to a working file that is deleted soon. Windows keeps it in memory while there is room, instead of writing it:
    with 60 jobs the disk was busy only with such copies."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0) | getattr(os, "O_SHORT_LIVED", 0)
    with open(source, "rb") as src, open(os.open(destination, flags, 0o666), "wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)


def keep(path) -> None:
    """Take the mark of copy_scratch off a file that stays: some packers change their working copy in place."""
    attributes = getattr(os.stat(path), "st_file_attributes", 0)
    if attributes & 0x100 and not ctypes.windll.kernel32.SetFileAttributesW(str(path), (attributes & ~0x100) or 0x80):
        raise ctypes.WinError()
