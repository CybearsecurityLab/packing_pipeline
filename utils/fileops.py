"""File operations that wait out short-lived Windows locks.

A virus scanner, an SMB client or another process of the pipeline can hold a
file open for a moment. Windows then refuses to replace, move or delete it.
"""

from __future__ import annotations

import os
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
