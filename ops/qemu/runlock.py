#!/usr/bin/env python3
"""Mutual exclusion between campaign runs and infrastructure work.

WHY: a snapshot build stages through /dev/nbd* and rewrites the shared base image --
the same resources a running campaign needs. Running both at once starved the pilot's
guests so badly that every sample came back never_started, and the validity guard
halted a run that was otherwise healthy. Nothing in the tooling prevented that; this
does.

Advisory, not enforced by the kernel: an flock on a well-known file, held for the
lifetime of the holding process. Stale locks clear automatically when that process
dies, so a crashed run never wedges the machine.

Usage:
    from runlock import hold
    with hold("campaign"):   # blocks/refuses if another holder is active
        ...

    python3 ops/qemu/runlock.py status     # who holds it
    python3 ops/qemu/runlock.py path       # lock file, created if missing (for flock(1))
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import stat
import sys
import time
from pathlib import Path

STATE_DIR = Path.home() / ".local/state/corpus"
LOCK_PATH = Path(os.environ.get("CORPUS_RUNLOCK") or STATE_DIR / "qemu_runlock")


def open_lock(path: Path = LOCK_PATH):
    """Open a lock file that only this account can write, refusing links and foreign files."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        handle = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as error:
        raise SystemExit(f"cannot open the run lock {path}: {error.strerror}") from error
    info = os.fstat(handle)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        os.close(handle)
        raise SystemExit(f"the run lock {path} is not a file owned by this account")
    os.fchmod(handle, 0o600)
    return os.fdopen(handle, "r+")


@contextlib.contextmanager
def hold(label: str, wait_seconds: int = 0):
    """Hold the exclusive run lock, or fail loudly explaining who has it."""
    handle = open_lock()
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            holder = handle.read().strip() or "(unknown)"
            handle.seek(0)
            if time.monotonic() >= deadline:
                raise SystemExit(
                    f"REFUSING TO START: the QEMU run lock is held by {holder}.\n"
                    f"  Running two of these at once competes for /dev/nbd* and the\n"
                    f"  shared base image, which starves guests and produces\n"
                    f"  fabricated 'never_started' results.\n"
                    f"  Wait for it to finish, or clear a stale lock with:\n"
                    f"    python3 ops/qemu/runlock.py status")
            time.sleep(5)
    handle.seek(0)
    handle.truncate()
    handle.write(f"{label} pid={os.getpid()} since={time.strftime('%H:%M:%S')}\n")
    handle.flush()
    try:
        yield
    finally:
        try:
            handle.seek(0)
            handle.truncate()
            handle.flush()
            fcntl.flock(handle, fcntl.LOCK_UN)
        finally:
            handle.close()


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        if not LOCK_PATH.exists():
            print("run lock: free (no lock file)")
            return 0
        with open_lock() as h:
            try:
                fcntl.flock(h, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(h, fcntl.LOCK_UN)
                print("run lock: FREE")
            except BlockingIOError:
                print(f"run lock: HELD by {h.read().strip() or '(unknown)'}")
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "path":
        open_lock().close()
        print(LOCK_PATH)
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
