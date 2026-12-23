"""Verified, resumable copy of a packed corpus to another place, such as the NAS.

A sample is copied to ``<name>.part``, read back past the file cache, compared
with the SHA-256 the gate published, and only then given its final name. Files
that are already at the target are never overwritten or deleted: one with other
content is reported as a conflict. Running the command again continues it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import mmap
import os
import shutil
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    from .fileops import remove_file, retry_locked
    from .progress import tqdm
    from .sha_gate import iter_samples
except ImportError:
    from fileops import remove_file, retry_locked
    from progress import tqdm
    from sha_gate import iter_samples

MARKER = "corpus_copy.json"
STATE_FILES = ("manifest.jsonl", "published_shas.jsonl", "benign_shas.json",
               "pack_all_summary.json", "size_report.csv", "not_supported.jsonl")
CHUNK = 1 << 20
ATTEMPTS = 3
RETRY_WAIT = 5.0

GONE = "copied, but no longer at the target; a virus scanner may have removed it"
COPIED, PRESENT, CONFLICT, FAILED = "copied", "already there", "conflict", "failed"


class CopyRefused(RuntimeError):
    """The target must not be written to."""


def _open_uncached(path):
    """Open for reading; on Windows without the cache, so the disk really answers."""
    if os.name != "nt":
        return open(path, "rb", buffering=0)
    import ctypes
    import msvcrt
    from ctypes import wintypes

    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.restype = wintypes.HANDLE
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    handle = create(str(path), 0x80000000, 1, None, 3, 0x20000000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb", buffering=0)


def stored_sha256(path):
    """SHA-256 of what the disk or server returns, not of cached data.

    Reading stops at the file size: an uncached read that starts at the end of
    a file with an odd size is an error on Windows network paths.
    """
    digest = hashlib.sha256()
    done, size = 0, os.path.getsize(path)
    with mmap.mmap(-1, CHUNK) as buffer, _open_uncached(path) as f:
        while done < size and (count := f.readinto(buffer)):
            digest.update(buffer[:count])
            done += count
    return digest.hexdigest()


def _copy_hashed(source, partial):
    digest = hashlib.sha256()
    with open(source, "rb") as src, open(partial, "wb") as dst:
        while block := src.read(CHUNK):
            digest.update(block)
            dst.write(block)
        dst.flush()
        os.fsync(dst.fileno())
    return digest.hexdigest()


def _json_rows(path):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                with contextlib.suppress(ValueError):
                    yield json.loads(line)
    except FileNotFoundError:
        return


class CorpusCopy:
    def __init__(self, source, target):
        self.source, self.target = Path(source).resolve(), Path(target)
        self._audit = self.source / "_audit"
        key = hashlib.sha256(str(self.target).lower().encode()).hexdigest()[:8]
        self._journal_path = self._audit / f"copied_{key}.jsonl"
        self._lock = threading.Lock()
        self._journal = {r["path"]: r for r in _json_rows(self._journal_path)}
        self._published = {
            self._published_path(r): r["sha256"]
            for r in _json_rows(self._audit / "published_shas.jsonl") if r.get("sha256")}

    def _published_path(self, row):
        path = row["path"].replace("\\", "/")
        root = self.source.as_posix() + "/"
        return path[len(root):] if path.lower().startswith(root.lower()) else path

    def _claim_target(self):
        """Only an empty folder or an earlier copy of this corpus may be written to."""
        marker = self.target / "_audit" / MARKER
        if self.target.exists() and any(self.target.iterdir()):
            try:
                owner = json.loads(marker.read_text(encoding="utf-8")).get("source")
            except (OSError, ValueError):
                owner = None
            if owner != str(self.source):
                raise CopyRefused(f"{self.target} is not empty and not a copy of {self.source}")
            return
        if not self.target.parent.is_dir():
            raise CopyRefused(f"{self.target.parent} does not exist")
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({"source": str(self.source)}), encoding="utf-8")

    def _is_done(self, rel, sha):
        row = self._journal.get(rel)
        if not row or row["sha256"] != sha:
            return False
        try:
            st = (self.target / rel).stat()
        except OSError:
            return False
        return (st.st_size, st.st_mtime_ns) == (row["size"], row["mtime_ns"])

    def _record(self, rel, sha):
        st = (self.target / rel).stat()
        row = {"path": rel, "sha256": sha, "size": st.st_size, "mtime_ns": st.st_mtime_ns}
        with self._lock:
            self._journal[rel] = row
            with open(self._journal_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def _one(self, rel, sha):
        target = self.target / rel
        if target.exists():
            if stored_sha256(target) != sha:
                return CONFLICT, "the target holds a different file"
            self._record(rel, sha)
            return PRESENT, ""
        partial = target.with_name(target.name + ".part")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if _copy_hashed(self.source / rel, partial) != sha:
                return FAILED, "the source is not the file the gate published"
            if stored_sha256(partial) != sha:
                raise OSError("read back different bytes")
            retry_locked(os.rename, partial, target)
        finally:
            with contextlib.suppress(OSError):
                remove_file(partial)
        self._record(rel, sha)
        return COPIED, ""

    def _attempt(self, rel, verify):
        sha = self._published.get(rel)
        if sha is None:
            return rel, FAILED, "not published by the gate"
        if not verify and self._is_done(rel, sha):
            return rel, PRESENT, ""
        for attempt in range(ATTEMPTS):
            try:
                return rel, *self._one(rel, sha)
            except OSError as e:
                error = f"{type(e).__name__}: {e}"
                if attempt + 1 < ATTEMPTS:
                    time.sleep(RETRY_WAIT)
        return rel, FAILED, error

    def _check_space(self, files):
        needed = sum((self.source / rel).stat().st_size for rel in files
                     if not (self.target / rel).exists())
        free = shutil.disk_usage(self.target).free
        if needed > free:
            raise CopyRefused(f"{needed / 1e9:.1f} GB to copy, {free / 1e9:.1f} GB free")

    def _copy_state(self):
        for name in STATE_FILES:
            source = self._audit / name
            if source.exists():
                target = self.target / "_audit" / name
                sha = _copy_hashed(source, target)
                if stored_sha256(target) != sha:
                    raise OSError(f"{target}: read back different bytes")

    def run(self, workers=4, verify=False):
        """Copy everything and return the report. ``verify`` re-reads old copies too."""
        self._claim_target()
        files = [Path(p).relative_to(self.source).as_posix() for p in iter_samples(self.source)]
        self._check_space(files)
        states, problems = {}, []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = pool.map(lambda rel: self._attempt(rel, verify), files)
            for rel, status, detail in tqdm(results, total=len(files), desc="copy", unit="file"):
                states[rel] = status
                if detail:
                    problems.append({"path": rel, "status": status, "detail": detail})
        present = {Path(p).relative_to(self.target).as_posix() for p in iter_samples(self.target)}
        extra = sorted(present - set(files))
        reported = {p["path"] for p in problems}
        gone = [rel for rel in files if rel not in present and rel not in reported]
        problems += [{"path": rel, "status": FAILED, "detail": GONE} for rel in gone]
        states.update(dict.fromkeys(gone, FAILED))
        self._copy_state()
        report = {
            "source": str(self.source), "target": str(self.target), "files": len(files),
            "counts": dict(Counter(states.values())), "problems": problems, "only_at_target": extra,
            "complete": bool(files) and not problems and not extra,
        }
        text = json.dumps(report, ensure_ascii=False, indent=1)
        for audit in (self._audit, self.target / "_audit"):
            (audit / "copy_report.json").write_text(text, encoding="utf-8")
        return report
