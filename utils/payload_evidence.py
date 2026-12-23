"""Raw byte runs that show which payload a packed file was made from.

Packers copy parts of a payload unchanged: overlays, icons, other resources.
A fingerprint is the ``WINDOW`` bytes after a two-byte anchor, so it does not
depend on the offset at which a packer puts such a part. Only fingerprints
that occur in exactly one payload count as evidence. A file that is fully
compressed or encrypted has none, which proves nothing either way.
"""

from __future__ import annotations

import array
import hashlib
import mmap
import os
import threading
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import yaml

try:
    from .fileops import replace_file, retry_locked
except ImportError:
    from fileops import replace_file, retry_locked

MANIFEST = Path(__file__).resolve().parents[1] / "manifest" / "packer_corpus.yaml"
MAGIC = b"PEFP0001"

ANCHORS = (b"\x8b\xe5", b"\x3d\xa7", b"\xd1\x4e", b"\x72\x1b")
WINDOW = 24
MIN_DISTINCT = 12
MIN_FOREIGN = 4


class Evidence(NamedTuple):
    own: int
    foreign: int
    foreign_sha: str | None


def fingerprints(path):
    """Set of 64-bit fingerprints of a file."""
    found = set()
    if os.path.getsize(path) < WINDOW + 2:
        return found
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for anchor in ANCHORS:
            at = m.find(anchor)
            while at >= 0:
                window = m[at + 2:at + 2 + WINDOW]
                if len(window) == WINDOW and len(set(window)) >= MIN_DISTINCT:
                    digest = hashlib.blake2b(window, digest_size=8).digest()
                    found.add(int.from_bytes(digest, "little"))
                at = m.find(anchor, at + 1)
    return found


class FingerprintIndex:
    """Fingerprints of every known payload, cached per SHA-256 on disk."""

    def __init__(self, cache_dir):
        self._cache_dir = cache_dir
        self._owner = {}
        self._known = set()

    def __contains__(self, sha):
        return sha in self._known

    def load(self, sha, path):
        """Fingerprints of one payload, from the cache or from the file."""
        cached = self._cache_dir / f"{sha}.fp"
        try:
            data = retry_locked(cached.read_bytes)
            if data[:len(MAGIC)] == MAGIC and len(data) % 8 == 0:
                return set(memoryview(data[len(MAGIC):]).cast("Q"))
        except FileNotFoundError:
            pass
        if path is None:
            return None
        found = fingerprints(path)
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        partial = self._cache_dir / f"{sha}.{os.getpid()}.{threading.get_ident()}.tmp"
        partial.write_bytes(MAGIC + array.array("Q", sorted(found)).tobytes())
        replace_file(partial, cached)
        return found

    def add(self, sha, found):
        """Register a payload; a fingerprint of two payloads has no owner."""
        if sha in self._known:
            return
        self._known.add(sha)
        for value in found:
            self._owner[value] = None if value in self._owner else sha

    def examine(self, path, payload_sha):
        """Count fingerprints of ``path`` that belong to one payload only."""
        counts = Counter(self._owner.get(value) for value in fingerprints(path))
        counts.pop(None, None)
        own = counts.pop(payload_sha, 0)
        sha, foreign = counts.most_common(1)[0] if counts else (None, 0)
        return Evidence(own, foreign, sha)


class SizeLimit(NamedTuple):
    """Largest plausible output: ``ratio`` x payload + ``extra_mb`` MiB."""

    ratio: float = 1.1
    extra_mb: float = 2.0

    def allows(self, payload_size, output_size):
        return output_size <= payload_size * self.ratio + self.extra_mb * 1048576


class SizeLimits:
    """The ``output_size_limit`` of each packer definition in the manifest."""

    def __init__(self, definitions=()):
        self._limits = {
            d["packer_name"].lower(): SizeLimit(**d["output_size_limit"])
            for d in definitions
            if d.get("output_size_limit")
        }

    @classmethod
    def from_manifest(cls, path=MANIFEST):
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f).get("definitions", []))

    def of(self, packer_dir):
        """Limit for a ``<packer_name>_<version>`` corpus folder."""
        folder = packer_dir.lower()
        names = [n for n in self._limits if folder == n or folder.startswith(n + "_")]
        return self._limits[max(names, key=len)] if names else SizeLimit()
