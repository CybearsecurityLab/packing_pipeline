"""Did a packed file keep the data that is appended to its original?

Installers carry their files behind the last section of the program. Some
packers copy that data, others drop it and leave only the installer's own
code. The answer is recorded for later filtering and never decides whether a
sample is accepted:

- ``none``: the original has no appended data; a certificate does not count.
- ``kept``: all of it is in the output, unchanged and in one piece. That does
  not prove that the program still finds it.
- ``dropped``: the whole output is less than half as big as this data
  compressed with LZMA, so the data cannot be in it.
- ``unknown``: neither is proven. The output may hold the data compressed or
  encrypted, or only a part of it, or the data is too short or uniform to be
  recognised.
"""

from __future__ import annotations

import json
import lzma
import mmap
import os
import struct
import threading
from pathlib import Path
from typing import NamedTuple

try:
    from .fileops import replace_file
except ImportError:
    from fileops import replace_file

NONE, KEPT, DROPPED, UNKNOWN = "none", "kept", "dropped", "unknown"
PROBE = 64
MIN_DISTINCT = 12
MAX_HITS = 1000
CHUNK = 1 << 20


class Appended(NamedTuple):
    """``size`` is ``None`` when the original could not be read."""

    size: int | None
    state: str


def appended_range(data):
    """``(start, end)`` of the data behind the last section, or raise ValueError."""
    try:
        pe = struct.unpack_from("<I", data, 60)[0]
        if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        sections, optional = struct.unpack_from("<H12xH", data, pe + 6)
        plus = struct.unpack_from("<H", data, pe + 24)[0] == 0x20B
        certificate, certificate_size = struct.unpack_from(
            "<II", data, pe + 24 + (144 if plus else 128))
        start = 0
        for n in range(sections):
            raw_size, raw = struct.unpack_from("<II", data, pe + 24 + optional + 40 * n + 16)
            if raw_size:
                start = max(start, raw + raw_size)
    except struct.error as e:
        raise ValueError(f"damaged PE header: {e}") from e
    size = len(data)
    if certificate_size and start <= certificate and certificate + certificate_size >= size:
        size = min(size, certificate)
    return min(start, size), size


def _find_probe(data, start, end):
    """Offset of a block that does not occur by chance, or ``None``."""
    for at in range(start, end - PROBE + 1, PROBE):
        if len(set(data[at:at + PROBE])) >= MIN_DISTINCT:
            return at
    return None


def _same(a, a_at, b, b_at, size):
    return all(
        a[a_at + n:a_at + min(n + CHUNK, size)] == b[b_at + n:b_at + min(n + CHUNK, size)]
        for n in range(0, size, CHUNK))


def _holds(output, data, start, end):
    """``True`` if the output has the whole range, ``None`` if it cannot be recognised."""
    probe = _find_probe(data, start, end)
    if probe is None:
        return None
    block, before, size = data[probe:probe + PROBE], probe - start, end - start
    at = output.find(block)
    for _ in range(MAX_HITS):
        if at < 0:
            return False
        begin = at - before
        if begin >= 0 and begin + size <= len(output) and _same(
                output, begin, data, start, size):
            return True
        at = output.find(block, at + 1)
    return None


def _compressed_size(data, start, end):
    packer = lzma.LZMACompressor(preset=1)
    total = sum(len(packer.compress(data[at:min(at + CHUNK, end)]))
                for at in range(start, end, CHUNK))
    return total + len(packer.flush())


class AppendedData:
    """Compares outputs with their originals; keeps the slow part in a cache."""

    def __init__(self, cache_dir=None):
        self._cache_dir = Path(cache_dir) if cache_dir else None
        self._compressed = {}
        self._lock = threading.Lock()

    def _compressed_size(self, sha, data, start, end):
        with self._lock:
            slot = self._compressed.setdefault(sha, [threading.Lock(), None])
        with slot[0]:
            if slot[1] is None:
                slot[1] = self._cached(sha) or self._store(
                    sha, _compressed_size(data, start, end))
            return slot[1]

    def _cached(self, sha):
        if self._cache_dir is None:
            return None
        try:
            text = (self._cache_dir / f"{sha}.appended.json").read_text(encoding="utf-8")
            return int(json.loads(text)["compressed_size"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _store(self, sha, size):
        if self._cache_dir is not None:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            partial = self._cache_dir / f"{sha}.{os.getpid()}.appended.tmp"
            partial.write_text(json.dumps({"compressed_size": size}), encoding="utf-8")
            replace_file(partial, self._cache_dir / f"{sha}.appended.json")
        return size

    def compare(self, sha, original, output):
        """``Appended`` for one output; an unreadable file gives ``unknown``."""
        size = None
        try:
            with open(original, "rb") as f, mmap.mmap(
                    f.fileno(), 0, access=mmap.ACCESS_READ) as data:
                start, end = appended_range(data)
                size = end - start
                if not size:
                    return Appended(0, NONE)
                with open(output, "rb") as g, mmap.mmap(
                        g.fileno(), 0, access=mmap.ACCESS_READ) as packed:
                    if len(packed) >= size and _holds(packed, data, start, end):
                        return Appended(size, KEPT)
                    if len(packed) < size / 2 and (
                            len(packed) * 2 < self._compressed_size(sha, data, start, end)):
                        return Appended(size, DROPPED)
        except (OSError, ValueError, TypeError):
            pass
        return Appended(size, UNKNOWN)
