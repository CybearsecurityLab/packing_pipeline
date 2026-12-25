"""Raw byte runs that show which payload a packed file was made from.

Packers copy parts of a payload unchanged: overlays, icons, other resources.
A fingerprint is the ``WINDOW`` bytes after a two-byte anchor, so it does not
depend on the offset at which a packer puts such a part. Only fingerprints
that occur in exactly one payload count as evidence. A file that is fully
compressed or encrypted has none, which proves nothing either way.

Program code and its data can be a library: the Go stub of Amber v2.0 shares
runtime code with every payload written in Go. Such parts count against a file
only if they are a real share of the other payload. Overlay and resources are
that payload's own content, so a few of them are enough.
"""

from __future__ import annotations

import array
import contextlib
import hashlib
import mmap
import os
import struct
import threading
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

import yaml

try:
    from .fileops import replace_file, retry_locked
except ImportError:
    from fileops import replace_file, retry_locked

MANIFEST = Path(__file__).resolve().parents[1] / "manifest" / "packer_corpus.yaml"
MAGIC = b"PEFP0002"

ANCHORS = (b"\x8b\xe5", b"\x3d\xa7", b"\xd1\x4e", b"\x72\x1b")
WINDOW = 24
READ_WHOLE = 400 << 20
MIN_DISTINCT = 12
MIN_FOREIGN = 4
MIN_CODE_SHARE = 0.05


class Evidence(NamedTuple):
    """``own`` and ``foreign`` parts; ``foreign_sha`` is set for a wrong payload."""

    own: int
    foreign: int
    foreign_sha: str | None


class Payload(NamedTuple):
    """Fingerprints of an original, and its size when Windows loads it."""

    assets: frozenset
    code: frozenset
    image_size: int


def _asset_ranges(data):
    """``(offset ranges of resources and overlay, image size)`` of a PE file."""
    size = len(data)
    try:
        pe = struct.unpack_from("<I", data, 60)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return [(0, size)], size
        sections, optional = struct.unpack_from("<H12xH", data, pe + 6)
        plus = struct.unpack_from("<H", data, pe + 24)[0] == 0x20B
        image_size = struct.unpack_from("<I", data, pe + 80)[0]
        resources = struct.unpack_from("<I", data, pe + 24 + (128 if plus else 112))[0]
        ranges, end = [], 0
        for n in range(sections):
            virtual_size, address, raw_size, raw = struct.unpack_from(
                "<IIII", data, pe + 24 + optional + 40 * n + 8)
            if raw_size:
                end = max(end, raw + raw_size)
            if resources and address <= resources < address + max(virtual_size, raw_size):
                ranges.append((raw + resources - address, raw + raw_size))
    except struct.error:
        return [(0, size)], size
    return [*ranges, (end, size)], image_size


def _scan(data):
    """Yield ``(offset, fingerprint)``."""
    for anchor in ANCHORS:
        at = data.find(anchor)
        while at >= 0:
            window = data[at + 2:at + 2 + WINDOW]
            if len(window) == WINDOW and len(set(window)) >= MIN_DISTINCT:
                digest = hashlib.blake2b(window, digest_size=8).digest()
                yield at, int.from_bytes(digest, "little")
            at = data.find(anchor, at + 1)


@contextlib.contextmanager
def _mapped(path):
    with open(path, "rb") as f:
        if not os.fstat(f.fileno()).st_size:
            yield b""
            return
        if os.fstat(f.fileno()).st_size < READ_WHOLE:   # a search in a mapped file waits for the disk with all threads stopped
            yield f.read()
            return
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            yield data


def loaded_size(path):
    """Size of a program in memory, uninitialised data included."""
    with _mapped(path) as data:
        return _asset_ranges(data)[1]


def fingerprints(path):
    """Set of 64-bit fingerprints of a file."""
    with _mapped(path) as data:
        return {value for _at, value in _scan(data)}


def read_payload(path):
    assets, code = set(), set()
    with _mapped(path) as data:
        ranges, image_size = _asset_ranges(data)
        for at, value in _scan(data):
            (assets if any(a <= at < b for a, b in ranges) else code).add(value)
    return Payload(frozenset(assets - code), frozenset(code), image_size)


class FingerprintIndex:
    """Fingerprints of every known payload, cached per SHA-256 on disk."""

    def __init__(self, cache_dir):
        self._cache_dir = cache_dir
        self._owner = {}
        self._payloads = {}

    def __contains__(self, sha):
        return sha in self._payloads

    def load(self, sha, path):
        """One payload, from the cache or from the file."""
        cached = self._cache_dir / f"{sha}.fp"
        try:
            data = retry_locked(cached.read_bytes)
            if data[:len(MAGIC)] == MAGIC and len(data) % 8 == 0 and len(data) >= 24:
                image_size, assets, *values = memoryview(data[len(MAGIC):]).cast("Q")
                return Payload(
                    frozenset(values[:assets]), frozenset(values[assets:]), image_size)
        except FileNotFoundError:
            pass
        if path is None:
            return None
        found = read_payload(path)
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        partial = self._cache_dir / f"{sha}.{os.getpid()}.{threading.get_ident()}.tmp"
        partial.write_bytes(MAGIC + array.array("Q", [
            found.image_size, len(found.assets), *sorted(found.assets), *sorted(found.code),
        ]).tobytes())
        replace_file(partial, cached)
        return found

    def add(self, sha, found):
        """Register a payload; a fingerprint of two payloads has no owner."""
        if sha in self._payloads:
            return
        self._payloads[sha] = found
        for value in (*found.assets, *found.code):
            self._owner[value] = None if value in self._owner else sha

    def image_size(self, sha):
        return self._payloads[sha].image_size

    def _is_real_content(self, sha, values):
        payload = self._payloads[sha]
        if len(values & payload.assets) >= MIN_FOREIGN:
            return True
        code = len(values & payload.code)
        if code < MIN_FOREIGN:
            return False
        unique = sum(self._owner[value] == sha for value in payload.code)
        return code >= unique * MIN_CODE_SHARE

    def examine(self, path, payload_sha):
        """Look for parts of ``path`` that belong to one payload only."""
        parts = defaultdict(set)
        for value in fingerprints(path):
            parts[self._owner.get(value)].add(value)
        parts.pop(None, None)
        own = len(parts.pop(payload_sha, ()))
        ranked = sorted(parts.items(), key=lambda item: (-len(item[1]), item[0]))
        for sha, values in ranked:
            if self._is_real_content(sha, values):
                return Evidence(own, len(values), sha)
        return Evidence(own, len(ranked[0][1]) if ranked else 0, None)


class SizeLimit(NamedTuple):
    """Largest plausible output: ``ratio`` x payload + ``extra_mb`` MiB.

    ``loaded`` is for packers that store the payload as Windows loads it, with
    its uninitialised data written out: the larger of both sizes then counts.
    """

    ratio: float = 1.1
    extra_mb: float = 2.0
    loaded: bool = False

    def base(self, payload_size, image_size):
        return max(payload_size, image_size) if self.loaded else payload_size

    def maximum(self, payload_size, image_size):
        return self.base(payload_size, image_size) * self.ratio + self.extra_mb * 1048576

    def allows(self, payload_size, output_size, image_size=0):
        return output_size <= self.maximum(payload_size, image_size)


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
