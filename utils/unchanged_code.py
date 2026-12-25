"""Finds "packed" files in which the packer changed nothing.

Some packers leave a copy of the program behind when they refuse it or are stopped halfway: exe32pack's evaluation
edition above 80 KB, FSG while it still works. Such a file has another hash than its payload (a cut section, zeros at
the end), so it looked like a result. Here it is one if the program still starts at the same address and its code is
the same at the same addresses. Packers that keep the code by design have ``keeps_code: true`` in the manifest.
"""

from __future__ import annotations

import random
import struct
import threading
from pathlib import Path

import yaml

MANIFEST = Path(__file__).resolve().parents[1] / "manifest" / "packer_corpus.yaml"
PLACES, LENGTH, MIN_DISTINCT = 200, 32, 12
MIN_PLACES = 20
UNCHANGED_SHARE = 0.9


def _layout(f):
    """``(entry point, [(address, bytes in the file, file offset, flags)])``"""
    f.seek(60)
    pe = struct.unpack("<I", f.read(4))[0]
    f.seek(pe)
    head = f.read(24)
    if head[:4] != b"PE\0\0":
        raise ValueError("no PE header")
    count, optional = struct.unpack_from("<H12xH", head, 6)
    body = f.read(optional + 40 * count)
    sections = []
    for n in range(count):
        at = optional + 40 * n
        virtual, address, size, offset = struct.unpack_from("<IIII", body, at + 8)
        flags = struct.unpack_from("<I", body, at + 36)[0]
        sections.append((address, min(size, virtual or size), offset, flags))
    return struct.unpack_from("<I", body, 16)[0], sections


def code_places(path):
    """``(entry point, [(address, bytes)])``: places spread over the code of a program, the same ones each time."""
    pick = random.Random(1)
    with open(path, "rb") as f:
        entry, sections = _layout(f)
        code = [s for s in sections if s[3] & 0x20000020 and s[1] > LENGTH]
        total, places = sum(s[1] for s in code), []
        for _ in range(PLACES * 15 if total else 0):
            at = pick.randrange(total)
            for address, size, offset, _flags in code:
                if at < size:
                    break
                at -= size
            f.seek(offset + at)
            data = f.read(LENGTH)
            if len(data) == LENGTH and len(set(data)) >= MIN_DISTINCT:
                places.append((address + at, data))
                if len(places) == PLACES:
                    break
    return entry, places


def unchanged_share(payload, path):
    """Share of the payload's code that ``path`` has at the same addresses; 0 if it starts elsewhere, None if the
    payload has too little code to tell."""
    entry, places = payload
    if len(places) < MIN_PLACES:
        return None
    with open(path, "rb") as f:
        own_entry, sections = _layout(f)
        if own_entry != entry:
            return 0.0
        same = 0
        for address, data in places:
            for start, size, offset, _flags in sections:
                if start <= address and address + LENGTH <= start + size:
                    f.seek(offset + address - start)
                    same += f.read(LENGTH) == data
                    break
    return same / len(places)


class UnchangedCode:
    def __init__(self, config=None):
        if config is None:
            with open(MANIFEST, encoding="utf-8") as f:
                config = yaml.safe_load(f)
        self._cases = {c["id"] for c in config.get("test_cases", []) if c.get("keeps_code")}
        self._payloads, self._lock = {}, threading.Lock()

    def reason(self, input_sha, input_path, output, test_case):
        """Why ``output`` is no packed file, or None."""
        if input_path is None or test_case in self._cases:
            return None
        with self._lock:
            payload = self._payloads.get(input_sha)
        try:
            if payload is None:
                payload = code_places(input_path)
                with self._lock:
                    self._payloads[input_sha] = payload
            share = unchanged_share(payload, output)
        except (ValueError, struct.error):
            return None   # damaged or unusual headers: not for this check to decide
        if share is None or share < UNCHANGED_SHARE:
            return None
        return f"the packer changed nothing: same entry point and {share:.0%} of the code unchanged"
