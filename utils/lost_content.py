"""Finds packed files in which most of the program is missing.

XComp stores sections that do not compress as 4 bytes and reports success; BeRo's 64K mode and very large inputs end
the same way. A packed file cannot be much smaller than its payload's sections compressed: over 27,000 checked files
have at least 47 % of the size zlib reaches at its fastest level, the damaged ones less than 40 %.
"""

from __future__ import annotations

import struct
import threading
import zlib

try:
    from .unchanged_code import _layout
except ImportError:
    from unchanged_code import _layout

LEAST_SHARE = 0.4
LEAST_SIZE = 100_000   # small or very repetitive programs can shrink far more with a better method than zlib


def compressed_sections(path):
    """Size of all sections of a program after fast compression."""
    with open(path, "rb") as f:
        _entry, sections = _layout(f)
        packer, size = zlib.compressobj(1), 0
        for _address, left, offset, _flags in sections:
            f.seek(offset)
            while left > 0 and (data := f.read(min(1 << 20, left))):
                size += len(packer.compress(data))
                left -= len(data)
        return size + len(packer.flush())


class LostContent:
    def __init__(self):
        self._sizes, self._lock = {}, threading.Lock()

    def reason(self, input_sha, input_path, output_size):
        """Why an output of this size cannot hold the program, or None."""
        if input_path is None:
            return None
        try:
            with open(input_path, "rb") as f:
                if output_size >= LEAST_SHARE * sum(s[1] for s in _layout(f)[1]):
                    return None   # no need to compress: the result can only be smaller than the sections
            with self._lock:
                least = self._sizes.get(input_sha)
            if least is None:
                least = compressed_sections(input_path)
                with self._lock:
                    self._sizes[input_sha] = least
        except (ValueError, struct.error):
            return None
        if least < LEAST_SIZE or output_size >= LEAST_SHARE * least:
            return None
        return f"most of the program is missing: {output_size} bytes, its sections need about {least} compressed"
