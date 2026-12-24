"""The one place that judges from the header whether Windows will start a file."""

from __future__ import annotations

import struct
from pathlib import Path


def pe_launchability(path: Path) -> tuple[str, str]:
    """("launchable", ...) or ("suspect", why). Only a hint: start_test.py asks Windows itself.

    Headers are read where they are: Armadillo and others put them far beyond the first 64 KB.
    Windows compares the file size with the end of the last section in the table only, and not if that
    section has no bytes in the file. In the lab
    3 of 722 files with an earlier section beyond the end of the file ran, and none of the 438
    tried whose last section was cut off.
    """
    def unpack(kind: str, offset: int) -> int:
        handle.seek(offset)
        return struct.unpack(kind, handle.read(struct.calcsize(kind)))[0]

    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if handle.read(2) != b"MZ":
                return "suspect", "not_pe_no_mz"
            pe = unpack("<I", 60)
            handle.seek(pe)
            if handle.read(4) != b"PE\0\0":
                return "suspect", "not_pe_no_sig"
            count, optional = unpack("<H", pe + 6), unpack("<H", pe + 20)
            flags, subsystem = unpack("<H", pe + 22), unpack("<H", pe + 24 + 68)
            handle.seek(pe + 24 + optional)
            table = handle.read(40 * count)
    except struct.error:
        return "suspect", "header_cut_off"
    except OSError as error:
        return "suspect", f"read_error:{type(error).__name__}"
    if len(table) < 40 * count:
        return "suspect", "section_table_cut_off"
    if flags & 0x2000:
        return "suspect", "dll"
    if subsystem == 1:
        return "suspect", "native_subsystem_driver"
    if not flags & 0x0002:
        return "suspect", "not_executable_image"
    ends = [raw + pointer for raw, pointer in
            (struct.unpack_from("<II", table, 40 * index + 16) for index in range(count)) if raw]
    if ends and max(ends) > 0xffffffff:
        return "suspect", "section_size_overflow"
    raw, pointer = struct.unpack_from("<II", table, 40 * count - 24) if count else (0, 0)
    if raw and raw + pointer > size:
        return "suspect", "truncated_image"
    if ends and max(ends) > size:
        return "suspect", "earlier_section_cut_off"
    return "launchable", f"exe_subsystem_{subsystem}"


def expected_bytes(path: Path) -> int | None:
    """File size that the section table asks for."""
    try:
        with path.open("rb") as handle:
            handle.seek(60)
            pe = struct.unpack("<I", handle.read(4))[0]
            handle.seek(pe)
            head = handle.read(24)
            if head[:4] != b"PE\0\0":
                return None
            count, optional = struct.unpack_from("<H", head, 6)[0], struct.unpack_from("<H", head, 20)[0]
            handle.seek(pe + 24 + optional)
            table = handle.read(40 * count)
        pairs = [struct.unpack_from("<II", table, 40 * index + 16) for index in range(len(table) // 40)]
        return max((size + pointer for size, pointer in pairs if size), default=0)
    except (OSError, struct.error):
        return None
