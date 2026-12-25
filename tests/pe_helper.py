"""Smallest byte strings that pass the pipeline's PE check."""

import struct


def pe(payload: bytes = b"") -> bytes:
    return b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0\x4c\x01\x01\0" + b"\0" * 56 + payload
