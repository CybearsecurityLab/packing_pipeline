"""Check offline which payload a Hyperion 1.2 or 2.3.1 sample holds.

Hyperion encrypts a byte-sum checksum, the payload and zero padding with
AES-128 in ECB mode into the ``.data`` section. Its assembly swaps the bytes of
every 32-bit word of key, plaintext and ciphertext. The key has 4^6 values, so
it can be found from the first block. The sample is only read, never run.

    uv run python utils/hyperion_check.py packed_sources/hyperion_v2.3.1_2.3.1
"""

from __future__ import annotations

import argparse
import array
import csv
import hashlib
import itertools
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import NamedTuple

try:
    from .payloads import PayloadIndex
except ImportError:
    from payloads import PayloadIndex

KEY_LENGTH = 6
KEY_SPACE = 4
CHECKSUM_SIZE = 4

OK = "ok"
WRONG_PAYLOAD = "wrong_payload"
UNKNOWN_PAYLOAD = "unknown_payload"
CORRUPT = "corrupt_payload"
WRONG_HEADER = "wrong_image_base_or_size"
NOT_HYPERION = "not_hyperion"
NAME_UNKNOWN = "expected_payload_unknown"


class Pe(NamedTuple):
    image_base: int
    size_of_image: int
    sections: dict[str, tuple[int, int, int]]


class Payload(NamedTuple):
    name: str
    sha256: str
    size: int
    image_base: int
    size_of_image: int


class Finding(NamedTuple):
    status: str
    holds: str = ""


def parse_pe(data: bytes) -> Pe | None:
    """Image base, image size and {section: (virtual size, raw offset, raw size)}."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
            return None
        count = struct.unpack_from("<H", data, pe + 6)[0]
        optional = struct.unpack_from("<H", data, pe + 20)[0]
        base = struct.unpack_from("<I", data, pe + 24 + 28)[0]
        size = struct.unpack_from("<I", data, pe + 24 + 56)[0]
        sections = {}
        for i in range(count):
            at = pe + 24 + optional + 40 * i
            name = data[at:at + 8].rstrip(b"\0").decode("latin-1")
            virtual, _rva, raw_size, raw = struct.unpack_from("<4I", data, at + 8)
            sections[name] = (virtual, raw, raw_size)
    except struct.error:
        return None
    return Pe(base, size, sections)


def encrypted_payload(data: bytes, pe: Pe) -> bytes | None:
    if not {".bss", ".data"} <= pe.sections.keys():
        return None
    virtual, raw, raw_size = pe.sections[".data"]
    size = min(virtual, raw_size, len(data) - raw)
    size -= size % 16
    return data[raw:raw + size] if size >= 16 else None


def _swap_words(data: bytes) -> bytes:
    words = array.array("I", data)
    words.byteswap()
    return words.tobytes()


def _decrypt(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    context = Cipher(algorithms.AES(_swap_words(key)), modes.ECB()).decryptor()
    return _swap_words(context.update(_swap_words(data)) + context.finalize())


def decrypt_payload(encrypted: bytes) -> bytes | None:
    """The payload with its zero padding, or None if no key gives a whole one."""
    for digits in itertools.product(range(KEY_SPACE), repeat=KEY_LENGTH):
        key = bytes(digits).ljust(16, b"\0")
        if _decrypt(key, encrypted[:16])[CHECKSUM_SIZE:CHECKSUM_SIZE + 2] != b"MZ":
            continue
        plain = _decrypt(key, encrypted)
        if struct.unpack_from("<I", plain)[0] == sum(plain[CHECKSUM_SIZE:]) & 0xFFFFFFFF:
            return plain[CHECKSUM_SIZE:]
    return None


def read_payload(path: Path) -> Payload | None:
    data = path.read_bytes()
    pe = parse_pe(data)
    if pe is None:
        return None
    return Payload(path.name, hashlib.sha256(data).hexdigest(), len(data),
                   pe.image_base, pe.size_of_image)


def padded_size(size: int) -> int:
    """Length of the decrypted buffer after the checksum, for a payload size."""
    total = size + CHECKSUM_SIZE
    return total + 16 - total % 16 - CHECKSUM_SIZE


def check(data: bytes, expected: Payload | None, payloads: list[Payload]) -> Finding:
    """Compare what a sample holds with the payload it should hold."""
    pe = parse_pe(data)
    encrypted = encrypted_payload(data, pe) if pe else None
    if encrypted is None:
        return Finding(NOT_HYPERION)
    plain = decrypt_payload(encrypted)
    if plain is None:
        return Finding(CORRUPT)
    found = next(
        (p for p in payloads
         if padded_size(p.size) == len(plain)
         and not any(plain[p.size:])
         and hashlib.sha256(plain[:p.size]).hexdigest() == p.sha256),
        None,
    )
    if found is None:
        return Finding(UNKNOWN_PAYLOAD)
    if expected is None:
        return Finding(NAME_UNKNOWN, found.name)
    if found.sha256 != expected.sha256:
        return Finding(WRONG_PAYLOAD, found.name)
    if (pe.image_base, pe.sections[".bss"][0]) != (found.image_base, found.size_of_image):
        return Finding(WRONG_HEADER, found.name)
    return Finding(OK, found.name)


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="Hyperion samples or folders.")
    parser.add_argument(
        "--benign-dir", type=Path, default=root / "benign_sources" / "x86",
        help="Folder with the unpacked payloads.")
    parser.add_argument("--csv", type=Path, help="Also write one row per sample.")
    args = parser.parse_args(argv)

    payloads = [
        p for p in map(read_payload, sorted(args.benign_dir.glob("*.exe"))) if p]
    if not payloads:
        print(f"[!] No payloads in {args.benign_dir}", file=sys.stderr)
        return 2
    by_sha = {p.sha256: p for p in payloads}
    names = PayloadIndex({p.name: p.sha256 for p in payloads})

    rows = []
    for path in args.paths:
        files = sorted(path.rglob("*.exe")) if path.is_dir() else [path]
        for file in files:
            expected = by_sha.get(names.resolve(file.name))
            finding = check(file.read_bytes(), expected, payloads)
            rows.append((str(file), finding.status, finding.holds))
            if finding.status != OK:
                print(f"{finding.status:<26} {file}"
                      + (f"  holds {finding.holds}" if finding.holds else ""))
    if args.csv:
        with args.csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(("path", "status", "holds"))
            writer.writerows(rows)
    counts = Counter(status for _path, status, _holds in rows)
    print(f"{len(rows)} sample(s): " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0 if rows and set(counts) == {OK} else 1


if __name__ == "__main__":
    sys.exit(main())
