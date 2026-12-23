"""The offline Hyperion checker on samples built like Hyperion builds them."""

from __future__ import annotations

import hashlib
import struct

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from utils import hyperion_check as hc  # noqa: E402

KEY = bytes([3, 0, 2, 1, 1, 3])


def make_pe(sections, image_base=0x400000, image_size=0x5000):
    table, body, raw = b"", b"", 0x400
    for name, virtual, data in sections:
        table += struct.pack("<8s6I2HI", name, virtual, 0x1000, len(data), raw if data else 0,
                             0, 0, 0, 0, 0)
        body += data
        raw += len(data)
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 28, image_base)
    struct.pack_into("<I", optional, 56, image_size)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    head += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, 224, 0x102)
    return (head + optional + table).ljust(0x400, b"\0") + body


def hyperion(payload, *, image_base=0x400000, image_size=0x5000, damage=False):
    plain = struct.pack("<I", sum(payload)) + payload
    plain += bytes(16 - len(plain) % 16)
    context = Cipher(
        algorithms.AES(hc._swap_words(KEY.ljust(16, b"\0"))), modes.ECB()).encryptor()
    data = hc._swap_words(context.update(hc._swap_words(plain)))
    if damage:
        data = data[:-32] + bytes(16) + data[-16:]
    return make_pe([(b".bss", image_size, b""), (b".data", len(data), data)], image_base)


@pytest.fixture
def benign(tmp_path):
    folder = tmp_path / "benign"
    folder.mkdir()
    for name, size in (("a.exe", 100), ("b.exe", 100), ("c.exe", 301)):
        (folder / name).write_bytes(make_pe([(b".text", size, name.encode() * size)]))
    return folder


def run(benign, tmp_path, name, data):
    sample = tmp_path / "samples" / name
    sample.parent.mkdir(exist_ok=True)
    sample.write_bytes(data)
    table = tmp_path / "out.csv"
    code = hc.main([str(sample), "--benign-dir", str(benign), "--csv", str(table)])
    _path, status, holds = table.read_text().splitlines()[1].rsplit(",", 2)
    return code, status, holds


def test_right_payload(benign, tmp_path):
    for name in ("a.exe", "c.exe"):
        data = hyperion((benign / name).read_bytes())
        assert run(benign, tmp_path, name, data) == (0, hc.OK, name)


def test_payload_of_the_same_size_from_another_program(benign, tmp_path):
    data = hyperion((benign / "b.exe").read_bytes())
    assert run(benign, tmp_path, "a.exe", data) == (1, hc.WRONG_PAYLOAD, "b.exe")


def test_mixed_or_damaged_samples(benign, tmp_path):
    payload = (benign / "a.exe").read_bytes()
    assert run(benign, tmp_path, "a.exe", hyperion(payload, damage=True))[1] == hc.CORRUPT
    assert run(benign, tmp_path, "a.exe", hyperion(payload, image_size=0x9000))[1] == (
        hc.WRONG_HEADER)
    assert run(benign, tmp_path, "a.exe", hyperion(payload, image_base=0x10000))[1] == (
        hc.WRONG_HEADER)
    assert run(benign, tmp_path, "a.exe", hyperion(payload + b"new"))[1] == hc.UNKNOWN_PAYLOAD
    assert run(benign, tmp_path, "a.exe", payload)[1] == hc.NOT_HYPERION
    assert run(benign, tmp_path, "zzz.exe", hyperion(payload))[1] == hc.NAME_UNKNOWN


def test_key_and_layout_match_the_fasm_aes_library():
    payload = make_pe([(b".text", 64, b"x" * 64)])
    pe = hc.parse_pe(hyperion(payload))
    plain = hc.decrypt_payload(hc.encrypted_payload(hyperion(payload), pe))
    assert hashlib.sha256(plain[:len(payload)]).digest() == hashlib.sha256(payload).digest()
    assert len(plain) == hc.padded_size(len(payload))
