import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "utils"))
from unchanged_code import UnchangedCode  # noqa: E402

CODE = random.Random(3).randbytes(20000)


def program(path, code=CODE, entry=0x1000, tail=b""):
    b = bytearray(512)
    b[:2], b[60:64] = b"MZ", struct.pack("<I", 64)
    b[64:68] = b"PE\0\0"
    struct.pack_into("<HH", b, 68, 0x14C, 1)
    struct.pack_into("<H", b, 84, 224)
    struct.pack_into("<H", b, 88, 0x10B)
    struct.pack_into("<I", b, 88 + 16, entry)
    at = 88 + 224
    struct.pack_into("<IIII", b, at + 8, len(code), 0x1000, len(code), 512)
    struct.pack_into("<I", b, at + 36, 0x60000020)
    path.write_bytes(bytes(b) + code + tail)
    return path


def test_copy_with_other_hash_is_no_packed_file(tmp_path):
    check = UnchangedCode({"test_cases": [{"id": "MUTATE", "keeps_code": True}]})
    source = program(tmp_path / "in.exe")
    zeros = program(tmp_path / "zeros.exe", tail=bytes(5000))   # FSG stopped halfway
    cut = program(tmp_path / "cut.exe", CODE[:-400])            # exe32pack above its limit
    assert "changed nothing" in check.reason("a", source, zeros, "X")
    assert "changed nothing" in check.reason("a", source, cut, "X")
    assert check.reason("a", source, zeros, "MUTATE") is None


def test_packed_files_pass(tmp_path):
    check = UnchangedCode({})
    source = program(tmp_path / "in.exe")
    assert check.reason("a", source, program(tmp_path / "p.exe", random.Random(4).randbytes(20000)), "X") is None
    assert check.reason("a", source, program(tmp_path / "e.exe", entry=0x1100), "X") is None   # own start code
    (tmp_path / "bad.exe").write_bytes(b"MZ" + bytes(100))
    assert check.reason("a", source, tmp_path / "bad.exe", "X") is None
    small = program(tmp_path / "small.exe", b"\0" * 300)
    assert check.reason("b", small, small, "X") is None


def test_a_packed_file_without_the_program_is_noticed(tmp_path):
    from lost_content import LostContent
    check, source = LostContent(), program(tmp_path / "in.exe", random.Random(5).randbytes(300_000))   # random bytes do not compress
    assert "is missing" in check.reason("a", source, 20_000)
    assert check.reason("a", source, 290_000) is None
    assert check.reason("b", program(tmp_path / "zeros.exe", bytes(10 ** 6)), 1500) is None   # compresses very well
    assert check.reason("a", None, 1) is None
