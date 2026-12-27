import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/qemu"))

import label_all  # noqa: E402
import start_test  # noqa: E402
from pe_header import expected_bytes, pe_launchability  # noqa: E402


def pe_file(sections, size, offset=64, flags=0x102, subsystem=2, optional=224):
    """A PE header at `offset` with (raw size, raw pointer) sections, padded or cut to `size`."""
    data = bytearray(offset + 24 + optional + 40 * len(sections))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, offset)
    struct.pack_into("<4sHHIIIHH", data, offset, b"PE\0\0", 0x14c, len(sections), 0, 0, 0, optional, flags)
    struct.pack_into("<H", data, offset + 24, 0x10b)
    struct.pack_into("<H", data, offset + 24 + 68, subsystem)
    for index, (raw, pointer) in enumerate(sections):
        struct.pack_into("<II", data, offset + 24 + optional + 40 * index + 16, raw, pointer)
    return bytes(data[:size]).ljust(size, b"\0")


class HeaderTests(unittest.TestCase):
    def judge(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x"
            path.write_bytes(data)
            return pe_launchability(path), expected_bytes(path)

    def test_header_beyond_64_kb_is_read(self):
        for offset in (64, 65535 - 100, 65536, 133704, 3_000_000):
            whole = offset + 4096
            self.assertEqual(self.judge(pe_file([(512, 1024)], whole, offset)),
                             (("launchable", "exe_subsystem_2"), 1536), offset)
            self.assertEqual(self.judge(pe_file([(whole, 1024)], whole, offset))[0],
                             ("suspect", "truncated_image"), offset)

    def test_only_the_last_section_decides_and_the_rest_is_a_hint(self):
        cases = {
            "last cut off": ([(512, 1024), (9000, 1536)], "truncated_image"),
            "earlier cut off, last empty": ([(135692, 1024), (0, 1024)], "earlier_section_cut_off"),
            "last empty, pointing past the end": ([(135692, 1024), (0, 136716)], "earlier_section_cut_off"),
            "earlier cut off, last without pointer": ([(0xFF010000, 4096), (4096, 0)], "earlier_section_cut_off"),
            "sum over 32 bits": ([(512, 1024), (0xFFFFA2E8, 0x8F000)], "section_size_overflow"),
        }
        for name, (sections, why) in cases.items():
            self.assertEqual(self.judge(pe_file(sections, 8192))[0], ("suspect", why), name)
        for fine in ([], [(0, 0)], [(7168, 1024)]):
            self.assertEqual(self.judge(pe_file(fine, 8192))[0][0], "launchable", fine)

    def test_other_files_are_suspects_not_errors(self):
        good = pe_file([(512, 1024)], 4096)
        for data, why in ((b"", "not_pe_no_mz"), (b"MZ", "header_cut_off"), (good[:80], "header_cut_off"),
                          (b"MZ".ljust(4096, b"\0"), "not_pe_no_sig"), (good[:330], "section_table_cut_off"),
                          (pe_file([], 4096, flags=0x2102), "dll"),
                          (pe_file([], 4096, subsystem=1), "native_subsystem_driver"),
                          (pe_file([], 4096, flags=0x100), "not_executable_image")):
            self.assertEqual(self.judge(data)[0], ("suspect", why))

    def test_packer_payloads_use_the_same_rule(self):
        self.assertIs(label_all.pe_launchability, pe_launchability)


class AnswerTests(unittest.TestCase):
    def frame(self, index, code):
        body = bytes([0xa5]) + index.to_bytes(2, "little") + code.to_bytes(4, "little")
        return body + bytes([sum(body) & 255])

    def test_answers_are_read_from_the_trace(self):
        low = 0x405000
        sent = b"\x00\xa5" + self.frame(0, 0) + self.frame(1, 193) + self.frame(2, 0xa5a5) + self.frame(0xffff, 0)
        lines = ['{"event":"exec","address":%d,"physical_spans":[{"address":7}]}' % (low + 16 * b) for b in sent]
        lines.insert(3, '{"event":"exec","address":%d}' % (low - 16))
        lines.insert(9, '{"event":"write","address":%d}' % low)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            (root / "bin/zstd").write_text('#!/bin/sh\nfor f; do :; done; cat "$f"\n')
            (root / "bin/zstd").chmod(0o755)
            (root / "t").write_text("\n".join(lines) + "\n")
            subprocess.run([sys.executable, "-I", "-c", start_test.DECODE, str(root / "t"), str(low)],
                           cwd=root, check=True, env={"PATH": f"{root / 'bin'}:/usr/bin:/bin"})
            answers = json.loads((root / "answers.json").read_text())
        self.assertEqual(answers, {"0": 0, "1": 193, "2": 0xa5a5, "65535": 0})
        self.assertEqual(start_test.read_answers(answers, 2), [0xa5a5, None])

    def test_wrong_controls_discard_the_batch(self):
        self.assertEqual(start_test.read_answers({"0": 0, "1": 193, "2": 0, "3": 193}, 2), [0, 193])
        for controls in ({"0": 0, "1": 0}, {"0": 193, "1": 193}, {"1": 193}, {}):
            self.assertEqual(start_test.read_answers({**controls, "2": 193}, 1), [None])
        self.assertEqual(start_test.read_answers({"0": 0, "1": 193, "2": 0x20000005}, 1), [None])

    def test_batches_and_memory_of_answers(self):
        self.assertEqual([len(b) for b in start_test.batches([1] * 100)], [48, 48, 4])
        self.assertEqual(start_test.batches([1, start_test.BATCH_BYTES, 1]), [[0], [1], [2]])
        self.assertEqual(start_test.batches([]), [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "s.jsonl"
            self.assertEqual(start_test.known(path, "img"), {})
            start_test.remember(path, "aa", 193, "img")
            self.assertEqual(start_test.known(path, "img"), {"aa": 193})
            self.assertEqual(start_test.known(path, "other"), {})


if __name__ == "__main__":
    unittest.main()
