"""Does Windows start this file? Ask the guest's own Windows, without running any code of the file.

One sandboxed guest gets start_probe.exe and a batch of files. The probe creates each process
suspended and reports the Windows error code (0: it starts). Every batch carries two controls, the
probe itself (must start) and a cut-off copy of it (must fail with 193); if either answer is wrong
the whole batch counts as unanswered.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import threading
from pathlib import Path

import delivery_iso

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "isolation"))
import sandbox  # noqa: E402

PROBE = Path(__file__).resolve().parent / "build/start_probe.exe"
BATCH_FILES, BATCH_BYTES = 48, 160 << 20
BAD_EXE_FORMAT = 193
# Codes about the file itself. Others, such as 14001 (side-by-side), can depend on the guest.
FILE_DEFECT = {11, 191, 192, BAD_EXE_FORMAT, 216}
PROBE_ERROR = 0x20000000
_LOCK = threading.Lock()

DECODE = r'''
import json, re, subprocess, sys
trace, low = sys.argv[1], int(sys.argv[2])
field = re.compile(rb'"address":(\d+)')
data = bytearray()
with subprocess.Popen(["zstd", "-dcq", "--", trace], stdout=subprocess.PIPE) as source:
    for line in source.stdout:
        if b'"event":"exec"' in line:
            at = int(field.search(line)[1]) - low
            if 0 <= at < 4096 and at % 16 == 0:
                data.append(at // 16)
answers, at = {}, 0
while at + 8 <= len(data):
    frame = data[at:at + 8]
    if frame[0] == 0xa5 and sum(frame[:7]) & 255 == frame[7]:
        answers[int.from_bytes(frame[1:3], "little")] = int.from_bytes(frame[3:7], "little")
        at += 8
    else:
        at += 1
open("answers.json", "w").write(json.dumps(answers))
'''


def section_rva(image: Path, name: bytes) -> int:
    data = image.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    count, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    for at in range(pe + 24 + optional, pe + 24 + optional + 40 * count, 40):
        if data[at:at + 8].rstrip(b"\0") == name:
            return struct.unpack_from("<I", data, at + 12)[0]
    raise ValueError(f"{image} has no section {name.decode()}")


def read_answers(answers: dict, count: int) -> list[int | None]:
    """Codes of the files behind the two controls, or None where the guest gave no usable answer."""
    code = [answers.get(str(index)) for index in range(count + 2)]
    if code[0] != 0 or code[1] != BAD_EXE_FORMAT:
        return [None] * count
    return [None if value is None or value & PROBE_ERROR else value for value in code[2:]]


def ask(lmt, files: list[Path], work_dir: Path) -> list[int | None]:
    d = work_dir / "rep0"
    d.mkdir(parents=True)
    tests = d / "iso/TESTS"
    tests.mkdir(parents=True)
    shutil.copyfile(PROBE, d / "iso/SAMPLE.EXE")
    shutil.copyfile(PROBE, tests / "0000.BIN")
    (tests / "0001.BIN").write_bytes(PROBE.read_bytes()[:PROBE.stat().st_size // 2])
    for index, path in enumerate(files, 2):
        shutil.copyfile(path, tests / f"{index:04}.BIN")
    built = delivery_iso.build(d / "iso", d / "delivery.iso")
    shutil.rmtree(d / "iso")
    staged, trace, meta = d / "staged.qcow2", d / "trace.jsonl", d / "meta.json"
    made = subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", str(lmt.BOOTED_BASE), "-F", "qcow2",
                           str(staged)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if built or made.returncode:
        return [None] * len(files)
    staged.chmod(0o644)
    (d / "delivery.iso").chmod(0o644)
    with lmt._GUEST_SEM:
        lmt._run_guest(staged, d / "work.qcow2", trace, meta, d / "monitor.sock", d)
    try:
        base = int(json.loads(meta.read_text())["summary"]["root_image_base"])
        stored = lmt.stored_trace(trace)
        box = sandbox.make_box(d / "answers", lmt._sandbox_group())
        subprocess.run(sandbox.command("tool", [box], ["/usr/bin/python3", "-I", "-c", DECODE, stored,
                                                       str(base + section_rva(PROBE, b".answer"))],
                                       reads=[stored], memory_gb=1, seconds=1800),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return read_answers(sandbox.read_json(box / "answers.json"), len(files))
    except (OSError, ValueError, KeyError, TypeError, sandbox.SandboxError):
        return [None] * len(files)


def known(path: Path, image: str | None) -> dict[str, int]:
    """sha256 -> Windows code, for this guest image only."""
    try:
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    except OSError:
        return {}
    return {row["sha256"]: row["code"] for row in rows if row["guest_image"] == image}


def remember(path: Path, sha256: str, code: int, image: str | None) -> None:
    with _LOCK, path.open("a", encoding="utf-8") as sink:
        sink.write(json.dumps({"sha256": sha256, "code": code, "guest_image": image}) + "\n")


def batches(sizes: list[int]) -> list[list[int]]:
    out, used = [[]], 0
    for index, size in enumerate(sizes):
        if out[-1] and (len(out[-1]) == BATCH_FILES or used + size > BATCH_BYTES):
            out.append([])
            used = 0
        out[-1].append(index)
        used += size
    return [batch for batch in out if batch]


def work_name(files_key: str) -> str:
    return "start-" + hashlib.sha256(files_key.encode()).hexdigest()[:20]
