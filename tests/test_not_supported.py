"""A refusal by the packer is not a failure of the pipeline, and is proven by its message."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

import test_packer_runner_outputs as outputs
from pe_helper import pe
from test_packer_runner_outputs import pr
from utils.not_supported import PREFIX, NotSupported

RULES = {"upx_v0.*": [r"CantPackException: .+"], "fake": ["cannot pack this"]}


def test_only_listed_messages_of_that_packer_count():
    known = NotSupported(RULES)
    text = "Exit Code 1 - STDOUT: UPX\r\nupx: a.exe: CantPackException: bad header\r\nPacked 0 files"
    assert known.reason("UPX_V0.62", text) == "upx: a.exe: CantPackException: bad header"
    assert known.reason("upx_v4.0.0", text) is None
    assert known.reason("upx_v0.62", "Timeout (possible stuck dialog)") is None


REFUSES_B = """
data = open(sys.argv[1], 'rb').read()
if b'BBBB' in data: print('sorry: cannot pack this file'); sys.exit(1)
if b'CCCC' in data: print('crash'); sys.exit(1)
open(sys.argv[2], 'wb').write(data + b'packed')
"""


def test_refusals_are_counted_logged_and_not_tried_again(tmp_path, monkeypatch):
    log = tmp_path / "log.jsonl"
    monkeypatch.setattr(pr, "_not_supported", NotSupported(RULES, log))
    payloads = {"a.exe": pe(b"AAAA"), "b.exe": pe(b"BBBB"), "c.exe": pe(b"CCCC")}
    row, _ = outputs._run_all(tmp_path, monkeypatch, REFUSES_B, payloads)
    assert [row[k] for k in ("packed", "not_supported", "failed", "rejected")] == [1, 1, 1, 0]
    logged = json.loads(log.read_text())
    assert (logged["packer_dir"], logged["test_case"], logged["app"]) == ("fake_1", "A", "b.exe")
    assert logged["reason"] == "sorry: cannot pack this file"
    again = NotSupported(RULES, log, since=logged["timestamp"])
    assert again.known("fake_1", "A", "b.exe") == logged["reason"]
    assert NotSupported(RULES, log, since="2999").known("fake_1", "A", "b.exe") is None


def test_packers_side_by_side_share_the_job_limit_and_the_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "PACKED_OUTPUT_DIR", str(tmp_path / "packed"))
    src = tmp_path / "x86"
    src.mkdir()
    for i in range(4):
        (src / f"{i}.exe").write_bytes(pe(bytes([65 + i]) * 60))
    tools = {}
    for n in range(4):
        folder = tmp_path / f"tool{n}"
        folder.mkdir()
        tools[f"p{n}"] = folder / "t.py"
        tools[f"p{n}"].write_text("import sys\nopen(sys.argv[2],'wb').write("
                                  f"open(sys.argv[1],'rb').read()+b'by p{n}')")
    config = {
        "definitions": [{"packer_name": p, "version": "1", "tags": ["CLI"]} for p in tools],
        "test_cases": [{"id": "A", "packer_name": p, "binary_path": str(t),
                        "cli_template": "{python} {bin} {in} {out}"} for p, t in tools.items()]}
    running, most, lock = set(), [0, 0], threading.Lock()
    real = pr._pack

    def watched(args, *rest):
        with lock:
            running.add((args[10], args[0]))
            most[0] = max(most[0], len(running))
            most[1] = max(most[1], len({p for p, _ in running}))
        time.sleep(0.1)
        try:
            return real(args, *rest)
        finally:
            with lock:
                running.discard((args[10], args[0]))

    monkeypatch.setattr(pr, "_pack", watched)
    monkeypatch.setattr(pr, "load_yaml", lambda _p: config)
    monkeypatch.setattr(pr, "cpu_count", lambda: 8)
    monkeypatch.setattr(pr.sys, "argv", [
        "packer_runner.py", "all", "--workers", "3", "--packed-root", str(tmp_path / "packed"),
        "--benign-dir", str(src), "--report-json", str(tmp_path / "r.json"),
        "--mem-budget-mb", "100", "--min-free-gb", "0"])
    for name in ("BENIGN_SOURCE_DIR", "ARCH_MAP", "_job_slots", "_shared_memory",
                 "_side_by_side", "_not_supported", "_shared_inputs"):
        value = getattr(pr, name)
        monkeypatch.setattr(pr, name, dict(value) if isinstance(value, dict) else value)
    pr.main()
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["complete"] and [(r["packer"], r["packed"]) for r in report["rows"]] == [
        (f"p{n}", 4) for n in range(4)]
    assert most[0] == 3 and most[1] > 1
    for p in tools:
        for i in range(4):
            data = (tmp_path / "packed" / f"{p}_1" / "A" / f"{i}.exe").read_bytes()
            assert data == pe(bytes([65 + i]) * 60) + f"by {p}".encode()


def test_a_changed_shared_input_is_noticed(tmp_path):
    source = tmp_path / "s.exe"
    source.write_bytes(b"payload")
    shared = pr.SharedInputs(str(tmp_path / "inputs"))
    for n in range(2):
        shared.link(str(source), "abc", str(tmp_path / f"job{n}.exe"))
        assert (tmp_path / f"job{n}.exe").read_bytes() == b"payload" and shared.unchanged("abc")
    (tmp_path / "job1.exe").write_bytes(b"changed!")
    assert not shared.unchanged("abc") and not shared.unchanged("abc") and source.read_bytes() == b"payload"
    shared.link(str(source), "abc", str(tmp_path / "job2.exe"))
    assert (tmp_path / "job2.exe").read_bytes() == b"payload"


def test_slow_jobs_wait_for_the_fast_ones():
    slots, started, end = pr.JobSlots(6, {"p"}), [], threading.Event()

    def job(slow, name):
        with slots.job(slow):
            started.append(name)
            end.wait(5)

    def go(slow, name, n):
        for _ in range(n):
            threading.Thread(target=job, args=(slow, name), daemon=True).start()
        time.sleep(0.2)

    go(True, "slow", 8)
    assert started == ["slow"] * 5   # one place stays free while a packer has fast cases left
    go(False, "fast", 3)
    assert started == ["slow"] * 5 + ["fast"]
    slots.fast_cases_done("p")
    end.set()
    time.sleep(0.3)
    assert started[6:8] == ["fast"] * 2 and len(started) == 11 and slots._free == 6 and slots._slow_running == 0


def test_a_shared_memory_budget_is_given_back():
    shared = pr.MemoryGate(100, 0, 0, skip_oversize=False)
    first = pr.MemoryGate(500, 0, 1, shared=shared)
    second = pr.MemoryGate(80, 0, 1, shared=shared)
    a, b = first.acquire(300), None
    done = threading.Event()

    def wait():
        nonlocal b
        b = second.acquire(50)
        done.set()

    threading.Thread(target=wait, daemon=True).start()
    assert not done.wait(0.2)
    first.release(a)
    assert done.wait(5)
    second.release(b)
    assert shared._available == 100 and first._available == 500 and second._available == 80


@pytest.mark.parametrize("pid, expected", [(30, True), (31, True), (40, False), (50, False)])
def test_the_dialog_closer_touches_only_its_own_packer(pid, expected):
    parents = {10: (1, "python.exe"), 30: (10, "exe32pack.exe"), 31: (30, "child.exe"),
               40: (10, "fsg.exe"), 50: (1, "exe32pack.exe")}
    assert pr.started_by(pid, parents, 10, "EXE32PACK.EXE") is expected


@pytest.mark.parametrize("packer, message, expected", [
    ("upx_v0.62", "Exit Code 1 - STDOUT: x | STDERR: upx: C:\\t\\a.exe: CantPackException: bad", True),
    ("upx_v5.1.0", "STDERR: upx: C:\\t\\a.exe: NotCompressibleException", True),
    ("upx_v5.1.0", "STDERR: upx: C:\\t\\a.exe: IOException: file is too large -- skipped", True),
    ("upx_v5.1.0", "STDERR: upx: C:\\t\\a.exe: IOException: can't open file", False),
    ("astral_pe", "Exit Code 1 - STDOUT: [!] DotNET files are not supported in this version.", True),
    ("enigma_protector_v7.80", "Exit Code 1 - STDOUT: [00:01:52] File entropy : 1.00 | STDERR:", True),
    ("mpress_v1.27", "Exit Code 65545 - STDOUT: MPRESS | STDERR: MPRESS: Internal error while processing file.", True),
    ("mpress_v2.19", "Exit Code 6 - STDOUT: MPRESS | STDERR: MPRESS: Could not map view of file, error: #8", True),
    ("mpress_v2.19", "Exit Code 65544 - STDOUT: MPRESS | STDERR: MPRESS: Not enough memory.", True),
    ("xcomp", "Exit Code 3221225477 - STDOUT: Read file...", True),
    ("upack", "Failed (Unchanged) - STDOUT: Error:[2103] Can't compress data | STDERR:", True),
    ("petite_v2.2", "\nSorry, Petite can't compress this file! (2) | STDERR:", True),
    ("petite_v2.4", "Exit Code 1 - STDOUT: Petite 2.4", False),
    ("kkrunchy_v0.23a2", "\n - ERROR: files with exports or tls data are not supported", True),
    ("hyperion_v2.3.1", "Exit Code 1 - STDOUT: Opening a.exe", False),
    ("mpress_v2.19", "Timeout (possible stuck dialog)", False)])
def test_the_rules_of_the_manifest(packer, message, expected):
    corpus = pr.load_yaml(pr.YAML_CONFIG_FILE)
    assert bool(NotSupported(corpus["not_supported_messages"]).reason(packer, message)) == expected


INPLACE_UPACK = """
data = open(sys.argv[1], 'rb').read()
if b'BBBB' in data:
    print("Error:[2103] Can't compress data")
    sys.exit(0)
open(sys.argv[1], 'wb').write(data + b'packed')
"""


def test_inplace_exit_zero_refusal_is_not_supported_and_failures_are_logged(tmp_path, monkeypatch):
    log = tmp_path / "ns.jsonl"
    monkeypatch.setattr(pr, "_not_supported", NotSupported({"fake": [r"Error:\[\d+\] .*"]}, log))
    src_b = tmp_path / "b.exe"
    src_b.write_bytes(pe(b"BBBB"))
    (ok, msg), _ = outputs._pack(
        tmp_path, INPLACE_UPACK, src=src_b,
        behavior="in_place", template="{python} {bin} {in}",
    )
    assert not ok and msg.startswith(PREFIX)
    logged = json.loads(log.read_text())
    assert logged["app"] == "b.exe" and "Error:[2103]" in logged["reason"]

    # Real failures write a reason row to _audit/failures.jsonl.
    froot = tmp_path / "f"
    froot.mkdir()
    row2, _ = outputs._run_all(froot, monkeypatch, REFUSES_B, {"c.exe": pe(b"CCCC")})
    assert row2["failed"] == 1
    flog = froot / "packed" / "_audit" / "failures.jsonl"
    frow = json.loads(flog.read_text().splitlines()[0])
    assert frow["app"] == "c.exe" and "crash" in frow["reason"]


def test_memory_budget_skip_writes_row_and_disk_guard_stops_cleanly(tmp_path, monkeypatch):
    packed_root = tmp_path / "packed"
    monkeypatch.setattr(pr, "PACKED_OUTPUT_DIR", str(packed_root))
    src = tmp_path / "big.exe"
    src.write_bytes(pe(b"X" * 2048))
    monkeypatch.setitem(pr._mem_gates, "fake", pr.MemoryGate(budget_mb=10, floor_mb=20, per_input_mb=1))
    (ok, msg), _ = outputs._pack(
        tmp_path, "open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+b'x')", src=src
    )
    assert not ok and "Too large for memory budget" in msg
    srow = json.loads((packed_root / "_audit" / "skipped.jsonl").read_text().splitlines()[0])
    assert srow["app"] == "big.exe" and "memory budget" in srow["reason"]

    # Disk guard stops cleanly when free space is below _min_free_gb.
    monkeypatch.setitem(pr._mem_gates, "fake", None)
    monkeypatch.setattr(pr, "_min_free_gb", 100)
    monkeypatch.setattr(pr, "_disk_free_gb", lambda _p: 50.0)
    pr._cancel_event.clear()
    pr._low_disk_stopped.clear()
    try:
        (ok2, msg2), _ = outputs._pack(
            tmp_path / "d", "open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+b'x')", src=src
        )
        assert not ok2 and msg2 == "Cancelled"
        assert pr._low_disk_stopped.is_set()
    finally:
        pr._cancel_event.clear()
        pr._low_disk_stopped.clear()


def test_modes_named_with_cases_run_beside_a_run_of_the_whole_packer(tmp_path, monkeypatch):
    src, tool, root = tmp_path / "x86", tmp_path / "t.py", tmp_path / "packed"
    src.mkdir()
    for i in range(2):
        (src / f"{i}.exe").write_bytes(pe(bytes([65 + i]) * 60))
    tool.write_text("import sys\nopen(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+sys.argv[3].encode())")
    config = {"definitions": [{"packer_name": "p", "version": "1", "tags": ["CLI"]}],
              "test_cases": [{"id": c, "slow": c != "A", "packer_name": "p", "binary_path": str(tool),
                              "cli_template": f"{{python}} {{bin}} {{in}} {{out}} mode{c}"} for c in "ABC"]}
    monkeypatch.setattr(pr, "load_yaml", lambda _p: config)
    for name in ("PACKED_OUTPUT_DIR", "BENIGN_SOURCE_DIR", "ARCH_MAP", "_job_slots", "_shared_memory",
                 "_side_by_side", "_not_supported", "_shared_inputs", "_staging_name"):
        value = getattr(pr, name)
        monkeypatch.setattr(pr, name, dict(value) if isinstance(value, dict) else value)
    folders, real = set(), pr.staging_dir
    monkeypatch.setattr(pr, "staging_dir", lambda *a: folders.add(Path(real(*a)).name) or real(*a))

    def run(*more):
        monkeypatch.setattr(pr.sys, "argv", ["packer_runner.py", "p", "--workers", "4", "--packed-root", str(root),
                                             "--benign-dir", str(src), "--report-json", str(tmp_path / "r.json"),
                                             "--min-free-gb", "0", *more])
        pr.main()
        return [(r["test_id"], r["packed"]) for r in json.loads((tmp_path / "r.json").read_text())["rows"]]

    (root / "_audit/claims").mkdir(parents=True)
    with pr.file_lock(root / "_audit/claims/cli_p.lock", 0):   # the whole packer runs elsewhere
        assert sorted(run("--cases", "B", "C")) == [("B", 2), ("C", 2)]
    assert folders == {"temp"} and not (root / "p_1/A").exists()
    pr.PACKER_SETTINGS["p"] = {"use_dialog_killer": False, "timeout": 60, "wsl_workers": 1}   # its own limit holds: one case after the other
    try:
        assert run("--cases", "A", "B") == [("A", 2), ("B", 0)] and not pr._side_by_side
    finally:
        del pr.PACKER_SETTINGS["p"]
    with pytest.raises(SystemExit):
        run("--cases", "NONE")
