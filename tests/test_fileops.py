"""Short Windows locks (virus scanner, SMB, another process) must not lose or leak files."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from pe_helper import pe
from utils import fileops, nas_cleanup, sha_gate
from utils.sha_gate import ShaGate


def locked(code=32):
    error = PermissionError(13, "in use")
    error.winerror = code
    return error


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(fileops, "RETRY_SECONDS", 0.3)


@pytest.fixture
def gate(tmp_path):
    payload = tmp_path / "benign_sources" / "x86" / "a.exe"
    payload.parent.mkdir(parents=True)
    payload.write_bytes(pe(b"payload"))
    return ShaGate(tmp_path / "packed_sources", pipeline="test")


def publish(gate, tmp_path, data=pe(b"1")):
    source = tmp_path / "out.exe"
    source.write_bytes(data)
    return source, gate.publish(
        source=source, destination=tmp_path / "packed_sources/upx_1/C/a.exe",
        packer_dir="upx_1", app="a.exe",
        input_sha256=gate.add_input(tmp_path / "benign_sources/x86/a.exe"))


def samples(tmp_path):
    return sorted((tmp_path / "packed_sources" / "upx_1").rglob("*.exe*"))


@pytest.mark.parametrize("code", [5, 32, 33])
def test_a_short_lock_is_waited_out(code):
    outcomes = [locked(code), locked(code), "done"]

    def operation():
        result = outcomes.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    assert fileops.retry_locked(operation) == "done"


def test_a_lasting_lock_is_reported_and_other_errors_are_not_repeated(quick):
    calls = []

    def fail(error):
        calls.append(error)
        raise error

    with pytest.raises(PermissionError):
        fileops.retry_locked(fail, locked())
    assert len(calls) > 2
    calls.clear()
    with pytest.raises(FileNotFoundError):
        fileops.retry_locked(fail, FileNotFoundError(2, "gone"))
    assert len(calls) == 1


def test_publish_waits_for_a_short_lock(gate, tmp_path, monkeypatch):
    real, failures = os.replace, [locked(), locked(5)]

    def replace(*args):
        if failures:
            raise failures.pop()
        return real(*args)

    monkeypatch.setattr(os, "replace", replace)
    assert publish(gate, tmp_path)[1].accepted
    assert not failures and len(samples(tmp_path)) == 1


def test_nothing_is_left_when_the_corpus_stays_locked(gate, tmp_path, monkeypatch, quick):
    def replace(*_a):
        raise locked()

    monkeypatch.setattr(os, "replace", replace)
    source, result = publish(gate, tmp_path)
    assert result.code == "PACK_SHA_GATE_ERROR"
    assert samples(tmp_path) == [] and not source.exists()


def test_a_source_that_cannot_be_moved_is_copied_and_logged(gate, tmp_path, monkeypatch, quick):
    source = tmp_path / "out.exe"
    real_replace, real_unlink = os.replace, os.unlink

    def replace(src, dst):
        if Path(src) == source:
            raise locked()
        real_replace(src, dst)

    def unlink(path, **kw):
        if Path(path) == source:
            raise locked()
        real_unlink(path, **kw)

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "unlink", unlink)
    assert publish(gate, tmp_path)[1].accepted
    manifest = tmp_path / "packed_sources/_audit/manifest.jsonl"
    assert '"status": "published"' in manifest.read_text()
    assert len(samples(tmp_path)) == 1


def test_a_locked_output_is_not_called_an_invalid_pe(gate, tmp_path, monkeypatch, quick):
    def read(_path):
        raise locked()

    monkeypatch.setattr(sha_gate, "read_pe_machine", read)
    assert publish(gate, tmp_path)[1].code == "PACK_SHA_GATE_ERROR"
    assert samples(tmp_path) == []


def test_a_dropped_file_that_cannot_be_moved_is_flagged(gate, tmp_path, monkeypatch, quick):
    out = tmp_path / "packed_sources" / "upx_1"
    out.mkdir(parents=True)
    for name in ("running.exe", "z.exe"):
        (out / name).write_bytes(pe(name.encode()))
    real = os.replace

    def replace(src, dst):
        if Path(src).name == "running.exe":
            raise locked()
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    assert [Path(p).name for p in gate.quarantine_ungated(out, ())] == ["running.exe", "z.exe"]
    assert [p.name for p in samples(tmp_path)] == ["running.exe"]
    assert nas_cleanup.main(["--packed-root", str(tmp_path / "packed_sources"), "inventory"]) == 0
    assert nas_cleanup.main(["--packed-root", str(tmp_path / "packed_sources"), "audit"]) == 0
    plan = (tmp_path / "packed_sources/_audit/audit_plan.csv").read_text()
    assert "upx_1/running.exe" in plan


def test_audit_does_not_call_a_locked_sample_an_invalid_pe(tmp_path, monkeypatch, quick):
    sample = tmp_path / "a.exe"
    sample.write_bytes(pe(b"1"))

    def read(_path):
        raise locked()

    monkeypatch.setattr(nas_cleanup, "read_pe_machine", read)
    record = nas_cleanup.InventoryRecord("a.exe", "0" * 64, 100, "")
    assert nas_cleanup._find_invalid_pe([record], tmp_path, None, 1) == (set(), 1)
    row = {"path": "a.exe", "sha256": nas_cleanup.get_sha256(sample),
           "category": nas_cleanup.NOT_PE, "kept_path": ""}
    log = tmp_path / "log.jsonl"
    assert nas_cleanup._delete_plan([row], tmp_path.resolve(), log, set()) == 1
    assert sample.exists() and '"event": "refused"' in log.read_text()


@pytest.mark.skipif(os.name != "nt", reason="needs Windows sharing rules")
@pytest.mark.parametrize("operation", ["replace", "over open file", "remove"])
def test_real_windows_handle_is_waited_out(tmp_path, operation):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text("a")
    b.write_text("b")
    handle = open(b if operation == "over open file" else a, "rb")
    with pytest.raises(PermissionError) as e:
        os.unlink(handle.name)
    assert e.value.winerror in fileops.LOCK_ERRORS
    closer = threading.Thread(target=lambda: (time.sleep(0.5), handle.close()))
    closer.start()
    if operation == "remove":
        fileops.remove_file(a)
        assert not a.exists()
    else:
        fileops.replace_file(a, b)
        assert b.read_text() == "a"
    closer.join()


def test_gates_opening_together_keep_all_payloads(tmp_path):
    root = tmp_path / "packed_sources"
    code = (
        "import sys, time; from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from utils.sha_gate import ShaGate\n"
        "go = Path(sys.argv[4])\n"
        "print('ready', flush=True)\n"
        "while not go.exists(): time.sleep(0.001)\n"
        "for _ in range(10): ShaGate(sys.argv[2], pipeline='t', benign_dir=sys.argv[3])\n")
    repo, go = Path(__file__).resolve().parent.parent, tmp_path / "go"
    procs = []
    for i in range(5):
        benign = tmp_path / f"b{i}"
        benign.mkdir()
        for j in range(5):
            (benign / f"{i}_{j}.exe").write_bytes(pe(b"%d %d" % (i, j)))
        procs.append(subprocess.Popen(
            [sys.executable, "-c", code, str(repo), str(root), str(benign), str(go)],
            stdout=subprocess.PIPE))
    for p in procs:
        p.stdout.readline()
    go.touch()
    assert [p.wait(120) for p in procs] == [0] * 5
    for p in procs:
        p.stdout.close()
    assert len(ShaGate(root, pipeline="t")._read_payloads()) == 25
