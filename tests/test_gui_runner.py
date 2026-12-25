"""Batch bookkeeping of wrapper.gui_runner with the GUI libraries stubbed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pe_helper import pe


@pytest.fixture
def runner(gui, tmp_path, monkeypatch):
    (tmp_path / "manifest.yaml").write_text(
        'definitions:\n- {packer_name: "mew", version: "1"}\n')
    (tmp_path / "src").mkdir()
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)

    def run(self, file_path=None, output_dir=None, **_):
        temp = Path(file_path)
        temp.write_bytes(r.fake_output(temp.read_bytes()))
        self.move_protected_file_to_output(file_path, output_dir)
        return True

    monkeypatch.setattr(gui.Mew, "run", run)
    r = gui.GUIWrapperRunner(
        source_dir=str(tmp_path / "src"), main_dir=str(tmp_path),
        yaml_path=str(tmp_path / "manifest.yaml"),
        sha_gate=gui.ShaGate(tmp_path / "packed_sources", pipeline="gui"))
    r.fake_output = lambda data: data + b"packed"
    return r


def _add(tmp_path, rel, data):
    path = tmp_path / "src" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pe(data))
    return path


def test_same_named_payloads_do_not_overwrite_each_other(runner, tmp_path):
    _add(tmp_path, "a/setup.exe", b"1")
    _add(tmp_path, "b/setup.exe", b"2")
    results = runner.run_batch("mew", recursive=True)
    out = tmp_path / "packed_sources" / "mew_1"
    assert len(results) == 2 and all(results.values())
    assert sorted(p.read_bytes() for p in out.glob("*.exe")) == [
        pe(b"1packed"), pe(b"2packed")]
    log = tmp_path / "packed_sources" / "_audit" / "manifest.jsonl"
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert len({r["input_sha256"] for r in rows}) == 2
    assert {r["app"] for r in rows} == {p.name for p in out.glob("*.exe")}
    assert runner.run_batch("mew", recursive=True) == {}


def test_only_the_exact_output_name_counts_as_packed(runner, tmp_path):
    out = tmp_path / "packed_sources" / "mew_1"
    out.mkdir(parents=True)
    (out / "mybc_tool.exe").write_bytes(pe(b"x"))
    source = _add(tmp_path, "bc.exe", b"1")
    assert not runner.is_already_packed(source, "mew", out)
    (out / "bc.alien.exe").write_bytes(pe(b"y"))
    assert runner.is_already_packed(source, "mew", out)
    (out / "bc.alien.exe").unlink()
    (out / "bc_protected.exe").write_bytes(pe(b"y"))
    assert runner.is_already_packed(source, "mew", out)


def test_broken_output_is_removed_and_single_run_leaves_no_input_copy(runner, tmp_path):
    source = _add(tmp_path, "bc.exe", b"1")
    out = tmp_path / "packed_sources" / "mew_1"
    runner.fake_output = lambda _d: b"MZ truncated"
    assert runner.run_single("mew", source) is False
    assert not list(out.rglob("*.exe"))
    runner.fake_output = lambda d: d + b"ok"
    assert runner.run_single("mew", source) is True
    assert [p.name for p in out.rglob("*.exe")] == ["bc.exe"]


def test_one_crash_does_not_stop_the_batch(runner, tmp_path, monkeypatch):
    for name in ("a.exe", "b.exe", "c.exe"):
        _add(tmp_path, name, name.encode())
    real = runner.copy_to_temp

    def copy(path, *args):
        if path.name == "b.exe":
            raise OSError("locked")
        return real(path, *args)

    monkeypatch.setattr(runner, "copy_to_temp", copy)
    assert runner.run_batch("mew") == {"a.exe": True, "b.exe": False, "c.exe": True}


def test_resume_skips_jobs_rejected_in_this_run(gui, runner, tmp_path):
    _add(tmp_path, "a.exe", b"1")
    runner.fake_output = lambda _d: b"broken"
    assert runner.run_batch("mew") == {"a.exe": False}
    runner.sha_gate = gui.ShaGate(
        tmp_path / "packed_sources", pipeline="gui", skip_rejected_since="2000")
    assert runner.run_batch("mew") == {}


@pytest.mark.parametrize("name", ["\u897f\u74dc\u89c6\u9891 1.1.exe", "Plain name.exe"])
def test_the_packer_sees_a_plain_name_and_the_sample_keeps_its_own(gui, runner, tmp_path, monkeypatch, name):
    _add(tmp_path, name, b"1")
    seen = []

    def run(self, file_path=None, output_dir=None, **_):
        seen.append(Path(file_path).name)
        out = Path(file_path).with_name(Path(file_path).stem + "_protected.exe")
        out.write_bytes(Path(file_path).read_bytes() + b"packed")
        return bool(self.move_protected_file_to_output(str(out), output_dir))

    monkeypatch.setattr(gui.Mew, "run", run)
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)
    assert runner.run_batch("mew") == {name: True}
    assert len(seen[0]) == 12 and seen[0].isascii()
    assert [p.name for p in (tmp_path / "packed_sources/mew_1").glob("*.exe")] == [Path(name).stem + "_protected.exe"]
    assert not [k for k, v in runner.run_batch("mew").items() if not v] and len(seen) == 1


@pytest.mark.parametrize("errors, runs, ok", [
    ([None, "ASM Guard file picker not found or failed"], 3, True), (["refused the file"], 1, False), ([None] * 9, 3, False)])
def test_only_a_lost_click_is_repeated(gui, runner, tmp_path, monkeypatch, errors, runs, ok):
    _add(tmp_path, "a.exe", b"1")
    seen = []

    def run(self, file_path=None, output_dir=None, **_):
        seen.append(Path(file_path).read_bytes())
        Path(file_path).write_bytes(seen[-1] + b"packed")
        if len(seen) <= len(errors):
            self.last_error = errors[len(seen) - 1]
            return False
        return bool(self.move_protected_file_to_output(file_path, output_dir))

    monkeypatch.setattr(gui.Mew, "run", run)
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)
    assert runner.run_batch("mew") == {"a.exe": ok}
    assert seen == [pe(b"1")] * runs   # a fresh copy every time
    log = tmp_path / "packed_sources/_audit/failures.jsonl"
    assert (len(log.read_text().splitlines()) if log.exists() else 0) == (not ok)


def test_files_that_another_machine_packed_are_left_out(gui, runner, tmp_path, monkeypatch):
    _add(tmp_path, "a.exe", b"1")
    _add(tmp_path, "B.exe", b"2")
    _add(tmp_path, "c.exe", b"3")
    monkeypatch.setattr(gui, "DONE_ELSEWHERE", frozenset({"mew_1/a_protected.exe", "mew_1/b.exe"}))
    assert [k for k in runner.run_batch("mew")] == ["c.exe"]


def test_parallel_gui_lanes_overlap_and_log_failures(gui, tmp_path, monkeypatch):
    import threading
    import time

    (tmp_path / "manifest.yaml").write_text(
        'definitions:\n'
        '- {packer_name: "mew", version: "1"}\n'
        '- {packer_name: "packman", version: "1"}\n'
        '- {packer_name: "rlpack", version: "1"}\n'
    )
    (tmp_path / "src").mkdir()
    _add(tmp_path, "a.exe", b"payload-a")
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)

    active = set()
    peak = [0]
    lock = threading.Lock()

    def make_run(tag, fail=False):
        def _run(self, file_path=None, output_dir=None, **_):
            with lock:
                active.add(tag)
                peak[0] = max(peak[0], len(active))
            time.sleep(0.15)
            try:
                if fail:
                    self.last_error = f"{tag} refused input"
                    return False
                temp = Path(file_path)
                temp.write_bytes(temp.read_bytes() + tag.encode())
                self.move_protected_file_to_output(file_path, output_dir)
                return True
            finally:
                with lock:
                    active.discard(tag)
        return _run

    monkeypatch.setattr(gui.Mew, "run", make_run("mew"))
    monkeypatch.setattr(gui.Packman, "run", make_run("packman"))
    monkeypatch.setattr(gui.RLPack, "run", make_run("rlpack", fail=True))

    report = tmp_path / "gui_report.json"
    args = type("Args", (), {
        "packer": ["mew", "packman", "rlpack"],
        "workers": 3,
        "min_free_gb": 0,
        "file": None,
        "recursive": False,
        "dry_run": False,
        "limit": None,
        "no_skip": False,
        "packed_root": str(tmp_path / "packed_sources"),
        "report_json": str(report),
        "verbose": False,
    })()
    gate = gui.ShaGate(tmp_path / "packed_sources", pipeline="gui")
    rc = gui._run(
        args, gate, ["mew", "packman", "rlpack"],
        tmp_path / "src", None, tmp_path, tmp_path / "manifest.yaml",
    )
    assert rc == 1
    assert peak[0] >= 2
    data = json.loads(report.read_text())
    assert data["complete"] is True
    assert [(r["packer"], r["packed"], r["failed"]) for r in data["rows"]] == [
        ("mew", 1, 0), ("packman", 1, 0), ("rlpack", 0, 1),
    ]
    flog = tmp_path / "packed_sources" / "_audit" / "failures.jsonl"
    frows = [json.loads(line) for line in flog.read_text().splitlines()]
    assert len(frows) == 1 and "rlpack refused input" in frows[0]["reason"]


def test_gui_disk_guard_stops_cleanly(gui, runner, tmp_path, monkeypatch):
    _add(tmp_path, "a.exe", b"1")
    runner.min_free_gb = 100
    usage = type("U", (), {"free": 50 * (1024 ** 3)})()
    monkeypatch.setattr(gui.shutil, "disk_usage", lambda _p: usage)
    gui._cancel_event.clear()
    gui._low_disk_stopped.clear()
    try:
        assert runner.run_batch("mew") == {}
        assert gui._low_disk_stopped.is_set()
    finally:
        gui._cancel_event.clear()
        gui._low_disk_stopped.clear()


def test_exclusive_gui_packers_never_overlap_with_other_packers(gui, tmp_path, monkeypatch):
    import threading
    import time

    (tmp_path / "manifest.yaml").write_text(
        'definitions:\n'
        '- {packer_name: "mew", version: "1"}\n'
        '- {packer_name: "armadillo", version: "1"}\n'
        '- {packer_name: "alienyze_protector", version: "1"}\n'
    )
    (tmp_path / "src").mkdir()
    _add(tmp_path, "a.exe", b"payload-a")
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)

    active = set()
    overlapped_exclusive = []
    lock = threading.Lock()

    def make_run(tag):
        def _run(self, file_path=None, output_dir=None, **_):
            with lock:
                if tag in gui.EXCLUSIVE_GUI_PACKERS and active:
                    overlapped_exclusive.append((tag, set(active)))
                if any(a in gui.EXCLUSIVE_GUI_PACKERS for a in active):
                    overlapped_exclusive.append((tag, set(active)))
                active.add(tag)
            time.sleep(0.1)
            try:
                temp = Path(file_path)
                temp.write_bytes(temp.read_bytes() + tag.encode())
                self.move_protected_file_to_output(file_path, output_dir)
                return True
            finally:
                with lock:
                    active.discard(tag)
        return _run

    monkeypatch.setattr(gui.Mew, "run", make_run("mew"))
    monkeypatch.setattr(gui.Armadillo, "run", make_run("armadillo"))
    monkeypatch.setattr(gui.AlienyzeProtector, "run", make_run("alienyze_protector"))

    report = tmp_path / "gui_rep.json"
    args = type("Args", (), {
        "packer": ["armadillo", "alienyze_protector", "mew"],
        "workers": 3,
        "min_free_gb": 0,
        "file": None,
        "recursive": False,
        "dry_run": False,
        "limit": None,
        "no_skip": False,
        "packed_root": str(tmp_path / "packed_sources"),
        "report_json": str(report),
        "verbose": False,
    })()
    gate = gui.ShaGate(tmp_path / "packed_sources", pipeline="gui")
    assert gui._run(
        args, gate, ["armadillo", "alienyze_protector", "mew"],
        tmp_path / "src", None, tmp_path, tmp_path / "manifest.yaml",
    ) == 0
    assert overlapped_exclusive == []
