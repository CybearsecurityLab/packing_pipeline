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
