"""Batch bookkeeping of wrapper.gui_runner with the GUI libraries stubbed."""

from __future__ import annotations

import importlib
import json
import struct
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUI_MODULES = (
    "pyautogui", "pyperclip", "pygetwindow", "win32gui", "win32con", "win32api",
    "win32process", "win32file", "pywintypes", "winerror", "win32clipboard", "win32event", "win32ui", "screeninfo", "pywinauto",
)


def pe(payload: bytes) -> bytes:
    return b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0\x4c\x01" + payload


@pytest.fixture
def gui(monkeypatch):
    for name in GUI_MODULES:
        monkeypatch.setitem(sys.modules, name, MagicMock())
    monkeypatch.syspath_prepend(str(ROOT / "utils"))
    monkeypatch.syspath_prepend(str(ROOT / "wrapper"))
    before = set(sys.modules)
    yield importlib.import_module("gui_runner")
    for name in set(sys.modules) - before:
        del sys.modules[name]


@pytest.fixture
def runner(gui, tmp_path, monkeypatch):
    from utils.sha_gate import ShaGate

    (tmp_path / "manifest.yaml").write_text(
        'definitions:\n- {packer_name: "mew", version: "1"}\n')
    (tmp_path / "src").mkdir()
    base = sys.modules["base_gui"]

    def fake_mew(self, temp_file, packer_config=None, output_dir=None):
        dest = Path(output_dir) / temp_file.name
        dest.write_bytes(self.fake_output(temp_file.read_bytes()))
        base._publish_last_moved_output(dest)
        return True

    monkeypatch.setattr(gui.GUIWrapperRunner, "run_mew", fake_mew)
    monkeypatch.setattr("time.sleep", lambda _s: None)
    r = gui.GUIWrapperRunner(
        source_dir=str(tmp_path / "src"), main_dir=str(tmp_path),
        yaml_path=str(tmp_path / "manifest.yaml"),
        sha_gate=ShaGate(tmp_path / "packed_sources", pipeline="gui"))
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
    rows = [json.loads(line) for line in
            (tmp_path / "packed_sources/_audit/manifest.jsonl").read_text().splitlines()]
    assert len({r["input_sha256"] for r in rows}) == 2
    assert {r["app"] for r in rows} == {p.name for p in out.glob("*.exe")}
    assert runner.run_batch("mew", recursive=True) == {}


def test_only_the_exact_output_name_counts_as_packed(runner, tmp_path):
    out = tmp_path / "packed_sources" / "mew_1"
    out.mkdir(parents=True)
    (out / "mybc_tool.exe").write_bytes(pe(b"x"))
    source = _add(tmp_path, "bc.exe", b"1")
    assert not runner.is_already_packed(source, "mew", out)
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
