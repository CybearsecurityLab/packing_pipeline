"""Focus, cleanup and packer-specific steps shared by the GUI wrappers."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
ALIEN_CLASS = "AlienyzeProtector"


@pytest.fixture
def base(gui, monkeypatch):
    module = sys.modules["base_gui"]
    monkeypatch.setattr(module, "time", SimpleNamespace(
        time=iter(range(10_000)).__next__, sleep=lambda _s: None))
    return module


class Desktop:
    """A desktop where SetForegroundWindow works only for the listed ways."""

    def __init__(self, base, monkeypatch, accepts):
        self.accepts, self.alt, self.restored, self.foreground = accepts, False, False, 1
        self.keys, self.killed = [], False
        monkeypatch.setattr(base, "win32con", SimpleNamespace(
            VK_MENU=18, KEYEVENTF_KEYUP=2, SW_MINIMIZE=6, SW_RESTORE=9))
        monkeypatch.setattr(base, "win32process", SimpleNamespace(
            GetWindowThreadProcessId=lambda hwnd: (0, hwnd * 10)))
        monkeypatch.setattr(base, "win32gui", SimpleNamespace(
            GetForegroundWindow=lambda: self.foreground,
            GetWindowText=lambda _h: "taskbar",
            IsWindow=lambda _h: self.open,
            ShowWindow=self.show))
        self.open, self.holder = True, "explorer.exe"
        monkeypatch.setattr(base, "_process_image", lambda _pid: self.holder)
        monkeypatch.setattr(base, "subprocess", SimpleNamespace(run=self.kill))
        monkeypatch.setattr(base, "ctypes", SimpleNamespace(
            windll=SimpleNamespace(user32=SimpleNamespace(keybd_event=self.key))))
        self.window = SimpleNamespace(_hWnd=7, title="packer", activate=self.activate)

    def key(self, _vk, _scan, flags, _extra):
        self.alt = flags == 0
        self.keys.append(self.alt)

    def kill(self, command, **_kwargs):
        assert command == ["taskkill", "/F", "/PID", "10"]
        self.killed = True

    def show(self, _hwnd, command):
        self.restored = command == 9

    def activate(self):
        way = "killed" if self.killed else "alt" if self.alt else "restored" if self.restored else "plain"
        if way not in self.accepts:
            raise OSError("Error code from Windows: 0")
        self.foreground = 7


@pytest.mark.parametrize("way, keys", [
    ("plain", []), ("alt", [True, False]), ("restored", [True, False])])
def test_a_refused_focus_request_is_repeated_another_way(base, monkeypatch, way, keys):
    desktop = Desktop(base, monkeypatch, {way})
    base.activate_window(desktop.window)
    assert desktop.foreground == 7 and desktop.keys == keys


def test_no_click_happens_when_the_focus_stays_elsewhere(base, monkeypatch):
    desktop = Desktop(base, monkeypatch, set())
    with pytest.raises(RuntimeError, match="'packer', foreground is 'taskbar'"):
        base.activate_window(desktop.window)
    assert desktop.alt is False


def test_an_open_search_panel_is_closed_but_no_other_program(base, monkeypatch):
    desktop = Desktop(base, monkeypatch, {"killed"})
    with pytest.raises(RuntimeError):
        base.activate_window(desktop.window)
    assert not desktop.killed
    desktop.holder = r"C:\Windows\SystemApps\x\SearchHost.exe".replace("\\", base.os.sep)
    base.activate_window(desktop.window)
    assert desktop.killed and desktop.foreground == 7


def test_a_click_without_focus_stops_the_job(gui, base, monkeypatch, tmp_path):
    desktop = Desktop(base, monkeypatch, set())
    wrapper = gui.Mew(str(tmp_path / "m.yaml"), str(tmp_path))
    wrapper.window = desktop.window
    with pytest.raises(RuntimeError, match="Could not focus"):
        wrapper.click_at_percent(0.5, 0.5, "Open")
    desktop.open = False
    assert wrapper.click_at_percent(0.5, 0.5, "Open") is False


def test_wrappers_never_activate_a_window_directly():
    for path in sorted((ROOT / "wrapper").glob("*.py")):
        source = path.read_text(encoding="utf-8")
        body = source.partition("class BaseGUI(ABC)")[2] if path.name == "base_gui.py" else source
        assert not re.search(r"\.activate\(\)", body), path.name


def _process_table(base, monkeypatch, images):
    monkeypatch.setattr(base, "win32process", SimpleNamespace(
        EnumProcesses=lambda: [0, *images]))
    monkeypatch.setattr(base, "_process_image", images.get)


def test_only_processes_below_the_packer_directory_are_found(base, monkeypatch, tmp_path):
    packers = tmp_path / "packers"
    _process_table(base, monkeypatch, {
        11: str(packers / "alienyze" / "alienyze.exe"),
        12: str(packers / "alienyze" / "bin" / "child.exe"),
        13: str(packers / "alienyze_other" / "x.exe"),
        14: str(tmp_path / "explorer.exe"),
        15: None})
    assert base.processes_running_from(packers / "alienyze") == [11, 12]


def test_closing_ends_a_relaunched_packer_process(gui, base, monkeypatch, tmp_path):
    exe = tmp_path / "packers" / "mew" / "mew.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    _process_table(base, monkeypatch, {21: str(exe), 22: str(tmp_path / "other.exe")})
    killed = []
    monkeypatch.setattr(base.subprocess, "run", lambda cmd, **_k: killed.append(cmd))
    wrapper = gui.Mew(str(tmp_path / "m.yaml"), str(tmp_path))
    wrapper.packer_info = {"binary_path": "./packers/mew/mew.exe"}
    wrapper.close_application()
    assert killed == [["taskkill", "/F", "/T", "/PID", "21"]]


def test_every_job_ends_with_its_packer_closed(gui, base, monkeypatch, tmp_path):
    (tmp_path / "manifest.yaml").write_text(
        'definitions:\n- {packer_name: "mew", version: "1"}\n')
    source = tmp_path / "src" / "a.exe"
    source.parent.mkdir()
    source.write_bytes(b"MZ")
    closed = []

    def fails_early(self, **_kwargs):
        base._ACTIVE_WRAPPERS.add(self)
        return False

    def close(self):
        base._ACTIVE_WRAPPERS.discard(self)
        closed.append(self)

    monkeypatch.setattr(gui.Mew, "run", fails_early)
    monkeypatch.setattr(gui.Mew, "close_application", close)
    runner = gui.GUIWrapperRunner(
        source_dir=str(source.parent), main_dir=str(tmp_path),
        yaml_path=str(tmp_path / "manifest.yaml"),
        sha_gate=gui.ShaGate(tmp_path / "packed_sources", pipeline="gui"))
    assert runner.run_single("mew", source) is False
    assert len(closed) == 1 and not base._ACTIVE_WRAPPERS


def test_themida_vm_files_get_their_crlf_back(gui, tmp_path):
    themida = sys.modules["themida_gui"]
    for name, data in (("lf.vm", b"a\nb\n"), ("crlf.vm", b"a\r\nb\r\n"), ("other.txt", b"a\n")):
        (tmp_path / name).write_bytes(data)
    themida.restore_crlf(tmp_path)
    themida.restore_crlf(tmp_path)
    assert (tmp_path / "lf.vm").read_bytes() == b"a\r\nb\r\n"
    assert (tmp_path / "crlf.vm").read_bytes() == b"a\r\nb\r\n"
    assert (tmp_path / "other.txt").read_bytes() == b"a\n"


@pytest.mark.parametrize("status, written, expected", [
    ("Finished 21% file size reduction.\n", True, "app.alien.exe"),
    ("Finished 21% file size reduction.\n", False, None),
    ("Error: invalid sub system.", False, None)])
def test_alienyze_result_comes_from_its_status_panel(
        gui, base, monkeypatch, tmp_path, status, written, expected):
    alienyze = sys.modules["alienyze_protector"]
    monkeypatch.setattr(alienyze, "time", base.time)
    monkeypatch.setattr(alienyze, "win32gui", SimpleNamespace(
        GetWindowText=lambda _control: status))
    wrapper = getattr(gui, ALIEN_CLASS)("m.yaml", str(tmp_path))
    monkeypatch.setattr(wrapper, "find_control", lambda _id: 5)
    monkeypatch.setattr(wrapper, "is_file_locked", lambda _p: False)
    source = tmp_path / "app.exe"
    source.write_bytes(b"MZ")
    if written:
        (tmp_path / "app.alien.exe").write_bytes(b"MZ2")
    result = wrapper.wait_for_protection_complete(str(source))
    assert (Path(result).name if result else None) == expected


@pytest.mark.parametrize("box, changed, refused", [
    (True, False, True), (True, True, False), (False, False, False)])
def test_shrinker_refusal_needs_a_warning_and_an_unchanged_file(
        gui, base, monkeypatch, tmp_path, box, changed, refused):
    source = tmp_path / "app.exe"
    source.write_bytes(b"MZ")
    before = base._sha256_file(source)
    if changed:
        source.write_bytes(b"MZ packed")
    wrapper = gui.Shrinker("m.yaml", str(tmp_path))
    monkeypatch.setattr(wrapper, "find_process_window", lambda *_a, **_k: box or None)
    monkeypatch.setattr(wrapper, "is_file_locked", lambda _p: False)
    assert wrapper.refused(source, before) is refused


def test_alienyze_stops_waiting_when_the_program_closed_itself(base, monkeypatch, tmp_path, capsys):
    alienyze = sys.modules["alienyze_protector"]
    monkeypatch.setattr(alienyze, "time", base.time)
    wrapper = object.__new__(getattr(alienyze, ALIEN_CLASS))
    wrapper.release_input = lambda: None
    looks = []
    wrapper.find_control = lambda _id: looks.append(1)
    assert wrapper.wait_for_protection_complete(str(tmp_path / "a.exe")) is None
    assert "closed itself" in capsys.readouterr().out and len(looks) < 20


@pytest.mark.parametrize("closes_itself", [True, False])
def test_pelock_waits_for_the_demo_box_and_never_types_blindly(
        gui, base, monkeypatch, tmp_path, closes_itself):
    pelock = sys.modules["pelock"]
    titles = {5: "PELock Demo v2.11", 6: "Demo version", 7: "Search"}
    windows, looks = [5, 6, 7], []

    def enum(callback, extra):
        looks.append(1)
        if closes_itself and len(looks) == 9:
            windows.remove(6)
        for hwnd in list(windows):
            callback(hwnd, extra)

    monkeypatch.setattr(pelock, "time", base.time)
    monkeypatch.setattr(pelock, "win32process", SimpleNamespace(
        GetWindowThreadProcessId=lambda h: (0, 99 if h == 7 else 42)))
    monkeypatch.setattr(pelock, "win32gui", SimpleNamespace(
        IsWindowVisible=lambda h: True, GetWindowText=titles.get, EnumWindows=enum,
        IsWindowEnabled=lambda h: 6 not in windows))
    monkeypatch.setattr(pelock, "gw", SimpleNamespace(Win32Window=lambda h: h))
    typed = []
    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(press=typed.append))
    wrapper = gui.PELock("m.yaml", str(tmp_path))
    wrapper.process = SimpleNamespace(pid=42)
    monkeypatch.setattr(wrapper, "_record_window_pid", lambda _h: None)
    closed = []
    monkeypatch.setattr(wrapper, "dismiss_dialog", lambda h: (closed.append(h), windows.remove(h)))
    assert wrapper.wait_until_usable() and wrapper.window == 5
    assert typed == [] and closed == ([] if closes_itself else [6])


def test_each_upx_scrambler_gets_the_upx_version_it_was_made_for(gui):
    import yaml
    config = yaml.safe_load((ROOT / "manifest" / "packer_corpus.yaml").read_text(encoding="utf-8"))
    rc103 = gui.UpxScramblerRC103("m.yaml", ".").upx_input(config)
    rc105 = gui.UpxScramblerRC105("m.yaml", ".").upx_input(config)
    assert rc103["binary_path"].endswith("/v3.95/upx.exe")
    assert rc105["binary_path"].endswith("/v1.22/upx.exe") and "--force" in rc105["cli_template"]
    assert {"{bin}", "{in}", "{out}"} <= set(rc105["cli_template"].split())
