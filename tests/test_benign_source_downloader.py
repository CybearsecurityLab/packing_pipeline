"""Only distinct 32-bit payloads may enter benign_sources/x86."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from types import SimpleNamespace

from utils import benign_source_downloader as dl


def _pe(machine: int, payload: bytes) -> bytes:
    return (b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0"
            + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0, 0) + b"\0" * 40 + payload)


def _download(monkeypatch, tmp_path, manifest, app_id, files):
    monkeypatch.setattr(dl, "BASE_DIR", str(tmp_path))

    def winget(cmd, **_):
        staging = cmd[cmd.index("-d") + 1]
        with zipfile.ZipFile(f"{staging}/pkg.zip", "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(dl.subprocess, "run", winget)
    return dl.download_one(app_id, manifest)


def test_x64_duplicates_and_name_clashes(monkeypatch, tmp_path):
    x86 = tmp_path / "x86"
    x86.mkdir()
    manifest = {"x86": [], "processed_ids": []}
    first = {"x64/setup.exe": _pe(0x8664, b"64"), "x86/setup.exe": _pe(0x14C, b"32"),
             "other/setup.exe": _pe(0x14C, b"other")}
    assert _download(monkeypatch, tmp_path, manifest, "A.App", first)
    assert not _download(monkeypatch, tmp_path, manifest, "B.Same",
                         {"renamed.exe": _pe(0x14C, b"32")})
    assert _download(monkeypatch, tmp_path, manifest, "C.App",
                     {"setup.exe": _pe(0x14C, b"new")})
    contents = sorted(p.read_bytes() for p in x86.iterdir())
    assert contents == sorted(_pe(0x14C, d) for d in (b"32", b"other", b"new"))
    assert sorted(manifest["x86"]) == sorted(p.name for p in x86.iterdir())


def test_sources_are_stored_inside_the_project():
    root = Path(dl.__file__).resolve().parent.parent
    assert Path(dl.BASE_DIR) == root / "benign_sources"
