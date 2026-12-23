"""Archive extraction and zip naming must never lose or swap a sample."""

from __future__ import annotations

import csv
import shutil
import subprocess
import sys

import pytest

from utils import extract_and_verify as ev
from utils import zip_samples
from utils.make_final_csv import make_final_csv, resolve_zip_names

SEVEN_Z = shutil.which("7z") or shutil.which("7za")
needs_7z = pytest.mark.skipif(not SEVEN_Z, reason="7-Zip not installed")


def _archive(path, members, password):
    for rel, data in members.items():
        src = path.parent / (path.name + ".src") / rel
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_bytes(data)
    made = path.parent / (path.name + ".tmp.zip")
    subprocess.run([SEVEN_Z, "a", "-tzip", f"-p{password}", str(made), "."],
                   cwd=path.parent / (path.name + ".src"), check=True, capture_output=True)
    made.rename(path)
    shutil.rmtree(path.parent / (path.name + ".src"))


def _extract(tmp_path, passwords):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    tracker = ev.ProcessedTracker(str(tmp_path / "processed.json"))
    ev.extract_all(SEVEN_Z, str(tmp_path / "in"), str(out), passwords, tracker)
    return sorted(p.read_bytes() for p in out.rglob("*") if p.is_file())


@needs_7z
def test_wrong_password_leaves_no_files(tmp_path):
    (tmp_path / "in").mkdir()
    _archive(tmp_path / "in" / "a.zip", {"s.exe": b"MZ" * 50}, "right")
    assert _extract(tmp_path, ["wrong"]) == []
    assert _extract(tmp_path, ["wrong", "right"]) == [b"MZ" * 50]


@needs_7z
def test_same_names_do_not_overwrite_each_other(tmp_path):
    (tmp_path / "in" / "x").mkdir(parents=True)
    (tmp_path / "in" / "y").mkdir()
    _archive(tmp_path / "in" / "x" / "hash1", {"s.exe": b"MZ1", "d/s.exe": b"MZ2"}, "p")
    _archive(tmp_path / "in" / "y" / "hash2", {"s.exe": b"MZ3"}, "p")
    _archive(tmp_path / "in" / "y" / "hash3", {"s.exe": b"MZ3"}, "p")
    assert _extract(tmp_path, ["p"]) == [b"MZ1", b"MZ2", b"MZ3"]


def test_zip_names_are_unique_case_insensitively():
    names = resolve_zip_names(["a/setup.exe", "b/setup.exe", "c/setup_1.exe", "d/Setup.exe"])
    assert names[:2] == ["setup.exe.zip", "setup_1.exe.zip"]
    assert len({n.lower() for n in names}) == 4


def _write_results(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["file", "overall_packed", "detected_packer_name"])
        w.writeheader()
        w.writerows(dict(zip(w.fieldnames, r)) for r in rows)


def test_detector_errors_are_not_labelled_unpacked(tmp_path):
    _write_results(tmp_path / "r.csv", [
        ("a.exe", "yes", "upx"), ("b.exe", "no", "upx"), ("c.exe", "error", "")])
    make_final_csv(str(tmp_path / "r.csv"), str(tmp_path / "f.csv"))
    with open(tmp_path / "f.csv", newline="", encoding="utf-8") as f:
        assert [(r["packer_label"], r["packed"]) for r in csv.DictReader(f)] == [
            ("upx", "True"), ("", "False"), ("", "")]


def test_only_packed_zips_keep_the_name_from_the_csv(tmp_path, monkeypatch):
    for d in "ab":
        (tmp_path / d).mkdir()
        (tmp_path / d / "setup.exe").write_bytes(d.encode())
    _write_results(tmp_path / "r.csv", [
        ("a/setup.exe", "no", ""), ("b/setup.exe", "yes", "upx")])
    make_final_csv(str(tmp_path / "r.csv"), str(tmp_path / "f.csv"))
    made = []
    monkeypatch.setattr(zip_samples, "_find_7z", lambda: "7z")
    monkeypatch.setattr(zip_samples, "_zip_one", lambda _z, src, dst, _p: (
        made.append((src, dst)) or (dst, True, "")))
    monkeypatch.setattr(sys, "argv", ["zip_samples", str(tmp_path / "f.csv"), "--only-packed"])
    zip_samples.main()
    assert [(s.endswith("b/setup.exe"), d.endswith("setup_1.exe.zip")) for s, d in made] == [
        (True, True)]
