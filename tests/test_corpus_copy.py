"""`copy-corpus`: every copy is checked, nothing at the target is replaced."""

from __future__ import annotations

import hashlib
import io
import json

import pytest

import main
from utils import corpus_copy
from utils.corpus_copy import CopyRefused, CorpusCopy
from utils.sha_gate import file_lock

FILES = {"upx_1/T1/a.exe": b"MZ one" * 9000, "upx_1/T2/a b.exe": b"MZ two", "mew_1/c.exe": b"MZ" * 1048576}


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus_copy, "RETRY_WAIT", 0)
    root = tmp_path / "src"
    (root / "_audit").mkdir(parents=True)
    rows = []
    for rel, data in FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        rows.append(json.dumps({"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}))
    (root / "_audit" / "published_shas.jsonl").write_text("\n".join(rows) + "\n")
    staged = root / "upx_1" / "T1" / "_temp_build" / "i1"
    staged.mkdir(parents=True)
    (staged / "in.exe").write_bytes(b"MZ working file")
    return root


def copied(target):
    return {p.relative_to(target).as_posix(): p.read_bytes()
            for p in target.rglob("*") if p.is_file() and "_audit" not in p.parts}


def test_a_copy_is_complete_and_a_second_run_reads_nothing_again(corpus, tmp_path, monkeypatch):
    target = tmp_path / "nas"
    report = CorpusCopy(corpus, target).run()
    assert report["complete"] and report["counts"] == {"copied": 3}
    assert copied(target) == FILES
    assert (target / "_audit" / "published_shas.jsonl").exists()
    monkeypatch.setattr(CorpusCopy, "_one", lambda *a: pytest.fail("copied again"))
    assert CorpusCopy(corpus, target).run()["counts"] == {"already there": 3}


def test_a_stopped_copy_continues_and_ignores_a_partial_file(corpus, tmp_path):
    target = tmp_path / "nas"
    CorpusCopy(corpus, target).run()
    (target / "mew_1" / "c.exe").unlink()
    (target / "mew_1" / "c.exe.part").write_bytes(b"MZ half")
    report = CorpusCopy(corpus, target).run()
    assert report["complete"] and report["counts"] == {"copied": 1, "already there": 2}
    assert copied(target) == FILES


def test_a_different_file_at_the_target_is_reported_and_kept(corpus, tmp_path):
    target = tmp_path / "nas"
    CorpusCopy(corpus, target).run()
    (target / "mew_1" / "c.exe").write_bytes(b"other")
    report = CorpusCopy(corpus, target).run()
    assert not report["complete"] and report["problems"][0]["status"] == "conflict"
    assert (target / "mew_1" / "c.exe").read_bytes() == b"other"


def test_verify_finds_silent_damage(corpus, tmp_path):
    import os
    target = tmp_path / "nas"
    CorpusCopy(corpus, target).run()
    bad = target / "upx_1" / "T2" / "a b.exe"
    st = bad.stat()
    bad.write_bytes(b"MZ tw0")
    os.utime(bad, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert CorpusCopy(corpus, target).run()["complete"]
    assert CorpusCopy(corpus, target).run(verify=True)["counts"]["conflict"] == 1


def test_a_copy_that_reads_back_wrong_never_gets_its_name(corpus, tmp_path, monkeypatch):
    real = corpus_copy.stored_sha256
    monkeypatch.setattr(corpus_copy, "stored_sha256",
                        lambda p: "0" if p.name == "c.exe.part" else real(p))
    target = tmp_path / "nas"
    report = CorpusCopy(corpus, target).run()
    assert not report["complete"] and report["counts"] == {"copied": 2, "failed": 1}
    assert sorted(copied(target)) == ["upx_1/T1/a.exe", "upx_1/T2/a b.exe"]


def test_changed_or_ungated_sources_are_not_copied(corpus, tmp_path):
    (corpus / "mew_1" / "c.exe").write_bytes(b"MZ changed")
    (corpus / "mew_1" / "d.exe").write_bytes(b"MZ never published")
    report = CorpusCopy(corpus, tmp_path / "nas").run()
    assert {p["path"] for p in report["problems"]} == {"mew_1/c.exe", "mew_1/d.exe"}
    assert not (tmp_path / "nas" / "mew_1" / "c.exe").exists()


def test_a_folder_with_other_files_is_refused(corpus, tmp_path):
    target = tmp_path / "nas"
    target.mkdir()
    (target / "old.exe").write_bytes(b"MZ old corpus")
    with pytest.raises(CopyRefused):
        CorpusCopy(corpus, target).run()
    assert [p.name for p in target.iterdir()] == ["old.exe"]
    with pytest.raises(CopyRefused):
        CorpusCopy(corpus, tmp_path / "missing" / "nas").run()


def test_the_command_reports_by_exit_code(corpus, tmp_path, capsys):
    target = tmp_path / "nas"
    assert main.main(["copy-corpus", str(corpus), str(target)]) == 0
    (target / "extra.exe").write_bytes(b"MZ")
    assert main.main(["copy-corpus", str(corpus), str(target)]) == 1
    assert "only at the target" in capsys.readouterr().out
    assert main.main(["copy-corpus", str(tmp_path), str(target)]) == 2
    with file_lock(corpus / "_audit" / "pack_all_cli.lock", 0):
        assert main.main(["copy-corpus", str(corpus), str(target)]) == 2


@pytest.mark.parametrize("size", [0, 1, 511, 512, 5000, corpus_copy.CHUNK, corpus_copy.CHUNK + 100])
def test_reading_back_never_reads_at_the_end_of_the_file(tmp_path, monkeypatch, size):
    """Windows refuses that on a network path unless the size is a multiple of 512."""
    path = tmp_path / "f"
    path.write_bytes(bytes(size))

    class NetworkFile(io.FileIO):
        def readinto(self, buffer):
            if self.tell() % 512:
                raise OSError(22, "Invalid argument")
            return super().readinto(buffer)

    monkeypatch.setattr(corpus_copy, "_open_uncached", NetworkFile)
    assert corpus_copy.stored_sha256(path) == hashlib.sha256(bytes(size)).hexdigest()


def test_a_file_that_vanishes_after_the_copy_is_reported(corpus, tmp_path, monkeypatch):
    target = tmp_path / "nas"
    monkeypatch.setattr(corpus_copy, "iter_samples", lambda root, real=corpus_copy.iter_samples: (
        p for p in real(root) if root != target or not p.endswith("c.exe")))
    report = CorpusCopy(corpus, target).run()
    assert not report["complete"] and report["counts"] == {"copied": 2, "failed": 1}
    assert [(p["path"], p["detail"]) for p in report["problems"]] == [
        ("mew_1/c.exe", corpus_copy.GONE)]
