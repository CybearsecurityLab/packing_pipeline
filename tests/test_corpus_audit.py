"""`nas_cleanup.py audit`: which files it lists, which it keeps, how it deletes."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pe_helper import pe
from utils import nas_cleanup
from utils.payloads import PayloadIndex, job_stem, old_job_stem


ROOT = Path(__file__).resolve().parent.parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Corpus:
    def __init__(self, tmp_path):
        self.root = tmp_path / "packed_sources"
        self.audit = self.root / "_audit"
        self.audit.mkdir(parents=True)
        self.payloads = {n: pe(b"payload " + n.encode()) for n in ("app.exe", "app two.exe", "rg.exe")}
        self.write_payloads(self.payloads)

    def write_payloads(self, payloads):
        (self.audit / "benign_shas.json").write_text(json.dumps(
            {n: {"sha256": sha(d), "size": len(d), "mtime_ns": 1} for n, d in payloads.items()}))

    def add(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def log(self, status, rel, data):
        with (self.audit / "manifest.jsonl").open("a") as f:
            f.write(json.dumps({
                "status": status, "packer_dir": rel.split("/")[0], "output_sha256": sha(data),
                "output_path": "C:\\corpus\\packed_sources\\" + rel.replace("/", "\\"),
            }) + "\n")

    def run(self, *args):
        return nas_cleanup.main(["--packed-root", str(self.root), *args])

    def dry_run(self):
        assert self.run("inventory") == 0
        assert self.run("audit") == 0
        with (self.audit / "audit_plan.csv").open(newline="", encoding="utf-8") as f:
            return {r["path"]: (r["category"], r["kept_path"]) for r in csv.DictReader(f)}

    def log_events(self):
        path = self.audit / "audit_deletions.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def corpus(tmp_path):
    return Corpus(tmp_path)


def test_every_category(corpus):
    corpus.add("a_1/T/app.exe", corpus.payloads["rg.exe"])
    corpus.add("a_1/temp/app.exe", pe(b"t1"))
    corpus.add("a_1/temp_upx/app.exe", pe(b"t2"))
    corpus.add("a_1/T/_temp_build/app.exe", pe(b"t3"))
    corpus.add("a_1/T/tmp_input_app.exe", pe(b"t4"))
    corpus.add("a_1/T/stage_app.exe", pe(b"t5"))
    corpus.add("a_1/T2/app.exe", b"x" * 31)
    corpus.add("b_1/T/app.exe", pe(b"conflict"))
    corpus.add("c_1/T/rg.exe", pe(b"conflict"))
    corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.add("d_1/T3/app.exe", pe(b"unique"))
    assert corpus.dry_run() == {
        "a_1/T/app.exe": ("unpacked_payload", ""),
        "a_1/temp/app.exe": ("staging_file", ""),
        "a_1/temp_upx/app.exe": ("staging_file", ""),
        "a_1/T/_temp_build/app.exe": ("staging_file", ""),
        "a_1/T/tmp_input_app.exe": ("staging_file", ""),
        "a_1/T/stage_app.exe": ("staging_file", ""),
        "a_1/T2/app.exe": ("invalid_pe", ""),
        "b_1/T/app.exe": ("same_bytes_different_payloads", ""),
        "c_1/T/rg.exe": ("same_bytes_different_payloads", ""),
        "d_1/T2/app.exe": ("same_bytes_same_payload", "d_1/T1/app.exe"),
    }


def test_keeps_the_copy_with_a_manifest_row(corpus):
    for case in ("T1", "T2", "T3"):
        corpus.add(f"d_1/{case}/app.exe", pe(b"same"))
    corpus.log("published", "d_1/T1/app.exe", pe(b"older content"))
    corpus.log("published", "d_1/T3/app.exe", pe(b"same"))
    assert {v[1] for v in corpus.dry_run().values()} == {"d_1/T3/app.exe"}


def test_file_flagged_by_the_gate_is_removed(corpus):
    corpus.add("d_1/T/app.exe", pe(b"flagged"))
    corpus.log("flagged_for_removal", "d_1/T/app.exe", pe(b"flagged"))
    assert corpus.dry_run()["d_1/T/app.exe"][0] == "same_bytes_different_payloads"


def test_dry_run_deletes_nothing_and_delete_removes_exactly_the_plan(corpus):
    keep = corpus.add("d_1/T1/app.exe", pe(b"same"))
    drop = corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.dry_run()
    assert drop.exists()
    assert corpus.run("audit", "--delete") == 0
    assert keep.exists() and not drop.exists()
    event, = corpus.log_events()
    assert (event["event"], event["path"], event["sha256"]) == (
        "delete", "d_1/T2/app.exe", sha(pe(b"same")))
    assert corpus.run("audit", "--delete") == 0
    assert keep.exists() and len(corpus.log_events()) == 1


@pytest.mark.parametrize("change", ["target", "kept missing", "kept changed"])
@pytest.mark.parametrize("during_run", [False, True])
def test_file_changed_after_the_dry_run_is_kept(corpus, change, during_run, monkeypatch):
    keep = corpus.add("d_1/T1/app.exe", pe(b"same"))
    drop = corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.dry_run()

    def interfere():
        if change == "target":
            drop.write_bytes(pe(b"new content"))
        elif change == "kept missing":
            keep.unlink()
        else:
            keep.write_bytes(pe(b"new content"))

    if during_run:
        real = nas_cleanup._delete_plan
        monkeypatch.setattr(
            nas_cleanup, "_delete_plan", lambda *a: (interfere(), real(*a))[1])
        assert corpus.run("audit", "--delete") == 1
        assert [e["event"] for e in corpus.log_events()] == ["refused"]
    else:
        interfere()
        assert corpus.run("audit", "--delete") == 2
        assert corpus.log_events() == []
    assert drop.exists()


def test_interrupted_delete_can_be_continued(corpus, monkeypatch):
    corpus.add("b_1/T/app.exe", pe(b"conflict"))
    corpus.add("c_1/T/rg.exe", pe(b"conflict"))
    corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.dry_run()
    real, calls = nas_cleanup.remove_file, []

    def remove(path):
        if calls:
            raise KeyboardInterrupt
        calls.append(path)
        real(path)

    monkeypatch.setattr(nas_cleanup, "remove_file", remove)
    with pytest.raises(KeyboardInterrupt):
        corpus.run("audit", "--delete")
    monkeypatch.setattr(nas_cleanup, "remove_file", real)
    assert (corpus.root / "c_1/T/rg.exe").exists()
    assert corpus.run("audit", "--delete") == 0
    assert sorted(p.relative_to(corpus.root).as_posix() for p in corpus.root.rglob("*.exe")) == [
        "d_1/T1/app.exe"]


def test_a_missing_file_is_never_the_kept_copy(corpus, capsys):
    ghost = corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.log("published", "d_1/T1/app.exe", pe(b"same"))
    assert corpus.dry_run() == {"d_1/T2/app.exe": ("same_bytes_same_payload", "d_1/T1/app.exe")}
    ghost.unlink()
    assert corpus.run("audit") == 0
    assert "1 file(s) in the inventory no longer exist here" in capsys.readouterr().out
    assert (corpus.audit / "audit_plan.csv").read_text().splitlines() == [
        "path,sha256,category,kept_path"]


@pytest.mark.parametrize("stale", ["missing", "changed"])
def test_stale_records_do_not_condemn_other_files(corpus, stale, capsys):
    corpus.add("b_1/T/app.exe", pe(b"conflict"))
    other = corpus.add("c_1/T/rg.exe", pe(b"conflict"))
    assert len(corpus.dry_run()) == 2
    if stale == "missing":
        other.unlink()
    else:
        other.write_bytes(pe(b"something else"))
    corpus.add("e_1/T/new.exe", pe(b"new"))
    assert corpus.run("audit") == 0
    out = capsys.readouterr().out
    assert "1 file(s) audited, 0 to remove" in out
    assert "not in the inventory" in out and "out of date" in out


def test_old_inventory_is_refused_after_a_failed_run(corpus, monkeypatch, capsys):
    corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.dry_run()
    corpus.add("d_1/T3/app.exe", pe(b"x"))
    with monkeypatch.context() as m:
        m.setattr(nas_cleanup, "tqdm", lambda *_a, **_k: iter(()).missing)
        with pytest.raises(AttributeError):
            corpus.run("inventory")
    for command in (["audit"], ["audit", "--delete"]):
        assert corpus.run(*command) == 2
        assert "did not finish" in capsys.readouterr().err
    assert (corpus.root / "d_1/T2/app.exe").exists()


@pytest.mark.parametrize("damage", ["no status", "edited"])
def test_inventory_without_proof_of_completion_is_refused(corpus, damage):
    corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.dry_run()
    inventory = corpus.audit / "nas_inventory.jsonl"
    if damage == "no status":
        inventory.with_suffix(".status.json").unlink()
    else:
        inventory.write_text(inventory.read_text() + "\n")
    assert corpus.run("audit") == 2


def test_wrong_or_unmounted_corpus_is_refused(corpus):
    path = corpus.add("d_1/T1/app.exe", b"broken")
    corpus.dry_run()
    path.unlink()
    assert corpus.run("audit") == 2


def test_inventory_and_audit_work_without_tqdm(corpus):
    corpus.add("d_1/T1/app.exe", pe(b"same"))
    corpus.add("d_1/T2/app.exe", pe(b"same"))
    script = ROOT / "utils" / "nas_cleanup.py"
    code = (
        "import runpy, sys; sys.modules['tqdm'] = None; sys.argv = sys.argv[1:]\n"
        "sys.path.insert(0, sys.argv[0].rsplit('nas_cleanup', 1)[0])\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')")
    for command in (["inventory"], ["audit"], ["audit", "--delete"]):
        done = subprocess.run(
            [sys.executable, "-c", code, str(script), "--packed-root", str(corpus.root), *command],
            capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
    assert not (corpus.root / "d_1/T2/app.exe").exists()


def test_delete_needs_a_matching_reviewed_plan(corpus):
    drop = corpus.add("d_1/T/app.exe", b"broken")
    good = corpus.add("e_1/T/rg.exe", pe(b"good"))
    assert corpus.run("inventory") == 0
    assert corpus.run("audit", "--delete") == 2
    corpus.dry_run()
    plan = corpus.audit / "audit_plan.csv"
    plan.write_text(plan.read_text() + f"e_1/T/rg.exe,{sha(pe(b'good'))},staging_file,\n")
    assert corpus.run("audit", "--delete") == 2
    assert drop.exists() and good.exists() and corpus.log_events() == []


def test_nothing_is_deleted_when_the_log_cannot_be_written(corpus):
    drop = corpus.add("d_1/T/app.exe", b"broken")
    corpus.dry_run()
    (corpus.audit / "audit_deletions.jsonl").mkdir()
    with pytest.raises(OSError):
        corpus.run("audit", "--delete")
    assert drop.exists()


@pytest.mark.parametrize("payloads", [{}, None])
def test_missing_payload_hashes_stop_the_audit(corpus, payloads):
    corpus.add("d_1/T/app.exe", b"broken")
    assert corpus.run("inventory") == 0
    if payloads is None:
        (corpus.audit / "benign_shas.json").unlink()
    else:
        corpus.write_payloads(payloads)
    assert corpus.run("audit") == 2


def test_payload_names():
    index = PayloadIndex({"rg.exe": "RG", "app.exe": "APP", "app two.exe": "TWO"})
    assert index.resolve("p_1/T/rg.exe") == "RG"
    assert index.resolve("p_1/T/merge.exe") is None
    assert index.resolve("p_1/T/app_two_protected.exe") == "TWO"
    assert index.resolve("p_1/T/app two.exe") == "TWO"
    assert index.resolve(f"p_1/T/{job_stem('app_two.exe')}.exe") == "TWO"
    assert index.resolve(f"p_1/{old_job_stem('app.exe')}.tmp/setup.exe") == "APP"
    assert index.resolve("p_1/T/unknown.exe") is None


def test_old_commands_still_ignore_staging_files(corpus):
    corpus.add("a_1/temp_upx/app.exe", pe(b"t"))
    corpus.add("a_1/T/app.exe", pe(b"1"))
    corpus.run("inventory")
    inventory = corpus.audit / "nas_inventory.jsonl"
    assert [r.path for r in nas_cleanup.load_inventory(inventory)] == ["a_1/T/app.exe"]
    assert len(nas_cleanup.load_inventory(inventory, include_staging=True)) == 2
