"""`nas_cleanup.py audit`: which files it lists, which it keeps, how it deletes."""

from __future__ import annotations

import csv
import hashlib
import json

import pytest

from pe_helper import pe
from utils import nas_cleanup
from utils.payloads import PayloadIndex, job_stem, old_job_stem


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
def test_file_changed_after_the_dry_run_is_kept(corpus, change):
    keep = corpus.add("d_1/T1/app.exe", pe(b"same"))
    drop = corpus.add("d_1/T2/app.exe", pe(b"same"))
    corpus.dry_run()
    if change == "target":
        drop.write_bytes(pe(b"new!"))
    elif change == "kept missing":
        keep.unlink()
    else:
        keep.write_bytes(pe(b"new!"))
    assert corpus.run("audit", "--delete") == 1
    assert drop.exists()
    assert [e["event"] for e in corpus.log_events()] == ["refused"]


def test_delete_needs_a_matching_reviewed_plan(corpus):
    drop = corpus.add("d_1/T/app.exe", b"broken")
    assert corpus.run("inventory") == 0
    assert corpus.run("audit", "--delete") == 2
    corpus.dry_run()
    plan = corpus.audit / "audit_plan.csv"
    plan.write_text(plan.read_text() + "e_1/T/rg.exe," + "0" * 64 + ",staging_file,\n")
    assert corpus.run("audit", "--delete") == 2
    assert drop.exists() and corpus.log_events() == []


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
