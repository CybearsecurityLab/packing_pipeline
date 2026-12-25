import json
import shutil

import pytest

from test_sha_gate import Corpus, corpus  # noqa: F401
from pe_helper import pe
from utils import import_corpus
from utils.sha_gate import ShaGate


def test_files_of_a_second_machine_go_through_the_gate(corpus, tmp_path):  # noqa: F811
    here = corpus.gate()
    assert corpus.publish(here, "mew_1/a.exe", pe(b"packed a")).accepted
    there = tmp_path / "clone"
    other = ShaGate(there, pipeline="gui", benign_dir=corpus.benign)
    def pack(rel, data, payload):
        out = corpus.staging / "o.exe"
        out.write_bytes(data)
        assert other.publish(source=out, destination=there / rel, packer_dir=rel.split("/")[0], app=payload,
                             input_sha256=other.add_input(corpus.benign / payload)).accepted
    pack("pelock_1/a.exe", pe(b"by pelock"), "a.exe")
    pack("pelock_1/b_protected.exe", pe(b"by pelock b"), "b.exe")
    pack("themida_1/b.exe", pe(b"packed a"), "b.exe")   # the bytes of mew's a.exe, made from another payload
    pack("themida_1/a.exe", pe(b"by themida"), "a.exe")
    (there / "themida_1/a.exe").write_bytes(pe(b"damaged..."))
    pack("fsg_1/a.exe", pe(b"stub"), "a.exe")
    bad = corpus.staging / "o.exe"
    bad.write_bytes(pe(b"stub"))
    assert not other.publish(source=bad, destination=there / "fsg_1/b.exe", packer_dir="fsg_1", app="b.exe",
                             input_sha256=other.add_input(corpus.benign / "b.exe")).accepted
    assert any(json.loads(row)["status"] == "flagged_for_removal" for row in open(there / "_audit/manifest.jsonl"))
    with open(there / "_audit/manifest.jsonl", "a") as fh:
        fh.write('{"half')
    args = [str(there), "--packed-root", str(corpus.root), "--benign-dir", str(corpus.benign)]
    assert import_corpus.main(args) == 1
    assert corpus.files() == ["mew_1/a.exe", "pelock_1/a.exe", "pelock_1/b_protected.exe"]
    row = next(r for r in corpus.rows("published") if r["output_path"].endswith("b_protected.exe"))
    assert row["app"] == "b.exe" and row["packer_dir"] == "pelock_1"
    assert (there / "pelock_1/a.exe").exists() and not list((corpus.root / "_audit/import").iterdir())
    n = len(corpus.rows("published"))
    import_corpus.main(args)
    assert len(corpus.rows("published")) == n
