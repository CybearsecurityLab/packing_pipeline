"""The record says whether an output kept the data behind its original."""

from __future__ import annotations

import io
import json
import random
import struct
import zlib

import pytest

from test_payload_evidence import program
from utils import size_report
from utils.appended_data import AppendedData, appended_range
from utils.sha_gate import ShaGate

NOISE = random.Random(5).randbytes(300_000)
CODE = random.Random(6).randbytes(40_000)
TEXT = b"".join(b"line %d of a text\n" % n for n in range(20_000))


def signed(data):
    data = bytearray(data)
    struct.pack_into("<II", data, struct.unpack_from("<I", data, 60)[0] + 152, len(data), 800)
    return bytes(data) + random.Random(7).randbytes(800)


@pytest.mark.parametrize("overlay, output, expected", [
    (b"", CODE, (0, "none")),
    (NOISE, b"stub" + NOISE + b"end", (300_000, "kept")),
    (NOISE, CODE, (300_000, "dropped")),
    (NOISE, CODE + NOISE[:250_000], (300_000, "unknown")),
    (NOISE, bytes(b ^ 0x5A for b in NOISE), (300_000, "unknown")),
    (TEXT, zlib.compress(TEXT, 9), (len(TEXT), "unknown")),
    (NOISE[:5000], CODE, (5000, "unknown")),
    (bytes(400_000), CODE, (400_000, "unknown")),
    (bytes(400), bytes(5000), (400, "unknown")),
])
def test_only_what_is_proven_is_recorded(tmp_path, overlay, output, expected):
    (tmp_path / "o").write_bytes(program(CODE, overlay=overlay))
    (tmp_path / "p").write_bytes(output)
    assert AppendedData(tmp_path / "c").compare("s", tmp_path / "o", tmp_path / "p") == expected


def test_a_certificate_is_not_appended_data(tmp_path):
    plain, installer = program(CODE), program(CODE, overlay=NOISE)
    for data in (plain, installer):
        assert appended_range(signed(data)) == appended_range(data)


def test_a_later_match_counts_when_an_earlier_one_is_cut_off(tmp_path):
    (tmp_path / "o").write_bytes(program(CODE, overlay=NOISE))
    (tmp_path / "p").write_bytes(NOISE[:100] + b"x" + NOISE)
    assert AppendedData().compare("s", tmp_path / "o", tmp_path / "p").state == "kept"


@pytest.mark.parametrize("original", [None, "missing", "text"])
def test_an_unreadable_original_gives_unknown(tmp_path, original):
    (tmp_path / "text").write_bytes(b"no program")
    (tmp_path / "p").write_bytes(CODE)
    path = original and tmp_path / original
    assert AppendedData().compare("s", path, tmp_path / "p") == (None, "unknown")


def test_the_slow_part_is_done_once(tmp_path, monkeypatch):
    from utils import appended_data

    (tmp_path / "o").write_bytes(program(CODE, overlay=NOISE))
    (tmp_path / "p").write_bytes(CODE)
    assert AppendedData(tmp_path).compare("s", tmp_path / "o", tmp_path / "p").state == "dropped"
    monkeypatch.setattr(appended_data, "_compressed_size", None)
    assert AppendedData(tmp_path).compare("s", tmp_path / "o", tmp_path / "p").state == "dropped"


@pytest.fixture
def corpus(tmp_path):
    benign, root = tmp_path / "benign_sources" / "x86", tmp_path / "packed_sources"
    benign.mkdir(parents=True)
    (benign / "a.exe").write_bytes(program(CODE, overlay=NOISE))

    def publish(packer, data):
        gate = ShaGate(root, pipeline="t")
        (tmp_path / "out.exe").write_bytes(data)
        return gate.publish(
            source=tmp_path / "out.exe", destination=root / packer / "a.exe", packer_dir=packer,
            app="a.exe", input_sha256=gate.add_input(benign / "a.exe"))

    publish.root, publish.benign = root, benign
    return publish


def rows(root, name):
    text = (root / "_audit" / name).read_text(encoding="utf-8")
    return {r["packer_dir"]: (r["appended_size"], r["appended_data"])
            for r in map(json.loads, text.splitlines())}


def test_index_log_and_report_say_the_same_and_stay_after_a_restart(corpus, monkeypatch):
    assert corpus("strips_1", program(CODE[:20_000])).accepted
    assert corpus("keeps_1", program(CODE[:30_000], overlay=NOISE)).accepted
    expected = {"strips_1": (300_000, "dropped"), "keeps_1": (300_000, "kept")}
    ShaGate(corpus.root, pipeline="t")
    assert rows(corpus.root, "published_shas.jsonl") == expected
    assert rows(corpus.root, "manifest.jsonl") == expected

    fresh = list(size_report.examine(corpus.root, corpus.benign))
    monkeypatch.setattr(size_report.AppendedData, "compare", None)
    (corpus.root / "strips_1" / "a.exe").touch()
    with pytest.raises(TypeError):
        list(size_report.examine(corpus.root, corpus.benign))
    assert {s.packer_dir: (s.appended_size, s.appended_data) for s in fresh} == expected
    text = io.StringIO()
    size_report.print_report(fresh, text)
    lines = {line.split()[0]: line.split()[1:] for line in text.getvalue().splitlines() if line}
    assert (lines["strips_1"], lines["keeps_1"]) == (["0", "1", "0", "0"], ["1", "0", "0", "0"])


def test_the_record_never_changes_the_decision(corpus, monkeypatch):
    outputs = {"a_1": program(CODE[:20_000]), "b_1": program(CODE[:30_000], overlay=NOISE),
               "c_1": b"no program", "d_1": (corpus.benign / "a.exe").read_bytes()}
    from utils import appended_data

    def broken(*_args):
        raise OSError("cannot read")

    monkeypatch.setattr(appended_data, "appended_range", broken)
    codes = {packer: corpus(packer, data).code for packer, data in outputs.items()}
    assert codes == {"a_1": "", "b_1": "", "c_1": "PACK_INVALID_PE",
                     "d_1": "PACK_FAILED_PASSTHROUGH"}
    assert rows(corpus.root, "published_shas.jsonl") == {
        "a_1": (None, "unknown"), "b_1": (None, "unknown")}
