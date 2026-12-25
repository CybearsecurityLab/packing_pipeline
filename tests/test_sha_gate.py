"""Rules of utils.sha_gate: what may enter the corpus and what is logged."""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from pe_helper import pe
from utils import sha_gate
from utils.sha_gate import GateError, ShaGate


class Corpus:
    def __init__(self, tmp_path: Path):
        self.root = tmp_path / "packed_sources"
        self.benign = tmp_path / "benign_sources" / "x86"
        self.benign.mkdir(parents=True)
        self.staging = tmp_path / "staging"
        self.staging.mkdir()
        for name in ("a.exe", "b.exe"):
            self.payload(name)

    def payload(self, name, data=None):
        path = self.benign / name
        path.write_bytes(pe(data or f"payload {name}".encode()))
        return path

    def gate(self, **kw):
        return ShaGate(self.root, pipeline="test", **kw)

    def publish(self, gate, rel, data, payload="a.exe", **kw):
        source = self.staging / "out.exe"
        source.write_bytes(data)
        result = gate.publish(
            source=source,
            destination=self.root / rel,
            packer_dir=rel.split("/")[0],
            app=rel.split("/")[-1],
            input_sha256=gate.add_input(self.benign / payload),
            **kw,
        )
        assert not source.exists()
        return result

    def rows(self, status=None):
        path = self.root / "_audit" / "manifest.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        return [r for r in rows if status in (None, r["status"])]

    def files(self):
        return sorted(
            p.relative_to(self.root).as_posix() for p in self.root.rglob("*.exe"))


@pytest.fixture
def corpus(tmp_path):
    return Corpus(tmp_path)


def test_publishes_and_logs_a_distinct_output(corpus):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/CASE/a.exe", pe(b"1")).accepted
    assert corpus.publish(gate, "mew_1/b.exe", pe(b"2"), "b.exe").accepted
    assert corpus.files() == ["mew_1/b.exe", "upx_1/CASE/a.exe"]
    first = corpus.rows("published")[0]
    assert first["input_sha256"] == hashlib.sha256(pe(b"payload a.exe")).hexdigest()
    assert first["output_sha256"] == hashlib.sha256(pe(b"1")).hexdigest()
    assert (first["packer_dir"], first["test_case"], first["app"]) == ("upx_1", "CASE", "a.exe")


@pytest.mark.parametrize("data,kw,code", [
    (pe(b"payload a.exe"), {}, "PACK_FAILED_PASSTHROUGH"),
    (pe(b"stage"), {"staged_sha256": hashlib.sha256(pe(b"stage")).hexdigest()},
     "PACK_FAILED_PASSTHROUGH"),
    (pe(b"payload b.exe"), {}, "PACK_OUTPUT_MATCHES_OTHER_INPUT"),
    (b"x" * 31, {}, "PACK_INVALID_PE"),
    (b"MZ" + b"\0" * 254, {}, "PACK_INVALID_PE"),
    (b"", {}, "PACK_INVALID_PE"),
])
def test_rejects_unpacked_and_broken_outputs(corpus, data, kw, code):
    result = corpus.publish(corpus.gate(), "upx_1/CASE/a.exe", data, **kw)
    assert not result.accepted and result.code == code
    assert corpus.files() == []
    assert corpus.rows()[-1]["code"] == code


def test_payload_deleted_from_disk_is_still_a_known_payload(corpus):
    corpus.gate()
    (corpus.benign / "b.exe").unlink()
    result = corpus.publish(corpus.gate(), "upx_1/C/a.exe", pe(b"payload b.exe"))
    assert result.code == "PACK_OUTPUT_MATCHES_OTHER_INPUT"


@pytest.mark.parametrize("second", ["upx_1/CASE2/a.exe", "mew_1/a.exe"])
def test_first_file_wins_whatever_the_configuration_or_packer(corpus, second):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/CASE/a.exe", pe(b"1")).accepted
    result = corpus.publish(gate, second, pe(b"1"))
    assert result.code == "PACK_DUPLICATE_OUTPUT"
    assert result.duplicate_of == str(corpus.root / "upx_1/CASE/a.exe")
    assert corpus.files() == ["upx_1/CASE/a.exe"]
    assert corpus.rows("rejected")[0]["duplicate_of"] == result.duplicate_of
    assert corpus.rows("flagged_for_removal") == []


@pytest.mark.parametrize("reopen", [False, True])
def test_same_bytes_from_two_payloads_invalidate_both(corpus, reopen):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/CASE/a.exe", pe(b"1")).accepted
    if reopen:
        gate = corpus.gate()
    result = corpus.publish(gate, "upx_1/CASE/b.exe", pe(b"1"), "b.exe")
    assert result.code == "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS"
    assert corpus.files() == ["upx_1/CASE/a.exe"]
    flagged = corpus.rows("flagged_for_removal")
    assert [r["output_path"] for r in flagged] == [str(corpus.root / "upx_1/CASE/a.exe")]
    (corpus.root / "upx_1/CASE/a.exe").unlink()
    again = corpus.publish(corpus.gate(), "upx_1/CASE/a.exe", pe(b"1"))
    assert again.code == "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS"
    assert len(corpus.rows("flagged_for_removal")) == 1


def test_payload_of_a_file_from_before_the_gate_comes_from_its_name(corpus):
    old = corpus.root / "upx_1" / "CASE" / "a.exe"
    old.parent.mkdir(parents=True)
    old.write_bytes(pe(b"1"))
    gate = corpus.gate()
    assert corpus.publish(gate, "mew_1/a.exe", pe(b"1")).code == "PACK_DUPLICATE_OUTPUT"
    assert (corpus.publish(gate, "mew_1/b.exe", pe(b"1"), "b.exe").code
            == "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS")


def test_identical_payloads_under_two_names_are_one_payload(corpus):
    corpus.payload("copy.exe", b"payload a.exe")
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).accepted
    result = corpus.publish(gate, "upx_1/C/copy.exe", pe(b"1"), "copy.exe")
    assert result.code == "PACK_DUPLICATE_OUTPUT"


@pytest.mark.parametrize("data", [b"1", b"2"])
def test_rerun_may_replace_its_own_file(corpus, data):
    assert corpus.publish(corpus.gate(), "upx_1/CASE/a.exe", pe(b"1")).accepted
    assert corpus.publish(corpus.gate(), "upx_1/CASE/a.exe", pe(data)).accepted
    assert (corpus.root / "upx_1/CASE/a.exe").read_bytes() == pe(data)
    if data == b"2":
        assert corpus.publish(corpus.gate(), "upx_1/CASE2/a.exe", pe(b"1")).accepted


def test_a_deleted_file_no_longer_blocks_its_bytes(corpus):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/CASE/a.exe", pe(b"1")).accepted
    (corpus.root / "upx_1/CASE/a.exe").unlink()
    assert corpus.publish(gate, "upx_1/CASE2/a.exe", pe(b"1")).accepted


def test_concurrent_gates_see_each_others_outputs(corpus):
    cli, gui = corpus.gate(), corpus.gate()
    assert corpus.publish(cli, "a_1/a.exe", pe(b"1")).accepted
    assert corpus.publish(gui, "b_1/a.exe", pe(b"1")).code == "PACK_DUPLICATE_OUTPUT"
    assert corpus.publish(gui, "b_1/a.exe", pe(b"2")).accepted
    corpus.gate()
    assert corpus.publish(cli, "c_1/a.exe", pe(b"2")).code == "PACK_DUPLICATE_OUTPUT"


def test_racing_processes_publish_one_copy(corpus, tmp_path):
    script = tmp_path / "race.py"
    script.write_text(
        "import sys, time\n"
        "from pathlib import Path\n"
        "sys.path[:0] = sys.argv[4:]\n"
        "from pe_helper import pe\n"
        "from utils.sha_gate import ShaGate\n"
        "root, me, go = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])\n"
        "gate = ShaGate(root, pipeline=me)\n"
        "sha = gate.add_input(root.parent / 'benign_sources/x86/a.exe')\n"
        "while not go.exists(): time.sleep(0.001)\n"
        "for i in range(30):\n"
        "    src = root.parent / f'{me}.exe'\n"
        "    src.write_bytes(pe(b'%d' % i))\n"
        "    gate.publish(source=src, destination=root / me / f'{i}.exe',\n"
        "                 packer_dir=me, app=f'{i}.exe', input_sha256=sha)\n")
    go = tmp_path / "go"
    tests = Path(__file__).resolve().parent
    procs = [subprocess.Popen(
        [sys.executable, str(script), str(corpus.root), me, str(go),
         str(tests), str(tests.parent)]) for me in ("p1", "p2", "p3")]
    go.touch()
    assert [p.wait(60) for p in procs] == [0, 0, 0]
    contents = [p.read_bytes() for p in corpus.root.rglob("*.exe")]
    assert len(contents) == len(set(contents)) == 30


@pytest.mark.parametrize("breakage", ["lock", "cache", "manifest", "hash", "no payload"])
def test_nothing_is_published_when_the_gate_cannot_work(corpus, monkeypatch, breakage):
    gate = corpus.gate()
    kw = {}
    if breakage == "lock":
        monkeypatch.setattr(sha_gate, "_LOCK_TIMEOUT", 0.05)
        holder = sha_gate.file_lock(gate._lock_path, 0)
        holder.__enter__()
    elif breakage in ("cache", "manifest"):
        path = getattr(gate, f"_{breakage}_path")
        path.unlink(missing_ok=True)
        path.mkdir()
    elif breakage == "hash":
        monkeypatch.setattr(sha_gate, "get_sha256", lambda _p: 1 / 0)
    source = corpus.staging / "o.exe"
    source.write_bytes(pe(b"1"))
    result = gate.publish(
        source=source, destination=corpus.root / "upx_1/C/a.exe", packer_dir="upx_1",
        app="a.exe", input_sha256=None if breakage == "no payload" else "0" * 64, **kw)
    if breakage == "lock":
        holder.__exit__(None, None, None)
    assert not result.accepted and result.code == "PACK_SHA_GATE_ERROR"
    assert corpus.files() == [] and not source.exists()


def test_a_failed_log_write_takes_the_file_back(corpus, monkeypatch):
    gate = corpus.gate()
    real = sha_gate.append_line

    def full_disk(path, row):
        if row.get("status") == "published":
            raise OSError("disk full")
        real(path, row)

    monkeypatch.setattr(sha_gate, "append_line", full_disk)
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).code == "PACK_SHA_GATE_ERROR"
    assert corpus.files() == []


def test_gate_does_not_open_without_its_lock(corpus, monkeypatch):
    (corpus.root / "_audit" / "gate.lock").mkdir(parents=True)
    with pytest.raises(GateError):
        corpus.gate()


def test_staging_and_audit_folders_are_not_corpus(corpus):
    for folder in ("temp", "temp_upx", "_temp_build"):
        path = corpus.root / "s_1" / folder / "a.exe"
        path.parent.mkdir(parents=True)
        path.write_bytes(pe(b"1"))
    for folder in ("_audit", "_quarantine", "_diag", ".qsyncclient"):
        path = corpus.root / folder / "a.exe"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pe(b"1"))
    assert corpus.publish(corpus.gate(), "upx_1/C/a.exe", pe(b"1")).accepted


def test_files_that_bypass_the_gate_are_quarantined(corpus):
    gate = corpus.gate()
    out = corpus.root / "mew_1"
    (out / "CR_1.tmp").mkdir(parents=True)
    (out / "old.exe").write_bytes(pe(b"old"))
    before = {str(out / "old.exe")}
    assert corpus.publish(gate, "mew_1/a.exe", pe(b"1")).accepted
    (out / "CR_1.tmp" / "setup.exe").write_bytes(pe(b"dropped"))
    assert gate.quarantine_ungated(out, before) == [str(out / "CR_1.tmp" / "setup.exe")]
    assert corpus.files() == [
        "_quarantine/ungated/mew_1/CR_1.tmp/setup.exe", "mew_1/a.exe", "mew_1/old.exe"]
    assert corpus.rows()[-1]["code"] == "PACK_UNGATED_FILE"


def test_payloads_and_corpus_are_hashed_once(corpus, monkeypatch):
    gate = corpus.gate()
    corpus.publish(gate, "upx_1/C/a.exe", pe(b"1"))
    hashed = []
    monkeypatch.setattr(sha_gate, "get_sha256", lambda p: hashed.append(p) or "x")
    again = corpus.gate()
    again.prime_inputs(corpus.benign.iterdir())
    assert hashed == []


def test_earlier_rejections_are_only_remembered_for_the_current_run(corpus):
    gate = corpus.gate()
    corpus.publish(gate, "upx_1/C/a.exe", b"broken")
    key = ("upx_1", "C", "a.exe")
    assert corpus.gate().earlier_rejection(*key) is None
    since = "2000-01-01T00:00:00+00:00"
    assert corpus.gate(skip_rejected_since=since).earlier_rejection(*key) == "PACK_INVALID_PE"
    assert corpus.gate(skip_rejected_since="9999").earlier_rejection(*key) is None


def test_debug_log(corpus):
    gate = corpus.gate(log_debug=True)
    gate._enable_debug_log()
    log = corpus.root / "_audit" / "gate.log"
    handlers = [h for h in logging.getLogger("sha_gate").handlers
                if getattr(h, "baseFilename", "") == str(log)]
    assert len(handlers) == 1
    corpus.publish(gate, "upx_1/C/a.exe", pe(b"1"))
    corpus.publish(gate, "upx_1/C/b.exe", b"broken", "b.exe")
    text = log.read_text(encoding="utf-8")
    assert "ACCEPT packer=upx_1" in text and "REJECT PACK_INVALID_PE" in text


def test_a_file_replaced_after_the_check_is_not_published(corpus, monkeypatch):
    gate, real = corpus.gate(), sha_gate.replace_file

    def swap(source, target):
        if str(target).endswith(".partial"):
            Path(source).write_bytes(pe(b"somebody else's longer output"))
        real(source, target)

    monkeypatch.setattr(sha_gate, "replace_file", swap)
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).code == "PACK_SHA_GATE_ERROR"
    assert corpus.files() == []


def test_a_file_is_recorded_before_it_is_visible(corpus, monkeypatch):
    gate, real, seen = corpus.gate(), sha_gate.replace_file, []

    def look(source, target):
        if Path(target).suffix == ".exe":
            seen.append(len(corpus.rows("published")))
        real(source, target)

    monkeypatch.setattr(sha_gate, "replace_file", look)
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).accepted
    assert seen == [1]


def test_a_failed_rerun_keeps_the_earlier_result(corpus, monkeypatch):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).accepted
    monkeypatch.setattr(sha_gate, "append_line", lambda *_a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        corpus.publish(gate, "upx_1/C/a.exe", pe(b"2"))
    assert (corpus.root / "upx_1/C/a.exe").read_bytes() == pe(b"1")


def test_a_half_written_row_does_not_swallow_the_next_one(corpus):
    gate = corpus.gate()
    assert corpus.publish(gate, "upx_1/C/a.exe", pe(b"1")).accepted
    for log in (gate._manifest_path, gate._cache_path):
        with log.open("a") as f:
            f.write('{"status": "publ')
    assert corpus.publish(gate, "upx_1/C/b.exe", pe(b"2"), "b.exe").accepted
    rows = gate._manifest_path.read_text().splitlines()
    assert json.loads(rows[-1])["app"] == "b.exe" and len(rows) == 3
    assert not corpus.publish(corpus.gate(), "upx_1/D/b.exe", pe(b"2"), "b.exe").accepted


def test_a_file_replaced_while_another_gate_opens_keeps_its_new_hash(corpus, monkeypatch):
    old = corpus.gate()
    assert corpus.publish(old, "x_1/a.exe", pe(b"A")).accepted
    real = sha_gate.iter_samples

    def scan(root):
        yield from real(root)
        monkeypatch.setattr(sha_gate, "iter_samples", real)
        assert corpus.publish(old, "x_1/a.exe", pe(b"BB")).accepted

    monkeypatch.setattr(sha_gate, "iter_samples", scan)
    new = corpus.gate()
    assert corpus.publish(new, "y_1/a.exe", pe(b"BB")).code == "PACK_DUPLICATE_OUTPUT"


def test_flags_of_another_process_count_at_once(corpus):
    one, two = corpus.gate(), corpus.gate()
    assert corpus.publish(one, "x_1/a.exe", pe(b"same")).accepted
    assert not corpus.publish(one, "x_1/b.exe", pe(b"same"), "b.exe").accepted
    assert corpus.publish(one, "x_1/a.exe", pe(b"other")).accepted
    assert corpus.publish(two, "y_1/a.exe", pe(b"same")).code == "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS"


def test_only_window_packers_retry_an_unchanged_file(corpus):
    for pipeline, kept in (("gui", None), ("cli", "PACK_FAILED_PASSTHROUGH")):
        gate = ShaGate(corpus.root, pipeline=pipeline)
        corpus.publish(gate, f"{pipeline}_1/a.exe", pe(b"payload a.exe"))
        again = ShaGate(corpus.root, pipeline=pipeline, skip_rejected_since="2000")
        assert again.earlier_rejection(f"{pipeline}_1", "", "a.exe") == kept


@pytest.mark.parametrize("cut", [70, 80, 120])
def test_a_file_that_ends_inside_its_headers_is_refused(corpus, cut):
    assert corpus.publish(corpus.gate(), "x_1/a.exe", pe()[:cut]).code == "PACK_INVALID_PE"


def test_a_log_shared_by_processes_keeps_every_row(tmp_path):
    log = tmp_path / "failures.jsonl"
    code = ("import sys; from pathlib import Path; from utils.sha_gate import log_line\n"
            "for i in range(200): log_line(Path(sys.argv[1]), {'who': sys.argv[2], 'i': i, 'text': 'x' * 400})")
    root = Path(sha_gate.__file__).parents[1]
    runs = [subprocess.Popen([sys.executable, "-c", code, str(log), str(n)], cwd=root) for n in range(4)]
    assert [r.wait() for r in runs] == [0] * 4
    assert len({(r["who"], r["i"]) for r in map(json.loads, log.read_text().splitlines())}) == 800


def test_a_failed_replace_keeps_the_file_on_disk_known_everywhere(corpus, monkeypatch):
    one, two = corpus.gate(), corpus.gate()
    assert corpus.publish(one, "x_1/a.exe", pe(b"old")).accepted
    real = sha_gate.replace_file

    def locked(source, target):
        if Path(target).suffix == ".exe":
            raise PermissionError(13, "in use")
        real(source, target)

    monkeypatch.setattr(sha_gate, "replace_file", locked)
    assert corpus.publish(one, "x_1/a.exe", pe(b"new")).code == "PACK_SHA_GATE_ERROR"
    monkeypatch.setattr(sha_gate, "replace_file", real)
    assert (corpus.root / "x_1/a.exe").read_bytes() == pe(b"old")
    for gate in (one, two, corpus.gate()):
        result = corpus.publish(gate, "y_1/b.exe", pe(b"old"), "b.exe")
        assert result.code == "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS"
    last = json.loads(one._cache_path.read_text().splitlines()[-1])
    assert last["sha256"] == hashlib.sha256(pe(b"old")).hexdigest()


def test_a_rejection_outside_the_gate_waits_for_the_gate(corpus, monkeypatch):
    gate, held = corpus.gate(), []
    real = sha_gate.append_line
    monkeypatch.setattr(sha_gate, "append_line", lambda p, r: (held.append(gate._gate_held), real(p, r)))
    corpus.publish(gate, "x_1/a.exe", b"no program")
    known = gate.add_input(corpus.benign / "a.exe")
    monkeypatch.setattr(gate, "add_input", lambda _path: known)
    monkeypatch.setattr(sha_gate, "get_sha256", lambda _path: 1 / 0)
    assert corpus.publish(gate, "x_1/a.exe", pe(b"1")).code == "PACK_SHA_GATE_ERROR"
    assert held == [True, True]
