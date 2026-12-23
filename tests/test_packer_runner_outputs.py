"""Output integrity of packer_runner.pack_single_file with fake packers."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

_UTILS = Path(__file__).resolve().parent.parent / "utils"
if str(_UTILS) not in sys.path:
    sys.path.insert(0, str(_UTILS))

import packer_runner as pr  # noqa: E402
from sha_gate import ShaGate  # noqa: E402


def pe(payload: bytes = b"") -> bytes:
    return b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0" + payload


def _script(tmp: Path, body: str) -> Path:
    path = tmp / "tool" / "fake.py"
    path.parent.mkdir(exist_ok=True)
    path.write_text("import sys, shutil, subprocess, time\n" + body)
    return path


def _pack(tmp: Path, body: str, *, src=None, behavior="explicit", timeout=20,
          deps=(), config=None, packer="fake", template=None, name=None):
    if src is None:
        src = tmp / "app.exe"
        src.write_bytes(pe(b"input"))
    out = tmp / "out"
    out.mkdir(exist_ok=True)
    args = [
        str(src), str(out), str(_script(tmp, body)),
        template or "{python} {bin} {in} {out}", 0, timeout, behavior,
        list(deps), config or {}, "", packer, None, "fake_1.0",
    ]
    if name:
        args.append(name)
    return pr.pack_single_file(tuple(args)), out


def test_valid_output_is_published(tmp_path):
    (ok, msg), out = _pack(
        tmp_path, "open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+b'x')")
    assert ok, msg
    assert (out / "app.exe").read_bytes() == pe(b"inputx")


@pytest.mark.parametrize("payload", ["b''", "b'garbage'", "b'MZ'"])
def test_non_pe_output_is_rejected(tmp_path, payload):
    (ok, _), out = _pack(tmp_path, f"open(sys.argv[2],'wb').write({payload})")
    assert not ok
    assert not list(out.glob("*.exe"))


def test_failed_dependency_leaves_no_unpacked_copy_in_output(tmp_path):
    dep = tmp_path / "dep.py"
    dep.write_text("import sys; sys.exit(2)")
    config = {
        "definitions": [{"packer_name": "dep", "output_behavior": "explicit"}],
        "test_cases": [{"id": "DEP_DEFAULT", "packer_name": "dep",
                        "binary_path": str(dep),
                        "cli_template": "{python} {bin} {in} {out}"}],
    }
    (ok, msg), out = _pack(tmp_path, "", deps=["dep"], config=config)
    assert not ok and "dep" in msg
    assert not list(out.glob("*.exe"))


def test_stale_staged_output_of_an_interrupted_run_is_not_published(tmp_path):
    fail_once = "open(sys.argv[2],'wb').write(b'MZ'); sys.exit(1)"
    (ok, _), out = _pack(tmp_path, fail_once)
    assert not ok
    staged = next((out / "_temp_build").rglob("out_*.exe"))
    staged.write_bytes(pe(b"stale"))
    (ok, _), out = _pack(tmp_path, "pass")
    assert not ok
    assert not (out / "app.exe").exists()


def test_timeout_kills_grandchildren(tmp_path):
    marker = tmp_path / "marker"
    child = f"import time; time.sleep(3); open({str(marker)!r},'w').write('x')"
    start = time.time()
    (ok, msg), _ = _pack(
        tmp_path, f"subprocess.Popen([sys.executable,'-c',{child!r}]); time.sleep(60)",
        timeout=1)
    assert not ok and "Timeout" in msg
    assert time.time() - start < 3
    time.sleep(3)
    assert not marker.exists()


def test_hash_change_fallback_requires_a_pe(tmp_path, monkeypatch):
    monkeypatch.setitem(pr.PACKER_SETTINGS, "fake", {"timeout": 1, "success_by_hash": True})
    body = "open(sys.argv[1],'wb').write({}); time.sleep(60)"
    template = "{python} {bin} {in}"
    (ok, _), out = _pack(tmp_path, body.format("b''"), behavior="in_place",
                         timeout=1, template=template)
    assert not ok and not (out / "app.exe").exists()
    (ok, msg), out = _pack(tmp_path, body.format(repr(pe(b"packed"))), behavior="in_place",
                           timeout=1, template=template)
    assert ok, msg


def test_colliding_sanitized_names_get_distinct_outputs():
    names = pr.assign_output_names(["/s/a_b.exe", "/s/a b.exe", "/s/c d.exe"])
    assert names["/s/a_b.exe"] == "a_b.exe"
    assert names["/s/c d.exe"] == "c_d.exe"
    assert names["/s/a b.exe"].startswith("a_b_")
    both = pr.assign_output_names(["/s/a b_c.exe", "/s/a_b c.exe"])
    assert len(set(both.values())) == 2


def test_gate_keeps_packer_identity_from_cleanup_inventory(tmp_path):
    from nas_cleanup import InventoryState, create_inventory

    root = tmp_path / "packed"
    sample = root / "fake_1.0" / "CASE" / "app.exe"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(pe(b"packed"))
    audit = root / "_audit"
    create_inventory(root, audit / "nas_inventory.jsonl",
                     state=InventoryState(audit / "inventory.state.json"))

    gate = ShaGate(root, pipeline="cli")
    src = tmp_path / "in.exe"
    src.write_bytes(pe(b"in"))
    again = root / "fake_1.0" / "CASE2" / "app.exe"
    again.parent.mkdir()
    again.write_bytes(pe(b"packed"))
    result = gate.verify_pack(input_path=src, output_path=again,
                              packer_dir="fake_1.0", app="app.exe")
    assert result.accepted, result.message


def test_prime_inputs_skips_unreadable_files(tmp_path):
    gate = ShaGate(tmp_path / "packed", pipeline="cli")
    good = tmp_path / "good.exe"
    good.write_bytes(pe())
    assert list(gate.prime_inputs([tmp_path / "gone.exe", good])) == [str(good)]


def test_interrupt_cancels_queued_jobs(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    for i in range(20):
        (src / f"{i}.exe").write_bytes(pe(bytes([i])))
    ran = []

    def fake_pack(job):
        ran.append(job[0])
        (Path(job[1]) / "_temp_build" / "i1").mkdir(parents=True, exist_ok=True)
        time.sleep(0.2)
        return True, "Packed"

    def interrupted(_):
        raise KeyboardInterrupt
        yield

    binary = tmp_path / "bin"
    binary.write_bytes(b"")
    monkeypatch.setattr(pr, "_cancel_event", threading.Event())
    monkeypatch.setattr(pr, "pack_single_file", fake_pack)
    monkeypatch.setattr(pr, "PACKED_OUTPUT_DIR", str(tmp_path / "packed"))
    monkeypatch.setattr(pr, "get_targets", lambda _: [str(p) for p in src.iterdir()])
    monkeypatch.setattr(pr.concurrent.futures, "as_completed", interrupted)
    config = {
        "definitions": [{"packer_name": "fake", "version": "1", "tags": ["CLI"]}],
        "test_cases": [{"id": "A", "packer_name": "fake", "binary_path": str(binary),
                        "cli_template": "{bin}"}],
    }
    with pytest.raises(KeyboardInterrupt):
        pr.run_packing("fake", config=config, workers=1)
    assert len(ran) <= 2
    assert not list((tmp_path / "packed").rglob("_temp_build"))


def test_same_name_in_two_folders_gets_distinct_outputs():
    paths = ["/s/x86/setup.exe", "/s/b/setup.exe", "/s/c/Setup.exe"]
    names = pr.assign_output_names(paths, root="/s", sanitize=False)
    assert names["/s/x86/setup.exe"] == "setup.exe"
    assert len({n.lower() for n in names.values()}) == 3
    moved = pr.assign_output_names(
        [p.replace("/s/", "/t/") for p in paths], root="/t", sanitize=False)
    assert list(moved.values()) == list(names.values())


@pytest.mark.parametrize("with_dependency", [False, True])
def test_manifest_records_the_payload_hash(tmp_path, with_dependency):
    src = tmp_path / "app.exe"
    src.write_bytes(pe(b"payload"))
    dep = tmp_path / "dep.py"
    dep.write_text("import sys; open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+b'D')")
    config = {
        "definitions": [{"packer_name": "dep", "output_behavior": "explicit"}],
        "test_cases": [{"id": "DEP_DEFAULT", "packer_name": "dep", "binary_path": str(dep),
                        "cli_template": "{python} {bin} {in} {out}"}],
    }
    out = tmp_path / "packed" / "fake_1.0" / "CASE"
    out.mkdir(parents=True)
    gate = ShaGate(tmp_path / "packed", pipeline="cli")
    tool = _script(tmp_path, "d=open(sys.argv[1],'rb').read(); open(sys.argv[1],'ab').write(b'!');"
                             "open(sys.argv[2],'wb').write(d+b'P')")
    ok, msg = pr.pack_single_file((
        str(src), str(out), str(tool), "{python} {bin} {in} {out}", 0, 20, "explicit",
        ["dep"] if with_dependency else [], config, "", "fake", gate, "fake_1.0"))
    assert ok, msg
    row = json.loads((tmp_path / "packed" / "_audit" / "manifest.jsonl").read_text())
    assert row["input_sha256"] == hashlib.sha256(src.read_bytes()).hexdigest()
    assert row["output_sha256"] == hashlib.sha256((out / "app.exe").read_bytes()).hexdigest()
