"""Output integrity of packer_runner.pack_single_file with fake packers."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

_UTILS = Path(__file__).resolve().parent.parent / "utils"
if str(_UTILS) not in sys.path:
    sys.path.insert(0, str(_UTILS))

import packer_runner as pr  # noqa: E402
from pe_helper import pe  # noqa: E402
from sha_gate import ShaGate  # noqa: E402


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
    out = tmp / "packed" / "fake_1.0" / "CASE"
    out.mkdir(parents=True, exist_ok=True)
    args = [
        str(src), str(out), str(_script(tmp, body)),
        template or "{python} {bin} {in} {out}", 0, timeout, behavior,
        list(deps), config or {}, "", packer,
        ShaGate(tmp / "packed", pipeline="cli"), "fake_1.0",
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
    monkeypatch.setitem(pr.PACKER_SETTINGS, "fake", {"timeout": 20, "success_by_hash": True})
    body = "open(sys.argv[1],'wb').write({}); sys.exit(3)"
    template = "{python} {bin} {in}"
    (ok, _), out = _pack(tmp_path, body.format("b''"), behavior="in_place",
                         timeout=20, template=template)
    assert not ok and not (out / "app.exe").exists()
    (ok, msg), out = _pack(tmp_path, body.format(repr(pe(b"packed"))), behavior="in_place",
                           timeout=20, template=template)
    assert ok, msg


def test_colliding_sanitized_names_get_distinct_outputs():
    names = pr.assign_output_names(["/s/a_b.exe", "/s/a b.exe", "/s/c d.exe"])
    assert names["/s/a_b.exe"] == "a_b.exe"
    assert names["/s/c d.exe"] == "c_d.exe"
    assert names["/s/a b.exe"].startswith("a_b_")
    both = pr.assign_output_names(["/s/a b_c.exe", "/s/a_b c.exe"])
    assert len(set(both.values())) == 2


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
        pr.run_packing("fake", config=config, workers=1,
                       sha_gate=ShaGate(tmp_path / "packed", pipeline="cli"))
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


def _run_all(tmp_path, monkeypatch, body, payloads, *, definition=None, workers=4, timeout=20):
    src = tmp_path / "src"
    src.mkdir()
    for name, data in payloads.items():
        (src / name).write_bytes(data)
    tool = _script(tmp_path, body)
    monkeypatch.setattr(pr, "PACKED_OUTPUT_DIR", str(tmp_path / "packed"))
    monkeypatch.setattr(pr, "PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(pr, "get_targets", lambda _: sorted(str(p) for p in src.iterdir()))
    monkeypatch.setitem(pr.PACKER_SETTINGS, "fake", {
        "use_dialog_killer": False, "timeout": timeout})
    config = {
        "definitions": [{"packer_name": "fake", "version": "1", "tags": ["CLI"],
                         **(definition or {})}],
        "test_cases": [{"id": "A", "packer_name": "fake", "binary_path": str(tool),
                        "cli_template": "{python} {bin} {in} {out}"}],
    }
    rows = pr.run_packing("fake", config=config, workers=workers,
                          sha_gate=ShaGate(tmp_path / "packed", pipeline="cli"))
    return rows[0], tmp_path / "packed" / "fake_1" / "A"


SHARED_FILE_PACKER = """
import os
data = open(sys.argv[1], 'rb').read()
open('shared.asm', 'wb').write(data)
time.sleep(0.2)
open(sys.argv[2], 'wb').write(open('shared.asm', 'rb').read() + b'packed')
"""


def test_parallel_jobs_of_a_packer_with_shared_files_keep_their_payload(tmp_path, monkeypatch):
    payloads = {f"{i}.exe": pe(bytes([i]) * 50) for i in range(8)}
    row, out = _run_all(tmp_path, monkeypatch, SHARED_FILE_PACKER, payloads,
                        definition={"private_copy": "./tool"})
    assert row["packed"] == 8
    for name, data in payloads.items():
        assert (out / name).read_bytes() == data + b"packed"
    assert [p.name for p in (tmp_path / "tool").iterdir()] == ["fake.py"]
    assert not (out / "_temp_build").exists()


def test_private_copy_moves_only_paths_inside_the_folder_and_is_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "PROJECT_ROOT", str(tmp_path))
    profile = tmp_path / "tool" / "profiles" / "a.opf"
    profile.parent.mkdir(parents=True)
    profile.write_text("x")
    os.chmod(profile, stat.S_IREAD)
    definition = {"packer_name": "fake", "private_copy": "./tool/profiles"}
    binary = str(tmp_path / "tool" / "fake.exe")
    copy, moved = pr._private_copy(definition, str(tmp_path / "job"), binary, str(profile))
    assert moved == [binary, os.path.join(copy, "a.opf")]
    Path(moved[1]).write_text("changed")
    pr._remove_private_copy(copy)
    assert not os.path.exists(copy) and profile.read_text() == "x"
    os.chmod(profile, stat.S_IWRITE | stat.S_IREAD)
    assert pr._private_copy({}, str(tmp_path / "job"), binary, "") == (None, [binary, ""])


def _late_packer(delay):
    """A packer that exits while a program in its folder still writes the output."""
    if os.name == "nt":
        command = f"ping -n {delay + 1} 127.0.0.1 >nul & copy /b in.bin %OUT% >nul"
        arguments = ["/d", "/c", command]
    else:
        arguments = ["-c", f'sleep {delay}; cat in.bin > "$OUT"']
    return (
        "import os\n"
        "shutil.copyfile(sys.argv[1], 'in.bin')\n"
        "open('in.bin', 'ab').write(b'late')\n"
        f"subprocess.Popen([os.path.abspath('helper.exe'), *{arguments!r}],"
        " env={**os.environ, 'OUT': sys.argv[2]}, stdin=subprocess.DEVNULL,"
        " stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n")


@pytest.mark.parametrize("delay,timeout,packed", [(1, 20, True), (6, 1, False)])
def test_output_of_a_program_that_outlives_the_packer(
        tmp_path, monkeypatch, delay, timeout, packed):
    (tmp_path / "tool").mkdir()
    shutil.copyfile(os.environ.get("COMSPEC") if os.name == "nt" else "/bin/sh",
                    tmp_path / "tool" / "helper.exe")
    start = time.time()
    row, out = _run_all(
        tmp_path, monkeypatch, _late_packer(delay), {"a.exe": pe(b"payload")},
        definition={"private_copy": "./tool"}, timeout=timeout)
    assert (row["packed"], row["failed"]) == (int(packed), int(not packed))
    if packed:
        assert (out / "a.exe").read_bytes() == pe(b"payload") + b"late"
    else:
        assert time.time() - start < 6 and not list(out.glob("*.exe"))


def test_dependency_runs_in_a_private_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "PROJECT_ROOT", str(tmp_path))
    dep = tmp_path / "dep" / "dep.py"
    dep.parent.mkdir()
    dep.write_text("import sys; d=open(sys.argv[1],'rb').read(); open('shared','wb').write(d);"
                   "open(sys.argv[2],'wb').write(d+b'D')")
    config = {
        "definitions": [{"packer_name": "dep", "private_copy": "./dep"}],
        "test_cases": [{"id": "DEP_DEFAULT", "packer_name": "dep", "binary_path": str(dep),
                        "cli_template": "{python} {bin} {in} {out}"}],
    }
    (ok, msg), out = _pack(
        tmp_path, "open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read()+b'P')",
        deps=["dep"], config=config)
    assert ok, msg
    assert (out / "app.exe").read_bytes() == pe(b"input") + b"DP"
    assert [p.name for p in dep.parent.iterdir()] == ["dep.py"]


def test_gate_rejections_are_not_counted_as_failures(tmp_path, monkeypatch, capsys):
    body = """
data = open(sys.argv[1], 'rb').read()
if b'crash' in data: sys.exit(3)
if b'silent' in data: sys.exit(0)
open(sys.argv[2], 'wb').write(data if b'same' in data else data + b'P')
"""
    row, _ = _run_all(tmp_path, monkeypatch, body, {
        "a.exe": pe(b"good"), "b.exe": pe(b"same"), "c.exe": pe(b"crash"),
        "d.exe": pe(b"silent")})
    assert {k: row[k] for k in ("packed", "rejected", "failed", "total")} == {
        "packed": 1, "rejected": 1, "failed": 2, "total": 4}
    pr.print_final_report([row])
    totals = [x for x in capsys.readouterr().out.splitlines() if x.startswith("TOTALS")]
    assert totals[0].split() == ["TOTALS", "1", "0", "1", "2", "0", "4"]


def test_private_copy_folders_in_the_manifest_hold_the_packer_or_its_project():
    root = Path(__file__).resolve().parent.parent
    corpus = yaml.safe_load(
        (root / "manifest/packer_corpus.yaml").read_text(encoding="utf-8"))
    names = {"hyperion_v1.2", "hyperion_v2.3.1", "obsidium_v1.5.2"}
    assert {d["packer_name"] for d in corpus["definitions"] if "private_copy" in d} == names
    for case in corpus["test_cases"]:
        if case["packer_name"] in names:
            paths = [case["binary_path"], case.get("project_file", "")]
            assert any(p.startswith(case["private_copy"] + "/") for p in paths)


def test_amber_v2_modes_without_a_working_packed_exe_are_not_run():
    root = Path(__file__).resolve().parent.parent
    corpus = yaml.safe_load(
        (root / "manifest/packer_corpus.yaml").read_text(encoding="utf-8"))
    templates = [c["cli_template"].split() for c in corpus["test_cases"]
                 if c["packer_name"] == "amber_v2.0"]
    assert len(templates) == 3
    assert not any({"-r", "-reflective", "-s", "-scrape", "-iat"} & set(t) for t in templates)


def test_wsl_jobs_stage_outside_a_disk_that_is_mounted_in_a_folder(tmp_path, monkeypatch):
    disk = tmp_path / "disk"
    out = str(disk / "packed" / "pezor_1" / "T1")
    real = pr.os.path.ismount
    assert pr.staging_dir(out, for_wsl=False).startswith(out)
    monkeypatch.setattr(pr.os.path, "ismount", lambda p: p == str(disk) or real(p))
    assert pr.staging_dir(out).startswith(out)
    staged = pr.staging_dir(out, for_wsl=True)
    assert staged.startswith(pr.os.path.join(pr.PROJECT_ROOT, "_temp_build"))
    assert staged != pr.staging_dir(out + "2", for_wsl=True)


def test_large_files_get_more_time_and_upack_never_runs_twice():
    settings = pr.get_packer_settings
    assert pr.job_timeout(settings("upx_v3.95"), 0) == 60
    assert pr.job_timeout(settings("upx_v3.95"), 100 * 1048576) == 3060
    assert pr.job_timeout(settings("fsg_v1.3"), 100 * 1048576) == 3060
    assert pr.job_timeout(settings("upx_v3.95"), 1, slow=True) == 72 * 3600
    assert settings("upack")["max_workers"] == 1


@pytest.mark.parametrize("packer, workers, wsl, expected", [
    ("upx", 1, None, 1), ("upx", 4, None, 4), ("upx", 99, None, 6),
    ("upack", 4, None, 1), ("pezor", 4, None, 1), ("pezor", 1, 3, 3), ("pezor", 1, 99, 6)])
def test_effective_number_of_parallel_jobs(monkeypatch, packer, workers, wsl, expected):
    monkeypatch.setattr(pr, "cpu_count", lambda: 6)
    settings = pr.get_packer_settings(packer)
    number, reason = pr.effective_workers(settings, workers, wsl)
    assert number == expected
    assert bool(reason) == (packer == "pezor" or workers != expected)


COUNTING_PACKER = """
import glob, os
mark = os.path.join(os.path.dirname(__file__), f"running_{os.getpid()}")
open(mark, "w").close()
time.sleep(0.5)
busy = len(glob.glob(os.path.join(os.path.dirname(__file__), "running_*")))
open(sys.argv[2], "wb").write(open(sys.argv[1], "rb").read() + b"%d" % busy)
time.sleep(0.2)
os.unlink(mark)
"""


@pytest.mark.parametrize("workers", [1, 3])
def test_that_many_jobs_really_run_together_and_the_log_says_so(
        tmp_path, monkeypatch, capsys, workers):
    monkeypatch.setattr(pr, "cpu_count", lambda: 6)
    payloads = {f"{i}.exe": pe(bytes([65 + i]) * (50 + i)) for i in range(6)}
    row, out = _run_all(tmp_path, monkeypatch, COUNTING_PACKER, payloads, workers=workers)
    assert row["packed"] == 6
    assert max(int(p.read_bytes()[-1:]) for p in out.glob("*.exe")) == workers
    assert f"fake: {workers} parallel job(s)" in capsys.readouterr().out


def test_large_files_start_first(tmp_path):
    for name, size in (("a", 5), ("b", 50), ("c", 20)):
        (tmp_path / name).write_bytes(bytes(size))
    jobs = [(str(tmp_path / name),) for name in "abc"]
    assert [os.path.basename(j[0]) for j in pr.largest_first(jobs)] == ["b", "c", "a"]
    assert [os.path.basename(j[0]) for j in pr.smallest_first(jobs)] == ["a", "c", "b"]


def test_on_linux_the_manifest_uses_linux_programs_and_no_wsl():
    def config():
        return {"test_cases": [
            {"binary_path": "./upx.exe", "linux_binary_path": "./linux/upx", "cli_template": "{bin} {in}"},
            {"binary_path": "./wrap.sh", "cli_template": "wsl -d Ubuntu-26.04 -u root -- bash {bin} -32 {in} {out}"}]}
    linux = pr.for_this_system(config(), windows=False)["test_cases"]
    assert [c["binary_path"] for c in linux] == ["./linux/upx", "./wrap.sh"]
    assert [c["cli_template"] for c in linux] == ["{bin} {in}", "bash {bin} -32 {in} {out}"]
    assert pr.for_this_system(config(), windows=True) == config()


@pytest.mark.parametrize("option", ["--workers", "--wsl-workers"])
@pytest.mark.parametrize("value", ["0", "-2", "many", "1.5"])
def test_an_invalid_number_of_workers_is_refused(monkeypatch, capsys, option, value):
    monkeypatch.setattr(sys, "argv", ["packer_runner.py", "upx", option, value])
    with pytest.raises(SystemExit) as e:
        pr.main()
    assert e.value.code == 2 and option in capsys.readouterr().err
