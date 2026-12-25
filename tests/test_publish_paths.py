"""Every way a packer output can reach packed_sources goes through ShaGate.publish."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest
import yaml

from pe_helper import pe

ROOT = Path(__file__).resolve().parent.parent
CORPUS = yaml.safe_load((ROOT / "manifest/packer_corpus.yaml").read_text(encoding="utf-8"))
GUI_PACKERS = re.findall(
    r'^    "([^"]+)": \["\.exe"\],$',
    (ROOT / "wrapper/gui_runner.py").read_text(encoding="utf-8"), re.M)
CLI_BEHAVIOURS = {
    d.get("output_behavior", "explicit") for d in CORPUS["definitions"] if "CLI" in d["tags"]}
WRITERS = {"move", "copy", "copy2", "copyfile", "copyfileobj", "copytree", "replace",
           "rename", "link", "symlink", "write_bytes", "hardlink_to", "symlink_to"}

ALLOWED = {
    ("wrapper/themida_gui.py", "restore_crlf", "path.write_bytes"),
    ("utils/packer_runner.py", "_keep_staged", "replace_file"),
    ("utils/packer_runner.py", "_copy_writable", "shutil.copyfile"),
    ("utils/packer_runner.py", "_private_copy", "shutil.copytree"),
    ("utils/packer_runner.py", "_pack", "shutil.copy2"),
    ("utils/packer_runner.py", "link", "os.link"),
    ("utils/packer_runner.py", "link", "shutil.copyfile"),
    ("utils/packer_runner.py", "_pack", "_shared_inputs.link"),
    ("utils/packer_runner.py", "write_json_report", "replace_file"),
    ("utils/import_corpus.py", "take", "shutil.copyfile"),
    ("utils/fileops.py", "copy_scratch", "shutil.copyfileobj"),
    ("utils/fileops.py", "replace_file", "os.replace"),
    ("utils/sha_gate.py", "_load_payloads", "replace_file"),
    ("utils/sha_gate.py", "_accept", "replace_file"),
    ("utils/sha_gate.py", "_accept", "shutil.copyfile"),
    ("utils/sha_gate.py", "_reconcile_cache", "replace_file"),
    ("utils/sha_gate.py", "quarantine_ungated", "replace_file"),
    ("wrapper/gui_runner.py", "copy_to_temp", "shutil.copy2"),
    ("wrapper/gui_runner.py", "copy_to_temp", "shutil.copyfileobj"),
}


def _pipeline_files():
    return [ROOT / "utils/packer_runner.py", ROOT / "utils/sha_gate.py",
            ROOT / "utils/import_corpus.py", ROOT / "utils/fileops.py",
            *sorted((ROOT / "wrapper").glob("*.py"))]


def _file_writes(path):
    for func in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(func, ast.FunctionDef):
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Name) and node.id == "replace_file":
                yield func.name, node.id
            if not isinstance(node, ast.Attribute):
                continue
            owner, name = ast.unparse(node.value), node.attr
            if name in WRITERS and (
                owner in ("os", "shutil") or name not in ("replace", "copy")
            ):
                yield func.name, f"{owner}.{name}"


def test_only_known_functions_move_or_copy_files():
    found = {
        (path.relative_to(ROOT).as_posix(), func, call)
        for path in _pipeline_files() for func, call in _file_writes(path)
    }
    assert found == ALLOWED


def test_wrappers_have_no_entry_point_and_do_not_override_publishing():
    for path in sorted((ROOT / "wrapper").glob("*.py")):
        source = path.read_text(encoding="utf-8")
        if path.name != "gui_runner.py":
            assert "__main__" not in source, path.name
        if path.name != "base_gui.py":
            assert "def move_protected_file_to_output" not in source, path.name


def test_there_is_no_switch_that_turns_the_gate_off():
    for path in [*_pipeline_files(), ROOT / "main.py", ROOT / "README.md"]:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"no-sha-gate|args\.sha_gate|sha_gate\s*=\s*None", text), path


def test_every_packer_in_the_manifest_has_a_gated_runner():
    gui_names = {g.lower() for g in GUI_PACKERS}
    for definition in CORPUS["definitions"]:
        name = definition["packer_name"].lower()
        assert "CLI" in definition["tags"] or name in gui_names or (
            name.startswith("upx_scrambler")), name
    assert CLI_BEHAVIOURS <= set(TEMPLATES)


TEMPLATES = {
    "explicit": "{python} {bin} {in} {out}",
    "explicit_absolute": "{python} {bin} {in} {out}",
    "in_place": "{python} {bin} {in} {in}",
    "suffix_packed": "{python} {bin} {in} {in} _packed.exe",
    "input_dir_suffix": "{python} {bin} {in} {in} .packed.exe",
    "working directory": "{python} {bin} {in} {in} .packed.exe cwd",
}


@pytest.fixture
def project(tmp_path):
    payload = tmp_path / "benign_sources" / "x86" / "app.exe"
    payload.parent.mkdir(parents=True)
    payload.write_bytes(pe(b"payload"))
    return tmp_path


def _rows(root):
    path = root / "_audit" / "manifest.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _samples(root):
    return [p for p in root.rglob("*.exe")
            if not {"_quarantine", "temp", "_temp_build"} & set(p.parts)]


def _check_gated(root, gate, pack):
    """`pack(data)` must publish good bytes once and nothing else."""
    assert not pack(b"31 bytes, not a program at all.")
    assert not _samples(root) and _rows(root)[-1]["code"] == "PACK_INVALID_PE"

    assert not pack(pe(b"payload"))
    assert not _samples(root) and _rows(root)[-1]["code"] == "PACK_FAILED_PASSTHROUGH"

    twin, source = root / "other_1" / "app.exe", root.parent / "twin.exe"
    source.write_bytes(pe(b"same"))
    payload = root.parent / "benign_sources/x86/app.exe"
    assert gate.publish(
        source=source, destination=twin, packer_dir="other_1", app="app.exe",
        input_sha256=gate.add_input(payload)).accepted
    assert not pack(pe(b"same"))
    assert _samples(root) == [twin]
    assert _rows(root)[-1]["code"] == "PACK_DUPLICATE_OUTPUT"

    lock, gate._lock_path = gate._lock_path, root / "missing" / "gate.lock"
    try:
        assert not pack(pe(b"no lock"))
    except RuntimeError as e:
        assert "lock" in str(e)
    gate._lock_path = lock
    assert _samples(root) == [twin]

    assert pack(pe(b"good"))
    assert len(_samples(root)) == 2
    assert [r["status"] for r in _rows(root)].count("published") == 2


def _cli_packer(project, monkeypatch, behaviour, ending="", timeout=20):
    from utils import packer_runner as pr

    monkeypatch.setitem(pr.PACKER_SETTINGS, "fake", {"timeout": 1, "success_by_hash": True})
    root = project / "packed_sources"
    gate = pr.ShaGate(root, pipeline="cli")
    tool, data_file = project / "tool.py", project / "data"
    tool.write_text(
        "import os, sys, time\n"
        "out = sys.argv[2]\n"
        "if len(sys.argv) > 3: out = out[:-4] + sys.argv[3]\n"
        "if len(sys.argv) > 4: out = os.path.basename(out)\n"
        f"open(out,'wb').write(open({str(data_file)!r},'rb').read()){ending}")
    out = root / "fake_1" / "CASE"
    out.mkdir(parents=True)

    def pack(data):
        data_file.write_bytes(data)
        return pr.pack_single_file((
            str(project / "benign_sources/x86/app.exe"), str(out), str(tool),
            TEMPLATES[behaviour], 0, timeout, behaviour, [], {}, "",
            "fake", gate, "fake_1"))[0]

    return root, gate, pack


@pytest.mark.parametrize("behaviour", sorted(TEMPLATES))
def test_every_cli_output_style_is_gated(project, monkeypatch, behaviour):
    _check_gated(*_cli_packer(project, monkeypatch, behaviour))


def test_a_packer_stopped_at_its_time_limit_has_no_result(project, monkeypatch):
    root, _gate, pack = _cli_packer(project, monkeypatch, "in_place", "; time.sleep(60)", 1)
    assert not pack(pe(b"half done")) and not _samples(root)


def test_success_after_an_error_code_is_gated(project, monkeypatch):
    root, gate, pack = _cli_packer(project, monkeypatch, "in_place", "; sys.exit(3)", 20)
    assert not pack(b"broken") and not _samples(root)
    source = project / "twin.exe"
    source.write_bytes(pe(b"same"))
    assert gate.publish(
        source=source, destination=root / "other_1/app.exe", packer_dir="other_1",
        app="app.exe",
        input_sha256=gate.add_input(project / "benign_sources/x86/app.exe")).accepted
    assert not pack(pe(b"same"))
    assert _rows(root)[-1]["code"] == "PACK_DUPLICATE_OUTPUT"
    assert pack(pe(b"good"))
    assert _rows(root)[-1]["status"] == "published"


@pytest.mark.parametrize("packer", GUI_PACKERS)
def test_every_gui_packer_is_gated(gui, project, monkeypatch, packer):
    root = project / "packed_sources"
    gate = gui.ShaGate(root, pipeline="gui")
    runner = gui.GUIWrapperRunner(
        source_dir=str(project / "benign_sources/x86"), main_dir=str(project),
        yaml_path=str(ROOT / "manifest/packer_corpus.yaml"), sha_gate=gate)
    state = {"direct": False}

    def run(self, file_path=None, output_dir=None, **_):
        Path(file_path).write_bytes(state["data"])
        if state["direct"]:
            (Path(output_dir) / "sneaky.exe").write_bytes(state["data"])
        else:
            self.move_protected_file_to_output(file_path, output_dir)
        return True

    classes = [c for c in vars(gui).values()
               if isinstance(c, type) and issubclass(c, gui.BaseGUI)]
    assert len(classes) >= len(GUI_PACKERS)
    for cls in classes:
        monkeypatch.setattr(cls, "run", run)
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)

    def pack(data):
        state["data"] = data
        accepted = runner.run_single(packer, project / "benign_sources/x86/app.exe")
        counts = runner.report_rows[-1]
        assert counts["packed"] == int(accepted)
        if not state["direct"]:
            assert (counts["rejected"], counts["failed"]) == (int(not accepted), 0)
        return accepted

    _check_gated(root, gate, pack)
    state["direct"] = True
    assert not pack(pe(b"written straight into the corpus"))
    assert not [p for p in _samples(root) if p.name == "sneaky.exe"]
    assert _rows(root)[-1]["code"] == "PACK_UNGATED_FILE"


def test_a_wrapper_outside_the_runner_cannot_publish(gui, project, monkeypatch):
    monkeypatch.setattr(gui.BaseGUI, "is_file_locked", lambda *_a: False)
    monkeypatch.setattr(gui.Mew, "__init__", lambda self: None)
    packed = project / "x.exe"
    packed.write_bytes(pe(b"1"))
    assert gui.Mew().move_protected_file_to_output(packed, project / "packed_sources") is None
    assert not (project / "packed_sources").exists()


def test_gui_runner_needs_a_gate(gui, project):
    with pytest.raises(gui.GateError):
        gui.GUIWrapperRunner(str(project), str(project), str(project), sha_gate=None)


def test_gui_main_packs_nothing_when_the_gate_cannot_open(gui, monkeypatch):
    def broken(*_a, **_k):
        raise OSError("read-only corpus")

    monkeypatch.setattr(gui, "ShaGate", broken)
    monkeypatch.setattr(gui, "_run", lambda *_a: pytest.fail("ran without a gate"))
    monkeypatch.setattr("sys.argv", ["gui_runner.py", "--packer", "mew"])
    assert gui.main() == 2
