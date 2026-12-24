"""`main.py pack-all`: order, isolation of failures, resume and summary."""

from __future__ import annotations

import json
import sys

import pytest

import main
from utils.sha_gate import file_lock

SCRIPT = """
import json, pathlib, sys
root = pathlib.Path(__file__).resolve().parent.parent
stage = {stage!r}
args = sys.argv[1:]
with (root / "calls.jsonl").open("a") as f:
    f.write(json.dumps([stage, args]) + "\\n")
plan = json.loads((root / "plan.json").read_text())[stage]
if plan["rows"] is not None:
    pathlib.Path(args[args.index("--report-json") + 1]).write_text(
        json.dumps({{"complete": plan["complete"], "rows": plan["rows"]}}))
sys.exit(plan["code"])
"""


def row(packer, packed=0, skipped=0, rejected=0, failed=0, note=""):
    return {"packer": packer, "packed": packed, "skipped": skipped, "rejected": rejected,
            "failed": failed, "note": note}


class Project:
    def __init__(self, root):
        self.root = root
        self.audit = root / "packed_sources" / "_audit"
        for stage, rel in (("CLI", "utils/packer_runner.py"), ("GUI", "wrapper/gui_runner.py")):
            path = root / rel
            path.parent.mkdir()
            path.write_text(SCRIPT.format(stage=stage))

    def run(self, cli, gui, *options):
        def plan(rows=(), complete=True, code=0):
            return {"rows": rows if rows is None else list(rows), "complete": complete,
                    "code": code}
        (self.root / "plan.json").write_text(json.dumps({"CLI": plan(**cli), "GUI": plan(**gui)}))
        (self.root / "calls.jsonl").unlink(missing_ok=True)
        code = main.main(["pack-all", "--workers", "3", *options])
        calls = [json.loads(x) for x in (self.root / "calls.jsonl").read_text().splitlines()]
        return code, calls

    def summary(self):
        return json.loads((self.audit / "pack_all_summary.json").read_text())


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "ROOT", tmp_path)
    return Project(tmp_path)


def _since(call):
    return call[1][call[1].index("--skip-rejected-since") + 1]


def test_cli_runs_in_parallel_then_gui_in_parallel(project):
    code, calls = project.run(
        {"rows": [row("upx", 2), row("upx", 1, 3)]}, {"rows": [row("mew", 1)]})
    assert code == 0
    assert [c[0] for c in calls] == ["CLI", "GUI"]
    assert calls[0][1][:3] == ["all", "--workers", "3"]
    assert "--mem-budget-mb" in calls[0][1]
    assert calls[1][1][:4] == ["--packer", "all", "--workers", "4"]
    assert [(p["packer"], p["packed"], p["skipped"]) for p in project.summary()["packers"]] == [
        ("upx", 3, 3), ("mew", 1, 0)]


def test_rejections_and_failures_are_separate(project, capsys):
    code, _ = project.run(
        {"rows": [row("upx", 1, rejected=2), row("upx", rejected=1, failed=4)]}, {})
    assert code == 1
    packer, = project.summary()["packers"]
    assert (packer["rejected"], packer["failed"]) == (3, 4)
    header, line = [x.split() for x in capsys.readouterr().out.splitlines()
                    if x.startswith(("Stage", "CLI "))]
    assert header[2:6] == ["Packed", "Skipped", "Rejected", "Failed"]
    assert line[2:6] == ["1", "0", "3", "4"]
    assert project.run({"rows": [row("upx", rejected=1)]}, {})[0] == 1


def test_a_crashed_cli_stage_does_not_stop_the_gui_stage(project, capsys):
    code, calls = project.run(
        {"rows": None, "code": 3}, {"rows": [row("mew", 1, failed=2)], "code": 1})
    assert code == 2 and [c[0] for c in calls] == ["CLI", "GUI"]
    assert "CLI stage did not finish (exit code 3)" in capsys.readouterr().out
    assert not project.summary()["complete"]


def test_unfinished_run_is_continued_and_finished_run_is_not(project, monkeypatch):
    class Clock:
        times = iter(["2026-01-01", "2026-01-02"])

        @classmethod
        def now(cls, _tz):
            return cls

        @classmethod
        def isoformat(cls, **_):
            return next(cls.times)

    monkeypatch.setattr(main, "datetime", Clock)
    assert _since(project.run({"complete": False, "code": 1}, {})[1][0]) == "2026-01-01"
    assert _since(project.run({}, {})[1][1]) == "2026-01-01"
    assert _since(project.run({}, {})[1][0]) == "2026-01-02"


def test_interrupt_during_cli_does_not_start_the_gui_stage(project):
    code, calls = project.run({"complete": False, "code": 130}, {})
    assert code == 130 and [c[0] for c in calls] == ["CLI"]


def test_a_stale_report_is_not_counted(project):
    project.run({"rows": [row("upx", 5)]}, {})
    project.run({"rows": None, "code": 1}, {})
    assert project.summary()["packers"] == []


def test_failures_and_missing_packers_give_a_nonzero_exit(project):
    assert project.run({"rows": [row("a", failed=1)]}, {})[0] == 1
    assert project.run({"rows": [row("a", note="packer binary not found")]}, {})[0] == 1


def test_only_one_run_at_a_time(project):
    project.audit.mkdir(parents=True)
    with file_lock(project.audit / "pack_all_gui.lock", 0):
        assert main.main(["pack-all"]) == 2
    assert not (project.root / "calls.jsonl").exists()


def test_real_runners_accept_the_options(monkeypatch, gui, tmp_path):
    from utils import packer_runner

    seen, opened = {}, []
    (tmp_path / "benign_sources" / "x86").mkdir(parents=True)
    for name in ("PACKED_OUTPUT_DIR", "BENIGN_SOURCE_DIR"):
        monkeypatch.setattr(packer_runner, name, getattr(packer_runner, name))
    monkeypatch.setattr(main, "ROOT", tmp_path)
    monkeypatch.setattr(main, "_run_stage", lambda name, command, report: seen.update(
        {name[:3]: command}) or {"exit_code": 0, "interrupted": False, "complete": True, "rows": []})
    assert main.main(["pack-all"]) == 0

    def stop(root, **_k):
        opened.append(str(root))
        raise OSError("stop here")

    monkeypatch.setattr(packer_runner, "ShaGate", stop)
    monkeypatch.setattr(sys, "argv", seen["CLI"][1:])
    with pytest.raises(SystemExit) as e:
        packer_runner.main()
    assert e.value.code == 2
    monkeypatch.setattr(gui, "ShaGate", stop)
    monkeypatch.setattr(sys, "argv", seen["GUI"][1:])
    assert gui.main() == 2
    assert opened == [str(tmp_path / "packed_sources")] * 2


def test_a_size_report_ends_the_run_and_never_changes_the_exit_code(project, capsys):
    assert project.run({"rows": [row("upx", 1)]}, {"rows": [row("mew", 1)]})[0] == 0
    assert "No size report" in capsys.readouterr().out
    (project.root / "benign_sources" / "x86").mkdir(parents=True)
    (project.root / "packed_sources" / "upx_1").mkdir()
    (project.root / "packed_sources" / "upx_1" / "x.exe").write_bytes(b"MZ")
    assert project.run({"rows": [row("upx", 1)]}, {"rows": [row("mew", 1)]})[0] == 0
    assert "Size report:" in capsys.readouterr().out
    assert "payload_unknown" in (project.audit / "size_report.csv").read_text()


def test_other_folders_are_passed_to_both_stages(project, tmp_path):
    packed, benign = tmp_path / "disk" / "packed_v2", tmp_path / "originals"
    (project.root / "plan.json").write_text(json.dumps(
        {s: {"rows": [row(s, 1)], "complete": True, "code": 0} for s in ("CLI", "GUI")}))
    assert main.main(["pack-all", "--packed-root", str(packed), "--benign-dir", str(benign)]) == 0
    for line in (project.root / "calls.jsonl").read_text().splitlines():
        stage, args = json.loads(line)
        assert args[args.index("--packed-root") + 1] == str(packed)
        option = "--benign-dir" if stage == "CLI" else "--source-dir"
        assert args[args.index(option) + 1] == str(benign)
    assert (packed / "_audit" / "pack_all_summary.json").exists()
    assert not project.audit.exists()


def test_single_runs_and_pack_all_have_the_same_defaults(monkeypatch):
    from utils import packer_runner

    seen = []
    monkeypatch.setattr(main, "pack_all", lambda args: seen.append(args) or 0)
    assert main.main(["pack-all"]) == 0
    settings = packer_runner.get_packer_settings
    for packer in ("upx", "pezor", "upack"):
        assert packer_runner.effective_workers(
            settings(packer), seen[0].workers, seen[0].wsl_workers
        )[0] == packer_runner.effective_workers(
            settings(packer), packer_runner.DEFAULT_WORKERS)[0]


def test_the_gui_stage_gets_the_gui_workers_option(project):
    _code, calls = project.run({"rows": [row("upx", 1)]}, {"rows": [row("mew", 1)]}, "--gui-workers", "2")
    assert "--workers" in calls[0][1]
    assert calls[1][1][calls[1][1].index("--workers") + 1] == "2"


def test_the_stages_can_run_apart_and_share_one_run(project, capsys):
    code, calls = project.run({"rows": [row("upx", 2)]}, {}, "--stage", "cli")
    assert code == 0 and [c[0] for c in calls] == ["CLI"]
    assert "other stage" in capsys.readouterr().out
    assert project.summary()["complete"] is False
    with file_lock(project.audit / "pack_all_cli.lock", 0):
        code, gui_calls = project.run({}, {"rows": [row("mew", 1)]}, "--stage", "gui")
    assert code == 0 and [c[0] for c in gui_calls] == ["GUI"]
    assert _since(gui_calls[0]) == _since(calls[0])
    assert project.summary()["complete"] is True
    assert [p["packer"] for p in project.summary()["packers"]] == ["upx", "mew"]


def test_files_a_packer_refuses_are_no_failures(project, capsys):
    code, _ = project.run({"rows": [{**row("upx", 1), "not_supported": 5}]}, {})
    assert code == 0
    assert project.summary()["packers"][0]["not_supported"] == 5
    assert "Not supported" in capsys.readouterr().out
