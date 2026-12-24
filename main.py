"""Entry point.

`main.py pack-all` runs every CLI packer, then every GUI packer.
`main.py copy-corpus` copies the result elsewhere and checks every copy.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from utils import size_report
from utils.cli_args import positive_int
from utils.corpus_copy import CopyRefused, CorpusCopy
from utils.sha_gate import GateError, file_lock

ROOT = Path(__file__).resolve().parent
COUNTS = ("packed", "skipped", "rejected", "failed", "not_supported")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _run_stage(name: str, command: list[str], report: Path) -> dict:
    """Run one packing script and return its report.

    Ctrl+C reaches the child too, so give it the time to clean up.
    """
    report.unlink(missing_ok=True)
    print(f"\n=== {name}: {' '.join(command[1:])} ===", flush=True)
    child = subprocess.Popen(command, cwd=ROOT)
    interrupted = False
    while True:
        try:
            code = child.wait()
            break
        except KeyboardInterrupt:
            interrupted = True
    data = _read_json(report)
    return {
        "exit_code": code,
        "interrupted": interrupted or code == 130,
        "complete": bool(data.get("complete")),
        "rows": data.get("rows", []),
    }


def summarize(stages: dict[str, dict]) -> list[dict]:
    """One row per stage and packer, with the counts of its test cases added up."""
    packers: dict[tuple[str, str], dict] = {}
    for stage, result in stages.items():
        for row in result["rows"]:
            total = packers.setdefault((stage, row["packer"]), {
                "stage": stage, "packer": row["packer"],
                **dict.fromkeys(COUNTS, 0), "notes": [],
            })
            for key in COUNTS:
                total[key] += row.get(key, 0)
            if row.get("note") and row["note"] not in total["notes"]:
                total["notes"].append(row["note"])
    return list(packers.values())


def _print_summary(rows: list[dict], stages: dict[str, dict]) -> None:
    width = max([len(r["packer"]) for r in rows] + [6])
    print(f"\n{'Stage':<6}{'Packer':<{width}}  {'Packed':>7}{'Skipped':>9}"
          f"{'Rejected':>10}{'Failed':>8}{'Not supported':>15}  Note")
    for r in rows:
        print(f"{r['stage']:<6}{r['packer']:<{width}}  {r['packed']:>7}{r['skipped']:>9}"
              f"{r['rejected']:>10}{r['failed']:>8}{r['not_supported']:>15}  {'; '.join(r['notes'])}")
    for name, result in stages.items():
        if not result["complete"]:
            print(f"[!] The {name} stage did not finish (exit code {result['exit_code']}).")


@contextlib.contextmanager
def _stage_locks(audit_dir: Path, names):
    with contextlib.ExitStack() as locks:
        for name in names:
            locks.enter_context(file_lock(audit_dir / f"pack_all_{name.lower()}.lock", 0))
        yield


def pack_all(args: argparse.Namespace) -> int:
    args.packed_root = Path(args.packed_root or ROOT / "packed_sources").resolve()
    args.benign_dir = Path(args.benign_dir or ROOT / "benign_sources" / "x86").resolve()
    audit_dir = args.packed_root / "_audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    names = [args.stage.upper()] if args.stage != "all" else ["CLI", "GUI"]
    try:
        with _stage_locks(audit_dir, names):
            return _pack_all(args, audit_dir, names)
    except GateError:
        print("[!] Another pack-all run is active on this corpus.")
        return 2


def _start_time(audit_dir: Path) -> str:
    """Start of the current run; both stages share it, also when run separately."""
    state_path = audit_dir / "full_run.json"
    with file_lock(audit_dir / "full_run.lock", 60):
        state = _read_json(state_path)
        if state.get("started") and not state.get("complete"):
            print(f"[*] Continuing the run started at {state['started']}")
            return state["started"]
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for report in _reports(audit_dir).values():
            report.unlink(missing_ok=True)
        state_path.write_text(
            json.dumps({"started": started, "complete": False}), encoding="utf-8")
        return started


def _reports(audit_dir: Path) -> dict[str, Path]:
    return {"CLI": audit_dir / "report_cli.json", "GUI": audit_dir / "report_gui.json"}


def _pack_all(args: argparse.Namespace, audit_dir: Path, names: list[str]) -> int:
    started = _start_time(audit_dir)
    reports = _reports(audit_dir)
    cli = [
        sys.executable, str(ROOT / "utils" / "packer_runner.py"), "all",
        "--workers", str(args.workers), "--wsl-workers", str(args.wsl_workers),
        "--mem-budget-mb", str(args.mem_budget_mb),
        "--min-free-gb", str(args.min_free_gb),
        "--skip-rejected-since", started, "--report-json", str(reports["CLI"]),
    ]
    for option, value in (("--wsl-mem-budget-mb", args.wsl_mem_budget_mb),
                          ("--packers-at-once", args.packers_at_once)):
        if value:
            cli += [option, str(value)]
    cli += ["--packed-root", str(args.packed_root), "--benign-dir", str(args.benign_dir)]
    gui = [
        sys.executable, str(ROOT / "wrapper" / "gui_runner.py"), "--packer", "all",
        "--workers", str(args.gui_workers),
        "--min-free-gb", str(args.min_free_gb),
        "--skip-rejected-since", started, "--report-json", str(reports["GUI"]),
        "--packed-root", str(args.packed_root), "--source-dir", str(args.benign_dir),
    ]

    gui_label = (
        f"GUI packers ({args.gui_workers} parallel)"
        if args.gui_workers > 1
        else "GUI packers, one at a time"
    )
    commands = {"CLI": ("CLI packers", cli), "GUI": (gui_label, gui)}
    stages = {}
    for name in names:
        stages[name] = _run_stage(*commands[name], reports[name])
        if stages[name]["interrupted"]:
            break
    for name in set(commands) - set(names):
        earlier = _read_json(reports[name])
        if earlier:
            stages[name] = {"exit_code": 0, "interrupted": False, "rows": earlier.get("rows", []),
                            "complete": bool(earlier.get("complete"))}

    stages = {name: stages[name] for name in commands if name in stages}
    rows = summarize(stages)
    complete = len(stages) == 2 and all(s["complete"] for s in stages.values())
    _print_summary(rows, stages)
    summary_path = audit_dir / "pack_all_summary.json"
    summary_path.write_text(
        json.dumps({"started": started, "complete": complete, "packers": rows},
                   ensure_ascii=False, indent=1),
        encoding="utf-8")
    print(f"Summary: {summary_path}")
    _print_failure_summary(audit_dir, started)
    _print_skipped_summary(audit_dir, started)
    if complete or args.stage == "all":
        _report_sizes(audit_dir, args.packed_root, args.benign_dir)
    if not complete and all(stages[n]["complete"] for n in names if n in stages) and (
            args.stage != "all"):
        print(f"The {args.stage.upper()} stage is done; the other stage is still to finish.")
        return 0
    if not complete:
        print("Run the same command again to continue.")
        return 130 if any(s["interrupted"] for s in stages.values()) else 2
    (audit_dir / "full_run.json").write_text(
        json.dumps({"started": started, "complete": True}), encoding="utf-8")
    return 1 if any(r["failed"] or r["rejected"] or r["notes"] for r in rows) else 0


def _print_failure_summary(audit_dir: Path, started: str) -> None:
    """Summarize recorded failure reasons from _audit/failures.jsonl since ``started``."""
    failure_log = audit_dir / "failures.jsonl"
    if not failure_log.is_file():
        return
    counts: dict[tuple[str, str], int] = {}
    total = 0
    try:
        for line in failure_log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("timestamp", "") < started:
                continue
            total += 1
            key = (row.get("packer_dir", "?"), (row.get("reason") or "unknown")[:120])
            counts[key] = counts.get(key, 0) + 1
    except OSError:
        return
    if not total:
        return
    print(f"\nFailure reasons ({total} recorded in {failure_log}):")
    for (packer, reason), n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {n:4d}x  {packer}: {reason}")


def _print_skipped_summary(audit_dir: Path, started: str) -> None:
    """Summarize size/memory-budget skips from _audit/skipped.jsonl since ``started``."""
    skipped_log = audit_dir / "skipped.jsonl"
    if not skipped_log.is_file():
        return
    rows = []
    try:
        for line in skipped_log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("timestamp", "") >= started:
                rows.append(row)
    except OSError:
        return
    if not rows:
        return
    print(f"\nSize/memory skips ({len(rows)} recorded in {skipped_log}):")
    for row in rows[:30]:
        print(f"  {row.get('packer_dir', '?')} / {row.get('test_case', '')} / "
              f"{row.get('app', '?')}: {row.get('reason', '')}")
    if len(rows) > 30:
        print(f"  ... {len(rows) - 30} more in {skipped_log}")


def _report_sizes(audit_dir: Path, packed_root: Path, benign_dir: Path) -> None:
    """List outputs with a suspicious size. Never changes the exit code."""
    try:
        samples = list(size_report.examine(packed_root, benign_dir))
        csv_path = audit_dir / "size_report.csv"
        size_report.write_csv(csv_path, samples)
        print("\nOutput size compared with the payload (1.000 = same size)")
        size_report.print_report(samples)
        print(f"Size report: {csv_path}")
    except Exception as e:
        print(f"[!] No size report: {type(e).__name__}: {e}")


def copy_corpus(args: argparse.Namespace) -> int:
    source = Path(args.source).resolve()
    if not (source / "_audit" / "published_shas.jsonl").is_file():
        print(f"[!] {source} is not a packed corpus.")
        return 2
    try:
        with _stage_locks(source / "_audit", ("CLI", "GUI")):
            report = CorpusCopy(source, args.target).run(args.workers, args.verify)
    except GateError:
        print("[!] A pack-all or copy run is active on this corpus.")
        return 2
    except (CopyRefused, OSError) as e:
        print(f"[!] Copy stopped: {e}")
        return 2
    for problem in report["problems"][:50]:
        print(f"[{problem['status']}] {problem['path']}: {problem['detail']}")
    if len(report["problems"]) > 50:
        print(f"... {len(report['problems']) - 50} more in _audit/copy_report.json")
    if report["only_at_target"]:
        print(f"[!] {len(report['only_at_target'])} files exist only at the target.")
    print(f"{report['files']} files: " + ", ".join(
        f"{n} {status}" for status, n in sorted(report["counts"].items())))
    print("Every file at the target has the published SHA-256." if report["complete"]
          else "The copy is NOT complete. Run the same command again to continue.")
    return 0 if report["complete"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser(
        "pack-all",
        help="Run all CLI packers in parallel, then all GUI packers in parallel.")
    p.add_argument("--workers", type=positive_int, default=4)
    p.add_argument(
        "--gui-workers", type=positive_int, default=4,
        help="Different GUI packers that run side by side (default: 4). UI clicks are serialized.")
    p.add_argument("--wsl-workers", type=positive_int, default=1)
    p.add_argument(
        "--mem-budget-mb", type=positive_int, default=6500,
        help="Estimated RAM all parallel CLI jobs may use together.")
    p.add_argument("--wsl-mem-budget-mb", type=positive_int, help="RAM for PEzor jobs.")
    p.add_argument(
        "--min-free-gb", type=int, default=100,
        help="Stop cleanly when free disk space on --packed-root drops below GB (default: 100, 0 to disable).")
    p.add_argument("--packers-at-once", type=positive_int,
                   help="CLI packers that run side by side (default: as many as --workers).")
    p.add_argument("--stage", choices=("all", "cli", "gui"), default="all",
                   help="Run only one stage. The CLI and the GUI stage may run at the same time.")
    p.add_argument("--packed-root", help="Corpus folder to write (default: packed_sources).")
    p.add_argument("--benign-dir", help="Originals to pack (default: benign_sources/x86).")
    p.set_defaults(func=pack_all)
    p = commands.add_parser(
        "copy-corpus", help="Copy a packed corpus, for example to the NAS, and check every copy.")
    p.add_argument("source")
    p.add_argument("target", help="An empty folder or an earlier copy of the same corpus.")
    p.add_argument("--workers", type=positive_int, default=4)
    p.add_argument("--verify", action="store_true",
                   help="Read every file at the target again, also those copied earlier.")
    p.set_defaults(func=copy_corpus)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
