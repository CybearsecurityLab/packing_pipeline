"""Entry point: `main.py pack-all` runs every CLI packer, then every GUI packer."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from utils import size_report
from utils.sha_gate import GateError, file_lock

ROOT = Path(__file__).resolve().parent
COUNTS = ("packed", "skipped", "rejected", "failed")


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
                total[key] += row[key]
            if row.get("note") and row["note"] not in total["notes"]:
                total["notes"].append(row["note"])
    return list(packers.values())


def _print_summary(rows: list[dict], stages: dict[str, dict]) -> None:
    width = max([len(r["packer"]) for r in rows] + [6])
    print(f"\n{'Stage':<6}{'Packer':<{width}}  {'Packed':>7}{'Skipped':>9}"
          f"{'Rejected':>10}{'Failed':>8}  Note")
    for r in rows:
        print(f"{r['stage']:<6}{r['packer']:<{width}}  {r['packed']:>7}{r['skipped']:>9}"
              f"{r['rejected']:>10}{r['failed']:>8}  {'; '.join(r['notes'])}")
    for name, result in stages.items():
        if not result["complete"]:
            print(f"[!] The {name} stage did not finish (exit code {result['exit_code']}).")


def pack_all(args: argparse.Namespace) -> int:
    audit_dir = ROOT / "packed_sources" / "_audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    try:
        with file_lock(audit_dir / "pack_all.lock", 0):
            return _pack_all(args, audit_dir)
    except GateError:
        print("[!] Another pack-all run is active on this corpus.")
        return 2


def _pack_all(args: argparse.Namespace, audit_dir: Path) -> int:
    state_path = audit_dir / "full_run.json"
    state = _read_json(state_path)
    if state.get("started") and not state.get("complete"):
        started = state["started"]
        print(f"[*] Continuing the run started at {started}")
    else:
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        state_path.write_text(
            json.dumps({"started": started, "complete": False}), encoding="utf-8")

    cli_report, gui_report = audit_dir / "report_cli.json", audit_dir / "report_gui.json"
    cli = [
        sys.executable, str(ROOT / "utils" / "packer_runner.py"), "all",
        "--workers", str(args.workers), "--wsl-workers", str(args.wsl_workers),
        "--mem-budget-mb", str(args.mem_budget_mb),
        "--skip-rejected-since", started, "--report-json", str(cli_report),
    ]
    gui = [
        sys.executable, str(ROOT / "wrapper" / "gui_runner.py"), "--packer", "all",
        "--skip-rejected-since", started, "--report-json", str(gui_report),
    ]

    stages = {"CLI": _run_stage("CLI packers", cli, cli_report)}
    if not stages["CLI"]["interrupted"]:
        stages["GUI"] = _run_stage("GUI packers, one at a time", gui, gui_report)

    rows = summarize(stages)
    complete = len(stages) == 2 and all(s["complete"] for s in stages.values())
    _print_summary(rows, stages)
    summary_path = audit_dir / "pack_all_summary.json"
    summary_path.write_text(
        json.dumps({"started": started, "complete": complete, "packers": rows},
                   ensure_ascii=False, indent=1),
        encoding="utf-8")
    print(f"Summary: {summary_path}")
    _report_sizes(audit_dir)
    if not complete:
        print("Run the same command again to continue.")
        return 130 if any(s["interrupted"] for s in stages.values()) else 2
    state_path.write_text(
        json.dumps({"started": started, "complete": True}), encoding="utf-8")
    return 1 if any(r["failed"] or r["rejected"] or r["notes"] for r in rows) else 0


def _report_sizes(audit_dir: Path) -> None:
    """List outputs with a suspicious size. Never changes the exit code."""
    benign_dir = ROOT / "benign_sources" / "x86"
    try:
        samples = list(size_report.examine(ROOT / "packed_sources", benign_dir))
        csv_path = audit_dir / "size_report.csv"
        size_report.write_csv(csv_path, samples)
        print("\nOutput size compared with the payload (1.000 = same size)")
        size_report.print_report(samples)
        print(f"Size report: {csv_path}")
    except Exception as e:
        print(f"[!] No size report: {type(e).__name__}: {e}")


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser(
        "pack-all",
        help="Run all CLI packers in parallel, then all GUI packers one at a time.")
    p.add_argument("--workers", type=_positive, default=4)
    p.add_argument("--wsl-workers", type=_positive, default=2)
    p.add_argument(
        "--mem-budget-mb", type=_positive, default=6500,
        help="Estimated RAM all parallel CLI jobs may use together.")
    p.set_defaults(func=pack_all)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
