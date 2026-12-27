"""Give untyped samples that ran out of instruction budget a larger one before the VM arm.

budget_tier.py select VERDICTS WORKLIST_OUT        rows to re-run at the higher tier
budget_tier.py merge VERDICTS HIGHER MERGED_OUT    certified verdicts, best tier per sample
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

RESULT_FIELDS = ("packer_type", "type_source", "reps", "rep_status", "rep_diag",
                 "rep_disagreement", "guest_image")
BUDGET_ENDS = {"instruction_budget", "guest_instruction_budget"}
FAILURES = ("failed:", "error:", "extract_failed", "trace_oversize", "sample_would_not_launch",
            "sample_ended_before_start",            "not_process_launchable:")


def load(directory: Path) -> dict[str, dict]:
    out = {}
    for path in sorted(directory.glob("*.json")):
        try:
            verdict = json.loads(path.read_text())
        except ValueError:
            continue
        if isinstance(verdict, dict) and "sample_file" in verdict:
            out[path.name] = verdict
    return out


def failed(verdict: dict) -> bool:
    return str(verdict.get("type_source", "")).startswith(FAILURES)


def budget_bound(verdict: dict) -> bool:
    ends = {(diag or {}).get("termination") for diag in verdict.get("rep_diag") or []}
    return not verdict.get("packer_type") and not failed(verdict) and bool(ends & BUDGET_ENDS)


def select(verdicts: Path, output: Path) -> int:
    rows = [{k: v for k, v in verdict.items() if k not in RESULT_FIELDS}
            for verdict in load(verdicts).values() if budget_bound(verdict)]
    output.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    print(f"{len(rows)} budget-bound untyped samples -> {output}")
    return 0


def merge(verdicts: Path, higher: Path, output: Path) -> int:
    output.mkdir(parents=True, exist_ok=True)
    for old in output.glob("*.json"):
        old.unlink()
    lower = {verdict["sample_file"]: name for name, verdict in load(verdicts).items()}
    better = {verdict["sample_file"]: name for name, verdict in load(higher).items()
              if not failed(verdict)}
    for sample in sorted(lower.keys() | better.keys()):
        source = higher / better[sample] if sample in better else verdicts / lower[sample]
        shutil.copyfile(source, output / lower.get(sample, source.name))
    print(f"{len(lower.keys() | better.keys())} verdicts, {len(better)} from the higher tier "
          f"-> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit({"select": select, "merge": merge}[sys.argv[1]](*map(Path, sys.argv[2:])))
