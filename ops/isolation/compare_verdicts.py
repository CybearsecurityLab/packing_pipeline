"""Compare verdicts of the same samples from two runs: compare_verdicts.py OLD_DIR NEW_DIR."""

from __future__ import annotations

import json
import sys
from pathlib import Path

FIELDS = ("rule", "layers", "processes", "threads", "forward_transitions", "backward_transitions",
          "frames", "candidate_code_bytes", "candidate_multiframe_bytes", "repacked_original_bytes")


def summary(verdict: dict) -> dict:
    reps = [diag or {} for diag in verdict.get("rep_diag") or []]
    out = {"type": verdict.get("packer_type"), "source": verdict.get("type_source")}
    first = (reps[0].get("classifier") if reps else None) or {}
    out.update({name: first[name] for name in FIELDS if name in first})
    out["events"] = [reps[0].get(k) for k in ("exec_events", "write_events")] if reps else None
    return out


def hashes(verdict: dict) -> set:
    return {(diag or {}).get("events_sha256") or (diag or {}).get("trace_sha256")
            for diag in verdict.get("rep_diag") or []} - {None}


def main() -> int:
    old, new = Path(sys.argv[1]), Path(sys.argv[2])
    names = sorted({p.name for p in old.glob("*.json")} & {p.name for p in new.glob("*.json")})
    different = unstable = 0
    for name in names:
        a, b = (json.loads((d / name).read_text()) for d in (old, new))
        before, after = summary(a), summary(b)
        changes = {k: (before[k], after[k]) for k in before.keys() & after.keys()
                   if before[k] != after[k]}
        if changes:
            different += 1
            print(f"DIFFERENT {name}: {changes}")
        if len(hashes(b)) > 1:
            unstable += 1
            print(f"UNSTABLE  {name}: repeated runs gave different traces")
    print(f"{len(names)} samples in both, {different} different, {unstable} unstable")
    return 1 if different or unstable or not names else 0


if __name__ == "__main__":
    raise SystemExit(main())
