import json
import re
import sys
from pathlib import Path

repo = Path("/home/resbears/projects/corpus")
done = repo / "empirical_results/full_matrix_final1"
work = json.loads(Path("/data/packer_runs_final1/worklist_final1.json").read_text())
log = Path(sys.argv[1]).read_text(errors="replace")
start = log.rfind(sys.argv[2]) if len(sys.argv) > 2 else 0
log = log[max(start, 0):]

problems = []
missing = [w["nas_dir"] for w in work if not (done / f"{w['nas_dir']}.done").exists()]
if missing:
    problems.append(f"{len(missing)} conditions without a result: {missing[:10]}")
infra = []
for marker in sorted(done.glob("*.done")):
    entry = json.loads(marker.read_text())
    if entry.get("reason") == "no_valid_payload":
        continue
    runs = (entry.get("runs") or {}).values()
    bad = [t for t in runs if not (str(t).startswith("TYPE_") or t == "UNRESOLVED_NO_UNPACKING_OBSERVED")]
    if bad:
        infra.append(f"{marker.stem}:{sorted(set(bad))}")
if infra:
    problems.append(f"{len(infra)} conditions with infrastructure runs: {infra[:10]}")
for pattern in ("Traceback", "STAGE_FAILED", "fell back to Python", "monitor_resume_failed",
                "never_started", "classify_failed", "backend_failure_no_summary"):
    hits = len(re.findall(re.escape(pattern), log))
    if hits:
        problems.append(f"log: {hits} x {pattern}")
print(json.dumps({"clean": not problems, "problems": problems}, indent=1))
sys.exit(0 if not problems else 1)
