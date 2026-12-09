import datetime
import json
import shutil
import sys
from pathlib import Path

cut = datetime.datetime.fromisoformat(sys.argv[1]).timestamp()
repo = Path("/home/resbears/projects/corpus")
done = repo / "empirical_results/full_matrix_final1"
runs = Path("/data/packer_runs_final1")
archive = Path("/data/packer_runs_final1.prefix-2026-11-23")
archive.mkdir(exist_ok=True)
(archive / "done").mkdir(exist_ok=True)
moved = []
for cond in sorted(p for p in runs.iterdir() if p.is_dir()):
    stamps = [c.stat().st_mtime for c in cond.glob("*/classification.json")]
    marker = done / f"{cond.name}.done"
    if marker.exists():
        stamps.append(marker.stat().st_mtime)
    if stamps and min(stamps) < cut:
        shutil.move(str(cond), str(archive / cond.name))
        if marker.exists():
            shutil.move(str(marker), str(archive / "done" / marker.name))
        moved.append(cond.name)
print(json.dumps({"archived": len(moved), "conditions": moved}))
