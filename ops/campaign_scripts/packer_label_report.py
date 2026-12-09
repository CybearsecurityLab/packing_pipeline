import collections
import subprocess
from pathlib import Path

import yaml

repo = Path("/home/resbears/projects/corpus")


def label_of(doc):
    conds = (doc or {}).get("conditions", [])
    vm = next((c["vm_arm"] for c in conds if c.get("vm_arm")), None)
    for c in conds:
        if c.get("label"):
            return c.get("label"), c.get("label_status"), vm
    return None, None, vm


rows = []
for path in sorted((repo / "manifest/type").glob("empirical_types_*.yaml")):
    rel = path.relative_to(repo).as_posix()
    old = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=repo, capture_output=True, text=True)
    old_label = label_of(yaml.safe_load(old.stdout))[0] if old.returncode == 0 else None
    new_label, status, vm = label_of(yaml.safe_load(path.read_text()))
    rows.append((path.stem.removeprefix("empirical_types_"), old_label, new_label, status, vm))

changed = [r for r in rows if r[1] != r[2]]
counts = collections.Counter(r[2] or "none" for r in rows)
print("# Benign packer relabel, November 2026\n")
print("All conditions re-traced on the certified backend (det QEMU, plugin 9b51dab0, "
      "snap_redist guest with VC++/DirectX runtimes, 100M sample / 20e9 guest bound) "
      "and classified with the corrected paper rule (commit 27c9a51).\n")
print(f"Conditions: {len(rows)}. Labels: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + ".\n")
print(f"## Label changes against the previous committed labels ({len(changed)})\n")
print("| Condition | Previous | Now | Status |\n|---|---|---|---|")
for name, old, new, status, _ in changed:
    print(f"| {name} | {old or '—'} | {new or '—'} | {status or '—'} |")
vm_rows = [r for r in rows if r[4]]
print(f"\n## VM arm for unresolved conditions ({len(vm_rows)})\n")
print("| Condition | VM-arm outcome | VM-arm Type | Evasion suspected | Evidence |\n|---|---|---|---|---|")
for name, _, _, _, vm in vm_rows:
    vm = vm if isinstance(vm, dict) else {}
    print(f"| {name} | {vm.get('outcome') or '—'} | {vm.get('type') or '—'} | "
          f"{vm.get("evasion_suspected", "—")} | {", ".join(vm.get("evidence") or []) or "—"} |")
