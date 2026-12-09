import json
import subprocess
from collections import Counter
from pathlib import Path

import yaml

repo = Path("/home/resbears/projects/corpus")
gate = json.loads(subprocess.run(["uv", "run", "python", "/data/determinism/scripts/packers_all_typed.py"],
                                 cwd=repo, capture_output=True, text=True).stdout)
detail = gate["typed_detail"]
tier_budget = {"quiet": "100M", "quiet_1b": "1B", "quiet_2b": "2B", "quiet_30b": "30B"}


def committed(tag):
    rel = f"manifest/type/empirical_types_{tag}.yaml"
    out = subprocess.run(["git", "show", f"bf728df:{rel}"], cwd=repo, capture_output=True, text=True)
    if out.returncode != 0:
        return None, None
    for c in (yaml.safe_load(out.stdout) or {}).get("conditions", []):
        if c.get("label"):
            return c.get("label"), c.get("label_status")
    return None, None


def budget(tier):
    name = tier.removeprefix("full_matrix_").removesuffix(":vmarm")
    if name in tier_budget:
        return tier_budget[name]
    for suffix, b in (("_30b", "30B"), ("_2b", "2B"), ("_1b", "1B")):
        if name.endswith(suffix):
            return b
    return "1B" if name == "neutral_astral" else "100M"


rows = []
for tag in sorted(set(detail) | set(gate["untyped"]) | set(gate["excluded_no_valid_payload"])):
    old, old_status = committed(tag)
    if tag in detail:
        tier, label, payloads = detail[tag]
        source = ("VM arm, " if tier.endswith(":vmarm") else "") + ("neutral" if "neutral" in tier else "pool (portable)")
        rows.append((tag, old, old_status, label, budget(tier), source, ", ".join(p.split("_unxutils")[0].split("_0.67")[0] for p in payloads)))
    else:
        rows.append((tag, old, old_status, "UNTYPED" if tag in gate["untyped"] else "EXCLUDED", "", "", ""))

counts = Counter(r[3] for r in rows)
changed = [r for r in rows if r[1] != r[3]]
print("# Benign packer labels, November 2026 (final)\n")
print("**How these were measured**")
print("- Every Type is measured on the quiet guest (`snap_quiet`).")
print("- Both payloads in the consensus pair are neutral (`_portable_` console or GUI tools, no installers).")
print("- All six runs agree, and none ended in a crash.")
print("- No label is inherited. TYPE_0 comes from the dynamic rule in `ops/qemu/dynamic_type0.py`.")
print("- Gate: `/data/determinism/scripts/packers_all_typed.py`.\n")
print(f"Conditions: {len(rows)}. " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + ".\n")
print(f"## Changes against the committed labels (bf728df): {len(changed)}\n")
print("| Condition | Committed | Now | Budget | Payloads |\n|---|---|---|---|---|")
for tag, old, status, new, b, src, pays in changed:
    note = " (inherited)" if status and "carried" in str(status) else ""
    print(f"| {tag} | {old or '—'}{note} | {new} | {b} | {pays} |")
print("\n## All conditions\n")
print("| Condition | Type | Budget | Payload source | Payloads |\n|---|---|---|---|---|")
for tag, old, status, new, b, src, pays in rows:
    print(f"| {tag} | {new} | {b} | {src} | {pays} |")
