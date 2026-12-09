import json
import re
import sys
from pathlib import Path

import yaml

repo = Path("/home/resbears/projects/corpus")
tiers = {}
for d in sorted((repo / "empirical_results").glob("full_matrix_neutral*")):
    name = d.name.removeprefix("full_matrix_")
    tiers[d.name] = f"/data/packer_runs_{name}/campaign.log"
tiers.update({
    "full_matrix_quiet": "/data/packer_runs_quiet/campaign.log",
    "full_matrix_quiet_1b": "/data/packer_runs_quiet_1b.log",
    "full_matrix_quiet_2b": "/data/packer_runs_quiet_2b.log",
    "full_matrix_quiet_30b": "/data/packer_runs_quiet_30b.log",
})
work = json.loads(Path("/data/packer_runs_final1/worklist_final1.json").read_text())


def crashed_runs(tier, tag):
    name = tier.removeprefix("full_matrix_")
    out = []
    for meta in Path(f"/data/packer_runs_{name}/{tag}").glob("*/meta.json"):
        try:
            reason = json.loads(meta.read_text()).get("paper_termination_reason") or ""
        except (OSError, ValueError):
            continue
        if reason.startswith("unrecovered_exception"):
            out.append(meta.parent.name)
    return out


def vmarm_typed(tag):
    for tier in tiers:
        marker = repo / "empirical_results" / tier / f"{tag}.vmarm.done"
        if not marker.exists():
            continue
        entry = json.loads(marker.read_text())
        runs = set((entry.get("runs") or {}).values())
        vm_type = entry.get("vm_arm_type")
        name = tier.removeprefix("full_matrix_")
        crashes = []
        for meta in Path(f"/data/packer_runs_{name}_vmarm/{tag}").glob("*/meta.json"):
            reason = (json.loads(meta.read_text()).get("paper_termination_reason") or "")
            if reason.startswith("unrecovered_exception"):
                crashes.append(meta.parent.name)
        if (vm_type and str(vm_type).startswith("TYPE_") and entry.get("vm_arm_type_rule") == "exact"
                and runs == {vm_type} and not crashes):
            return (tier + ":vmarm", vm_type, entry.get("payloads") or [])
    return None


def neutral(name):
    return "_portable_" in name


def logged_pairs(log):
    pairs, labeled = {}, {}
    try:
        lines = Path(log).read_text(errors="replace").splitlines()
    except OSError:
        return labeled
    for line in lines:
        m = re.match(r"\[try\] (\S+) attempt \d+: \[(.*)\]$", line)
        if m:
            pairs[m.group(1)] = [x.strip(" '") for x in m.group(2).split(",")]
        m = re.match(r"\[LABEL\] (\S+) -> ", line)
        if m and m.group(1) in pairs:
            labeled[m.group(1)] = pairs[m.group(1)]
    return labeled


def source_type0(tag):
    path = repo / f"manifest/type/empirical_types_{tag}.yaml"
    if not path.exists():
        return False
    doc = yaml.safe_load(path.read_text()) or {}
    return any(c.get("label") == "TYPE_0" and c.get("label_status") == "empirical_mutator_no_unpacking"
               for c in doc.get("conditions") or [])


logs = {tier: logged_pairs(log) for tier, log in tiers.items()}
requeued = {e["nas_dir"] for e in json.loads(Path("/data/packer_runs_quiet/worklist_neutral.json").read_text())}
untyped, excluded, typed, installer_only, crash_supported = [], [], {}, [], []
for w in work:
    tag = w["nas_dir"]
    for tier in tiers:
        marker = repo / "empirical_results" / tier / f"{tag}.done"
        if not marker.exists():
            continue
        entry = json.loads(marker.read_text())
        if entry.get("reason") == "no_valid_payload":
            if tag in requeued:
                continue
            excluded.append(tag)
            break
        payloads = entry.get("payloads") or logs[tier].get(tag) or []
        runs = set((entry.get("runs") or {}).values())
        supported = str(entry.get("label", "")).startswith("TYPE_") and runs == {entry["label"]}
        crashes = crashed_runs(tier, tag) if supported else []
        if crashes:
            crash_supported.append(tag)
        if supported and payloads and all(neutral(p) for p in payloads) and not crashes:
            typed[tag] = (tier, entry["label"], payloads)
            break
        if supported:
            installer_only.append(tag)
    else:
        vm = vmarm_typed(tag)
        if vm:
            typed[tag] = vm
        else:
            untyped.append(tag)
installer_only = sorted(set(installer_only) & set(untyped))
print(json.dumps({"all_typed": not untyped, "typed": len(typed),
                  "typed_detail": {k: list(v) for k, v in sorted(typed.items())},
                  "excluded_no_valid_payload": excluded, "untyped": untyped,
                  "typed_only_with_non_neutral_payloads": installer_only,
                  "consensus_only_from_crashed_runs": sorted(set(crash_supported) & set(untyped))}, indent=1))
sys.exit(0 if not untyped else 1)
