"""Take over the files that a second machine packed into a corpus folder of its own.

Every file goes through the SHA gate of the main corpus like one packed here: same rules, same manifest. The files at the
source stay. Can be run again at any time; what is already here is left out.

    python utils/import_corpus.py D:\\clone1 --packed-root C:\\packed_disk\\benign_packed_v2 --benign-dir ...\\x86_216
"""
import argparse
import collections
import json
import os
import shutil
import sys
import uuid
from pathlib import Path, PureWindowsPath

try:
    from .sha_gate import ShaGate, get_sha256
except ImportError:
    from sha_gate import ShaGate, get_sha256


def published(source):
    """relative path -> last manifest row, for the files that are still there and were not found bad later."""
    rows, bad = {}, set()
    with open(source / "_audit" / "manifest.jsonl", encoding="utf-8") as fh:
        for line in fh:
            try:
                row = json.loads(line)
            except ValueError:   # the machine was stopped in the middle of a line
                continue
            if row.get("status") == "flagged_for_removal":
                bad.add(row["output_sha256"])
            if row.get("status") == "published":
                parts = PureWindowsPath(row["output_path"]).parts
                at = max((n for n, part in enumerate(parts) if part == row["packer_dir"]), default=None)
                if at is not None:
                    rows["/".join(parts[at:])] = row
    for rel in [rel for rel, row in rows.items() if row["output_sha256"] in bad]:
        print(f"[WARNING] {rel}: flagged for removal on its machine, not taken over", file=sys.stderr)
        del rows[rel]
    return {rel: row for rel, row in rows.items() if (source / rel).is_file()}


def take(source, gates, root):
    counts = collections.Counter()
    staging = root / "_audit" / "import" / uuid.uuid4().hex
    staging.mkdir(parents=True)
    try:
        for rel, row in sorted(published(source).items()):
            target = root / rel
            if target.exists():
                counts["already here"] += 1
                continue
            copy = staging / target.name
            shutil.copyfile(source / rel, copy)
            if get_sha256(copy) != row["output_sha256"]:
                counts["DAMAGED"] += 1
                print(f"[ERROR] {rel}: not the file of its manifest row", file=sys.stderr)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            result = gates[row.get("pipeline") or "gui"].publish(source=copy, destination=target, packer_dir=row["packer_dir"], app=row["app"],
                                  input_sha256=row["input_sha256"])
            counts["published" if result.accepted else f"refused: {result.code}"] += 1
            if not result.accepted:
                print(f"[WARNING] {rel}: {result.code}", file=sys.stderr)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return counts


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("source", type=Path)
    p.add_argument("--packed-root", type=Path, required=True)
    p.add_argument("--benign-dir", type=Path, required=True)
    args = p.parse_args(argv)
    if args.source.resolve() == args.packed_root.resolve():
        p.error("source and corpus are the same folder")
    gates = {kind: ShaGate(args.packed_root, pipeline=kind, benign_dir=args.benign_dir) for kind in ("cli", "gui")}
    for gate in gates.values():
        gate.prime_inputs(sorted(f for f in args.benign_dir.rglob("*") if f.is_file()))
    counts = take(args.source, gates, args.packed_root)
    print(json.dumps(counts, indent=1))
    return 1 if any(kind not in ("published", "already here") for kind in counts) else 0


if __name__ == "__main__":
    sys.exit(main())
