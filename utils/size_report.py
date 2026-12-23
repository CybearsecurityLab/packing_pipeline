"""Report packed samples whose size or content does not fit their payload.

    uv run python utils/size_report.py packed_sources benign_sources/x86
    uv run python utils/size_report.py packed_sources benign_sources/x86 --content

The default compares sizes only. ``--content`` also reads every sample and
looks for raw parts that belong to a different payload. Nothing is changed:
the results go to standard output and, with ``--csv``, to a file.
"""

from __future__ import annotations

import argparse
import csv
import statistics
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

try:
    from .binary_info import get_sha256
    from .payload_evidence import FingerprintIndex, SizeLimits, loaded_size
    from .payloads import PayloadIndex
    from .sha_gate import iter_samples
except ImportError:
    from binary_info import get_sha256
    from payload_evidence import FingerprintIndex, SizeLimits, loaded_size
    from payloads import PayloadIndex
    from sha_gate import iter_samples

OK = "ok"
TOO_BIG = "too_big"
NEAR_LIMIT = "near_limit"
WRONG_PAYLOAD = "wrong_payload"
UNKNOWN = "payload_unknown"


class Sample(NamedTuple):
    path: str
    packer_dir: str
    payload: str
    payload_size: int
    size: int
    status: str
    detail: str = ""


def _payloads(benign_dir):
    files = sorted(p for p in Path(benign_dir).iterdir() if p.name.lower().endswith(".exe"))
    return {get_sha256(p): p for p in files}


def size_status(limit, payload_size, size, image_size=0):
    """``near_limit`` means more than half of the allowed growth is used."""
    if not limit.allows(payload_size, size, image_size):
        return TOO_BIG
    base = limit.base(payload_size, image_size)
    allowed = limit.maximum(payload_size, image_size) - base
    return NEAR_LIMIT if size - base > allowed / 2 else OK


def examine(packed_root, benign_dir, limits=None, content=False, cache_dir=None):
    """Yield one ``Sample`` per packed file."""
    packed_root = Path(packed_root)
    limits = limits or SizeLimits.from_manifest()
    payloads = _payloads(benign_dir)
    image_sizes = {sha: loaded_size(p) for sha, p in payloads.items()}
    names = PayloadIndex({p.name: sha for sha, p in payloads.items()})
    index = None
    if content:
        index = FingerprintIndex(Path(cache_dir))
        for sha, path in payloads.items():
            index.add(sha, index.load(sha, path))
    for path in iter_samples(packed_root):
        rel = Path(path).relative_to(packed_root).as_posix()
        size = Path(path).stat().st_size
        packer_dir = rel.split("/")[0]
        sha = names.resolve(rel)
        if sha is None:
            yield Sample(rel, packer_dir, "", 0, size, UNKNOWN)
            continue
        payload = payloads[sha]
        payload_size = payload.stat().st_size
        status = size_status(limits.of(packer_dir), payload_size, size, image_sizes[sha])
        detail = ""
        if index and status != TOO_BIG:
            evidence = index.examine(path, sha)
            if evidence.foreign_sha:
                status = WRONG_PAYLOAD
                detail = (f"{evidence.foreign} parts of "
                          f"{payloads[evidence.foreign_sha].name}, {evidence.own} own")
        yield Sample(rel, packer_dir, payload.name, payload_size, size, status, detail)


def print_report(samples, out=sys.stdout):
    """Print the ratios per packer and every suspicious file; return their number."""
    packers = defaultdict(list)
    for sample in samples:
        packers[sample.packer_dir].append(sample)
    print(f"{'Packer':<44}{'Files':>7}{'Min':>9}{'Median':>9}{'Max':>9}{'Suspicious':>12}",
          file=out)
    suspicious = []
    for name, rows in sorted(packers.items()):
        ratios = [r.size / r.payload_size for r in rows if r.payload_size]
        bad = [r for r in rows if r.status in (TOO_BIG, NEAR_LIMIT, WRONG_PAYLOAD)]
        suspicious += bad
        low, mid, high = (
            (min(ratios), statistics.median(ratios), max(ratios)) if ratios else (0, 0, 0))
        print(f"{name:<44}{len(rows):>7}{low:>9.3f}{mid:>9.3f}{high:>9.3f}{len(bad):>12}",
              file=out)
    unknown = sum(r.status == UNKNOWN for rows in packers.values() for r in rows)
    if unknown:
        print(f"{unknown} files have no known payload and were not checked.", file=out)
    for r in suspicious:
        print(f"[{r.status}] {r.path}: {r.payload_size} -> {r.size} bytes {r.detail}".rstrip(),
              file=out)
    return len(suspicious)


def write_csv(path, samples):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(Sample._fields)
        writer.writerows(samples)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("packed_root")
    parser.add_argument("benign_dir")
    parser.add_argument("--content", action="store_true",
                        help="Also read every sample and look for foreign payloads.")
    parser.add_argument("--csv", help="Write one row per sample.")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as cache:
        samples = list(examine(
            args.packed_root, args.benign_dir, content=args.content, cache_dir=cache))
    if args.csv:
        write_csv(args.csv, samples)
    return 1 if print_report(samples) else 0


if __name__ == "__main__":
    sys.exit(main())
