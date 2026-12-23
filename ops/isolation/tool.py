"""Entry point for analysis tools inside the sandbox: tool.py classify|evasion|tap|windows ARGS."""

import os
import runpy
import subprocess
import sys
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1]


def windows(image: str, inner: str, output: str) -> int:
    import json

    raw = Path(output).with_suffix(".part")
    head = subprocess.run(["qemu-img", "dd", "-f", "qcow2", "-O", "raw", "bs=512", "count=1",
                           f"if={image}", f"of={raw}"], stdout=subprocess.DEVNULL)
    if head.returncode != 0:
        return 3
    table = raw.read_bytes()[446:510]
    for index in range(4):
        entry = table[16 * index:16 * index + 16]
        start, count = int.from_bytes(entry[8:12], "little"), int.from_bytes(entry[12:16], "little")
        if entry[4] != 7 or not start or not count:
            continue
        raw.unlink(missing_ok=True)
        source = "json:" + json.dumps({
            "driver": "raw", "offset": start * 512, "size": count * 512,
            "file": {"driver": "qcow2", "file": {"driver": "file", "filename": image}}})
        if subprocess.run(["qemu-img", "convert", "-O", "raw", source, str(raw)]).returncode != 0:
            continue
        with open(output, "wb") as sink:
            code = subprocess.run(["ntfscat", "-f", str(raw), inner], stdout=sink).returncode
        if code == 0:
            raw.unlink(missing_ok=True)
            return 0
    raw.unlink(missing_ok=True)
    Path(output).unlink(missing_ok=True)
    return 3


def raw(source: str) -> str:
    if not source.endswith(".zst"):
        return source
    os.mkfifo("trace.fifo", 0o600)
    subprocess.Popen(["sh", "-c", 'exec zstd -dcq -- "$1" > trace.fifo', "sh", source])
    return "trace.fifo"


def main() -> int:
    action, rest = sys.argv[1], sys.argv[2:]
    if action == "windows":
        return windows(*rest)
    if action in ("tap", "evasion"):
        name = {"tap": "trace_tap", "evasion": "evasion_analysis"}[action]
        if action == "evasion":
            rest = [raw(rest[0]), *rest[1:]]
        sys.argv = [name, *rest]
        runpy.run_path(str(Path(__file__).with_name(f"{name}.py")), run_name="__main__")
        return 0
    if action == "classify":
        sys.path[:0] = [str(RUNTIME), str(RUNTIME / "site")]
        os.environ["PAPER_CORE_BIN"] = str(RUNTIME / "paper_core")
        from empirical_types.cli import main as cli

        return cli(["classify-paper-trace", raw(rest[0]), *rest[1:]]) or 0
    raise SystemExit(f"unknown tool: {action}")


if __name__ == "__main__":
    raise SystemExit(main())
