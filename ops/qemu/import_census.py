#!/usr/bin/env python3
"""Which DLLs do the samples import? Unpacks and reads every sample in the sandbox; runs none of them.

import_census.py LIST.jsonl OUT.jsonl    one row per sample: zip_file, sha256, dlls (or the reason why not)
A packed file shows only the imports of its packer; those of the hidden program cannot be seen here.
"""

from __future__ import annotations

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import malware_campaign as mc

READ_IMPORTS = '''
def imported(data):
    pe = struct.unpack_from("<I", data, 60)[0]
    if data[pe:pe + 4] != b"PE\\0\\0":
        raise ValueError("not a PE file")
    count, size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    head = pe + 24
    plus = struct.unpack_from("<H", data, head)[0] == 0x20b
    folders = head + (112 if plus else 96)
    sections = [struct.unpack_from("<IIII", data, head + size + 40 * i + 8) for i in range(count)]

    def at(rva):
        for virtual, start, raw, offset in sections:
            if start <= rva < start + max(virtual, raw) and rva - start < raw:
                return rva - start + offset // 512 * 512
        if rva < min((s[1] for s in sections), default=0):
            return rva
        raise ValueError("address outside the file")

    def name(rva):
        start = at(rva)
        text = data[start:data.index(b"\\0", start, start + 260)]
        if not text or any(c < 33 or c > 126 for c in text):
            raise ValueError("damaged name")
        return text.decode().lower()

    names = []
    table = struct.unpack_from("<I", data, folders + 8)[0]
    if table:
        row = at(table)
        while True:
            _, _, _, dll, thunk = struct.unpack_from("<IIIII", data, row)
            if not dll or not thunk:
                break
            names.append(name(dll))
            row += 20
    return names, bool(struct.unpack_from("<I", data, folders + 14 * 8)[0])
'''
STEP = '''    out["file_type"], out["arch"] = classify(found.read_bytes())
'''
READ = STEP + '''    try:
        out["dlls"], out["dotnet"] = imported(found.read_bytes())
    except (ValueError, struct.error) as error:
        out["unread"] = str(error)[:80]
'''


def main() -> int:
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    if mc.INSPECT.count(STEP) != 1:
        raise SystemExit("the inventory program changed; adapt this script")
    mc.INSPECT = READ_IMPORTS + mc.INSPECT.replace(STEP, READ)
    mc.INSPECT = "import struct\n" + mc.INSPECT
    done = {row["zip_file"] for row in mc.rows_of(target)} if target.exists() else set()
    rows = [row for row in mc.rows_of(source) if row["zip_file"] not in done]
    groups = [rows[i:i + mc.BATCH] for i in range(0, len(rows), mc.BATCH)]
    with target.open("a", encoding="utf-8") as sink, ThreadPoolExecutor(int(os.environ.get("CENSUS_JOBS", "12"))) as pool:
        for job in as_completed([pool.submit(mc.inspect_batch, group) for group in groups]):
            for row in job.result():
                sink.write(json.dumps(row) + "\n")
            sink.flush()
    print(f"{len(rows)} read, {len(done)} known before")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
