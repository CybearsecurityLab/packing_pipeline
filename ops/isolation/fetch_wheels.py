"""Unpack the classifier's locked wheels for the system Python: fetch_wheels.py uv.lock DEST."""

import hashlib
import io
import sys
import tomllib
import urllib.request
import zipfile
from pathlib import Path

NAMES = ("msgspec", "pyyaml")


def main() -> int:
    lock, destination = Path(sys.argv[1]), Path(sys.argv[2])
    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    packages = {p["name"]: p for p in tomllib.loads(lock.read_text())["package"]}
    for name in NAMES:
        wheel = next((w for w in packages[name]["wheels"]
                      if f"-{tag}-{tag}-" in w["url"] and "manylinux" in w["url"]
                      and w["url"].endswith("x86_64.whl")), None)
        if wheel is None:
            raise SystemExit(f"uv.lock has no {tag} wheel for {name}")
        with urllib.request.urlopen(wheel["url"], timeout=120) as response:
            data = response.read()
        if f"sha256:{hashlib.sha256(data).hexdigest()}" != wheel["hash"]:
            raise SystemExit(f"hash mismatch for {name}")
        zipfile.ZipFile(io.BytesIO(data)).extractall(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
