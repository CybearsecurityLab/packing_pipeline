"""Unpack the classifier's locked wheels for the system Python: fetch_wheels.py uv.lock DEST CACHE.

CACHE keeps the wheels under their SHA-256, so a reinstall needs no network.
"""

import hashlib
import io
import sys
import tomllib
import urllib.request
import zipfile
from pathlib import Path

NAMES = ("msgspec", "pyyaml")


def wheel_bytes(wheel: dict, cache: Path) -> bytes:
    wanted = wheel["hash"].removeprefix("sha256:")
    kept = cache / f"{wanted}.whl"
    if kept.is_file():
        data = kept.read_bytes()
        if hashlib.sha256(data).hexdigest() == wanted:
            return data
    try:
        with urllib.request.urlopen(wheel["url"], timeout=60) as response:
            data = response.read()
    except OSError as error:
        raise SystemExit(f"{kept} is missing and {wheel['url']} cannot be fetched ({error}); open the "
                         "firewall with --web, or copy the wheel there") from error
    if hashlib.sha256(data).hexdigest() != wanted:
        raise SystemExit(f"hash mismatch for {wheel['url']}")
    cache.mkdir(parents=True, exist_ok=True)
    kept.write_bytes(data)
    return data


def locked(lock: Path, tag: str) -> list[dict]:
    packages = {p["name"]: p for p in tomllib.loads(lock.read_text())["package"]}
    found = []
    for name in NAMES:
        wheel = next((w for w in packages[name]["wheels"]
                      if f"-{tag}-{tag}-" in w["url"] and "manylinux" in w["url"]
                      and w["url"].endswith("x86_64.whl")), None)
        if wheel is None:
            raise SystemExit(f"uv.lock has no {tag} wheel for {name}")
        found.append(wheel)
    return found


def main() -> int:
    lock, destination, cache = map(Path, sys.argv[1:4])
    for wheel in locked(lock, f"cp{sys.version_info.major}{sys.version_info.minor}"):
        zipfile.ZipFile(io.BytesIO(wheel_bytes(wheel, cache))).extractall(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
