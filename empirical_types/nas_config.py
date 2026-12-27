"""The only place that decides which NAS is used: PACKER_NAS_* in the environment or .env."""

from __future__ import annotations

import os
import re
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
_REMOTE = re.compile(r"^//[^/]+/[^/]+/")


def load_env() -> None:
    try:
        lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        if line.startswith("PACKER_NAS_"):
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


def _required(name: str) -> str:
    load_env()
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is not set; add it to .env (see .env.example)")
    return value


def server() -> str:
    return _required("PACKER_NAS_SERVER")


def share() -> str:
    load_env()
    return os.environ.get("PACKER_NAS_SHARE") or "samples"


def root(path: str = "") -> str:
    return f"//{server()}/{share()}/{path}".rstrip("/")


def relative(remote: str) -> str:
    """Path inside the share, whichever server the stored address names."""
    return _REMOTE.sub("", remote, count=1)


def relocate(remote: str) -> str:
    """A stored //old-server/share/path address on the configured NAS."""
    return root(relative(remote))


def session(**options):
    import smbclient

    smbclient.register_session(server(), username=_required("PACKER_NAS_USERNAME"),
                               password=_required("PACKER_NAS_PASSWORD"), **options)
    return smbclient
