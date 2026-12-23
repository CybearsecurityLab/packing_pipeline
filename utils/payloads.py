"""Names, staging folders and identities of the unpacked payloads."""

from __future__ import annotations

import base64
import hashlib
import os
import re

STAGING_DIRS = frozenset({"temp", "temp_upx", "_temp_build"})
STAGING_PREFIXES = ("tmp_input_", "stage_")


def sanitize_filename(filename):
    """Convert filename to an ASCII-safe version without spaces."""
    filename = filename.replace(" ", "_")
    try:
        filename.encode("ascii")
        return filename
    except UnicodeEncodeError:
        pass

    name, ext = os.path.splitext(filename)
    ascii_portion = "".join(re.findall(r"[\x00-\x7F]+", name)).strip("_-")
    name_hash = hashlib.md5(name.encode("utf-8")).hexdigest()[:8]
    return f"{ascii_portion or 'packed'}_{name_hash}{ext}"


def job_stem(name):
    """Short per-payload name used for staged files."""
    digest = hashlib.md5(name.encode("utf-8")).digest()
    return "i" + base64.b32encode(digest).decode("ascii").lower()[:7]


def old_job_stem(name):
    """The staged-file name used before job_stem()."""
    return "i" + hashlib.md5(name.encode("utf-8")).hexdigest()[:7]


def is_staging_path(rel_path):
    """True if a corpus path is a working file rather than a sample."""
    parts = rel_path.replace("\\", "/").lower().split("/")
    return any(p in STAGING_DIRS for p in parts[:-1]) or parts[-1].startswith(
        STAGING_PREFIXES
    )


def corpus_relpath(output_path, packer_dir):
    """`<packer_dir>/...` part of a logged output path, whatever machine wrote it."""
    path = output_path.replace("\\", "/")
    start = path.find(f"/{packer_dir}/") if packer_dir else -1
    return path[start + 1:] if start >= 0 else None


class PayloadIndex:
    """Finds which payload a corpus path was made from, by name."""

    def __init__(self, sha_by_name):
        tokens = {}
        for name, sha in sha_by_name.items():
            safe = sanitize_filename(name)
            aliases = {os.path.splitext(name)[0], os.path.splitext(safe)[0]}
            for n in (name, safe):
                aliases |= {job_stem(n), old_job_stem(n)}
            for alias in aliases:
                tokens.setdefault(alias.lower(), set()).add(sha)
        self._tokens = sorted(tokens.items(), key=lambda t: (-len(t[0]), t[0]))

    def resolve(self, rel_path):
        """SHA-256 of the payload with the longest name in the path, or None."""
        path = rel_path.replace("\\", "/").lower()
        for token, shas in self._tokens:
            start = path.find(token)
            while start >= 0:
                end = start + len(token)
                if not (start and path[start - 1].isalnum()) and not (
                    end < len(path) and path[end].isalnum()
                ):
                    return next(iter(shas)) if len(shas) == 1 else None
                start = path.find(token, start + 1)
        return None
