"""Files that a packer itself refuses, kept apart from failures of the pipeline.

A failed job counts as ``not supported by packer`` only if the packer printed a
message listed for it under ``not_supported_messages`` in the manifest. Anything
else, a timeout or a crash included, stays a failure. Every refusal is logged
with the packer's own words in ``_audit/not_supported.jsonl``.
"""

from __future__ import annotations

import fnmatch
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

PREFIX = "Not supported by packer: "
MAX_REASON = 300
LINE_START = re.compile(r"^|[\r\n]|STDOUT: |STDERR: ")
LINE_END = re.compile(r"[\r\n]| \| STDERR:")


class NotSupported:
    """``rules`` maps packer names (``*`` allowed) to regular expressions."""

    def __init__(self, rules=None, log_path=None, since=None):
        self._rules = [
            (names.lower(), [re.compile(p, re.IGNORECASE) for p in patterns])
            for names, patterns in (rules or {}).items()]
        self._log_path = Path(log_path) if log_path else None
        self._lock = threading.Lock()
        self._known = {}
        if since:
            self._load(since)

    def _load(self, since):
        try:
            lines = self._log_path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return
        for line in lines:
            try:
                row = json.loads(line)
                if row["timestamp"] >= since:
                    self._known[row["packer_dir"], row["test_case"], row["app"]] = row["reason"]
            except (ValueError, KeyError, TypeError):
                continue

    def reason(self, packer, message):
        """The packer's own line that says it refuses the file, or ``None``."""
        for names, patterns in self._rules:
            if not fnmatch.fnmatchcase(packer.lower(), names):
                continue
            for pattern in patterns:
                found = pattern.search(message)
                if found:
                    start = max(m.end() for m in LINE_START.finditer(message, 0, found.start() + 1))
                    line = LINE_END.split(message[start:], maxsplit=1)[0]
                    if len(line) > MAX_REASON:
                        line = found.group(0)
                    return line.strip()[:MAX_REASON]
        return None

    def known(self, packer_dir, test_case, app):
        """Reason logged for this job earlier in the same run."""
        return self._known.get((packer_dir, test_case, app))

    def record(self, packer_dir, test_case, app, reason):
        row = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "packer_dir": packer_dir, "test_case": test_case, "app": app, "reason": reason,
        }
        with self._lock:
            self._known[packer_dir, test_case, app] = reason
            if self._log_path:
                with open(self._log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
