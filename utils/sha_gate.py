"""The only way a packed sample can enter the corpus.

``ShaGate.publish`` moves one staged file into ``packed_sources`` if, and only
if, it passes every rule:

- it is a valid PE file;
- it differs from its own payload, from the file the packer was given, and
  from every known unpacked payload;
- it is not much bigger than its payload allows (``output_size_limit`` in the
  manifest, see ``payload_evidence``);
- it holds no raw parts that belong to a different payload only;
- no other file in the corpus has the same SHA-256, whatever its packer, test
  case or payload. The first accepted file wins. When the two files come from
  different payloads both are invalid: the new one is rejected and the existing
  one is flagged in the audit log for removal.

A file keeps its right to its own path, so re-running a job may replace it.
If the gate cannot decide, nothing is published.

Every row also says whether the original has appended data and whether the
output kept it (see ``appended_data``). This is information only.

State, under ``packed_sources/_audit``
--------------------------------------
- ``published_shas.jsonl`` -- index of the files on disk, reconciled by
  ``size`` + ``mtime_ns`` at start-up and re-read under ``gate.lock`` before
  every decision, so concurrent processes see each other's files.
- ``manifest.jsonl`` -- append-only log with one row per decision.
- ``benign_shas.json`` -- SHA-256 of every known unpacked payload.
- ``payload_fingerprints/`` -- raw byte runs that identify each payload.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, NamedTuple

try:
    from .appended_data import Appended, AppendedData
    from .binary_info import get_sha256, read_pe_machine
    from .fileops import keep, remove_file, replace_file, retry_locked
    from .payload_evidence import FingerprintIndex, SizeLimits
    from .lost_content import LostContent
    from .unchanged_code import UnchangedCode
    from .payloads import STAGING_DIRS, PayloadIndex, corpus_relpath
    from .progress import tqdm
except ImportError:
    from appended_data import Appended, AppendedData
    from binary_info import get_sha256, read_pe_machine
    from fileops import keep, remove_file, replace_file, retry_locked
    from payload_evidence import FingerprintIndex, SizeLimits
    from lost_content import LostContent
    from unchanged_code import UnchangedCode
    from payloads import STAGING_DIRS, PayloadIndex, corpus_relpath
    from progress import tqdm

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import fcntl


_log = logging.getLogger("sha_gate")

# Directories that must never enter the published-output index.
_EXCLUDED_DIRS = STAGING_DIRS | {".qsyncclient", "_audit", "_quarantine", "_diag"}

_LOCK_TIMEOUT = 300.0

PASSTHROUGH = "PACK_FAILED_PASSTHROUGH"
CODE_UNCHANGED = "PACK_FAILED_CODE_UNCHANGED"
CONTENT_LOST = "PACK_FAILED_CONTENT_LOST"
OTHER_INPUT = "PACK_OUTPUT_MATCHES_OTHER_INPUT"
INVALID_PE = "PACK_INVALID_PE"
DUPLICATE = "PACK_DUPLICATE_OUTPUT"
PAYLOAD_CONFLICT = "PACK_SAME_OUTPUT_DIFFERENT_PAYLOADS"
IMPLAUSIBLE_SIZE = "PACK_IMPLAUSIBLE_SIZE"
WRONG_PAYLOAD = "PACK_WRONG_PAYLOAD"
UNGATED = "PACK_UNGATED_FILE"
GATE_ERROR = "PACK_SHA_GATE_ERROR"

FLAGGED = "flagged_for_removal"


class GateError(RuntimeError):
    """The gate cannot make a decision."""


class _Row(NamedTuple):
    sha: str
    size: int
    mtime_ns: int
    input_sha: str | None
    appended: Appended | None = None


@dataclass(frozen=True)
class GateResult:
    """Outcome of a single ``publish`` call."""

    accepted: bool
    code: str
    message: str
    input_sha256: str | None
    output_sha256: str | None
    duplicate_of: str | None = None


@contextlib.contextmanager
def file_lock(path: Path, timeout: float):
    """Exclusive lock shared by every process that opens ``path``."""
    try:
        f = retry_locked(path.open, "a+b")
    except OSError as e:
        raise GateError(f"cannot open lock file {path}: {e}") from e
    with f:
        deadline = time.monotonic() + timeout
        while True:
            try:
                if msvcrt is not None:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if time.monotonic() >= deadline:
                    raise GateError(f"cannot lock {path}: {e}") from e
                time.sleep(0.02)
        try:
            yield
        finally:
            if msvcrt is not None:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(f, fcntl.LOCK_UN)


def iter_samples(root: str | Path):
    """Yield the path of every published .exe below ``root``."""
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d.lower() not in _EXCLUDED_DIRS)
        for name in sorted(files):
            if name.lower().endswith(".exe"):
                yield os.path.join(folder, name)


def append_line(path: Path, row: dict) -> None:
    with retry_locked(path.open, "a+b") as f:
        # A stop in the middle of a write leaves half a row; it must not swallow this one.
        if f.seek(0, os.SEEK_END):
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                f.write(b"\n")
        f.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8"))


UPACK_LOCK = "upack_machine.lock"  # in _audit/claims


def log_line(path: Path, row: dict) -> None:
    """Add a row to a log that several processes write without holding ``gate.lock``."""
    try:
        with file_lock(path.with_suffix(".lock"), 60):
            append_line(path, row)
    except GateError as e:
        raise OSError(str(e)) from e


def _read_rows(path: Path):
    try:
        f = retry_locked(path.open, "r", encoding="utf-8")
    except FileNotFoundError:
        return
    with f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                yield row


class ShaGate:
    """Decides, moves and records every sample. See the module docstring."""

    def __init__(
        self,
        packed_root: str | Path,
        *,
        pipeline: str,
        benign_dir: str | Path | None = None,
        audit_dir: str | Path | None = None,
        log_debug: bool = False,
        hash_workers: int = 8,
        skip_rejected_since: str | None = None,
        size_limits: SizeLimits | None = None,
    ) -> None:
        self._packed_root = Path(packed_root).resolve()
        self._benign_dir = (
            Path(benign_dir)
            if benign_dir is not None
            else self._packed_root.parent / "benign_sources" / "x86"
        )
        self._pipeline = pipeline
        # A window packer that never got its start click leaves the file unchanged as well; try it again.
        self._retried_codes = {GATE_ERROR, UNGATED} | ({PASSTHROUGH} if pipeline == "gui" else set())
        self._hash_workers = max(int(hash_workers), 1)
        self._audit_dir = (
            Path(audit_dir).resolve()
            if audit_dir is not None
            else self._packed_root / "_audit"
        )
        self._audit_dir.mkdir(parents=True, exist_ok=True)
        self._cache_path = self._audit_dir / "published_shas.jsonl"
        self._manifest_path = self._audit_dir / "manifest.jsonl"
        self._benign_path = self._audit_dir / "benign_shas.json"
        self._debug_log_path = self._audit_dir / "gate.log"
        self._lock_path = self._audit_dir / "gate.lock"
        # (inode, offset) up to which the on-disk cache has been read.
        self._cache_pos: tuple[int, int] = (-1, 0)
        self._manifest_pos = 0
        self._gate_held = False

        if log_debug:
            self._enable_debug_log()

        self._lock = threading.RLock()
        self._input_shas: set[str] = set()
        self._input_cache: dict[tuple[str, int, int], str] = {}
        self._index: dict[str, _Row] = {}
        self._paths_by_sha: dict[str, dict[str, None]] = {}
        self._provenance: dict[tuple[str, str], str] = {}
        self._flagged: dict[str, str] = {}
        self._rejected: dict[tuple[str, str, str], str] = {}

        self._size_limits = size_limits or SizeLimits.from_manifest()
        self._unchanged_code = UnchangedCode()
        self._lost_content = LostContent()
        self._input_sizes: dict[str, int] = {}
        self._fingerprints = FingerprintIndex(self._audit_dir / "payload_fingerprints")
        self._appended = AppendedData(self._audit_dir / "payload_fingerprints")
        self._input_paths: dict[str, Path] = {}
        self._payload_names = PayloadIndex(self._load_payloads())
        self._load_manifest(skip_rejected_since)
        self._reconcile_cache()

    def _enable_debug_log(self) -> None:
        """Attach one append-mode FileHandler at DEBUG level (idempotent)."""
        if any(isinstance(h, logging.FileHandler) and
               Path(getattr(h, "baseFilename", "")) == self._debug_log_path
               for h in _log.handlers):
            return
        handler = logging.FileHandler(self._debug_log_path, mode="a", encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        handler.setLevel(logging.DEBUG)
        _log.addHandler(handler)
        _log.setLevel(logging.DEBUG)


    def _load_payloads(self) -> dict[str, str]:
        """Hash every payload, reusing ``benign_shas.json`` by size + mtime.

        Rows of payloads that are no longer on disk stay: their bytes are
        still an unpacked program.
        """
        with file_lock(self._lock_path, _LOCK_TIMEOUT):
            before = self._read_payloads()
        fresh = {}
        if self._benign_dir.is_dir():
            for entry in sorted(self._benign_dir.iterdir()):
                if not (entry.is_file() and entry.name.lower().endswith(".exe")):
                    continue
                try:
                    st = entry.stat()
                    row = before.get(entry.name)
                    if row and (row["size"], row["mtime_ns"]) == (st.st_size, st.st_mtime_ns):
                        sha = row["sha256"]
                    else:
                        sha = retry_locked(get_sha256, entry)
                except OSError as e:
                    _log.warning("payload hash failed  path=%s  error=%s", entry, e)
                    continue
                fresh[entry.name] = {
                    "sha256": sha, "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                }
                self._input_cache[(str(entry), st.st_size, st.st_mtime_ns)] = sha
                self._input_paths[sha] = entry
        with file_lock(self._lock_path, _LOCK_TIMEOUT):
            current = self._read_payloads()
            known = {**current, **fresh}
            if known != current:
                tmp = self._benign_path.with_name("benign_shas.tmp")
                tmp.write_text(json.dumps(known, ensure_ascii=False), encoding="utf-8")
                replace_file(tmp, self._benign_path)
        for row in (*before.values(), *current.values(), *known.values()):
            self._input_shas.add(row["sha256"])
            self._input_sizes[row["sha256"]] = row["size"]
        paths = dict.fromkeys(self._input_shas)
        paths.update((row["sha256"], self._benign_dir / name) for name, row in fresh.items())
        with ThreadPoolExecutor(max_workers=self._hash_workers) as pool:
            loaded = pool.map(lambda item: self._fingerprints.load(*item), paths.items())
            for sha, found in tqdm(
                zip(paths, loaded), total=len(paths),
                desc="payload-fingerprints", unit="file", leave=False,
            ):
                if found is not None:
                    self._fingerprints.add(sha, found)
        return {name: row["sha256"] for name, row in known.items()}

    def _read_payloads(self) -> dict[str, dict]:
        try:
            return json.loads(retry_locked(self._benign_path.read_text, encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def add_input(self, path: str | Path) -> str:
        """Register one unpacked payload. Returns its SHA-256."""
        st = os.stat(path)
        key = (str(path), st.st_size, st.st_mtime_ns)
        with self._lock:
            sha = self._input_cache.get(key)
        if sha is None:
            sha = retry_locked(get_sha256, path)
        found = None
        if sha not in self._fingerprints:
            found = self._fingerprints.load(sha, path)
        with self._lock:
            self._input_cache[key] = sha
            self._input_shas.add(sha)
            self._input_sizes[sha] = st.st_size
            self._input_paths.setdefault(sha, Path(path))
            if found is not None:
                self._fingerprints.add(sha, found)
        return sha

    def prime_inputs(self, paths: Iterable[str | Path]) -> dict[str, str]:
        """Register a batch of payloads before any of them is packed."""
        result: dict[str, str] = {}
        for p in paths:
            try:
                result[str(p)] = self.add_input(p)
            except OSError as e:
                _log.warning("input hash failed  path=%s  error=%s", p, e)
        return result


    @contextlib.contextmanager
    def _gate(self):
        """``gate.lock`` for this thread; may be entered again while it is held."""
        with self._lock:
            if self._gate_held:
                yield
                return
            with file_lock(self._lock_path, _LOCK_TIMEOUT):
                self._gate_held = True
                try:
                    yield
                finally:
                    self._gate_held = False

    def publish(
        self,
        *,
        source: str | Path,
        destination: str | Path,
        packer_dir: str,
        app: str,
        input_sha256: str,
        staged_sha256: str | None = None,
    ) -> GateResult:
        """Move ``source`` to ``destination`` if it passes every rule.

        ``input_sha256`` identifies the payload. ``staged_sha256`` is the file
        the packer was really given, when that may differ from the payload.
        ``source`` never survives a rejection.
        """
        source = Path(source)
        job = {
            "packer_dir": packer_dir,
            "app": app,
            "input_sha256": input_sha256,
            "output_sha256": None,
        }
        try:
            destination = Path(destination).parent.resolve() / Path(destination).name
            job["output_path"] = str(destination)
            if not input_sha256:
                raise GateError("no payload hash")
            st = source.stat()
            sha = retry_locked(get_sha256, source)
            job["output_sha256"] = sha
            if input_sha256 not in self._input_sizes:
                raise GateError("the payload was not registered with add_input")
            job["input_size"] = self._input_sizes[input_sha256]
            job["output_size"] = st.st_size
            evidence = self._fingerprints.examine(source, input_sha256)
            job["payload_evidence"] = evidence.own
            job["appended"] = self._appended.compare(
                input_sha256, self._input_paths.get(input_sha256), source)
            unchanged = self._unchanged_code.reason(
                input_sha256, self._input_paths.get(input_sha256), source, self._test_case(str(destination)))
            unchanged = unchanged and sha != input_sha256 and (CODE_UNCHANGED, unchanged, None)
            lost = self._lost_content.reason(input_sha256, self._input_paths.get(input_sha256), st.st_size)
            broken = unchanged or (lost and (CONTENT_LOST, lost, None))
            with self._gate():
                if retry_locked(read_pe_machine, source) is None:
                    return self._reject(source, job, INVALID_PE, "not a valid PE file")
                self._read_new_cache_rows()
                self._read_new_flags()
                refusal = broken or self._refusal(
                    sha, str(destination), input_sha256, staged_sha256
                ) or self._implausible(job, evidence)
                if refusal:
                    return self._reject(source, job, *refusal)
                now = source.stat()
                if (now.st_size, now.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                    raise GateError("output changed while it was being checked")
                self._accept(source, destination, sha, job, st)
        except Exception as e:
            return self._reject(
                source, job, GATE_ERROR, f"{type(e).__name__}: {e}"
            )
        _log.debug("ACCEPT packer=%s app=%s input_sha=%s output_sha=%s",
                   packer_dir, app, input_sha256, sha)
        return GateResult(True, "", "", input_sha256, sha)

    def _refusal(self, sha, destination, input_sha, staged_sha):
        """``(code, reason, duplicate_of)`` if the file must not be published."""
        if sha in (input_sha, staged_sha):
            return PASSTHROUGH, "output equals the packer's input", None
        if sha in self._input_shas:
            return OTHER_INPUT, "output equals a known unpacked payload", None
        if sha in self._flagged:
            return (
                PAYLOAD_CONFLICT,
                "these bytes were already produced for different payloads",
                self._flagged[sha],
            )
        twins = self._live_twins(sha, destination)
        if not twins:
            return None
        payloads = {path: self._payload_of(path) for path in twins}
        if any(p is not None and p != input_sha for p in payloads.values()):
            for path in twins:
                self._flag(path, sha, payloads[path], destination)
            return (
                PAYLOAD_CONFLICT,
                "same output as a file made from a different payload",
                twins[0],
            )
        reason = "same output already published"
        if None in payloads.values():
            reason += " (payload of the existing file is unknown)"
        return DUPLICATE, reason, twins[0]

    def _implausible(self, job, evidence):
        """Refusal of a file that cannot have been made from its payload."""
        limit = self._size_limits.of(job["packer_dir"])
        image_size = self._fingerprints.image_size(job["input_sha256"])
        if not limit.allows(job["input_size"], job["output_size"], image_size):
            return (
                IMPLAUSIBLE_SIZE,
                f"{job['output_size']} bytes from a payload of {job['input_size']}; "
                f"the limit is {limit.maximum(job['input_size'], image_size):.0f}",
                None,
            )
        if evidence.foreign_sha:
            return (
                WRONG_PAYLOAD,
                f"{evidence.foreign} parts belong only to payload "
                f"{evidence.foreign_sha}, {evidence.own} to its own payload",
                None,
            )
        return None

    def _live_twins(self, sha: str, destination: str) -> list[str]:
        """Other corpus files that really hold these bytes right now."""
        own = os.path.normcase(destination)
        twins = []
        for path in list(self._paths_by_sha.get(sha, ())):
            if os.path.normcase(path) == own:
                continue
            row = self._index[path]
            try:
                st = os.stat(path)
            except FileNotFoundError:
                self._forget(path)
                continue
            if (st.st_size, st.st_mtime_ns) != (row.size, row.mtime_ns):
                current = retry_locked(get_sha256, path)
                self._remember(path, _Row(current, st.st_size, st.st_mtime_ns, None))
                if current != sha:
                    continue
            twins.append(path)
        return twins

    def _payload_of(self, path: str) -> str | None:
        """SHA-256 of the payload an existing corpus file was made from."""
        row = self._index[path]
        if row.input_sha:
            return row.input_sha
        rel = self._rel(path)
        logged = self._provenance.get((rel, row.sha))
        if logged in self._input_shas:
            return logged
        return self._payload_names.resolve(rel)

    def _flag(self, path, sha, payload, conflicting) -> None:
        self._flagged[sha] = path
        parts = self._rel(path).split("/")
        append_line(self._manifest_path, self._manifest_row(
            FLAGGED,
            {
                "packer_dir": parts[0],
                "app": parts[-1],
                "input_sha256": payload,
                "output_sha256": sha,
                "output_path": path,
            },
            PAYLOAD_CONFLICT,
            "same output was produced for different payloads",
            conflicting,
        ))
        _log.warning("FLAG path=%s sha=%s also produced as %s", path, sha, conflicting)

    def _accept(self, source: Path, destination: Path, sha: str, job: dict, checked) -> None:
        """Take the file over under a private name, record it, then make it visible.

        In this order a stop at any moment leaves no sample without a record, and a failure leaves an
        earlier result at ``destination`` as it was.
        """
        destination.parent.mkdir(parents=True, exist_ok=True)
        partial = destination.with_name(destination.name + ".partial")
        earlier = self._index.get(str(destination))
        try:
            try:
                retry_locked(keep, source)
                replace_file(source, partial)
                st = partial.stat()
                if (st.st_size, st.st_mtime_ns) != (checked.st_size, checked.st_mtime_ns):
                    raise GateError("output was replaced after it had been checked")
            except OSError:
                shutil.copyfile(source, partial)
                if retry_locked(get_sha256, partial) != sha:
                    raise GateError("copy into the corpus is corrupt") from None
                st = partial.stat()
            row = _Row(sha, st.st_size, st.st_mtime_ns, job["input_sha256"],
                       job.get("appended"))
            append_line(self._cache_path, self._cache_row(str(destination), row))
            append_line(self._manifest_path, self._manifest_row("published", job))
            replace_file(partial, destination)
        except BaseException:
            if earlier:  # still on disk: the last row of the index must say so, for the other processes too
                with contextlib.suppress(OSError):
                    append_line(self._cache_path, self._cache_row(str(destination), earlier))
            with contextlib.suppress(OSError):
                remove_file(partial)
            raise
        self._remember(str(destination), row)
        self._discard(source)

    @staticmethod
    def _discard(path: Path) -> None:
        try:
            remove_file(path)
        except OSError as e:
            _log.warning("could not remove staged file %s: %s", path, e)

    def _reject(self, source, job, code, reason, duplicate_of=None) -> GateResult:
        self._discard(source)
        message = (
            f"{code} packer={job['packer_dir']} "
            f"app={json.dumps(job['app'], ensure_ascii=False)} "
            f"sha={job['output_sha256']} reason={json.dumps(reason, ensure_ascii=False)}"
        )
        if duplicate_of:
            message += f" duplicate_of={json.dumps(duplicate_of, ensure_ascii=False)}"
        try:
            with self._gate():
                append_line(self._manifest_path, self._manifest_row(
                    "rejected", job, code, reason, duplicate_of))
        except (OSError, GateError) as e:
            _log.error("could not log rejection: %s", e)
        _log.debug("REJECT %s input_sha=%s", message, job["input_sha256"])
        return GateResult(
            False, code, message, job["input_sha256"], job["output_sha256"], duplicate_of
        )

    def quarantine_ungated(
        self, output_dir: str | Path, known_before: Iterable[str]
    ) -> list[str]:
        """Move new samples that did not come through ``publish`` out of the corpus.

        Packers, and programs they start, can write next to their input. Only
        files that are absent from ``known_before`` and from the index move. A
        file that cannot be moved, such as a running program, is flagged for
        removal instead.
        """
        output_dir = Path(output_dir).resolve()
        known = {os.path.normcase(p) for p in known_before}
        moved = []
        with self._gate():
            self._read_new_cache_rows()
            known |= {os.path.normcase(p) for p in self._index}
            for path in list(iter_samples(output_dir)):
                if os.path.normcase(path) in known:
                    continue
                rel = self._rel(path)
                if rel.startswith("..") or os.path.isabs(rel):
                    rel = os.path.relpath(path, output_dir)
                target = self._packed_root / "_quarantine" / "ungated" / rel
                n = 0
                while target.exists():
                    n += 1
                    target = target.with_name(f"{Path(rel).stem}_{n}{Path(rel).suffix}")
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    sha = retry_locked(get_sha256, path)
                except FileNotFoundError:
                    continue
                status, reason = "rejected", f"moved to {target}"
                try:
                    replace_file(path, target)
                except FileNotFoundError:
                    continue
                except OSError as e:
                    status, reason = FLAGGED, f"could not be moved: {e}"
                    self._flagged[sha] = path
                append_line(self._manifest_path, self._manifest_row(
                    status,
                    {
                        "packer_dir": self._rel(path).split("/", 1)[0],
                        "app": os.path.basename(path),
                        "input_sha256": None,
                        "output_sha256": sha,
                        "output_path": path,
                    },
                    UNGATED, reason,
                ))
                moved.append(path)
        return moved

    def earlier_rejection(self, packer_dir: str, test_case: str, app: str) -> str | None:
        """Code this job was rejected with since ``skip_rejected_since``."""
        return self._rejected.get((packer_dir, test_case, app))


    def _rel(self, path: str) -> str:
        try:
            return os.path.relpath(path, self._packed_root).replace("\\", "/")
        except ValueError:
            return path.replace("\\", "/")

    def _test_case(self, output_path: str) -> str:
        return "/".join(self._rel(output_path).split("/")[1:-1])

    def _remember(self, path: str, row: _Row) -> None:
        self._forget(path)
        self._index[path] = row
        self._paths_by_sha.setdefault(row.sha, {})[path] = None

    def _forget(self, path: str) -> None:
        row = self._index.pop(path, None)
        if row is not None:
            self._paths_by_sha.get(row.sha, {}).pop(path, None)

    def _cache_row(self, path: str, row: _Row) -> dict:
        return {
            "path": path,
            "sha256": row.sha,
            "size": row.size,
            "mtime_ns": row.mtime_ns,
            "packer_dir": self._rel(path).split("/", 1)[0],
            "input_sha256": row.input_sha,
            **self._appended_fields(row.appended),
        }

    @staticmethod
    def _appended_fields(appended: Appended | None) -> dict:
        return {
            "appended_size": appended.size if appended else None,
            "appended_data": appended.state if appended else None,
        }

    @staticmethod
    def _parse_cache_row(row: dict) -> tuple[str, _Row] | None:
        try:
            return row["path"], _Row(
                row["sha256"], int(row["size"]), int(row["mtime_ns"]),
                row.get("input_sha256"),
                Appended(row.get("appended_size"), row["appended_data"])
                if row.get("appended_data") else None,
            )
        except (KeyError, TypeError, ValueError):
            return None

    def _manifest_row(self, status, job, code="", reason=None, duplicate_of=None) -> dict:
        output_path = job.get("output_path", "")
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "pipeline": self._pipeline,
            "status": status,
            "reason": reason,
            "code": code,
            "packer_dir": job["packer_dir"],
            "test_case": self._test_case(output_path) if output_path else "",
            "app": job["app"],
            "input_sha256": job["input_sha256"],
            "output_sha256": job["output_sha256"],
            "output_path": output_path,
            "duplicate_of": duplicate_of,
            "input_size": job.get("input_size"),
            "output_size": job.get("output_size"),
            "payload_evidence": job.get("payload_evidence"),
            **ShaGate._appended_fields(job.get("appended")),
        }

    def _read_new_flags(self) -> None:
        """Bytes that another process flagged since the last read."""
        try:
            with retry_locked(self._manifest_path.open, "rb") as f:
                f.seek(self._manifest_pos)
                data = f.read()
        except FileNotFoundError:
            return
        data = data[: data.rfind(b"\n") + 1]
        self._manifest_pos += len(data)
        for line in data.splitlines():
            if FLAGGED.encode() in line:
                with contextlib.suppress(ValueError):
                    row = json.loads(line)
                    if row.get("status") == FLAGGED:
                        self._flagged.setdefault(row.get("output_sha256"), row.get("output_path") or "")

    def _load_manifest(self, skip_rejected_since: str | None) -> None:
        with contextlib.suppress(FileNotFoundError):
            self._manifest_pos = self._manifest_path.stat().st_size
        for row in _read_rows(self._manifest_path):
            status = row.get("status")
            sha = row.get("output_sha256")
            path = row.get("output_path") or ""
            if status == "published":
                rel = corpus_relpath(path, row.get("packer_dir"))
                if rel and row.get("input_sha256"):
                    self._provenance[(rel, sha)] = row["input_sha256"]
            elif status == FLAGGED:
                self._flagged[sha] = path
            if skip_rejected_since and row.get("timestamp", "") >= skip_rejected_since:
                key = (row.get("packer_dir"), row.get("test_case"), row.get("app"))
                if status == "published":
                    self._rejected.pop(key, None)
                elif status == "rejected" and row.get("code") not in self._retried_codes:
                    self._rejected[key] = row.get("code")

    def _read_new_cache_rows(self) -> None:
        """Merge cache rows that other processes wrote since the last read."""
        inode, offset = self._cache_pos
        try:
            st = os.stat(self._cache_path)
        except FileNotFoundError:
            return
        if st.st_ino != inode or st.st_size < offset:
            offset = 0
        if st.st_size == offset:
            return
        with retry_locked(self._cache_path.open, "rb") as f:
            f.seek(offset)
            data = f.read()
        for line in data.splitlines():
            try:
                parsed = self._parse_cache_row(json.loads(line))
            except ValueError:
                continue
            if parsed:
                self._remember(*parsed)
        self._cache_pos = (st.st_ino, offset + len(data))

    def _reconcile_cache(self) -> None:
        """Index the files on disk, hashing only new or changed ones."""
        cached: dict[str, _Row] = {}
        with file_lock(self._lock_path, _LOCK_TIMEOUT):
            for row in _read_rows(self._cache_path):
                parsed = self._parse_cache_row(row)
                if parsed:
                    cached[parsed[0]] = parsed[1]

        try:
            state = json.loads(
                (self._audit_dir / "inventory.state.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            state = {}
        for rel, row in state.items():
            full = str(self._packed_root / rel.replace("/", os.sep))
            parsed = self._parse_cache_row({**row, "path": full})
            if parsed and full not in cached:
                cached[full] = parsed[1]

        live: dict[str, _Row] = {}
        to_hash = []
        for path in iter_samples(self._packed_root):
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            row = cached.get(path)
            if row and (row.size, row.mtime_ns) == (st.st_size, st.st_mtime_ns):
                live[path] = row
            else:
                to_hash.append((path, st.st_size, st.st_mtime_ns))
        _log.info("gate reconcile  cache_hits=%d  to_hash=%d", len(live), len(to_hash))

        with ThreadPoolExecutor(max_workers=self._hash_workers) as pool:
            futures = {pool.submit(retry_locked, get_sha256, item[0]): item for item in to_hash}
            for future in tqdm(
                as_completed(futures), total=len(futures),
                desc="gate-reconcile", unit="file", leave=False,
            ):
                path, size, mtime_ns = futures[future]
                try:
                    live[path] = _Row(future.result(), size, mtime_ns, None)
                except FileNotFoundError:
                    continue

        with file_lock(self._lock_path, _LOCK_TIMEOUT):
            self._read_new_cache_rows()
            newer = {p: r for p, r in self._index.items() if live.get(p) != r}
            self._index, self._paths_by_sha = {}, {}
            for path in sorted(live):
                self._remember(path, live[path])
            for path, row in newer.items():
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                parts = self._rel(path).lower().split("/")
                if (st.st_size, st.st_mtime_ns) == (row.size, row.mtime_ns) and not (
                    _EXCLUDED_DIRS & set(parts)
                ):
                    self._remember(path, row)
            tmp = self._cache_path.with_suffix(".jsonl.tmp")
            with tmp.open("w", encoding="utf-8") as f:
                for path, row in self._index.items():
                    f.write(json.dumps(self._cache_row(path, row), ensure_ascii=False) + "\n")
            replace_file(tmp, self._cache_path)
            st = os.stat(self._cache_path)
            self._cache_pos = (st.st_ino, st.st_size)
