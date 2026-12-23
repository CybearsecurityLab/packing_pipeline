"""Client side of the corpus sandbox, used by run_trace.py and label_malware_types.py.

CORPUS_SANDBOX unset or 1: untrusted runs must go through the installed sandbox.
CORPUS_SANDBOX=0: the old bubblewrap and service-account path, for the old host only.
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HELPER = os.environ.get("CORPUS_SANDBOX_HELPER", "/usr/local/sbin/corpus-sandbox")
JSON_LIMIT = 64 * 1024 * 1024


class SandboxError(RuntimeError):
    pass


def enabled() -> bool:
    value = os.environ.get("CORPUS_SANDBOX", "1")
    if value not in ("0", "1"):
        raise SandboxError(f"CORPUS_SANDBOX must be 0 or 1, not {value!r}")
    return value == "1"


def _call(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", HELPER, *args], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL)


def config() -> dict:
    result = _call("status")
    if result.returncode != 0:
        raise SandboxError("the sandbox is not installed or not usable by this account; run "
                           f"ops/isolation/install.sh ({result.stderr.strip()[:200]})")
    return json.loads(result.stdout)


def command(kind: str, writes, argv, reads=(), execs=(), env=(), memory_gb: float | None = None,
            seconds: int | None = None) -> list[str]:
    out = ["sudo", "-n", HELPER, "run", kind]
    for flag, values in (("--write", writes), ("--read", reads), ("--exec", execs)):
        for value in dict.fromkeys(str(Path(v).resolve()) for v in values):
            out += [flag, value]
    for value in env:
        out += ["--env", value]
    if memory_gb is not None:
        out += ["--memory-gb", str(memory_gb)]
    if seconds is not None:
        out += ["--seconds", str(int(seconds))]
    return [*out, "--", *(str(a) for a in argv)]


def tool(action: str, writes, args, **options) -> list[str]:
    runtime = Path(HELPER).resolve().parent / "runtime"
    return command("tool", writes, [runtime / "python/bin/python3.13", "-I", "-B",
                                    runtime / "ops/tool.py", action, *args], **options)


def make_box(path: Path, group: str) -> Path:
    path.mkdir(parents=True, exist_ok=False)
    os.chown(path, -1, grp.getgrnam(group).gr_gid)
    path.chmod(0o2770)
    return path


def stop(run_dir: Path, kind: str | None = None) -> None:
    result = _call("stop", str(Path(run_dir).resolve()), *(["--kind", kind] if kind else []))
    if result.returncode != 0:
        raise SandboxError(f"could not stop sandboxes of {run_dir}: {result.stderr.strip()[:200]}")


def stop_all() -> None:
    _call("stop-all")


def firewall_problem() -> str | None:
    """None while the VM firewall is loaded and closed; any doubt counts as a problem."""
    try:
        result = subprocess.run(["sudo", "-n", HELPER, "firewall"], capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"the firewall cannot be checked: {error}"
    return None if result.returncode == 0 else (result.stderr.strip()[:500] or "firewall check failed")


def wipe(box: Path) -> None:
    """Delete what the sandbox wrote, with the sandbox's own rights."""
    if box.is_dir() and not box.is_symlink():
        subprocess.run(command("tool", [box], ["/usr/bin/find", box, "-mindepth", "1", "-delete"],
                               seconds=600),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def open_untrusted(path: Path, limit: int | None = None):
    """Open a file the sandbox produced: a regular file, never through a link."""
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    info = os.fstat(handle)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(handle)
        raise SandboxError(f"{path} is not a plain file")
    if limit is not None and info.st_size > limit:
        os.close(handle)
        raise SandboxError(f"{path} is larger than {limit} bytes")
    return os.fdopen(handle, "rb")


def read_json(path: Path, limit: int = JSON_LIMIT) -> dict:
    with open_untrusted(path, limit) as handle:
        try:
            value = json.loads(handle.read(limit + 1))
        except RecursionError as error:
            raise ValueError("JSON is nested too deeply") from error
    if not isinstance(value, dict):
        raise ValueError(f"{path} does not hold a JSON object")
    return value


def plain_size(path: Path) -> int:
    try:
        info = os.lstat(path)
    except OSError:
        return 0
    return info.st_size if stat.S_ISREG(info.st_mode) else 0


def tree_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except OSError:
                pass
    return total


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def qemu_problem(box: Path, qemu: Path, plugin: Path | None = None) -> str | None:
    """Start QEMU inside the sandbox far enough to load every shared library."""
    qemu = qemu.resolve()
    execs = [qemu, *([plugin.resolve()] if plugin else [])]
    result = subprocess.run(command("guest", [box], [qemu, "--version"], reads=[qemu.parent],
                                    execs=execs, seconds=120),
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if result.returncode == 0 and "QEMU emulator version" in result.stdout:
        return qemu_firmware_problem(box, qemu, execs)
    return (f"{qemu} does not start in the sandbox (rc={result.returncode}): "
            f"{(result.stderr or result.stdout).strip()[-300:]}")


def qemu_firmware_problem(box: Path, qemu: Path, execs) -> str | None:
    """Create the machine, which loads the BIOS and VGA ROM, then quit before running it."""
    firmware = qemu.parent / "qemu-bundle/usr/local/share/qemu"
    reads = [qemu.parent, *({entry.resolve().parent for entry in firmware.iterdir()}
                            if firmware.is_dir() else ())]
    result = subprocess.run(
        command("guest", [box], [qemu, "-machine", "pc", "-accel", "tcg", "-cpu", "qemu64",
                                 "-m", "64", "-display", "none", "-net", "none", "-S",
                                 "-monitor", "stdio"], reads=reads, execs=execs, seconds=120),
        capture_output=True, text=True, input="quit\n")
    if result.returncode == 0:
        return None
    return (f"{qemu} cannot create a machine in the sandbox (rc={result.returncode}): "
            f"{result.stderr.strip()[-300:]}; if firmware is missing, see "
            f"ops/qemu/copy_qemu_runtime.py")


def problems(scratch: Path, core: Path | None = None, qemu: Path | None = None,
             plugin: Path | None = None) -> list[str]:
    """Everything that would make a sandboxed run unsafe or stale; empty means ready."""
    try:
        settings = config()
    except (SandboxError, ValueError, OSError) as error:
        return [str(error)]
    found = []
    here = Path(__file__).resolve().parent
    installed = Path(HELPER).resolve().parent
    pairs = [(here / "corpus_sandbox.py", installed / "corpus_sandbox.py"),
             (here / "guard.py", installed / "guard.py"),
             (here / "tool.py", installed / "runtime/ops/tool.py"),
             (REPO / "ops/qemu/trace_tap.py", installed / "runtime/ops/trace_tap.py"),
             (REPO / "ops/qemu/evasion_analysis.py", installed / "runtime/ops/evasion_analysis.py")]
    pairs += [(path, installed / "runtime/empirical_types" / path.name)
              for path in sorted((REPO / "empirical_types").glob("*.py"))]
    if core is not None and core.is_file():
        pairs.append((core, installed / "runtime/paper_core"))
    for source, copy in pairs:
        try:
            if _digest(source) != _digest(copy):
                found.append(f"{copy} differs from {source}; run ops/isolation/install.sh again")
        except OSError as error:
            found.append(f"sandbox runtime is incomplete: {error}")
    if grp.getgrnam(settings["group"]).gr_gid not in os.getgroups():
        found.append(f"this session is not in group {settings['group']}; log out and in again")
        return found
    if not any(Path(root) == scratch or Path(root) in scratch.parents for root in settings["scratch"]):
        found.append(f"{scratch} is outside the sandbox scratch {settings['scratch']}")
        return found
    if not os.statvfs(scratch if scratch.exists() else scratch.parent).f_flag & os.ST_NOEXEC:
        found.append(f"{scratch} is not mounted noexec")
    probe = scratch / f"preflight-{os.getpid()}"
    try:
        probe.mkdir(parents=True)
        box = make_box(probe / "box", settings["group"])
        result = subprocess.run(command("guest", [box], ["/usr/bin/true"], seconds=60),
                                capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if result.returncode != 0:
            found.append(f"sandbox self-check failed rc={result.returncode}: "
                         f"{result.stderr.strip()[-300:]}")
        elif qemu is not None:
            found += filter(None, [qemu_problem(box, qemu, plugin)])
        box.rmdir()
        probe.rmdir()
    except OSError as error:
        found.append(f"sandbox self-check failed: {error}")
    return found
