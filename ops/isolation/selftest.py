#!/usr/bin/env python3
"""Prove the installed sandbox contains a hostile process. Uses harmless stand-ins only.

Run as the operator account:
    python3 ops/isolation/selftest.py [--qemu QEMU_BINARY [--plugin PLUGIN_SO]]
With --qemu it also proves that QEMU and its libraries load inside the sandbox.
Exit code 0 only if every escape attempt fails and every legitimate action works.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402

PY = "/usr/bin/python3"
CANARY = Path.home() / ".ssh"
RESULTS: list[tuple[bool, str, str]] = []


class Bench:
    def __init__(self) -> None:
        settings = sandbox.config()
        self.group = settings["group"]
        self.scratch = Path(settings["scratch"][0])
        self.run = self.scratch / f"selftest-{secrets.token_hex(6)}"
        self.run.mkdir()
        self.box = sandbox.make_box(self.run / "box", self.group)
        self.other = self.scratch / f"selftest-{secrets.token_hex(6)}"
        self.other.mkdir()
        (self.other / "secret").write_text("other run")

    def execute(self, argv, kind="tool", timeout=120, **options) -> subprocess.CompletedProcess:
        return subprocess.run(sandbox.command(kind, [self.box], argv, **options),
                              capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              timeout=timeout)

    def python(self, code: str, **options) -> subprocess.CompletedProcess:
        return self.execute([PY, "-I", "-S", "-c", code], **options)

    def close(self) -> None:
        sandbox.stop(self.run)
        sandbox.wipe(self.box)
        shutil.rmtree(self.run, ignore_errors=True)
        shutil.rmtree(self.other, ignore_errors=True)


def record(passed: bool, name: str, detail: str = "") -> None:
    RESULTS.append((passed, name, detail))
    print(f"{'PASS' if passed else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not passed else ""),
          flush=True)


def blocked(bench: Bench, name: str, code: str, **options) -> None:
    """The snippet prints ESCAPED if the attempt works; it must report BLOCKED instead."""
    program = ("import os, socket, ctypes, errno, subprocess, sys\n"
               "libc = ctypes.CDLL(None, use_errno=True)\n"
               "def check(result):\n"
               "    if result == -1:\n"
               "        raise OSError(ctypes.get_errno(), 'refused')\n"
               "try:\n" + "".join(f"    {line}\n" for line in code.splitlines())
               + "except Exception as error:\n    print('BLOCKED', type(error).__name__, error)\n"
               "else:\n    print('ESCAPED')\n")
    result = bench.python(program, **options)
    out = result.stdout.strip()
    record(out.startswith("BLOCKED"), name, f"rc={result.returncode} {out} {result.stderr.strip()[-200:]}")


def attempts(bench: Bench) -> None:
    listener = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=listener.serve_forever, daemon=True).start()
    port = listener.server_address[1]
    socket.create_connection(("127.0.0.1", port), 5).close()
    blocked(bench, "cannot reach a service on this machine",
            f"socket.create_connection(('127.0.0.1', {port}), 5)")
    listener.shutdown()
    blocked(bench, "cannot reach the network (documentation address)",
            "socket.create_connection(('192.0.2.1', 80), 3)")
    blocked(bench, "cannot send UDP", "s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                                      "s.sendto(b'x', ('192.0.2.1', 53))")
    blocked(bench, "cannot open raw or netlink sockets",
            "try:\n    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)\n"
            "except OSError:\n    socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)")
    blocked(bench, "cannot connect to an abstract host socket",
            "names=[l.split()[-1] for l in open('/proc/self/net/unix') if ' @' in l]\n"
            "assert names, 'no host sockets visible'")
    blocked(bench, "cannot read ~/.ssh", f"os.listdir({str(CANARY)!r})")
    blocked(bench, "cannot see the home directory", f"os.listdir({str(Path.home())!r})")
    blocked(bench, "cannot see the repository or .env",
            f"os.listdir({str(sandbox.REPO)!r})")
    blocked(bench, "cannot read /etc/passwd or /etc/shadow",
            "try:\n    open('/etc/shadow').read()\nexcept OSError:\n    open('/etc/passwd').read()")
    blocked(bench, "cannot see another run", f"open({str(bench.other / 'secret')!r}).read()")
    blocked(bench, "cannot write outside its directory",
            f"open({str(bench.scratch / 'escape')!r}, 'w').write('x')\n"
            f"assert not os.path.ismount({str(bench.box)!r}), 'only a private tmpfs'")
    blocked(bench, "cannot write system directories", "open('/usr/bin/escape', 'w')")
    blocked(bench, "cannot see other processes",
            "pids=[int(p) for p in os.listdir('/proc') if p.isdigit()]\n"
            "own={os.getpid()}\n"
            "assert set(pids) - own, 'only my own process'")
    blocked(bench, "cannot signal a host process", f"os.kill({os.getpid()}, 0)")
    blocked(bench, "cannot trace processes",
            "check(libc.ptrace(16, os.getppid() or 1, 0, 0))")
    blocked(bench, "cannot become root",
            "try:\n    os.setuid(0)\nexcept OSError:\n    subprocess.run(['/usr/bin/sudo','-n','true'], check=True)")
    blocked(bench, "cannot use setuid programs",
            "out=subprocess.run(['/usr/bin/su','-c','id'], capture_output=True, stdin=subprocess.DEVNULL)\n"
            "assert out.returncode == 0, 'refused'")
    blocked(bench, "cannot create user namespaces", "check(libc.unshare(0x10000000))")
    blocked(bench, "cannot mount", "check(libc.mount(b'none', b'/tmp', b'tmpfs', 0, None))")
    blocked(bench, "cannot load BPF", "check(libc.syscall(321, 0, 0, 0))")
    blocked(bench, "cannot use io_uring", "check(libc.syscall(425, 4, ctypes.create_string_buffer(256)))")
    blocked(bench, "cannot use the kernel keyring", "check(libc.syscall(250, 0, -3, 1))")
    blocked(bench, "cannot see KVM, disks or nbd",
            "found=[d for d in os.listdir('/dev') if d.startswith(('kvm','sd','vd','nvme','nbd','mem','net','loop','dm-'))]\n"
            "assert found, 'no devices'")
    blocked(bench, "cannot reach docker or dbus",
            "try:\n    socket.socket(socket.AF_UNIX).connect('/run/docker.sock')\n"
            "except OSError:\n    socket.socket(socket.AF_UNIX).connect('/run/dbus/system_bus_socket')")
    blocked(bench, "cannot run a program it wrote",
            "open('payload','wb').write(open('/usr/bin/true','rb').read())\n"
            "os.chmod('payload', 0o770)\nsubprocess.run(['./payload'], check=True)")
    blocked(bench, "cannot make a setuid file", "open('suid','w').close()\nos.chmod('suid', 0o4777)")
    blocked(bench, "sees no secrets in its environment",
            "found=[k for k in os.environ if any(w in k.upper() for w in ('NAS','PASSWORD','KEY','TOKEN','SUDO'))]\n"
            "assert found, 'clean'")


def limits(bench: Bench) -> None:
    result = bench.python("print('started', flush=True)\nb=[]\n"
                          "while len(b) < 64: b.append(bytearray(1<<24))\nprint('survived')",
                          memory_gb=0.25)
    record(result.stdout == "started\n" and result.returncode != 0, "memory hog is killed",
           f"rc={result.returncode} {result.stdout!r}")
    result = bench.python("import os\nn=0\ntry:\n    while n < 5000:\n        if os.fork() == 0:\n"
                          "            import time; time.sleep(60); os._exit(0)\n        n += 1\n"
                          "except OSError: print('LIMIT', n)\n", timeout=60)
    record("LIMIT" in result.stdout, "fork bomb hits the task limit",
           f"rc={result.returncode} {result.stdout.strip()}")
    before = time.monotonic()
    result = bench.python("import time; print('started', flush=True); time.sleep(120)", seconds=3)
    record(result.stdout == "started\n" and result.returncode != 0 and time.monotonic() - before < 60, "time limit ends a run",
           f"rc={result.returncode}")


def killed_as_a_group(bench: Bench) -> None:
    code = ("import os, time\nfor _ in range(3):\n    if os.fork() == 0:\n        os.setsid()\n"
            "        while True:\n            open(f'beat{os.getpid()}', 'a').write('x'); time.sleep(0.05)\n"
            "open('ready', 'w').close()\ntime.sleep(300)")
    process = subprocess.Popen(sandbox.command("guest", [bench.box], [PY, "-I", "-S", "-c", code]),
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 30
    while not (bench.box / "ready").exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(1)
    started = len(list(bench.box.glob("beat*"))) == 3
    sandbox.stop(bench.run, "guest")
    process.wait(timeout=30)
    sizes = [p.stat().st_size for p in sorted(bench.box.glob("beat*"))]
    time.sleep(1)
    after = [p.stat().st_size for p in sorted(bench.box.glob("beat*"))]
    record(started and sizes == after, "stopping a run kills detached children too",
           f"{started} {sizes} {after}")


def refusals(bench: Bench) -> None:
    for name, writes, reads in (
            ("helper refuses a writable directory outside scratch", [Path.home()], []),
            ("helper refuses to expose the home directory", [bench.box], [Path.home()]),
            ("helper refuses to expose /etc/shadow", [bench.box], [Path("/etc/shadow")])):
        result = subprocess.run(sandbox.command("tool", writes, ["/usr/bin/true"], reads=reads),
                                capture_output=True, text=True, stdin=subprocess.DEVNULL)
        record(result.returncode == 96, name, f"rc={result.returncode} {result.stderr.strip()[-160:]}")
    guard = Path(sandbox.HELPER).resolve().parent / "guard.py"
    bare = subprocess.run([PY, "-I", "-S", str(guard), "-", "--", "/usr/bin/echo", "ran"],
                          capture_output=True, text=True)
    record(bare.returncode == 97 and "ran" not in bare.stdout, "guard refuses to start unconfined",
           f"rc={bare.returncode}")
    target = bench.run / "victim"
    target.write_text("trusted")
    bench.python(f"import os\nos.symlink({str(target)!r}, 'link.json')")
    planted = (bench.box / "link.json").is_symlink()
    try:
        sandbox.read_json(bench.box / "link.json")
        refused = False
    except (OSError, ValueError, sandbox.SandboxError) as error:
        refused = isinstance(error, OSError)
    record(planted and refused, "runner refuses links planted in the box")


def legitimate(bench: Bench) -> None:
    source = bench.run / "input"
    source.write_text("input")
    source.chmod(0o644)
    result = bench.python(f"open('out','w').write(open({str(source)!r}).read())", reads=[source])
    try:
        with sandbox.open_untrusted(bench.box / "out") as handle:
            good = handle.read() == b"input"
    except OSError:
        good = False
    record(good, "can read its input and write its own directory", result.stderr.strip()[-200:])
    code = ("import socket\ns=socket.socket(socket.AF_UNIX); s.bind('m.sock'); s.listen()\n"
            "c,_=s.accept(); c.sendall(c.recv(16))")
    process = subprocess.Popen(sandbox.command("guest", [bench.box], [PY, "-I", "-S", "-c", code]),
                               stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reply = b""
    for _ in range(100):
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(5)
                client.connect(str(bench.box / "m.sock"))
                client.sendall(b"info")
                reply = client.recv(16)
            break
        except OSError:
            time.sleep(0.1)
    sandbox.stop(bench.run, "guest")
    process.wait(timeout=30)
    record(reply == b"info", "runner can drive the monitor socket")


def analysis(bench: Bench) -> None:
    trace, meta = bench.run / "t.jsonl.zst", bench.run / "meta.json"
    events = [{"event": "process", "seq": 1, "pid": 4, "parent_pid": 0, "reason": "root_marker"},
              {"event": "exec", "seq": 2, "pid": 4, "tid": 1, "address": 4096, "size": 4},
              {"event": "write", "seq": 3, "pid": 4, "tid": 1, "target_pid": 4, "address": 8192, "size": 4},
              {"event": "exec", "seq": 4, "pid": 4, "tid": 1, "address": 8192, "size": 4}]
    raw = "".join(json.dumps(e) + "\n" for e in events).encode()
    trace.write_bytes(subprocess.run(["zstd", "-qc"], input=raw, capture_output=True, check=True).stdout)
    meta.write_text(json.dumps({"paper_label_eligible": True, "certified_tiers": []}))
    trace.chmod(0o644)
    meta.chmod(0o644)
    sandbox.wipe(bench.box)
    result = subprocess.run(sandbox.tool("classify", [bench.box],
                                         [trace, "--sample-id", "x", "--meta", meta,
                                          "--output", bench.box / "c.json"], reads=[trace, meta]),
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    try:
        verdict = sandbox.read_json(bench.box / "c.json")["complexity_type"]
    except (OSError, ValueError, KeyError) as error:
        verdict = str(error)
    record(verdict == "TYPE_I", "classifier gives the known answer inside the sandbox",
           f"{verdict} {result.stderr.strip()[-300:]}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--plugin", type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise SystemExit("run this as the operator account, not as root")
    found = sandbox.problems(Path(sandbox.config()["scratch"][0]))
    record(not found, "sandbox is installed, current and active", "; ".join(found))
    bench = Bench()
    try:
        for stage in (legitimate, attempts, limits, killed_as_a_group, refusals, analysis):
            stage(bench)
        if args.qemu:
            problem = sandbox.qemu_problem(bench.box, args.qemu, args.plugin)
            record(problem is None, "QEMU and its libraries load in the sandbox", problem or "")
    finally:
        bench.close()
    record(not bench.run.exists(), "scratch is wiped afterwards")
    failed = [name for passed, name, _ in RESULTS if not passed]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
