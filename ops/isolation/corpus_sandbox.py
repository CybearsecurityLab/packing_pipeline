#!/usr/bin/python3 -I
"""Run one command inside a disposable systemd sandbox. Installed root-owned.

corpus-sandbox run guest|tool --write DIR [--write DIR] [--read PATH] [--exec PATH] -- CMD...
corpus-sandbox stop DIR [--kind guest|tool]
corpus-sandbox stop-all
corpus-sandbox status
corpus-sandbox firewall        exit 0 only if the loaded rules let nothing out but SSH answers

Every --write directory lives in one run directory; `stop RUN_DIR` kills every
sandbox of that run, including all of its processes.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG = HERE / "sandbox.json"
GUARD = HERE / "guard.py"
RUNTIME = HERE / "runtime"
STATE = Path("/run/corpus-sandbox")
PREFIX = "corpus-sbx-"
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./+=@,-]*")
SAFE_ENV = re.compile(r"DET_DEBUG_LOG=/[A-Za-z0-9_./+=@,-]*")
FORBIDDEN = ("/home", "/root", "/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/var/lib")

NET = r"[0-9./]+"
CHAINS = {
    "input": (r'iif(name)? "lo"', r"ct state established,related", rf"icmp type echo-request ip saddr {NET}",
              r"icmpv6 type \{[a-z, -]+\}", rf"ip saddr {NET} tcp dport 22"),
    "forward": (),
    "output": (r'oif(name)? "lo"', r"ct state established,related", r"icmpv6 type \{[a-z, -]+\}",
               r"udp sport 68 udp dport 67", rf"ip daddr {NET} tcp sport 22"),
}

HARDENING = (
    "DynamicUser=yes",
    "UMask=0007",
    "NoNewPrivileges=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "PrivateNetwork=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "DevicePolicy=closed",
    "PrivateUsers=yes",
    "PrivateIPC=yes",
    "PrivateMounts=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "ProtectProc=invisible",
    "ProcSubset=pid",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictSUIDSGID=yes",
    "RestrictRealtime=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "LockPersonality=yes",
    "RemoveIPC=yes",
    "KeyringMode=private",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~@privileged @resources @keyring @memlock @debug @mount",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register userfaultfd bpf "
    "perf_event_open process_vm_readv process_vm_writev kcmp memfd_secret vmsplice",
    "SystemCallErrorNumber=EPERM",
    "MemorySwapMax=0",
    "LimitCORE=0",
    "OOMPolicy=kill",
    "OOMScoreAdjust=500",
    "KillMode=control-group",
    "SendSIGKILL=yes",
    "TimeoutStopSec=5",
    "MountAPIVFS=yes",
    "InaccessiblePaths=/sys",
    "NoExecPaths=/",
)


def fail(message: str) -> None:
    print(f"corpus-sandbox: {message}", file=sys.stderr)
    raise SystemExit(96)


def load_config() -> dict:
    for path in (CONFIG, GUARD, Path(__file__).resolve()):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            fail(f"{path} must be a root-owned file that nobody else can write")
    return json.loads(CONFIG.read_text())


def under(path: Path, roots) -> bool:
    return any(path == Path(root) or Path(root) in path.parents for root in roots)


def checked(raw: str, roots, what: str) -> Path:
    path = Path(raw)
    if not SAFE_PATH.fullmatch(raw) or not path.is_absolute() or ".." in path.parts:
        fail(f"{what} path is not acceptable: {raw!r}")
    if path.resolve(strict=True) != path:
        fail(f"{what} path goes through a symlink: {raw}")
    if not under(path, roots) or under(path, FORBIDDEN):
        fail(f"{what} path is outside the configured roots: {raw}")
    return path


def run_key(run_dir: Path) -> str:
    return hashlib.sha256(str(run_dir).encode()).hexdigest()[:20]


def write_dir(raw: str, config: dict, caller: int, group: int) -> Path:
    path = checked(raw, config["scratch"], "write")
    if any(path == Path(root) for root in config["scratch"]):
        fail("the scratch root itself cannot be a sandbox directory")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != caller or info.st_gid != group:
        fail(f"{path} must be a directory owned by the caller with group {config['group']}")
    return path


def prepare_root(root: Path) -> None:
    root.mkdir(parents=True, mode=0o755)
    for name in ("usr", "etc", "tmp", "var/tmp", "proc", "dev", "run", "sys"):
        (root / name).mkdir(parents=True, exist_ok=True)
    for name in ("bin", "sbin", "lib", "lib64"):
        if (Path("/") / name).is_symlink():
            (root / name).symlink_to(f"usr/{name}")


def run(args, config: dict) -> int:
    import grp

    caller = int(os.environ.get("SUDO_UID", "0"))
    group = grp.getgrnam(config["group"]).gr_gid
    writes = [write_dir(raw, config, caller, group) for raw in args.write]
    if len({path.parent for path in writes}) != 1:
        fail("all write directories must share one run directory")
    readable = [*config["readable"], *config["scratch"], str(HERE)]
    reads = [checked(raw, readable, "read") for raw in args.read]
    execs = [checked(raw, readable, "exec") for raw in args.exec]
    limits = dict(config["limits"][args.kind])
    if args.memory_gb is not None:
        limits["memory_gb"] = min(limits["memory_gb"], args.memory_gb)
    if args.seconds is not None:
        limits["seconds"] = min(limits["seconds"], args.seconds)
    if any(not SAFE_ENV.fullmatch(value) for value in args.env):
        fail("only DET_DEBUG_LOG may be passed into the sandbox")
    unit = f"{PREFIX}{run_key(writes[0].parent)}-{args.kind}-{secrets.token_hex(4)}"
    root = STATE / unit
    properties = [
        *HARDENING,
        f"RootDirectory={root}",
        f"SupplementaryGroups={config['group']}",
        f"MemoryMax={int(limits['memory_gb'] * 1024)}M",
        f"TasksMax={int(limits['tasks'])}",
        f"CPUQuota={int(limits['cpu_percent'])}%",
        f"LimitFSIZE={int(limits['file_gb'])}G",
        f"RuntimeMaxSec={int(limits['seconds'])}",
        "BindReadOnlyPaths=/usr -/etc/ld.so.cache -/etc/localtime",
        "ExecPaths=/usr",
        f"BindReadOnlyPaths={GUARD}",
    ]
    if args.kind == "tool" and RUNTIME.is_dir():
        properties += [f"BindReadOnlyPaths={RUNTIME}", f"ExecPaths={RUNTIME}"]
    properties += [f"BindReadOnlyPaths={path}" for path in [*reads, *execs]]
    properties += [f"ExecPaths={path}" for path in execs]
    properties += [f"BindPaths={path}" for path in writes]
    if config.get("apparmor"):
        properties.append(f"AppArmorProfile={config['apparmor']}")
    command = ["/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect",
               "--service-type=exec", "--expand-environment=no",
               f"--unit={unit}", f"--slice={config['slice']}",
               f"--working-directory={writes[0]}"]
    command += [part for value in properties for part in ("-p", value)]
    command += [f"--setenv={value}" for value in args.env]
    command += ["/usr/bin/python3", "-I", "-S", str(GUARD), config.get("apparmor") or "-", "--",
                *args.command]
    prepare_root(root)
    try:
        return subprocess.run(command, env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8"}).returncode
    finally:
        subprocess.run(["/usr/bin/systemctl", "kill", "--signal=KILL", unit],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(root, ignore_errors=True)


def stop(pattern: str) -> int:
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    subprocess.run(["/usr/bin/systemctl", "kill", "--signal=KILL", pattern], **quiet)
    subprocess.run(["/usr/bin/systemctl", "stop", pattern], **quiet)
    left = subprocess.run(["/usr/bin/systemctl", "list-units", "--plain", "--no-legend",
                           "--state=active,activating,deactivating", pattern],
                          capture_output=True, text=True).stdout.strip()
    if left:
        fail(f"still running: {left}")
    return 0


def firewall_problems(listing: str) -> list:
    """What in `nft -s list table inet corpus` would let more through than a campaign allows."""
    found, chains, name = [], {}, None
    for line in (part.strip() for part in listing.splitlines()):
        if line.startswith("chain "):
            name = line.split()[1]
            chains[name] = []
        elif name and line and line != "}":
            chains[name].append(line)
    for name in chains.keys() - CHAINS.keys():
        found.append(f"unknown chain {name}")
    for name, allowed in CHAINS.items():
        lines = chains.get(name, [])
        hook = f"type filter hook {name} priority filter; policy drop;"
        if hook not in lines:
            found.append(f"chain {name} is missing or does not drop by default")
        for line in lines:
            if re.search(r"\b(accept|jump|goto|queue|dnat|snat|masquerade)\b", line) and not (
                    any(re.fullmatch(rule + " accept", line) for rule in allowed)):
                found.append(f"{name}: {line}")
    output = [line for line in chains.get("output", []) if "policy" not in line]
    if not output or not re.fullmatch(r"meta skuid 61184-65519 counter .*reject", output[0]):
        found.append("sandbox users are not rejected first")
    return found


def firewall() -> int:
    listing = subprocess.run(["/usr/sbin/nft", "-s", "list", "table", "inet", "corpus"],
                             capture_output=True, text=True, timeout=15)
    found = firewall_problems(listing.stdout) if listing.returncode == 0 else ["the firewall is not loaded"]
    if found:
        print("; ".join(found), file=sys.stderr)
    return 1 if found else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="corpus-sandbox")
    commands = parser.add_subparsers(dest="action", required=True)
    runner = commands.add_parser("run")
    runner.add_argument("kind", choices=("guest", "tool"))
    runner.add_argument("--write", action="append", required=True)
    runner.add_argument("--read", action="append", default=[])
    runner.add_argument("--exec", action="append", default=[])
    runner.add_argument("--env", action="append", default=[])
    runner.add_argument("--memory-gb", type=float)
    runner.add_argument("--seconds", type=int)
    runner.add_argument("command", nargs="+")
    stopper = commands.add_parser("stop")
    stopper.add_argument("directory")
    stopper.add_argument("--kind", choices=("guest", "tool"))
    commands.add_parser("stop-all")
    commands.add_parser("status")
    commands.add_parser("firewall")
    args = parser.parse_args()
    if os.geteuid() != 0:
        fail("must run as root (through the installed sudoers rule)")
    config = load_config()
    if args.action == "run":
        try:
            return run(args, config)
        except (OSError, KeyError) as error:
            fail(str(error))
    if args.action == "stop":
        path = Path(args.directory)
        if not path.is_absolute() or ".." in path.parts:
            fail("stop needs an absolute run directory")
        return stop(f"{PREFIX}{run_key(path)}-{args.kind or ''}*")
    if args.action == "stop-all":
        return stop(f"{PREFIX}*")
    if args.action == "firewall":
        return firewall()
    print(json.dumps(config, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
