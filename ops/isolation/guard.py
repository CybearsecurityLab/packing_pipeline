"""First process in the sandbox: refuse to start the real command unless confined."""

import os
import sys


def status() -> dict:
    with open("/proc/self/status") as handle:
        return dict(line.rstrip("\n").split(":\t", 1) for line in handle if ":\t" in line)


def problems(profile: str) -> list:
    found = []
    state = status()
    if os.getuid() == 0 or os.geteuid() == 0:
        found.append("running as root")
    if state.get("NoNewPrivs") != "1":
        found.append("NoNewPrivs is off")
    if state.get("Seccomp") != "2":
        found.append("no seccomp filter")
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if int(state.get(name, "1"), 16):
            found.append(f"{name} is not empty")
    with open("/proc/self/net/dev") as handle:
        devices = [line.split(":")[0].strip() for line in handle if ":" in line]
    if devices != ["lo"]:
        found.append(f"network devices visible: {devices}")
    if profile != "-":
        with open("/proc/self/attr/current") as handle:
            label = handle.read().strip("\0\n")
        if label != f"{profile} (enforce)":
            found.append(f"AppArmor label is {label!r}")
    for path in ("/home", "/etc/passwd", "/etc/shadow", "/var/lib", "/run/docker.sock", "/run/dbus"):
        if os.path.exists(path) and (not os.path.isdir(path) or os.access(path, os.R_OK)):
            found.append(f"{path} is visible")
    if os.access("/usr", os.W_OK) or os.access("/", os.W_OK):
        found.append("system directories are writable")
    if [pid for pid in os.listdir("/proc") if pid.isdigit() and int(pid) == 1]:
        found.append("host processes are visible")
    return found


def main() -> None:
    profile, command = sys.argv[1], sys.argv[3:]
    try:
        found = problems(profile)
    except (OSError, ValueError) as error:
        found = [f"cannot verify confinement: {error}"]
    if found:
        print("corpus-sandbox guard: refusing to start: " + "; ".join(found), file=sys.stderr)
        raise SystemExit(97)
    try:
        os.execvp(command[0], command)
    except OSError as error:
        print(f"corpus-sandbox guard: cannot start {command[0]}: {error}", file=sys.stderr)
        raise SystemExit(98)


main()
