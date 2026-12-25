"""O88: read-only local observations. Not a lab or production admission check."""

import json
import os
import re
import runpy
import stat
import sys
from pathlib import Path


# Execute the trusted checkout's definitions, not the bootstrap CLI or any of
# its probes. run_path on a source file does not create bytecode for that file.
net_admin = runpy.run_path(str(Path(__file__).resolve().parents[2] / "tests/lab/bootstrap.py"))["net_admin"]

OBSERVED = "observed"
MISSING = "missing"
UNPROVEN = "unproven"
UNSUPPORTED = "unsupported"
COMMANDS = ("ip", "tc", "wg")
SYSTEM_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
FEATURES = {
    "tc": ("sch_netem", ("tc",)),
    "ifb": ("ifb", ("ip", "tc")),
    "wg": ("wireguard", ("ip", "wg")),
}
RELEASE = "/proc/sys/kernel/osrelease"
STATUS = "/proc/self/status"
MEMINFO = "/proc/meminfo"
TUN = "/dev/net/tun"
PROC_FIELDS = {RELEASE: (), STATUS: ("CapEff:", "CapBnd:"), MEMINFO: ("MemTotal:", "MemAvailable:")}
MAX_PROC_CHARS = 65536


class LocalReads:
    """The only adapter doing host reads; collect also accepts an injected one."""

    platform = sys.platform

    @staticmethod
    def cpu_count():
        return os.cpu_count()

    @staticmethod
    def statvfs(path):
        return os.statvfs(path)

    @staticmethod
    def stat(path):
        return os.stat(path)

    @staticmethod
    def lstat(path):
        return os.lstat(path)

    @staticmethod
    def read_text(path):
        fields = PROC_FIELDS[path]
        # procfs records end in LF; universal newline translation could hide a short EOF.
        with open(path, "r", encoding="ascii", errors="replace", newline="\n") as stream:
            text = stream.read(MAX_PROC_CHARS + 1)
        if len(text) > MAX_PROC_CHARS:
            return ""

        *complete, tail = text.split("\n")
        if not fields:  # Kernel release is a single complete record.
            return text if len(complete) == 1 and not tail else ""

        selected = []
        for field in fields:
            # A partial duplicate is ambiguous too, but other fields can still be used.
            if tail.startswith(field):
                continue
            matches = [line for line in complete if line.startswith(field)]
            # The O93 parser uses splitlines(); never pass it non-LF line controls.
            if len(matches) == 1 and re.fullmatch(r"[\t -~]+", matches[0]):
                selected.append(matches[0] + "\n")
        return "".join(selected)

    @staticmethod
    def access(path, mode):
        return os.access(path, mode, effective_ids=True)


def try_read(operation, *args):
    try:
        return operation(*args)
    except (OSError, UnicodeError, NotImplementedError):
        return None  # No host paths, error strings or raw values enter the report.


def integer(value, minimum=0):
    return value if type(value) is int and value >= minimum else None


def capacities(total, available):
    if total is not None and available is not None and available > total:
        available = None
    return {"total": total, "available": available}


def memory(text):
    def field(name):
        values = re.findall(rf"^{name}:[ \t]*([0-9]{{1,16}})[ \t]+kB[ \t]*$", text, re.M)
        return int(values[0]) * 1024 if len(values) == 1 else None

    return capacities(field("MemTotal"), field("MemAvailable"))


def disk(info):
    unit = integer(info.f_frsize, 1) if info is not None else None
    if unit is None:
        return capacities(None, None)
    total, available = integer(info.f_blocks), integer(info.f_bavail)
    return capacities(total * unit if total is not None else None,
                      available * unit if available is not None else None)


def command_hint(source, name):
    uncertain = False
    for directory in SYSTEM_DIRS:
        path = f"{directory}/{name}"
        try:
            info = source.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, NotImplementedError):
            uncertain = True
            continue
        if stat.S_ISREG(info.st_mode) and info.st_mode & 0o111:
            if try_read(source.access, path, os.X_OK) is True:
                return OBSERVED
            uncertain = True
    return UNPROVEN if uncertain else MISSING


def tun_hint(source):
    try:
        info = source.lstat(TUN)
    except (FileNotFoundError, NotADirectoryError):
        return MISSING, None
    except (OSError, NotImplementedError):
        return UNPROVEN, None
    if stat.S_ISLNK(info.st_mode):
        return UNPROVEN, None
    if not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (10, 200):
        return MISSING, None
    return OBSERVED, try_read(source.access, TUN, os.R_OK | os.W_OK)


def collect(source):
    """Build the fixed schema from read-only observations, never a verdict."""
    linux = source.platform == "linux"
    default = UNPROVEN if linux else UNSUPPORTED
    kernel, cpus, access = None, None, None
    memory_bytes, disk_bytes = capacities(None, None), capacities(None, None)
    commands = dict.fromkeys(COMMANDS, default)
    effective = bounding = tun_node = default
    prerequisites = {}
    if linux:
        release = try_read(source.read_text, RELEASE) or ""
        match = re.fullmatch(r"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:[-+][^\s]*)?\s*", release)
        kernel = match.group(1) if match else None
        cpus = integer(try_read(source.cpu_count), 1)
        memory_bytes = memory(try_read(source.read_text, MEMINFO) or "")
        disk_bytes = disk(try_read(source.statvfs, "/"))
        commands = {name: command_hint(source, name) for name in COMMANDS}
        effective, bounding = (
            {True: OBSERVED, False: MISSING, None: UNPROVEN}[bit]
            for bit in net_admin(try_read(source.read_text, STATUS) or "")
        )
        tun_node, access = tun_hint(source)
    for feature, (module, tools) in FEATURES.items():
        info = try_read(source.stat, f"/sys/module/{module}") if linux else None
        prerequisites[feature] = {
            "commands": list(tools),
            "module_entry_hint": OBSERVED if info is not None and stat.S_ISDIR(info.st_mode) else default,
            "runtime": default,
        }
    return {
        "schema": "o88-lab-readiness-v1",
        "scope": "current_local_view",
        "runtime_proven": False,
        "platform": {"state": OBSERVED if linux else UNSUPPORTED, "os_family": "linux" if linux else None,
                     "kernel_version": kernel, "logical_cpu_count": cpus},
        "memory_bytes": memory_bytes,
        "root_filesystem_bytes": disk_bytes,
        "commands": commands,
        "process": {"cap_net_admin_effective": effective, "cap_net_admin_bounding": bounding},
        "tun": {"node": tun_node, "rw_access_hint": access, "runtime": default},
        "network_prerequisites": prerequisites,
    }


def main(argv, source, out, err):
    if argv in (["-h"], ["--help"]):
        print("Usage: python3 -IB tools/lab_readiness/report.py", file=out)
        return 0
    if argv:
        print("Invalid arguments: only -h or --help is accepted.", file=err)
        return 2
    print(json.dumps(collect(source), sort_keys=True, allow_nan=False), file=out)
    return 3  # Same diagnostic-only convention as O93 preflight.


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], LocalReads(), sys.stdout, sys.stderr))
