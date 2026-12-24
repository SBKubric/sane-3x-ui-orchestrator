#!/usr/bin/env -S python3 -IB
"""E01: offline M49 fixtures, never a deployment runner."""

import argparse
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
from contextlib import closing
from pathlib import Path


# Source references only. No implicit artifact, image tag or candidate selection.
B0 = {
    "orchestrator": "772fb2aa0bfe9fb11369d1e321bfac9bb996c7ab",
    "panel": "7cbc1e218e122657ff5a0238a0193e5a2e701b7b",
    "monitoring": "f8a2f6e11418818fd6a20e98c48d38633de2955d",
}


def chain_plan(lab, chain):
    prefix = f"e01-{lab['slot']:02d}-{chain.lower()}"
    roles = {"real": ("panel", "real"), "bridge": ("hops", "inner"), "proxy": ("hops", "edge")}
    monitoring = None
    if lab["profile"] == "stand-full":
        roles.update(monserver=("monserver", "monserver"), monclient=("monclient", "monclient"))
        monitoring = {"paths": ["edges"], "budgetMs": 30000,
                      "sweep": ["edge:proxy", "inner:bridge", "direct"]}
    nodes = {
        name: {"group": group, "role": role, "id": f"{name}.{prefix}.invalid",
               "state": f"{prefix}/{name}", "netns": f"{prefix}-{name}"}
        for name, (group, role) in roles.items()
    }
    return {
        "level": lab["level"], "slot": lab["slot"], "chain": chain,
        "project": prefix, "network": prefix + "-internal", "published_ports": [],
        "tun": prefix + "-tun", "ifb": prefix + "-ifb", "nodes": nodes,
        "path": [nodes[name]["id"] for name in ("proxy", "bridge", "real")],
        "monitoring": monitoring,
    }


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read_input():
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversized input")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def plan(labs):
    if not isinstance(labs, list) or not 1 <= len(labs) <= 2:
        raise ValueError("expected one or two labs")
    slots = set()
    chains = []
    for lab in labs:
        if (not isinstance(lab, dict) or set(lab) != {"level", "profile", "slot"}
                or lab["level"] not in ("L0", "L1")
                or lab["profile"] not in ("stand-chain", "stand-full")
                or type(lab["slot"]) is not int or not 1 <= lab["slot"] <= 99):
            raise ValueError("invalid lab")
        if lab["slot"] in slots:
            raise ValueError("duplicate slot")
        slots.add(lab["slot"])
        for chain in {"L0": "A", "L1": "AB"}[lab["level"]]:
            chains.append(chain_plan(lab, chain))
    return {"runtime_proven": False, "source_b0": B0, "labs": labs, "chains": chains}


def checked_plan(data):
    # Never use paths or target names supplied by a caller, even after checking.
    expected = plan(data.get("labs") if isinstance(data, dict) else None)
    if json.dumps(data, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("modified topology")
    return expected


def exercise(labs):
    """Materialize only fixture data in a new private scratch tree."""
    scratch = Path(os.environ.get("TMPDIR", ""))
    uid = os.geteuid()
    if uid == 0 or not scratch.is_absolute() or ".." in scratch.parts:
        raise OSError("unsafe scratch")

    # Check from / down: no other user may replace the next component.
    # In a root-owned sticky directory the next entry must still be trusted.
    for parent in reversed(scratch.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid):
            raise OSError("untrusted scratch ancestor")
        if info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
            raise OSError("replaceable scratch path")

    info = scratch.lstat()
    if info.st_uid != uid or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise OSError("need unprivileged user and private scratch")

    with tempfile.TemporaryDirectory(prefix="e01-", dir=scratch) as root:
        return stage(labs, Path(root))


def stage(labs, root):
    databases = []
    count = 0
    for chain in plan(labs)["chains"]:
        (root / chain["project"]).mkdir(mode=0o700)
        for node in chain["nodes"].values():
            state = root / node["state"]
            state.mkdir(mode=0o700)
            (state / "node.json").write_text(json.dumps(node, sort_keys=True))
            count += 1
            if node["group"] in ("panel", "monserver"):
                db = state / "fixture.db"
                with closing(sqlite3.connect(db)) as conn:
                    conn.execute("CREATE TABLE fixture (owner TEXT NOT NULL)")
                    conn.execute("INSERT INTO fixture VALUES (?)", (node["id"],))
                    conn.commit()
                databases.append((db, node["id"]))
    # Reopen after *all* writes, not just after each individual bootstrap.
    for db, owner in databases:
        with closing(sqlite3.connect(db)) as conn:
            if conn.execute("SELECT owner FROM fixture").fetchall() != [(owner,)]:
                raise OSError("cross-chain state")
    return {"staged_nodes": count, "isolated_databases": len(databases)}


def net_admin(status):
    lines = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)

    def flag(field):
        value = lines.get(field, "").strip()
        if not value or any(char not in "0123456789abcdefABCDEF" for char in value):
            return None
        return bool(int(value, 16) & (1 << 12))  # Linux CAP_NET_ADMIN

    return flag("CapEff"), flag("CapBnd")


def preflight():
    """Local process facts only. Neither paths nor privileges grant permission."""
    try:
        effective, bounded = net_admin(Path("/proc/self/status").read_text())
    except (OSError, UnicodeError):
        effective, bounded = None, None
    tun = Path("/dev/net/tun")
    try:
        device = tun.is_char_device()
    except OSError:
        device = None
    access = device and os.access(tun, os.R_OK | os.W_OK)
    tools = ("ip", "tc", "xray", "awg", "wg", "happ", "Happ", "ansible-playbook", "docker", "podman")
    found = {name: shutil.which(name) is not None for name in tools}
    blockers = ["host_scope_unverified", "isolation_unverified", "exclusive_lease_unverified",
                "runtime_artifacts_unverified", "netlink_tc_ifb_unverified"]
    if sys.platform != "linux":
        blockers.append("linux_required")
    if os.geteuid() == 0:
        blockers.append("root_runner_refused")
    if not effective:
        blockers.append("CAP_NET_ADMIN_not_effective" if effective is False else "CAP_NET_ADMIN_unknown")
    if not access:
        blockers.append("tun_access_unconfirmed")
    return {
        "scope": "current_process_only", "runtime_proven": False, "authorized": False,
        "linux": sys.platform == "linux", "root": os.geteuid() == 0,
        "cap_net_admin_effective": effective, "cap_net_admin_bounding": bounded,
        "tun_char_device": device, "tun_rw_access_hint": access, "in_path": found,
        "blockers": blockers,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "check", "exercise", "preflight"))
    args = parser.parse_args()
    if args.command == "preflight":
        print(json.dumps(preflight(), sort_keys=True))
        return 3  # No authorized live runner in the offline harness.
    try:
        data = read_input()
        if args.command == "plan":
            result = plan(data)
        else:
            topology = checked_plan(data)
            result = {"labs": len(topology["labs"]), "chains": len(topology["chains"]),
                      "runtime_proven": False}
            if args.command == "exercise":
                result.update(exercise(topology["labs"]))
    except (OSError, sqlite3.Error):
        parser.error("staging failed: require non-root, private absolute TMPDIR and isolated state")
    except (ValueError, RecursionError):
        parser.error("invalid fixture: check fields, profiles and distinct slots")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
