#!/usr/bin/env python3
"""Offline S03 diagnostic; this revision has no admission or trust path."""

import argparse
import json
import os
import re
import stat

MAX_BYTES = 64 * 1024
BINARIES = ("panel", "panel-xray", "mon-server", "mon-client", "mon-client-xray")
MODULES = ("wireguard", "amneziawg")
TOOLS = ("wg", "awg")
MONITORING_CONTRACT = 3
RUNTIME_KINDS = {"fixture": "fixture", "observation": "reported_observation"}
TRUST_BLOCKERS = (
    "candidate_signature_not_verified",
    "approved_pins_unavailable",
    "runtime_provenance_not_verified",
)


def one_of(*choices):
    return lambda value: type(value) is str and value in choices


def pattern(regex):
    compiled = re.compile(regex, re.ASCII)
    return lambda value: type(value) is str and compiled.fullmatch(value) is not None


def nonzero_hex(regex):
    matches = pattern(regex)
    return lambda value: matches(value) and any(char != "0" for char in value)


VERSION = pattern(r"v?[0-9][A-Za-z0-9.+:~_-]{0,127}")
ID = pattern(r"[a-z][a-z0-9._-]{0,63}")
PACKAGE = pattern(r"(?!unknown$|none$|null$|latest$|stub$)[a-z0-9][a-z0-9+.-]{1,127}")
VERMAGIC = pattern(r"[A-Za-z0-9_+.-]+(?: [A-Za-z0-9_+.,:=\[\]-]+){0,12}")
SHA256 = nonzero_hex(r"[0-9a-f]{64}")
GIT_COMMIT = nonzero_hex(r"[0-9a-f]{40}")
BUILD_ID = nonzero_hex(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")

PLATFORM = {
    "distro": ID,
    "distro_version": VERSION,
    "arch": ID,
    "kernel_release": VERSION,
    "kernel_package": PACKAGE,
    "kernel_package_version": VERSION,
}
BINARY = {"arch": ID, "version": VERSION, "binary_sha256": SHA256}
MODULE = {
    "package": PACKAGE, "package_version": VERSION, "vermagic": VERMAGIC,
    "build_id": BUILD_ID, "module_sha256": SHA256,
}
TOOL = {"arch": ID, "package": PACKAGE, "package_version": VERSION}
CANDIDATE_SCHEMA = {
    "schema": one_of("s03-candidate-v1"),
    "platform": PLATFORM,
    "monitoring_contract": lambda value: type(value) is int,
    "binaries": dict.fromkeys(BINARIES, dict(BINARY, source_commit=GIT_COMMIT, artifact_sha256=SHA256)),
    "modules": dict.fromkeys(MODULES, dict(MODULE, artifact_sha256=SHA256)),
    "tools": dict.fromkeys(TOOLS, dict(TOOL, artifact_sha256=SHA256)),
}
RUNTIME_SCHEMA = {
    "schema": one_of("s03-runtime-v1"),
    "kind": one_of(*RUNTIME_KINDS),
    "platform": dict(PLATFORM, booted_kernel_release=VERSION),
    "monitoring_contract": CANDIDATE_SCHEMA["monitoring_contract"],
    "binaries": dict.fromkeys(BINARIES, dict(BINARY, source=one_of("running-process"))),
    "modules": dict.fromkeys(MODULES, {
        "installed": MODULE,
        "loaded": {"build_id": BUILD_ID, "source": one_of("loaded-module")},
    }),
    "tools": dict.fromkeys(TOOLS, TOOL),
}


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def reject_number(_text):
    raise ValueError("unsupported JSON number")


def read_document(path):
    # No stdin, links, device streams or data-directed paths. Stat before open
    # and check the actual descriptor too; a FIFO swap cannot block open.
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("not a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("not a regular file")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("input too large")
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=unique_fields,
        parse_float=reject_number, parse_constant=reject_number,
    )


def issue(path, reason):
    return {"path": path, "reason": reason}


def validate(value, schema, path):
    if not isinstance(schema, dict):
        if not schema(value):
            yield issue(path, "invalid_or_unsupported_value")
        return
    if not isinstance(value, dict):
        yield issue(path, "expected_object")
        return
    if value.keys() - schema.keys():
        yield issue(path, "unknown_fields")
    for key, subschema in schema.items():
        field = f"{path}.{key}"
        if key not in value:
            yield issue(field, "missing_field")
        else:
            yield from validate(value[key], subschema, field)


def compare_fields(expected, actual, keys, path, reason):
    for key in keys:
        if expected[key] != actual[key]:
            yield issue(f"{path}.{key}", reason)


def candidate_issues(candidate):
    platform = candidate["platform"]
    arch, release = platform["arch"], platform["kernel_release"]
    for key, known in (("distro", {"debian"}), ("distro_version", {"13"}), ("arch", {"amd64", "arm64"})):
        if platform[key] not in known:
            yield issue(f"candidate.platform.{key}", "unsupported_platform")
    if not release.endswith(f"-{arch}"):
        yield issue("candidate.platform.kernel_release", "kernel_release_arch_mismatch")
    if platform["kernel_package"] != f"linux-image-{release}":
        yield issue("candidate.platform.kernel_package", "kernel_package_release_mismatch")
    if candidate["monitoring_contract"] != MONITORING_CONTRACT:
        yield issue("candidate.monitoring_contract", "unsupported_monitoring_contract")

    for group, names in (("binaries", BINARIES), ("tools", TOOLS)):
        for name in names:
            if candidate[group][name]["arch"] != arch:
                yield issue(f"candidate.{group}.{name}.arch", "artifact_arch_mismatch")

    binaries = candidate["binaries"]
    yield from compare_fields(
        binaries["mon-server"], binaries["mon-client"], ("version", "source_commit"),
        "candidate.binaries.mon-client", "monitoring_release_mismatch",
    )
    for name in MODULES:
        if candidate["modules"][name]["vermagic"].split(" ", 1)[0] != release:
            yield issue(f"candidate.modules.{name}.vermagic", "module_kernel_release_mismatch")
    yield from compare_fields(
        {"package": platform["kernel_package"], "package_version": platform["kernel_package_version"]},
        candidate["modules"]["wireguard"], ("package", "package_version"),
        "candidate.modules.wireguard", "in_tree_kernel_package_mismatch",
    )
    for name, package in (("wg", "wireguard-tools"), ("awg", "amneziawg-tools")):
        if candidate["tools"][name]["package"] != package:
            yield issue(f"candidate.tools.{name}.package", "unsupported_tool_package")


def runtime_issues(candidate, runtime):
    reason = "candidate_runtime_mismatch"
    platform = candidate["platform"]
    yield from compare_fields(platform, runtime["platform"], PLATFORM, "runtime.platform", reason)
    if runtime["platform"]["booted_kernel_release"] != platform["kernel_release"]:
        yield issue("runtime.platform.booted_kernel_release", "booted_kernel_mismatch")
    if runtime["monitoring_contract"] != candidate["monitoring_contract"]:
        yield issue("runtime.monitoring_contract", reason)

    for group, names, fields in (("binaries", BINARIES, BINARY), ("tools", TOOLS, TOOL)):
        for name in names:
            yield from compare_fields(
                candidate[group][name], runtime[group][name], fields, f"runtime.{group}.{name}", reason,
            )
    for name in MODULES:
        path = f"runtime.modules.{name}"
        expected, actual = candidate["modules"][name], runtime["modules"][name]
        yield from compare_fields(expected, actual["installed"], MODULE, f"{path}.installed", reason)
        if actual["loaded"]["build_id"] != expected["build_id"]:
            yield issue(f"{path}.loaded.build_id", "loaded_module_mismatch")


def assess(candidate_path, runtime_path):
    valid, errors = {}, []
    runtime_kind = "unknown"
    for label, path, schema in (
        ("candidate", candidate_path, CANDIDATE_SCHEMA),
        ("runtime", runtime_path, RUNTIME_SCHEMA),
    ):
        try:
            document = read_document(path)
        except (OSError, ValueError, RecursionError):
            errors.append(issue(label, "unreadable_or_invalid_json"))
            continue
        problems = list(validate(document, schema, label))
        if problems:
            errors.extend(problems)
        else:
            valid[label] = document
            if label == "runtime":
                runtime_kind = RUNTIME_KINDS[document["kind"]]

    differences = list(candidate_issues(valid["candidate"])) if "candidate" in valid else []
    if "candidate" in valid and "runtime" in valid:
        differences.extend(runtime_issues(valid["candidate"], valid["runtime"]))
    status = "invalid" if errors else "mismatch" if differences else "match"

    return {
        "compatibility": status,
        "runtime_kind": runtime_kind,
        "admission": "denied",
        "trust": "unavailable",
        "trust_blockers": TRUST_BLOCKERS,
        "issues": errors + differences,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--candidate", required=True, help="candidate metadata JSON file")
    parser.add_argument("--runtime", required=True, help="separate runtime facts JSON file")
    args = parser.parse_args()
    result = assess(args.candidate, args.runtime)
    print(json.dumps(result, sort_keys=True))
    return 2 if result["compatibility"] == "invalid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
