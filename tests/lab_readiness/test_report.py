"""Synthetic observations only; never run the live collector."""

import builtins
import io
import json
import os
import socket
import stat
import subprocess
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class FakeReads:
    platform = "linux"

    def read_text(self, path):
        return {
            "/proc/sys/kernel/osrelease": "6.12.3-fixture-build\n",
            "/proc/self/status": "CapEff:\t00001000\nCapBnd:\t00001000\n",
            "/proc/meminfo": "MemTotal: 8192 kB\nMemAvailable: 4096 kB\n",
        }[path]

    def cpu_count(self):
        return 2

    def statvfs(self, path):
        assert path == "/", path
        return SimpleNamespace(f_blocks=16, f_bavail=4, f_frsize=1024)

    def stat(self, path):
        if path in ("/usr/sbin/ip", "/usr/sbin/tc", "/usr/bin/wg"):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o755)
        if path in ("/sys/module/ifb", "/sys/module/sch_netem", "/sys/module/wireguard"):
            return SimpleNamespace(st_mode=stat.S_IFDIR)
        directory, _, name = path.rpartition("/")
        assert directory in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"), path
        assert name in ("ip", "tc", "wg"), path
        raise FileNotFoundError(path)

    def lstat(self, path):
        assert path == "/dev/net/tun", path
        # Synthetic Linux misc-device number: major 10, minor 200.
        return SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=0x0AC8)

    def access(self, path, mode):
        assert path in ("/usr/sbin/ip", "/usr/sbin/tc", "/usr/bin/wg", "/dev/net/tun"), path
        return True


class ReportTest(unittest.TestCase):
    def test_fixed_schema_is_deterministic_and_does_not_confirm_runtime(self):
        try:
            from tools.lab_readiness import report
        except ModuleNotFoundError as error:
            self.fail(f"readiness report implementation is absent: {error.name}")

        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(3, report.main([], FakeReads(), out, err))
        repeated = io.StringIO()
        self.assertEqual(3, report.main([], FakeReads(), repeated, err))
        self.assertEqual(out.getvalue(), repeated.getvalue())
        self.assertEqual("", err.getvalue())
        self.assertEqual({
            "schema": "o88-lab-readiness-v1",
            "scope": "current_local_view",
            "runtime_proven": False,
            "platform": {"state": "observed", "os_family": "linux", "kernel_version": "6.12.3",
                         "logical_cpu_count": 2},
            "memory_bytes": {"total": 8388608, "available": 4194304},
            "root_filesystem_bytes": {"total": 16384, "available": 4096},
            "commands": {"ip": "observed", "tc": "observed", "wg": "observed"},
            "process": {"cap_net_admin_effective": "observed", "cap_net_admin_bounding": "observed"},
            "tun": {"node": "observed", "rw_access_hint": True, "runtime": "unproven"},
            "network_prerequisites": {
                "tc": {"commands": ["tc"], "module_entry_hint": "observed", "runtime": "unproven"},
                "ifb": {"commands": ["ip", "tc"], "module_entry_hint": "observed", "runtime": "unproven"},
                "wg": {"commands": ["ip", "wg"], "module_entry_hint": "observed", "runtime": "unproven"},
            },
        }, json.loads(out.getvalue()))

    def test_absence_does_not_prove_kernel_features_missing(self):
        from tools.lab_readiness import report

        class Absent(FakeReads):
            def read_text(self, path):
                if path == "/proc/self/status":
                    return "CapEff: 0000\nCapBnd: 1000\n"
                return super().read_text(path)

            def stat(self, path):
                raise FileNotFoundError(path)

            lstat = stat

        result = report.collect(Absent())
        self.assertEqual(dict.fromkeys(("ip", "tc", "wg"), "missing"), result["commands"])
        self.assertEqual({"cap_net_admin_effective": "missing", "cap_net_admin_bounding": "observed"},
                         result["process"])
        self.assertEqual({"node": "missing", "rw_access_hint": None, "runtime": "unproven"}, result["tun"])
        for feature in result["network_prerequisites"].values():
            self.assertEqual("unproven", feature["module_entry_hint"])
            self.assertEqual("unproven", feature["runtime"])

    def test_unsupported_platform_does_not_call_linux_source_methods(self):
        from tools.lab_readiness import report

        result = report.collect(SimpleNamespace(platform="non-linux-private-name"))
        self.assertEqual({"state": "unsupported", "os_family": None, "kernel_version": None,
                          "logical_cpu_count": None}, result["platform"])
        self.assertEqual({"total": None, "available": None}, result["memory_bytes"])
        self.assertEqual(result["memory_bytes"], result["root_filesystem_bytes"])
        self.assertEqual(dict.fromkeys(("ip", "tc", "wg"), "unsupported"), result["commands"])
        self.assertEqual({"cap_net_admin_effective": "unsupported", "cap_net_admin_bounding": "unsupported"},
                         result["process"])
        self.assertEqual({"node": "unsupported", "rw_access_hint": None, "runtime": "unsupported"}, result["tun"])
        for feature in result["network_prerequisites"].values():
            self.assertEqual("unsupported", feature["module_entry_hint"])
            self.assertEqual("unsupported", feature["runtime"])
        self.assertFalse(result["runtime_proven"])

    def test_partial_or_inaccessible_observations_stay_unproven(self):
        from tools.lab_readiness import report

        class Partial(FakeReads):
            def read_text(self, path):
                if path == "/proc/self/status":
                    return "CapEff: malformed\nCapBnd: 1000\n"
                if path == "/proc/meminfo":
                    return "MemTotal: 8192 kB\nMemAvailable: 99999 kB\n"
                raise PermissionError("private reason")

            def cpu_count(self):
                return None

            def statvfs(self, path):
                raise PermissionError("private reason")

            def stat(self, path):
                if path in ("/usr/sbin/ip", "/sys/module/ifb"):
                    raise PermissionError("private reason")
                return super().stat(path)

            def access(self, path, mode):
                if path == "/dev/net/tun":
                    return False
                return super().access(path, mode)

        result = report.collect(Partial())
        self.assertIsNone(result["platform"]["kernel_version"])
        self.assertIsNone(result["platform"]["logical_cpu_count"])
        self.assertEqual({"total": 8388608, "available": None}, result["memory_bytes"])
        self.assertEqual({"total": None, "available": None}, result["root_filesystem_bytes"])
        self.assertEqual({"ip": "unproven", "tc": "observed", "wg": "observed"}, result["commands"])
        self.assertEqual({"cap_net_admin_effective": "unproven", "cap_net_admin_bounding": "observed"},
                         result["process"])
        self.assertEqual({"node": "observed", "rw_access_hint": False, "runtime": "unproven"}, result["tun"])
        self.assertEqual("unproven", result["network_prerequisites"]["ifb"]["module_entry_hint"])
        self.assertNotIn("private reason", json.dumps(result))

    def test_tun_rejects_wrong_type_or_number_without_access_check(self):
        from tools.lab_readiness import report

        for mode, number, expected in (
            (stat.S_IFREG, 0, "missing"),
            (stat.S_IFCHR, 0x0103, "missing"),
            (stat.S_IFLNK, 0, "unproven"),
        ):
            with self.subTest(mode=mode, number=number):
                source = FakeReads()
                source.lstat = lambda path: SimpleNamespace(st_mode=mode, st_rdev=number)
                original_access = source.access

                def access(path, flags):
                    self.assertNotEqual("/dev/net/tun", path)
                    return original_access(path, flags)

                source.access = access
                self.assertEqual({"node": expected, "rw_access_hint": None, "runtime": "unproven"},
                                 report.collect(source)["tun"])

    def test_private_values_are_not_echoed_and_no_operator_target_is_accepted(self):
        from tools.lab_readiness import report

        class Private(FakeReads):
            def read_text(self, path):
                if path == "/proc/sys/kernel/osrelease":
                    return "6.12.3-private-node.example.invalid\n"
                if path == "/proc/self/status":
                    return "Name:\tprivate-node.example.invalid\nCapEff: private-key\nCapBnd: 1000\n"
                return super().read_text(path) + "Secret: private-password\n"

        out, err = io.StringIO(), io.StringIO()
        with patch.object(os, "environ", {"PATH": "/private-bin", "LAB_APPROVED": "1",
                                          "SSH_AUTH_SOCK": "/private-credential"}):
            self.assertEqual(3, report.main([], Private(), out, err))
        self.assertEqual("6.12.3", json.loads(out.getvalue())["platform"]["kernel_version"])
        self.assertNotIn("private-", out.getvalue())
        self.assertNotIn("LAB_APPROVED", out.getvalue())
        out = io.StringIO()
        for args in (["private-node.example.invalid"], ["--slot", "private-key"], ["--help", "private-path"],
                     ["--host", "192.0.2.7"], ["--approved"]):
            self.assertEqual(2, report.main(args, object(), out, err))
        self.assertEqual("", out.getvalue())
        self.assertNotIn("private-", err.getvalue())
        self.assertNotIn("192.0.2.7", err.getvalue())
        self.assertEqual(0, report.main(["--help"], object(), out, err))

    def test_injected_report_does_not_touch_real_host_or_launch_anything(self):
        from tools.lab_readiness import report

        out, err = io.StringIO(), io.StringIO()
        with ExitStack() as stack:
            for owner, names in (
                (os, ("open", "stat", "lstat", "statvfs", "access", "cpu_count", "uname", "system", "getenv",
                      "setuid", "seteuid", "setgid", "chown", "chmod", "mkdir", "unlink", "rename", "execv")),
                (io, ("open",)), (builtins, ("open",)), (Path, ("open",)),
                (socket, ("socket", "getaddrinfo")), (subprocess, ("Popen",)),
            ):
                for name in names:
                    stack.enter_context(patch.object(owner, name, side_effect=AssertionError(f"forbidden {name}")))
            code = report.main([], FakeReads(), out, err)
        self.assertEqual(3, code)
        self.assertFalse(json.loads(out.getvalue())["runtime_proven"])
        self.assertEqual("", err.getvalue())

    def collect_with_proc(self, overrides=None):
        from tools.lab_readiness import report

        fake = FakeReads()
        source = report.LocalReads()
        reads = []

        def fake_open(path, mode, *, encoding, errors, newline=None):
            self.assertEqual(("r", "ascii", "replace"), (mode, encoding, errors))
            reads.append(path)
            data = fake.read_text(path)  # Reject any unexpected open, even with an override.
            return io.StringIO((overrides or {}).get(path, data), newline=newline)

        def fake_access(path, mode, *, effective_ids):
            self.assertTrue(effective_ids)
            self.assertEqual(os.R_OK | os.W_OK if path == "/dev/net/tun" else os.X_OK, mode)
            return fake.access(path, mode)

        with ExitStack() as stack:
            stack.enter_context(patch.object(source, "platform", "linux"))
            stack.enter_context(patch.object(builtins, "open", fake_open))
            for name in ("cpu_count", "statvfs", "stat", "lstat"):
                stack.enter_context(patch.object(os, name, getattr(fake, name), create=True))
            stack.enter_context(patch.object(os, "access", fake_access))
            result = report.collect(source)
        self.assertEqual(["/proc/sys/kernel/osrelease", "/proc/meminfo", "/proc/self/status"], reads)
        return result

    def test_adapter_uses_only_read_only_syscalls_with_synthetic_results(self):
        result = self.collect_with_proc()
        self.assertEqual(2, result["platform"]["logical_cpu_count"])
        self.assertEqual({"total": 16384, "available": 4096}, result["root_filesystem_bytes"])
        self.assertEqual(dict.fromkeys(("ip", "tc", "wg"), "observed"), result["commands"])
        self.assertIs(result["tun"]["rw_access_hint"], True)

    def test_adapter_short_status_eof_keeps_only_complete_capability_records(self):
        for data, effective, bounding in (
            ("CapEff:\t000000000000", "unproven", "unproven"),
            ("CapBnd:\t0000000000001000\nCapEff:\t000000000000", "unproven", "observed"),
            ("CapEff:\t0000000000000000\nCapBnd:\t0000000000001000", "missing", "unproven"),
        ):
            with self.subTest(data=data):
                result = self.collect_with_proc({"/proc/self/status": data})
                self.assertEqual({"cap_net_admin_effective": effective, "cap_net_admin_bounding": bounding},
                                 result["process"])

    def test_adapter_short_release_eof_does_not_report_kernel_version(self):
        for data in ("6.12.3", "6.12.3\r"):
            with self.subTest(data=data):
                result = self.collect_with_proc({"/proc/sys/kernel/osrelease": data})
                self.assertIsNone(result["platform"]["kernel_version"])

    def test_adapter_short_meminfo_eof_keeps_complete_total_only(self):
        result = self.collect_with_proc({"/proc/meminfo": "MemTotal: 121 kB\nMemAvailable: 88 kB"})
        self.assertEqual({"total": 123904, "available": None}, result["memory_bytes"])

    def test_adapter_does_not_trust_duplicate_capability_records(self):
        for data, effective, bounding in (
            ("CapEff: 0000\nCapBnd: 1000\nCapEff: 1000\n", "unproven", "observed"),
            ("CapEff: 1000\nCapBnd: 1000\nCapBnd: 1000\n", "observed", "unproven"),
            ("CapEff: 1000\nCapBnd: 1000\nCapEff: 0000", "unproven", "observed"),
        ):
            with self.subTest(data=data):
                result = self.collect_with_proc({"/proc/self/status": data})
                self.assertEqual({"cap_net_admin_effective": effective, "cap_net_admin_bounding": bounding},
                                 result["process"])

    def test_adapter_does_not_split_status_records_at_non_lf_controls(self):
        result = self.collect_with_proc({"/proc/self/status": "CapEff: 1000\vCapBnd: 0000\nCapBnd: 1000\n"})
        self.assertEqual({"cap_net_admin_effective": "unproven", "cap_net_admin_bounding": "observed"},
                         result["process"])
