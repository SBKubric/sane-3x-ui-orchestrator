"""E01 local CLI tests. No inventory, daemon, network, or elevated rights."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE / "bootstrap.py"
PARALLEL = (HERE / "fixtures/parallel.json").read_text()


class BootstrapTest(unittest.TestCase):
    def cli(self, command, data="", *, status=0, **env):
        self.assertTrue(CLI.is_file(), "missing offline bootstrap CLI")
        result = subprocess.run([sys.executable, "-IB", str(CLI), command],
                                input=data, capture_output=True, text=True, timeout=5,
                                env=dict(os.environ, **env))
        self.assertEqual(status, result.returncode, result.stderr)
        return result

    def test_parallel_plan_has_independent_m49_chains(self):
        result = self.cli("plan", PARALLEL)
        self.assertEqual(result.stdout, self.cli("plan", PARALLEL).stdout)
        plan = json.loads(result.stdout)
        self.assertIs(plan["runtime_proven"], False)
        self.assertEqual(["A", "A", "B"], [c["chain"] for c in plan["chains"]])
        used = set()
        for chain in plan["chains"]:
            nodes = chain["nodes"]
            self.assertEqual({"real", "bridge", "proxy", "monserver", "monclient"}, set(nodes))
            self.assertEqual("panel", nodes["real"]["group"])
            self.assertEqual(["hops", "hops"], [nodes[n]["group"] for n in ("bridge", "proxy")])
            self.assertEqual(["edge", "inner"], [nodes[n]["role"] for n in ("proxy", "bridge")])
            self.assertEqual([nodes[n]["id"] for n in ("proxy", "bridge", "real")], chain["path"])
            self.assertEqual(["edges"], chain["monitoring"]["paths"])
            self.assertEqual(["edge:proxy", "inner:bridge", "direct"], chain["monitoring"]["sweep"])
            self.assertEqual([], chain["published_ports"])
            resources = [chain[k] for k in ("project", "network", "tun", "ifb")]
            for node in nodes.values():
                self.assertTrue(node["id"].endswith(".invalid"))
                resources.extend(node[k] for k in ("id", "netns", "state"))
            for name in resources:
                self.assertNotIn(name, used)
                used.add(name)

    def test_chain_only_and_two_same_level_labs(self):
        one = json.loads((HERE / "fixtures/l0.json").read_text())[0]
        both = [one, dict(one, slot=99)]
        a, b = json.loads(self.cli("plan", json.dumps(both)).stdout)["chains"]
        self.assertNotEqual(a["project"], b["project"])
        self.assertIsNone(a["monitoring"])
        self.assertEqual({"proxy", "bridge", "real"}, set(a["nodes"]))

    def test_reject_unsafe_or_ambiguous_request_without_echo(self):
        lab = json.loads(PARALLEL)[0]
        cases = [[], {}, [lab, dict(lab, level="L1")], [dict(lab, profile="production")],
                 [dict(lab, level="L2")], [dict(lab, host="DO_NOT_ECHO")],
                 [dict(lab, slot=True)], [dict(lab, slot=0)], [dict(lab, slot=100)],
                 [dict(lab, slot="../real")], [dict(lab, level=[])]]
        for data in [json.dumps(case) for case in cases] + [
                PARALLEL.replace('"slot": 1', '"slot": 3, "slot": 1'), 'not json']:
            with self.subTest(data=data):
                result = self.cli("plan", data, status=2)
                self.assertEqual("", result.stdout)
                self.assertNotIn("DO_NOT_ECHO", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_check_rejects_plan_drift_and_cross_chain_reuse(self):
        data = self.cli("plan", PARALLEL).stdout
        checked = json.loads(self.cli("check", data).stdout)
        self.assertEqual({"labs": 2, "chains": 3, "runtime_proven": False}, checked)
        for key in ("network", "project", "nodes", "path", "tun", "ifb"):
            with self.subTest(key=key):
                plan = json.loads(data)
                plan["chains"][2][key] = plan["chains"][1][key]
                self.assertIn("invalid", self.cli("check", json.dumps(plan), status=2).stderr)
        for old, new in [('"published_ports": []', '"published_ports": [443]'),
                         ('"runtime_proven": false', '"runtime_proven": 0'),
                         ('"panel": "7cbc', '"panel": "abcd'),
                         ('"paths": ["edges"]', '"paths": ["direct"]')]:
            self.assertIn(old, data)
            self.cli("check", data.replace(old, new), status=2)

    def test_exercise_stages_separate_role_state_and_cleans_only_its_tree(self):
        data = self.cli("plan", PARALLEL).stdout
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            marker = Path(tmp, "keep")
            marker.touch()
            result = json.loads(self.cli("exercise", data, TMPDIR=tmp).stdout)
            self.assertEqual(15, result["staged_nodes"])
            self.assertEqual(6, result["isolated_databases"])
            self.assertFalse(result["runtime_proven"])
            self.assertEqual([marker], list(Path(tmp).iterdir()))
            unsafe = data.replace("e01-01-a/real", "../../keep")
            self.cli("exercise", unsafe, status=2, TMPDIR=tmp)
            self.assertEqual([marker], list(Path(tmp).iterdir()))
            link = Path(tmp, "link")
            link.symlink_to(tmp)
            for path in (str(link), "", "."):
                self.assertIn("TMPDIR", self.cli("exercise", data, status=2, TMPDIR=path).stderr)

    def test_exercise_rejects_unsafe_ancestors_of_private_scratch(self):
        data = self.cli("plan", PARALLEL).stdout
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            parent = Path(tmp, "parent")
            scratch = parent / "nested" / "private"
            scratch.mkdir(mode=0o700, parents=True)
            link = Path(tmp, "link")
            link.symlink_to(parent)
            for path in (link / "nested" / "private", scratch / ".." / "private"):
                with self.subTest(path=path):
                    result = self.cli("exercise", data, status=2, TMPDIR=str(path))
                    self.assertIn("TMPDIR", result.stderr)
            for mode in (0o770, 0o702):
                with self.subTest(mode=oct(mode)):
                    parent.chmod(mode)
                    result = self.cli("exercise", data, status=2, TMPDIR=str(scratch))
                    self.assertIn("TMPDIR", result.stderr)

    def test_exercise_requires_trusted_owners_even_under_sticky_directories(self):
        import bootstrap
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch

        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            parent = Path(tmp)
            scratch = parent / "private"
            scratch.mkdir(mode=0o700)
            lstat = Path.lstat
            foreign = os.geteuid() + 1

            # Model other owners without chown or privileges.
            def metadata(path):
                if path == parent:
                    return SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)
                return lstat(path)

            with patch.dict(os.environ, TMPDIR=str(scratch)), patch.object(Path, "lstat", metadata):
                owner, mode = 0, 0o1777
                self.assertEqual(15, bootstrap.exercise(json.loads(PARALLEL))["staged_nodes"])
                for owner, mode in ((foreign, 0o755), (foreign, 0o1777), (0, 0o777)):
                    with self.subTest(owner=owner, mode=oct(mode)), self.assertRaises(OSError):
                        bootstrap.exercise(json.loads(PARALLEL))

    def test_exercise_cleans_partial_tree_on_staging_error(self):
        import bootstrap
        import sqlite3
        from unittest.mock import patch

        def fail_open(db):
            self.assertTrue(db.with_name("node.json").is_file())
            raise sqlite3.OperationalError("fixture failure")

        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            marker = Path(tmp, "keep")
            marker.touch()
            with patch.dict(os.environ, TMPDIR=tmp), patch.object(sqlite3, "connect", fail_open):
                with self.assertRaisesRegex(sqlite3.OperationalError, "fixture failure"):
                    bootstrap.exercise(json.loads(PARALLEL))
            self.assertEqual([marker], list(Path(tmp).iterdir()))

    def test_preflight_has_no_authorization_shortcut_or_tool_execution(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            marker = Path(tmp, "executed")
            for name in ("xray", "awg", "wg", "ip", "tc", "happ", "docker", "ansible-playbook"):
                binary = Path(tmp, name)
                binary.write_text(f'#!/bin/sh\n: > "{marker}"\n')
                binary.chmod(0o700)
            result = self.cli("preflight", status=3, PATH=tmp, LAB_APPROVED="1",
                              DOCKER_HOST="DO_NOT_ECHO", ANSIBLE_INVENTORY="DO_NOT_ECHO")
            report = json.loads(result.stdout)
            self.assertFalse(marker.exists())
            self.assertTrue(report["in_path"]["xray"])
            self.assertTrue(report["in_path"]["happ"])
            self.assertFalse(report["runtime_proven"])
            self.assertFalse(report["authorized"])
            self.assertIn("host_scope_unverified", report["blockers"])
            self.assertIn("isolation_unverified", report["blockers"])
            self.assertIn("netlink_tc_ifb_unverified", report["blockers"])
            self.assertNotIn("DO_NOT_ECHO", result.stdout + result.stderr)

    def test_cap_net_admin_is_effective_not_merely_bounded(self):
        from bootstrap import net_admin
        self.assertEqual((False, True), net_admin("CapEff:\t0000\nCapBnd:\t1000\n"))
        self.assertEqual((True, True), net_admin("CapEff: 1001\nCapBnd: ffff\n"))
        self.assertEqual((None, None), net_admin("CapEff: broken\n"))

    def test_independent_l1_labs_and_real_stage_contents(self):
        from bootstrap import stage
        from contextlib import closing
        import sqlite3

        one = json.loads((HERE / "fixtures/l1.json").read_text())[0]
        labs = [one, dict(one, slot=3)]
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            root = Path(tmp)
            stage(labs, root)
            self.assertEqual(4, len(list(root.iterdir())))
            owners = set()
            for path in root.glob("*/*/fixture.db"):
                node = json.loads((path.parent / "node.json").read_text())
                with closing(sqlite3.connect(path)) as conn:
                    owner, = conn.execute("SELECT owner FROM fixture").fetchone()
                self.assertEqual(node["id"], owner)
                owners.add(owner)
            self.assertEqual(8, len(owners))
            with self.assertRaises(FileExistsError):
                stage(labs, root)


if __name__ == "__main__":
    unittest.main()
