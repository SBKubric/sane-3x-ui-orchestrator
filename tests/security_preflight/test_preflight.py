import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
CLI = HERE.parents[1] / "tools" / "security_preflight" / "preflight.py"
MISSING = object()


def inputs():
    return tuple(json.loads((FIXTURES / name).read_bytes()) for name in ("candidate.json", "runtime.json"))


def change(record, path, value):
    *parents, field = path.split(".")
    for key in parents:
        record = record[key]
    if value is MISSING:
        del record[field]
    else:
        record[field] = value


class CompatibilityUnitTest(unittest.TestCase):
    def test_candidate_diagnostic_order_is_not_input_order(self):
        spec = importlib.util.spec_from_file_location("s03_preflight", CLI)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        candidate, _ = inputs()
        change(candidate, "binaries.panel.arch", "arm64")
        change(candidate, "binaries.mon-client.arch", "arm64")
        original = list(gate.candidate_issues(candidate))
        self.assertEqual(len(original), 2)
        candidate["binaries"] = dict(reversed(list(candidate["binaries"].items())))
        self.assertEqual(list(gate.candidate_issues(candidate)), original)


class PreflightTest(unittest.TestCase):
    def run_gate(self, candidate=FIXTURES / "candidate.json", runtime=FIXTURES / "runtime.json"):
        proc = subprocess.run(
            [str(CLI), "--candidate", str(candidate), "--runtime", str(runtime)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.stderr, "")
        result = json.loads(proc.stdout)
        self.assertEqual(result["admission"], "denied")
        self.assertEqual(result["trust"], "unavailable")
        self.assertIn("candidate_signature_not_verified", result["trust_blockers"])
        self.assertIn("approved_pins_unavailable", result["trust_blockers"])
        self.assertIn("runtime_provenance_not_verified", result["trust_blockers"])
        return proc.returncode, result

    def run_changed(self, changes):
        candidate, runtime = inputs()
        for label, path, value in changes:
            change(candidate if label == "candidate" else runtime, path, value)
        return self.run_documents(json.dumps(candidate), json.dumps(runtime))

    def run_documents(self, candidate, runtime):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            candidate_path = Path(tmp) / "candidate.json"
            runtime_path = Path(tmp) / "runtime.json"
            for path, content in ((candidate_path, candidate), (runtime_path, runtime)):
                if isinstance(content, str):
                    path.write_text(content, encoding="utf-8")
                else:
                    path.write_bytes(content)
            return self.run_gate(candidate_path, runtime_path)

    def test_matching_fixture_is_not_admitted(self):
        code, result = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(result["compatibility"], "match")
        self.assertEqual(result["runtime_kind"], "fixture")
        self.assertEqual(result["issues"], [])

    def test_relabeling_fixture_as_observation_does_not_grant_trust(self):
        code, result = self.run_changed([("runtime", "kind", "observation")])
        self.assertEqual(code, 1)
        self.assertEqual(result["runtime_kind"], "reported_observation")
        self.assertEqual(result["compatibility"], "match")

    def test_self_asserted_signature_pins_and_trust_are_not_inputs(self):
        code, result = self.run_changed([
            ("candidate", "signature_verified", True),
            ("candidate", "approved_pins", True),
            ("runtime", "verified", True),
        ])
        self.assertEqual((code, result["compatibility"]), (2, "invalid"))
        self.assertCountEqual(result["issues"], [
            {"path": "candidate", "reason": "unknown_fields"},
            {"path": "runtime", "reason": "unknown_fields"},
        ])

    def test_incomplete_or_unknown_evidence_is_invalid(self):
        for label, path, value in (
            ("candidate", "schema", "s03-candidate-v2"),
            ("runtime", "kind", "trusted"),
            ("candidate", "binaries.panel.source_commit", "main"),
            ("candidate", "binaries.mon-client.artifact_sha256", "0" * 64),
            ("candidate", "modules.amneziawg.artifact_sha256", MISSING),
            ("candidate", "tools.awg", MISSING),
            ("runtime", "modules.amneziawg.loaded", MISSING),
            ("runtime", "modules.wireguard.loaded.build_id", None),
            ("runtime", "binaries.mon-server", MISSING),
            ("runtime", "binaries.panel-xray.binary_sha256", "unknown"),
            ("runtime", "monitoring_contract", "3"),
            ("runtime", "monitoring_contract", True),
        ):
            with self.subTest(path=path, label=label, value=value):
                code, result = self.run_changed([(label, path, value)])
                self.assertEqual((code, result["compatibility"]), (2, "invalid"))
                self.assertIn(f"{label}.{path}", {i["path"] for i in result["issues"]})

    def test_disk_only_sources_cannot_stand_in_for_runtime(self):
        for path, source in (
            ("modules.amneziawg.loaded.source", "module-file"),
            ("binaries.mon-client.source", "installed-binary"),
        ):
            with self.subTest(path=path):
                code, result = self.run_changed([("runtime", path, source)])
                self.assertEqual((code, result["compatibility"]), (2, "invalid"))
                self.assertIn(f"runtime.{path}", {i["path"] for i in result["issues"]})

    def test_candidate_document_cannot_also_serve_as_runtime(self):
        path = FIXTURES / "candidate.json"
        code, result = self.run_gate(path, path)
        self.assertEqual((code, result["compatibility"]), (2, "invalid"))
        self.assertIn("runtime.schema", {i["path"] for i in result["issues"]})

    def test_malformed_json_is_rejected_without_echoing_input(self):
        candidate, runtime = inputs()
        for label, raw in (
            ("candidate", '{"unexpected-marker": }'),
            ("candidate", json.dumps(candidate).replace('"arch": "amd64"', '"arch": "arm64", "arch": "amd64"', 1)),
            ("runtime", json.dumps(runtime).replace('"monitoring_contract": 3', '"monitoring_contract": NaN')),
            ("runtime", b"\xff"),
            ("runtime", " " * (64 * 1024 + 1)),
            ("runtime", "[" * 1200 + "]" * 1199),
        ):
            with self.subTest(label=label, input_prefix=raw[:12]):
                left, right = (raw, json.dumps(runtime)) if label == "candidate" else (json.dumps(candidate), raw)
                code, result = self.run_documents(left, right)
                self.assertEqual((code, result["compatibility"]), (2, "invalid"))
                self.assertEqual(result["issues"], [{"path": label, "reason": "unreadable_or_invalid_json"}])

    def test_deep_array_is_denied_even_when_the_decoder_accepts_it(self):
        # Balanced brackets are valid JSON. The decoder depth limit varies
        # between Python versions; a parsed array still fails the object schema.
        raw = "[" * 1200 + "]" * 1200
        candidate, _ = inputs()
        schema_error = [{"path": "runtime", "reason": "expected_object"}]
        depth_error = [{"path": "runtime", "reason": "unreadable_or_invalid_json"}]
        for document, allowed in (("[]", [schema_error]), (raw, [schema_error, depth_error])):
            with self.subTest(length=len(document)):
                code, result = self.run_documents(json.dumps(candidate), document)
                self.assertEqual((code, result["compatibility"]), (2, "invalid"))
                self.assertIn(result["issues"], allowed)
                self.assertNotIn(raw, json.dumps(result))

    def test_missing_and_non_regular_runtime_inputs_fail_closed(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            root = Path(tmp)
            fifo, symlink = root / "fifo", root / "link.json"
            os.mkfifo(fifo)
            symlink.symlink_to(FIXTURES / "runtime.json")
            for path in (root, root / "missing.json", fifo, symlink):
                with self.subTest(input_name=path.name):
                    code, result = self.run_gate(runtime=path)
                    self.assertEqual((code, result["compatibility"]), (2, "invalid"))
                    self.assertEqual(result["issues"], [{"path": "runtime", "reason": "unreadable_or_invalid_json"}])

    def test_equal_but_incompatible_claims_do_not_match(self):
        for path, value in (
            ("platform.distro", "unknown"),
            ("platform.distro_version", "12"),
            ("platform.arch", "riscv64"),
            ("platform.kernel_package", "linux-image-other"),
            ("monitoring_contract", 4),
            ("binaries.panel.arch", "arm64"),
            ("binaries.mon-client.source_commit", "a" * 40),
            ("binaries.mon-client.version", "0.0.1-fixture-monitoring"),
            ("modules.amneziawg.vermagic", "0.0.1-other-amd64 SMP mod_unload"),
            ("modules.wireguard.package_version", "0.0.1-fixture1"),
            ("tools.awg.package", "wireguard-tools"),
        ):
            with self.subTest(path=path):
                candidate, runtime = inputs()
                *parents, field = path.split(".")
                left, right = candidate, runtime
                for key in parents:
                    left, right = left[key], right[key]
                if path.startswith("modules."):
                    right = right["installed"]
                left[field] = value
                if field in right:
                    right[field] = value
                code, result = self.run_documents(json.dumps(candidate), json.dumps(runtime))
                self.assertEqual(code, 1)
                self.assertEqual(result["compatibility"], "mismatch")
                self.assertIn(f"candidate.{path}", {i["path"] for i in result["issues"]})

    def test_matching_disk_does_not_hide_old_boot_or_loaded_modules(self):
        for path, value in (
            ("platform.booted_kernel_release", "0.0.1-old-amd64"),
            ("modules.amneziawg.loaded.build_id", "f" * 40),
            ("modules.wireguard.loaded.build_id", "f" * 40),
        ):
            with self.subTest(path=path):
                code, result = self.run_changed([("runtime", path, value)])
                self.assertEqual(code, 1)
                self.assertEqual(result["compatibility"], "mismatch")
                self.assertIn(f"runtime.{path}", {i["path"] for i in result["issues"]})

    def test_observed_package_binary_version_and_digest_must_match(self):
        for path, value in (
            ("platform.arch", "arm64"),
            ("platform.kernel_package_version", "0.0.1-old"),
            ("monitoring_contract", 2),
            ("binaries.panel-xray.version", "0.0.1-old"),
            ("binaries.mon-client-xray.binary_sha256", "f" * 64),
            ("binaries.mon-server.version", "0.0.1-old"),
            ("binaries.mon-client.binary_sha256", "f" * 64),
            ("modules.amneziawg.installed.vermagic", "0.0.0-fixture-amd64 SMP"),
            ("modules.wireguard.installed.module_sha256", "f" * 64),
            ("tools.wg.package_version", "0.0.1-old"),
        ):
            with self.subTest(path=path):
                code, result = self.run_changed([("runtime", path, value)])
                self.assertEqual(code, 1)
                self.assertEqual(result["compatibility"], "mismatch")
                self.assertIn(f"runtime.{path}", {i["path"] for i in result["issues"]})

if __name__ == "__main__":
    unittest.main()
