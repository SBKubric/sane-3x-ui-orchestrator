import hashlib
import io
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[2]
KIT = REPO / "tools/lab_kit/kit.py"
REPORT = "tools/lab_readiness/report.py"
BOOTSTRAP = "tests/lab/bootstrap.py"
GUIDE = "OPERATOR.ru.md"
MANIFEST = "SHA256SUMS"
ARCHIVE = "o88-lab-readiness.zip"
PAYLOAD = (GUIDE, BOOTSTRAP, REPORT)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class KitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="o88-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "checkout"
        self.output = self.new_private_dir("output")
        tool_dir = self.new_private_dir("tool")
        self.tool = tool_dir / KIT.name
        shutil.copyfile(KIT, self.tool)
        shutil.copyfile(KIT.with_name(GUIDE), self.tool.with_name(GUIDE))
        for name in (BOOTSTRAP, REPORT):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / name, target)
        (self.source / "excluded.txt").write_bytes(b"not part of the kit")

    def new_private_dir(self, name):
        path = self.root / name
        path.mkdir(mode=0o700)
        return path

    def cli(self, *args, cwd=None):
        return subprocess.run(
            [sys.executable, "-IB", str(self.tool), *map(str, args)],
            cwd=self.root if cwd is None else cwd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def build(self, output=None):
        if output is None:
            output = self.output
        result = self.cli("build", "--source-root", self.source, "--output-dir", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = output / ARCHIVE
        self.assertEqual(result.stdout, f"{digest(archive.read_bytes())}  {ARCHIVE}\n")
        return archive

    def test_build_only_fixed_payload_and_exact_bytes(self):
        result = self.cli("build", "--output-dir", self.output, cwd=self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.output / ARCHIVE
        self.assertEqual(result.stdout, f"{digest(archive.read_bytes())}  {ARCHIVE}\n")
        self.assertEqual({p.name for p in self.output.iterdir()}, {ARCHIVE})
        with zipfile.ZipFile(archive) as kit:
            self.assertEqual(kit.namelist(), [*PAYLOAD, MANIFEST])
            self.assertIsNone(kit.testzip())
            for name in PAYLOAD:
                original = (
                    self.tool.with_name(GUIDE) if name == GUIDE else self.source / name
                )
                self.assertEqual(kit.read(name), original.read_bytes())
            self.assertEqual(
                kit.read(MANIFEST),
                "".join(
                    f"{digest(kit.read(name))}  {name}\n" for name in PAYLOAD
                ).encode("ascii"),
            )

    def verify(self, archive, expected=None):
        if expected is None:
            expected = digest(archive.read_bytes())
        return self.cli("verify", archive, "--sha256", expected)

    def changed_archive(self, *, change=None, remove=None, add=None, duplicate=False):
        archive = self.build()
        with zipfile.ZipFile(archive) as kit:
            entries = [
                (member, kit.read(member))
                for member in kit.infolist()
                if member.filename != remove
            ]
        if change:
            name, data = change
            entries = [
                (member, data if name == member.filename else original)
                for member, original in entries
            ]
        with zipfile.ZipFile(archive, "w") as kit:
            for member, data in entries:
                kit.writestr(member, data)
            if add:
                kit.writestr(add, b"unexpected")
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    kit.writestr(BOOTSTRAP, b"unexpected duplicate")
        return archive

    def test_verify_requires_original_archive_digest(self):
        archive = self.build()
        self.assertEqual(self.verify(archive).returncode, 0)
        failed = self.verify(archive, "0" * 64)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("SHA-256 архива", failed.stderr)

    def test_verify_rejects_malformed_digest_before_reading_archive(self):
        failed = self.verify(self.root / "nonexistent.zip", "A" * 64)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("ожидается SHA-256 архива", failed.stderr)

    def test_verify_rejects_bad_zip_even_with_updated_outer_digest(self):
        archive = self.build()
        data = archive.read_bytes()
        marker = self.tool.with_name(GUIDE).read_bytes()
        self.assertEqual(data.count(marker), 1)
        archive.write_bytes(data.replace(marker, b"x" + marker[1:]))  # bad CRC
        failed = self.verify(archive)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("повреждённый ZIP", failed.stderr)

    def archive_with_shifted_central_directory(self):
        archive = self.build()
        data = bytearray(archive.read_bytes())
        eocd = len(data) - 22  # The canonical fixture has no ZIP comment.
        self.assertEqual(data[eocd : eocd + 4], b"PK\x05\x06")
        field = eocd + 16  # EOCD central-directory offset, little-endian uint32.
        offset = int.from_bytes(data[field : field + 4], "little")
        self.assertEqual(data[offset : offset + 4], b"PK\x01\x02")
        data[field : field + 4] = (offset + 1).to_bytes(4, "little")
        archive.write_bytes(data)
        return archive

    def test_verify_refuses_shifted_central_directory_with_matching_digest(self):
        failed = self.verify(self.archive_with_shifted_central_directory())
        self.assertEqual(failed.returncode, 2, failed.stderr)
        self.assertEqual(failed.stdout, "")
        self.assertEqual(failed.stderr, "Ошибка O88: повреждённый ZIP\n")

    def test_verify_rejects_missing_member(self):
        failed = self.verify(self.changed_archive(remove=BOOTSTRAP))
        self.assertEqual(failed.returncode, 2)
        self.assertIn("нет обязательных файлов", failed.stderr)

    def test_verify_rejects_extra_member(self):
        failed = self.verify(self.changed_archive(add="../unexpected.txt"))
        self.assertEqual(failed.returncode, 2)
        self.assertIn("лишние или повторяющиеся файлы", failed.stderr)

    def test_verify_rejects_duplicate_member(self):
        failed = self.verify(self.changed_archive(duplicate=True))
        self.assertEqual(failed.returncode, 2)
        self.assertIn("лишние или повторяющиеся файлы", failed.stderr)

    def test_verify_rejects_changed_member_with_valid_zip_crc(self):
        failed = self.verify(self.changed_archive(change=(GUIDE, b"edited")))
        self.assertEqual(failed.returncode, 2)
        self.assertIn("содержимое не совпадает с SHA256SUMS", failed.stderr)

    def test_verify_rejects_changed_source_even_with_matching_manifest(self):
        archive = self.build()
        original_digest = digest((self.source / REPORT).read_bytes()).encode("ascii")
        changed = b"not the reviewed source"
        replacement_digest = digest(changed).encode("ascii")
        with zipfile.ZipFile(archive) as kit:
            entries = [(member, kit.read(member)) for member in kit.infolist()]
        with zipfile.ZipFile(archive, "w") as kit:
            for entry, data in entries:
                if entry.filename == REPORT:
                    data = changed
                elif entry.filename == MANIFEST:
                    self.assertIn(original_digest, data)
                    data = data.replace(original_digest, replacement_digest)
                kit.writestr(entry, data)
        failed = self.verify(archive)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("исходник не совпадает с проверенным", failed.stderr)

    def test_verify_rejects_symlink_entry_even_with_expected_name_and_data(self):
        archive = self.build()
        with zipfile.ZipFile(archive) as kit:
            entries = [(member, kit.read(member)) for member in kit.infolist()]
        with zipfile.ZipFile(archive, "w") as kit:
            for entry, data in entries:
                if entry.filename == REPORT:
                    entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                kit.writestr(entry, data)
        failed = self.verify(archive)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("недопустимый тип или метаданные записи ZIP", failed.stderr)

    def test_verify_rejects_extra_bytes_outside_zip_members(self):
        archive = self.build()
        archive.write_bytes(archive.read_bytes() + b"unexpected trailer")
        failed = self.verify(archive)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("неканонический ZIP", failed.stderr)

    def test_build_is_deterministic_despite_source_metadata_changes(self):
        first = self.build().read_bytes()
        source = self.source / REPORT
        source.chmod(0o755)
        os.utime(source, (123456789, 123456789))
        self.assertEqual(
            self.build(self.new_private_dir("other-output")).read_bytes(), first
        )

    def test_existing_archive_is_not_clobbered_and_siblings_are_preserved(self):
        archive = self.build()
        before = archive.read_bytes()
        sibling = self.output / ".o88-build-keep"
        sibling.mkdir()
        (sibling / "keep").write_bytes(b"not owned by this invocation")
        failed = self.cli(
            "build", "--source-root", self.source, "--output-dir", self.output
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("архив уже существует", failed.stderr)
        self.assertEqual(archive.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
        self.assertEqual(
            {p.name for p in self.output.iterdir()}, {ARCHIVE, sibling.name}
        )
        self.assertEqual(
            (sibling / "keep").read_bytes(), b"not owned by this invocation"
        )

    def test_build_rejects_changed_reviewed_source(self):
        (self.source / REPORT).write_bytes(b"changed source")
        failed = self.cli(
            "build", "--source-root", self.source, "--output-dir", self.output
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("исходник не совпадает с проверенным", failed.stderr)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_build_does_not_take_guide_from_source_override(self):
        extra_guide = self.source / "tools/lab_kit" / GUIDE
        extra_guide.parent.mkdir()
        extra_guide.write_bytes(b"not the operator guide")
        with zipfile.ZipFile(self.build()) as kit:
            self.assertEqual(kit.read(GUIDE), self.tool.with_name(GUIDE).read_bytes())

    def test_build_refuses_symlink_even_with_exact_reviewed_bytes(self):
        link = self.source / REPORT
        target = self.root / "real.py"
        link.rename(target)
        link.symlink_to(target)
        failed = self.cli(
            "build", "--source-root", self.source, "--output-dir", self.output
        )
        self.assertEqual(failed.returncode, 2)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_build_input_fifo_is_rejected_without_opening_it(self):
        fifo = self.source / REPORT
        fifo.unlink()
        os.mkfifo(fifo)
        kit = runpy.run_path(str(self.tool))
        with patch.object(os, "open", side_effect=AssertionError("must not open FIFO")):
            with self.assertRaisesRegex(kit["KitError"], "ожидается обычный файл"):
                kit["read_regular"](fifo)

    def test_build_refuses_missing_reviewed_source(self):
        (self.source / BOOTSTRAP).unlink()
        failed = self.cli(
            "build", "--source-root", self.source, "--output-dir", self.output
        )
        self.assertEqual(failed.returncode, 2)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_build_refuses_output_symlink_without_replacing_it(self):
        archive = self.output / ARCHIVE
        target = self.root / "absent"
        archive.symlink_to(target)
        failed = self.cli(
            "build", "--source-root", self.source, "--output-dir", self.output
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("архив уже существует", failed.stderr)
        self.assertEqual(archive.readlink(), target)
        self.assertFalse(target.exists())

    def unpack(self, archive, parent):
        result = self.cli(
            "unpack",
            archive,
            "--sha256",
            digest(archive.read_bytes()),
            "--stage-parent",
            parent,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return Path(result.stdout.strip())

    def test_unpack_is_private_and_never_reuses_existing_stage(self):
        archive = self.build()
        parent = self.new_private_dir("stages")
        stage = self.unpack(archive, parent)
        repeat = self.unpack(archive, parent)
        self.assertEqual({stage, repeat}, set(parent.iterdir()))
        self.assertNotEqual(stage, repeat)
        for root in (stage, repeat):
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertEqual(
                {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()},
                {*PAYLOAD, MANIFEST},
            )
            with zipfile.ZipFile(archive) as kit:
                for path in root.rglob("*"):
                    self.assertFalse(path.is_symlink())
                    if path.is_dir():
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                    else:
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                        self.assertEqual(
                            path.read_bytes(),
                            kit.read(path.relative_to(root).as_posix()),
                        )

    def test_unpack_requires_private_parent(self):
        archive = self.build()
        parent = self.new_private_dir("stages")
        parent.chmod(0o755)
        failed = self.cli(
            "unpack",
            archive,
            "--sha256",
            digest(archive.read_bytes()),
            "--stage-parent",
            parent,
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("с правами 0700", failed.stderr)
        self.assertEqual(list(parent.iterdir()), [])

    def test_unpack_rejects_invalid_archive_before_creating_a_stage(self):
        archive = self.changed_archive(add="../unexpected.txt")
        parent = self.new_private_dir("stages")
        failed = self.cli(
            "unpack",
            archive,
            "--sha256",
            digest(archive.read_bytes()),
            "--stage-parent",
            parent,
        )
        self.assertEqual(failed.returncode, 2)
        self.assertIn("лишние или повторяющиеся файлы", failed.stderr)
        self.assertEqual(list(parent.iterdir()), [])
        self.assertFalse((parent / "unexpected.txt").exists())

    def test_unpack_refuses_shifted_central_directory_with_matching_digest(self):
        archive = self.archive_with_shifted_central_directory()
        parent = self.new_private_dir("stages")
        failed = self.cli(
            "unpack",
            archive,
            "--sha256",
            digest(archive.read_bytes()),
            "--stage-parent",
            parent,
        )
        self.assertEqual(failed.returncode, 2, failed.stderr)
        self.assertEqual(failed.stdout, "")
        self.assertEqual(failed.stderr, "Ошибка O88: повреждённый ZIP\n")
        self.assertEqual(list(parent.iterdir()), [])

    def test_unpack_wrong_external_digest_leaves_stage_parent_unchanged(self):
        archive = self.build()
        parent = self.new_private_dir("stages")
        existing = parent / "keep.txt"
        existing.write_bytes(b"not owned by unpack")
        os.utime(parent, (123456789, 123456789))
        before = parent.stat()
        actual = digest(archive.read_bytes())
        wrong = ("1" if actual[0] == "0" else "0") + actual[1:]
        failed = self.cli(
            "unpack", archive, "--sha256", wrong, "--stage-parent", parent
        )
        self.assertEqual(failed.returncode, 2, failed.stderr)
        self.assertEqual(failed.stdout, "")
        self.assertEqual(
            failed.stderr,
            "Ошибка O88: SHA-256 архива не совпадает с контрольным значением\n",
        )
        self.assertEqual(list(parent.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b"not owned by unpack")
        self.assertEqual(parent.stat().st_mode, before.st_mode)
        self.assertEqual(parent.stat().st_mtime_ns, before.st_mtime_ns)

    def test_failed_unpack_removes_only_its_own_partial_stage(self):
        archive = self.build()
        parent = self.new_private_dir("stages")
        previous = parent / "o88-stage-keep"
        previous.mkdir(mode=0o700)
        (previous / "keep").write_bytes(b"keep")
        kit = runpy.run_path(str(self.tool))
        self.assertIn("unpack", set(kit))
        unpack = kit["unpack"]
        written = []

        def interrupted_write(path, data):
            if written:
                self.assertTrue(written[0].is_file())
                self.assertEqual(stat.S_IMODE(written[0].parent.stat().st_mode), 0o700)
                raise OSError("synthetic write failure")
            kit["write_new"](path, data)
            written.append(path)

        with patch.dict(unpack.__globals__, write_new=interrupted_write):
            with self.assertRaisesRegex(OSError, "synthetic write failure"):
                unpack(archive, digest(archive.read_bytes()), parent)
        self.assertEqual(len(written), 1)
        self.assertFalse(written[0].exists())
        self.assertEqual(list(parent.iterdir()), [previous])
        self.assertEqual((previous / "keep").read_bytes(), b"keep")

    def test_extracted_report_help_has_no_readings(self):
        stage = self.unpack(self.build(), self.new_private_dir("stages"))
        help_result = subprocess.run(
            [sys.executable, "-IB", REPORT, "--help"],
            cwd=stage,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertEqual(
            help_result.stdout, "Usage: python3 -IB tools/lab_readiness/report.py\n"
        )
        self.assertEqual(help_result.stderr, "")

    def test_extracted_report_matches_injected_readings(self):
        stage = self.unpack(self.build(), self.new_private_dir("stages"))
        report = runpy.run_path(str(stage / REPORT))

        def missing(_path):
            raise FileNotFoundError

        def unexpected(*_args):
            self.fail("unexpected adapter call")

        fake = SimpleNamespace(
            platform="linux",
            cpu_count=lambda: 7,
            statvfs=missing,
            stat=missing,
            lstat=missing,
            access=unexpected,
            read_text={
                "/proc/sys/kernel/osrelease": "6.8.9-fixture\n",
                "/proc/self/status": "CapEff:\t1000\nCapBnd:\t0\n",
                "/proc/meminfo": "MemTotal: 42 kB\nMemAvailable: 21 kB\n",
            }.__getitem__,
        )
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(report["main"]([], fake, out, err), 3)
        result = json.loads(out.getvalue())
        self.assertEqual(result["schema"], "o88-lab-readiness-v1")
        self.assertEqual(result["scope"], "current_local_view")
        self.assertIs(result["runtime_proven"], False)
        self.assertEqual(result["platform"]["logical_cpu_count"], 7)
        self.assertEqual(result["platform"]["kernel_version"], "6.8.9")
        self.assertEqual(result["memory_bytes"], {"total": 43008, "available": 21504})
        self.assertEqual(
            result["process"],
            {
                "cap_net_admin_effective": "observed",
                "cap_net_admin_bounding": "missing",
            },
        )
        self.assertEqual(err.getvalue(), "")
