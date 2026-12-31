"""Local synthetic controls only. Never invoke a staged or installed file."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
import uuid

import yaml


PLAY = Path(__file__).resolve().with_name('install.yml')
OUTPUTS = {'x-ui': 0o500, 'bin/xray-linux-amd64': 0o500, 'bin/geoip.dat': 0o400}


class PlayContract(unittest.TestCase):
    def test_only_local_file_operations(self):
        play, = yaml.safe_load(PLAY.read_text())
        expected = dict(hosts='l0_panel', connection='local', become=False,
                        gather_facts=False, any_errors_fatal=True)
        self.assertEqual({key: play[key] for key in expected}, expected)
        self.assertEqual(set(play), {*expected, 'name', 'module_defaults', 'tasks'})
        actions = {'ansible.builtin.' + name for name in ('assert', 'stat', 'find', 'file', 'copy')}
        fields = {'name', 'loop', 'loop_control', 'register', 'vars', 'failed_when'}
        for task in play['tasks']:
            self.assertEqual(len(actions.intersection(task)), 1)
            self.assertFalse(task.keys() - actions - fields)
            if 'ansible.builtin.copy' in task:
                copy = task['ansible.builtin.copy']
                self.assertIs(copy['remote_src'], True)
                self.assertIs(copy['force'], False)
                self.assertNotIn('validate', copy)

    def test_sha256_before_writes_and_after_copy(self):
        play, = yaml.safe_load(PLAY.read_text())
        phases = []
        for task in play['tasks']:
            check = task.get('ansible.builtin.stat', {})
            if check.get('get_checksum'):
                self.assertEqual(check['checksum_algorithm'], 'sha256')
                phases.append('hash')
            elif 'ansible.builtin.file' in task:
                phases.append('mkdir')
            elif 'ansible.builtin.copy' in task:
                phases.append('copy')
            elif 'item.stat.checksum == l0_artifacts[item.item.name]' in task.get('ansible.builtin.assert', {}).get('that', []):
                phases.append('verify')
        self.assertEqual(phases, ['hash', 'verify', 'mkdir', 'copy', 'hash', 'verify'])


class LocalInstall(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0, 'use an unprivileged user')
        self.runner = shutil.which('ansible-playbook')
        if not self.runner:
            self.skipTest('ansible-playbook unavailable; installation NOT verified')
        scratch = Path(os.environ['TMPDIR']).resolve(strict=True)
        self.assertNotIn(PLAY.parents[3], [scratch, *scratch.parents])
        tmp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.root = self.home / ('l0-panel-' + uuid.uuid4().hex)
        self.stage = self.root / 'stage'
        self.app = self.root / 'app'
        self.root.mkdir(0o700)
        self.stage.mkdir(0o700)
        self.pins = {}
        for dest in OUTPUTS:
            name = Path(dest).name
            data = b'\x00synthetic fixture: ' + name.encode()
            src = self.stage / name
            src.write_bytes(data)
            src.chmod(0o600)
            self.pins[name] = hashlib.sha256(data).hexdigest()
        self.inputs = {'l0_root': str(self.root), 'l0_artifacts': self.pins}
        work = self.root / '.work'
        work.mkdir(0o700)
        cfg = work / 'ansible.cfg'
        cfg.touch(mode=0o600)
        # The controller's multiprocessing socket needs a short private path.
        self.env = dict(PATH='/usr/bin:/bin', LANG='C.UTF-8', HOME=str(self.home),
                        ANSIBLE_HOME=str(work / 'ansible'), TMPDIR=str(self.home),
                        ANSIBLE_CONFIG=str(cfg), ANSIBLE_REMOTE_TEMP=str(work / 'remote'),
                        ANSIBLE_PYTHON_INTERPRETER='/usr/bin/python3',
                        ANSIBLE_PIPELINING='true', PYTHONDONTWRITEBYTECODE='1')

    def run_play(self, *args):
        self.assertTrue(PLAY.is_file(), 'missing L0 install.yml')
        return subprocess.run(
            [self.runner, '-i', 'l0_panel,', '-c', 'local', *args,
             '-e', json.dumps(self.inputs), str(PLAY)],
            env=self.env, cwd=self.home, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=60)

    def reject(self, reason, *args):
        existed = os.path.lexists(self.app)
        result = self.run_play(*args)
        self.assertNotEqual(result.returncode, 0, 'unexpected success')
        self.assertTrue(reason in result.stdout, result.stdout[-1200:])
        self.assertNotIn('L0 files verified', result.stdout)
        self.assertRegex(result.stdout, r'changed=0\s+unreachable=0\s+failed=1')
        self.assertEqual(os.path.lexists(self.app), existed)

    def test_check_mode(self):
        self.reject('L0 requires one local host', '--check')

    def test_multiple_local_aliases(self):
        self.reject('L0 requires one local host', '-i', 'another_local_alias,')

    def test_pin_set(self):
        for pins in (list(self.pins), {'x-ui': self.pins['x-ui']},
                     {**self.pins, '../extra': 'a' * 64}):
            with self.subTest(pins=pins):
                self.inputs['l0_artifacts'] = pins
                self.reject('Invalid L0 artifact set')

    def test_pin_format(self):
        for pin in ('A' * 64, '0' * 63, 23):
            with self.subTest(pin=pin):
                self.pins['geoip.dat'] = pin
                self.reject('Invalid L0 digest')

    def test_corrupt_last_file_does_not_create_app(self):
        (self.stage / 'geoip.dat').write_bytes(b'changed')
        self.reject('Invalid L0 staged artifact')

    def test_root_boundary(self):
        alias = self.home / ('l0-panel-' + uuid.uuid4().hex)
        alias.symlink_to(self.root)
        for root in (self.root.name, self.home / ('l0-panel-' + 'A' * 32),
                     self.root / '..' / self.root.name, alias):
            with self.subTest(root=root):
                self.inputs['l0_root'] = str(root)
                self.reject('Invalid L0 root')

    def test_outside_temporary_home(self):
        other = self.home / 'separate-home'
        other.mkdir(0o700)
        self.env['HOME'] = str(other)
        self.reject('Invalid L0 root')

    def test_directory_permissions(self):
        for directory in (self.root, self.stage):
            with self.subTest(directory=directory.name):
                directory.chmod(0o750)
                self.reject('Invalid L0 input directory')
                directory.chmod(0o700)

    def test_stage_symlink(self):
        elsewhere = self.stage.rename(self.home / 'elsewhere')
        self.stage.symlink_to(elsewhere)
        self.reject('Invalid L0 input directory')

    def test_source_links_outside_root(self):
        source = self.stage / 'x-ui'
        outside = source.rename(self.home / 'outside')
        for link in (os.link, os.symlink):
            with self.subTest(link=link.__name__):
                link(outside, source)
                self.reject('Invalid L0 staged file')
                self.assertEqual(outside.stat().st_mode, stat.S_IFREG | 0o600)
                source.unlink()

    def test_source_not_private(self):
        (self.stage / 'x-ui').chmod(0o640)
        self.reject('Invalid L0 staged file')

    def test_missing_and_nonregular_source(self):
        source = self.stage / 'geoip.dat'
        source.unlink()
        self.reject('Invalid L0 stage entries')
        os.mkfifo(source, mode=0o600)
        self.reject('Invalid L0 staged file')

    def test_dangling_app_link(self):
        outside = self.home / 'absent'
        self.app.symlink_to(outside)
        self.reject('L0 app already exists')
        self.assertEqual(self.app.readlink(), outside)
        self.assertFalse(outside.exists())

    def test_extra_hidden_stage_entry(self):
        (self.stage / '.extra').symlink_to(self.home)
        self.reject('Invalid L0 stage entries')

    def test_invalid_digest_with_final_newline(self):
        self.pins['geoip.dat'] = 'f' * 63 + '\n'
        self.reject('Invalid L0 digest')

    def test_fresh_layout(self):
        result = self.run_play()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.count('L0 files verified'), 1)
        self.assertRegex(result.stdout, r'unreachable=0\s+failed=0\s+skipped=0')
        self.assertEqual(list(self.home.iterdir()), [self.root])
        self.assertEqual({str(p.relative_to(self.app)) for p in self.app.rglob('*')},
                         {'bin', *OUTPUTS})
        for subdir in (self.app, self.app / 'bin'):
            self.assertEqual(subdir.lstat().st_mode, stat.S_IFDIR | 0o700)
        for dest, mode in OUTPUTS.items():
            target = self.app / dest
            meta = target.lstat()
            self.assertEqual(meta.st_mode, stat.S_IFREG | mode)
            self.assertEqual(meta.st_uid, os.geteuid())
            self.assertEqual(meta.st_nlink, 1)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(),
                             self.pins[target.name])
            source = self.stage / target.name
            self.assertEqual(source.read_bytes(), target.read_bytes())
            self.assertEqual(source.lstat().st_mode, stat.S_IFREG | 0o600)
        snapshot = {name: (self.app / name).stat().st_ctime_ns for name in OUTPUTS}
        self.reject('L0 app already exists')
        self.assertEqual(snapshot, {name: (self.app / name).stat().st_ctime_ns for name in OUTPUTS})


if __name__ == '__main__':
    unittest.main()
