"""Local TLS lifecycle and a real ansible-core role run; no packages or services changed."""

import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'roles/panel/files/panel_tls.py'
IP = '192.0.2.1'


class PanelTLS(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.key, self.csr, self.cert = self.paths = [self.work / ('panel.' + ext) for ext in ('key', 'csr', 'crt')]

    def generate(self, ip=IP, sans=None, check=False, fail=False):
        args = [sys.executable, HELPER, self.key, self.csr, self.cert, ip,
                json.dumps(sans if sans is not None else ['IP:' + ip, 'IP:127.0.0.1']), '3650']
        result = subprocess.run(args + (['--check'] if check else []), capture_output=True, text=True)
        self.assertNotIn('PRIVATE KEY', result.stdout + result.stderr)
        if fail:
            self.assertNotEqual(result.returncode, 0)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def snapshot(self):
        return [(p.stat().st_mtime_ns, p.read_bytes()) for p in self.paths]

    def test_issue_repeat_readdress_and_repair(self):
        self.assertEqual(self.generate(check=True), 'changed')
        self.assertFalse(any(p.exists() for p in self.paths))
        self.assertEqual(self.generate(), 'changed')
        key = serialization.load_pem_private_key(self.key.read_bytes(), None)
        self.assertIsInstance(key.curve, ec.SECP256R1)
        csr = x509.load_pem_x509_csr(self.csr.read_bytes())
        cert = x509.load_pem_x509_certificate(self.cert.read_bytes())
        self.assertTrue(csr.is_signature_valid)
        self.assertEqual(cert.issuer, cert.subject)
        self.assertEqual(cert.subject.rfc4514_string(), 'CN=' + IP)
        for doc in (csr, cert):
            self.assertEqual(doc.public_key().public_numbers(), key.public_key().public_numbers())
            ca = doc.extensions.get_extension_for_class(x509.BasicConstraints)
            self.assertTrue(ca.critical and ca.value.ca)
        before = self.snapshot()
        self.assertEqual(self.generate(sans=['IP:127.0.0.1', 'IP:' + IP]), 'unchanged')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.generate('192.0.2.2', check=True), 'changed')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.generate('192.0.2.2'), 'changed')
        after = self.snapshot()
        self.assertEqual(before[0], after[0])
        self.assertNotEqual(before[1:], after[1:])
        for ip in ('192.0.2.2', '127.0.0.1'):
            subprocess.run(['openssl', 'verify', '-check_ss_sig', '-CAfile', self.cert, '-verify_ip', ip, self.cert],
                           check=True, capture_output=True)
        self.key.chmod(0o644)
        self.csr.unlink()
        self.assertEqual(self.generate('192.0.2.2'), 'changed')
        self.assertEqual(after[2], self.snapshot()[2])
        self.assertEqual([stat.S_IMODE(p.stat().st_mode) for p in self.paths], [0o600, 0o600, 0o644])
        self.assertEqual(self.generate('192.0.2.2'), 'unchanged')

    def test_dns_and_ipv6_sans(self):
        sans = ['IP:' + IP, 'IP:2001:db8::1', 'DNS:panel.example']
        self.generate(sans=sans)
        self.assertEqual(self.generate(sans=sans), 'unchanged')
        cert = x509.load_pem_x509_certificate(self.cert.read_bytes())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(names.get_values_for_type(x509.DNSName), ['panel.example'])
        self.assertIn('2001:db8::1', [str(ip) for ip in names.get_values_for_type(x509.IPAddress)])

    def test_expired_or_missing_leaf_keeps_identity(self):
        self.generate()
        before = self.snapshot()
        key = serialization.load_pem_private_key(self.key.read_bytes(), None)
        cert = x509.load_pem_x509_certificate(self.cert.read_bytes())
        now = datetime.now(timezone.utc)
        expired = (x509.CertificateBuilder().subject_name(cert.subject).issuer_name(cert.issuer)
                   .public_key(key.public_key()).serial_number(1).not_valid_before(now - timedelta(days=2))
                   .not_valid_after(now - timedelta(days=1)))
        for ext in cert.extensions:
            expired = expired.add_extension(ext.value, ext.critical)
        self.cert.write_bytes(expired.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        self.assertEqual(self.generate(), 'changed')
        self.assertEqual(self.generate(), 'unchanged')
        self.cert.unlink()
        self.assertEqual(self.generate(), 'changed')
        self.assertEqual(self.snapshot()[:2], before[:2])

    def test_reject_bad_inputs_before_writing(self):
        self.generate()
        before = self.snapshot()
        self.assertIn('SAN', self.generate(sans=['IP:not-an-ip'], fail=True))
        self.assertEqual(self.snapshot(), before)
        self.key.write_bytes(b'not a key')
        self.assertIn('private key', self.generate(fail=True))
        self.assertEqual(self.key.read_bytes(), b'not a key')
        self.key.unlink()
        target = self.work / 'unrelated'
        target.write_bytes(b'untouched')
        self.key.symlink_to(target)
        self.assertIn('regular file', self.generate(fail=True))
        self.assertEqual(target.read_bytes(), b'untouched')
        self.key.unlink()
        self.key.symlink_to(self.cert)
        self.assertIn('distinct', self.generate(fail=True))
        self.assertEqual(self.cert.read_bytes(), before[2][1])

    def test_role_without_external_collections(self):
        # Import (not include) the tasks so missing modules fail while parsing.
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(self.work / 'empty'),
                       ANSIBLE_COLLECTIONS_SCAN_SYS_PATH='false', ANSIBLE_CONFIG=str(ROOT / 'ansible.cfg'))
            params = dict(panel_tls_dir=str(self.work), panel_public_ip=IP,
                          panel_port=listener.getsockname()[1], panel_restart_command=['true'],
                          panel_tls_python=sys.executable, ansible_remote_tmp=str(self.work / 'ansible-tmp'),
                          ansible_python_interpreter=sys.executable)
            command = ['ansible-playbook', '-i', 'tls_fixture,', '-c', 'local', 'tests/panel/tls.yml',
                       '--start-at-task', 'panel : Ensure panel TLS material', '-e', json.dumps(params)]
            for changed in (True, False):
                run = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual('RUNNING HANDLER [panel : Restart panel]' in run.stdout, changed, run.stdout)
                self.assertTrue(all(path.is_file() for path in self.paths))
                if not changed:
                    self.assertRegex(run.stdout, r'changed=0\s')


if __name__ == '__main__':
    unittest.main()
