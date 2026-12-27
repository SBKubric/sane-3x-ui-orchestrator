"""Converge panel TLS files on the managed host. Only a change flag leaves the host."""

import argparse
import ipaddress
import json
import os
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PEM = serialization.Encoding.PEM


def parse_sans(items):
    if not isinstance(items, list) or not items:
        raise ValueError('expected a non-empty SAN list')
    names = []
    for item in items:
        kind, _, value = str(item).partition(':')
        if not value or any(c.isspace() or not c.isprintable() for c in value):
            raise ValueError('invalid SAN')
        if kind == 'IP':
            try:
                names.append(x509.IPAddress(ipaddress.ip_address(value)))
            except ValueError:
                raise ValueError('invalid IP SAN') from None
        elif kind == 'DNS':
            names.append(x509.DNSName(value))
        else:
            raise ValueError('expected IP or DNS SAN')
    return x509.SubjectAlternativeName(names)


def read_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f'{path} must be a regular file with one link')
    return path.read_bytes(), info


def private_key(data):
    if data is None:
        return ec.generate_private_key(ec.SECP256R1())
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError('cannot read existing panel private key; refusing replacement') from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('expected a P-256 private key; refusing replacement')
    return key


def matches(data, public, subject, sans, now, *, csr):
    if not data:
        return False
    try:
        doc = x509.load_pem_x509_csr(data) if csr else x509.load_pem_x509_certificate(data)
        ca = doc.extensions.get_extension_for_class(x509.BasicConstraints)
        actual = doc.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        if (doc.subject != subject or doc.public_key().public_numbers() != public.public_numbers()
                or not ca.critical or ca.value != x509.BasicConstraints(ca=True, path_length=None)
                or set(actual.value) != set(sans)):
            return False
        if csr:
            return doc.is_signature_valid
        if doc.issuer != subject:
            return False
        public.verify(doc.signature, doc.tbs_certificate_bytes, ec.ECDSA(doc.signature_hash_algorithm))
        if hasattr(doc, 'not_valid_before_utc'):
            return doc.not_valid_before_utc <= now < doc.not_valid_after_utc
        # Ubuntu 22.04 and Debian 12 ship the older, naive UTC API.
        return doc.not_valid_before <= now.replace(tzinfo=None) < doc.not_valid_after
    except (ValueError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound, x509.DuplicateExtension):
        return False


def install(path, data, info, mode, check):
    if data is None and (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) == (mode, os.geteuid(), os.getegid()):
        return False
    if check:
        return True
    if data is None:
        os.chown(path, os.geteuid(), os.getegid())
        path.chmod(mode)
        return True
    # Create privately next to the destination; never truncate a working PEM in place.
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return True


def converge(args):
    paths = (args.key, args.csr, args.cert)
    if any(not p.is_absolute() for p in paths) or len({p.resolve() for p in paths}) != 3:
        raise ValueError('expected three distinct absolute TLS paths')
    if args.days < 1:
        raise ValueError('expected a positive certificate lifetime')
    sans = parse_sans(json.loads(args.sans))
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, args.name)])
    (raw, ki), (csr, ri), (cert, ci) = map(read_file, paths)
    key = private_key(raw)
    public = key.public_key()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=args.days)

    def extensions(builder):
        return (builder.subject_name(subject).add_extension(sans, critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))

    new_key = new_csr = new_cert = None
    if raw is None:
        new_key = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    if not matches(csr, public, subject, sans, now, csr=True):
        new_csr = extensions(x509.CertificateSigningRequestBuilder()).sign(key, hashes.SHA256()).public_bytes(PEM)
    if not matches(cert, public, subject, sans, now, csr=False):
        new_cert = (extensions(x509.CertificateBuilder()).issuer_name(subject).public_key(public)
                    .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(expires)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                    .sign(key, hashes.SHA256()).public_bytes(PEM))
    changed = install(args.key, new_key, ki, 0o600, args.check)
    changed |= install(args.csr, new_csr, ri, 0o600, args.check)
    changed |= install(args.cert, new_cert, ci, 0o644, args.check)
    return changed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('key', 'csr', 'cert'):
        parser.add_argument(field, type=Path)
    parser.add_argument('name')
    parser.add_argument('sans')
    parser.add_argument('days', type=int)
    parser.add_argument('--check', action='store_true')
    try:
        print('changed' if converge(parser.parse_args()) else 'unchanged')
    except (OSError, ValueError, OverflowError) as error:
        parser.error(str(error))
