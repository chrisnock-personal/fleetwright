"""
tls.py
~~~~~~
FleetWright's HTTPS certificate.

On first start a self-signed certificate is generated, naming the host in
FLEETWRIGHT_PUBLIC_URL plus FLEETWRIGHT_TLS_NAMES. An admin can upload their
own certificate and key under Settings → HTTPS; the previous pair is kept
as *.prev and restored if the new one won't load.

The private key is stored encrypted with a key derived from FLEETWRIGHT_SECRET_KEY,
and uvicorn decrypts it at start-up (see key_password).

Agents trust the exact certificate they were enrolled with (it's their trust
anchor), plus the system CAs. When the certificate changes, connected agents
are sent the new one first over their existing, already-trusted connection.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import config, security

CERT = "cert.pem"
KEY = "key.pem"


class UndecryptableKey(Exception):
    """The HTTPS key on disk opens with none of the known FLEETWRIGHT_SECRET_KEY values."""


def key_password(key: str | None = None) -> str:
    """The password the HTTPS key is encrypted with, derived from FLEETWRIGHT_SECRET_KEY the
    same way as the other stored secrets. Uvicorn decrypts the key with it at start-up, so
    no plaintext copy of the key is ever written to disk."""
    return security.derived("tls-key", key).hex()


def _encrypt_key(key, password: str) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password.encode()))


def tls_dir() -> Path:
    return Path(config.TLS_DIR)


def cert_path() -> Path:
    return tls_dir() / CERT


def key_path() -> Path:
    return tls_dir() / KEY


def names() -> list[str]:
    out = []
    host = urlsplit(config.PUBLIC_URL).hostname
    if host:
        out.append(host)
    out += [n.strip() for n in config.TLS_NAMES.split(",") if n.strip()]
    # Not socket.gethostname(): in a container that's just the container ID.
    out += ["localhost", "127.0.0.1"]
    seen, uniq = set(), []
    for n in out:
        if n.lower() not in seen:
            seen.add(n.lower())
            uniq.append(n)
    return uniq


def generate_self_signed(extra_names: Optional[list[str]] = None) -> None:
    all_names = names() + [n for n in (extra_names or []) if n]
    key = ec.generate_private_key(ec.SECP256R1())
    sans: list[x509.GeneralName] = []
    for n in dict.fromkeys(all_names):
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            sans.append(x509.DNSName(n))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, all_names[0][:64]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FleetWright (self-signed)")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    _write(cert.public_bytes(serialization.Encoding.PEM), _encrypt_key(key, key_password()))


def _write(cert_pem: bytes, key_pem: bytes) -> None:
    d = tls_dir()
    d.mkdir(parents=True, exist_ok=True)
    for name in (CERT, KEY):
        if (d / name).exists():
            os.replace(d / name, d / f"{name}.prev")
    fd = os.open(d / KEY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key_pem)
    (d / CERT).write_bytes(cert_pem)


def _write_key(path: Path, key, password: str) -> None:
    tmp = path.parent / f"{path.name}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(_encrypt_key(key, password))
    os.replace(tmp, path)


def unlock_key(path: Path) -> str:
    """The password that opens the key file, and the file brought up to date.

    A key written under an older FLEETWRIGHT_SECRET_KEY (listed in *_PREVIOUS) is
    re-encrypted under the current one. A plaintext key from before this was added is
    encrypted in place. A key that none of them opens raises UndecryptableKey: it is
    never replaced with a new self-signed certificate, since agents trust this one."""
    data = path.read_bytes()
    current = key_password()
    for candidate in [config.SECRET_KEY, *config.SECRET_KEY_PREVIOUS]:
        password = key_password(candidate)
        try:
            key = serialization.load_pem_private_key(data, password=password.encode())
        except (ValueError, TypeError):
            continue
        if password != current:
            _write_key(path, key, current)
        return current
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as e:
        raise UndecryptableKey(
            "the HTTPS private key can't be opened with FLEETWRIGHT_SECRET_KEY. Put the key it was "
            "encrypted with in FLEETWRIGHT_SECRET_KEY_PREVIOUS and restart, or upload a certificate "
            "and key under Settings → HTTPS. Back up FLEETWRIGHT_SECRET_KEY with the TLS volume: "
            "a replacement certificate must be re-enrolled on every agent") from e
    _write_key(path, key, current)
    return current


def _secure_backup_key() -> None:
    """Encrypt a plaintext/old-secret backup left by an upgrade, or drop an
    unopenable pair so a bad rollback can't stop start-up.

    Call only after the main key has opened with the current secret: a mistyped
    FLEETWRIGHT_SECRET_KEY must not destroy the rollback pair before start-up
    fails on the main key (the backup can't be recovered after fixing the
    secret)."""
    prev_key = tls_dir() / f"{KEY}.prev"
    if not prev_key.exists():
        return
    try:
        unlock_key(prev_key)
    except UndecryptableKey:
        prev_key.unlink(missing_ok=True)
        (tls_dir() / f"{CERT}.prev").unlink(missing_ok=True)


def ensure() -> str:
    """Make sure a loadable certificate is there: roll back a bad upload, or generate one.
    Returns the password the key file is encrypted with (pass it to the server)."""
    if cert_path().exists() and key_path().exists():
        # Unlock the main key first. Only then is the current secret known to
        # be right; touching *.prev earlier would delete the only rollback
        # copy on a typo (Bob's #68 review).
        password = unlock_key(key_path())
        _secure_backup_key()
        try:
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
                cert_path(), key_path(), password=password)
            return password
        except (ssl.SSLError, OSError):
            prev_c, prev_k = tls_dir() / f"{CERT}.prev", tls_dir() / f"{KEY}.prev"
            if prev_c.exists() and prev_k.exists():
                os.replace(prev_c, cert_path())
                os.replace(prev_k, key_path())
                return ensure()
    generate_self_signed()
    return key_password()


class CertProblem(Exception):
    pass


def install_uploaded(cert_pem: str, key_pem: str) -> None:
    """Check an uploaded certificate (with any chain) and key, then make them current."""
    try:
        certs = x509.load_pem_x509_certificates(cert_pem.encode())
    except ValueError as e:
        raise CertProblem("The certificate isn't readable PEM.") from e
    if not certs:
        raise CertProblem("No certificate found in what was pasted.")
    try:
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    except (ValueError, TypeError) as e:
        raise CertProblem("The key isn't a readable, unencrypted PEM private key.") from e
    leaf = certs[0]
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(leaf.public_key()) != pub(key.public_key()):
        raise CertProblem("The key doesn't belong to the first certificate.")
    if leaf.not_valid_after_utc < datetime.now(timezone.utc):
        raise CertProblem("That certificate has already expired.")
    # Last check: does it load the way the server will load it? The key goes in
    # encrypted, as it will be stored, so no plaintext key touches the volume.
    password = key_password()
    encrypted = _encrypt_key(key, password)
    tmp = tls_dir() / "check"
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / CERT).write_text(cert_pem)
    (tmp / KEY).write_bytes(encrypted)
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
            tmp / CERT, tmp / KEY, password=password)
    except ssl.SSLError as e:
        raise CertProblem(f"The server can't load that pair: {e}") from e
    finally:
        for p in tmp.iterdir():
            p.unlink()
        tmp.rmdir()
    _write(cert_pem.encode(), encrypted)


@dataclass
class CertInfo:
    subject: str
    issuer: str
    names: list[str]
    not_after: datetime
    self_signed: bool
    sha256: str          # certificate fingerprint, as browsers show it
    spki_pin: str        # base64 SHA-256 of the public key, for curl --pinnedpubkey
    pem: str


def current() -> Optional[CertInfo]:
    if not cert_path().exists():
        return None
    pem = cert_path().read_text()
    leaf = x509.load_pem_x509_certificates(pem.encode())[0]
    try:
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_names = [str(v) for v in sans.get_values_for_type(x509.DNSName)] + \
                    [str(v) for v in sans.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        san_names = []
    spki = leaf.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    fp = leaf.fingerprint(hashes.SHA256()).hex().upper()
    return CertInfo(subject=leaf.subject.rfc4514_string(), issuer=leaf.issuer.rfc4514_string(),
                    names=san_names, not_after=leaf.not_valid_after_utc,
                    self_signed=leaf.issuer == leaf.subject,
                    sha256=":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
                    spki_pin=base64.b64encode(hashlib.sha256(spki).digest()).decode(), pem=pem)


def leaf_pem() -> str:
    """The server certificate alone (no chain), which agents add to their trust store."""
    info = current()
    if not info:
        return ""
    leaf = x509.load_pem_x509_certificates(info.pem.encode())[0]
    return leaf.public_bytes(serialization.Encoding.PEM).decode()
