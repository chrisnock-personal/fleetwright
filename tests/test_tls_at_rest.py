"""The HTTPS private key is encrypted at rest with FLEETWRIGHT_SECRET_KEY (issue #34)."""

import asyncio
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from fleetwright import config, security, serve, tls

OLD_KEY = "old-secret-key-0123456789abcdef"
NEW_KEY = "new-secret-key-0123456789abcdef"


@pytest.fixture
def tls_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "TLS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "PUBLIC_URL", "https://fw.example:8443")
    monkeypatch.setattr(config, "TLS_NAMES", "")
    monkeypatch.setattr(config, "SECRET_KEY", OLD_KEY)
    monkeypatch.setattr(config, "SECRET_KEY_PREVIOUS", [])
    return tmp_path


def _pair():
    """A self-signed certificate and its plaintext key, as PEM strings."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw.example")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key_pem


def _loads(password: str) -> bool:
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
            tls.cert_path(), tls.key_path(), password=password)
        return True
    except ssl.SSLError:
        return False


def test_generated_key_is_encrypted_on_disk(tls_dir):
    tls.generate_self_signed()
    on_disk = tls.key_path().read_text()
    assert "ENCRYPTED PRIVATE KEY" in on_disk
    assert "BEGIN PRIVATE KEY" not in on_disk
    assert tls.ensure() == tls.key_password(OLD_KEY)
    assert _loads(tls.key_password())


def test_key_file_is_not_readable_by_others(tls_dir):
    tls.generate_self_signed()
    assert tls.key_path().stat().st_mode & 0o077 == 0


def test_legacy_plaintext_key_is_encrypted_in_place(tls_dir):
    cert_pem, key_pem = _pair()
    (tls_dir / tls.CERT).write_text(cert_pem)
    (tls_dir / tls.KEY).write_text(key_pem)
    password = tls.ensure()
    assert "ENCRYPTED PRIVATE KEY" in tls.key_path().read_text()
    assert _loads(password)


def test_key_is_rewritten_under_the_new_secret_and_old_key_can_go(tls_dir, monkeypatch):
    tls.generate_self_signed()
    monkeypatch.setattr(config, "SECRET_KEY", NEW_KEY)
    monkeypatch.setattr(config, "SECRET_KEY_PREVIOUS", [OLD_KEY])
    password = tls.ensure()
    assert password == tls.key_password(NEW_KEY)
    assert _loads(password)
    # Once re-encrypted, the old key is no longer needed.
    monkeypatch.setattr(config, "SECRET_KEY_PREVIOUS", [])
    assert tls.ensure() == tls.key_password(NEW_KEY)


def test_key_none_of_the_secrets_opens_is_refused_not_replaced(tls_dir, monkeypatch):
    tls.generate_self_signed()
    before = tls.cert_path().read_bytes()
    monkeypatch.setattr(config, "SECRET_KEY", NEW_KEY)
    with pytest.raises(tls.UndecryptableKey, match="FLEETWRIGHT_SECRET_KEY_PREVIOUS"):
        tls.ensure()
    assert tls.cert_path().read_bytes() == before  # no new self-signed certificate


def test_a_plaintext_backup_key_from_an_upgrade_is_encrypted(tls_dir):
    cert_pem, key_pem = _pair()
    tls.generate_self_signed()
    (tls_dir / f"{tls.CERT}.prev").write_text(cert_pem)
    (tls_dir / f"{tls.KEY}.prev").write_text(key_pem)
    password = tls.ensure()
    backup = tls_dir / f"{tls.KEY}.prev"
    assert "ENCRYPTED PRIVATE KEY" in backup.read_text()
    assert "BEGIN PRIVATE KEY" not in backup.read_text()
    ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
        tls_dir / f"{tls.CERT}.prev", backup, password=password)


def test_an_unopenable_backup_pair_is_dropped(tls_dir):
    tls.generate_self_signed()
    (tls_dir / f"{tls.CERT}.prev").write_text("not a certificate")
    (tls_dir / f"{tls.KEY}.prev").write_text("not a key")
    assert tls.ensure() == tls.key_password(OLD_KEY)
    assert not (tls_dir / f"{tls.KEY}.prev").exists()
    assert not (tls_dir / f"{tls.CERT}.prev").exists()


@pytest.mark.parametrize("backup_kind", ["plaintext", "unopenable"])
def test_wrong_secret_leaves_main_key_and_backup_pair_untouched(tls_dir, monkeypatch, backup_kind):
    """A typo in FLEETWRIGHT_SECRET_KEY must not destroy the rollback pair
    before the main key fails to open (Bob's #68 review)."""
    tls.generate_self_signed()
    prev_cert = tls_dir / f"{tls.CERT}.prev"
    prev_key = tls_dir / f"{tls.KEY}.prev"
    if backup_kind == "plaintext":
        cert_pem, key_pem = _pair()
        prev_cert.write_text(cert_pem)
        prev_key.write_text(key_pem)
    else:
        prev_cert.write_text("not a certificate")
        prev_key.write_text("not a key")
    before = {p: p.read_bytes() for p in (
        tls.cert_path(), tls.key_path(), prev_cert, prev_key)}

    monkeypatch.setattr(config, "SECRET_KEY", NEW_KEY)
    with pytest.raises(tls.UndecryptableKey):
        tls.ensure()

    for path, data in before.items():
        assert path.read_bytes() == data, f"{path.name} changed with a wrong secret"


def test_an_undecryptable_key_exits_with_a_clear_message(tls_dir, monkeypatch):
    tls.generate_self_signed()
    cert = tls.cert_path().read_bytes()
    monkeypatch.setattr(config, "TLS_ON", True)
    monkeypatch.setattr(security, "secret_key_problem", lambda: None)
    monkeypatch.setattr(config, "SECRET_KEY", NEW_KEY)
    with pytest.raises(SystemExit, match="HTTPS cannot start.*re-enrolled on every agent"):
        asyncio.run(serve.main())
    assert tls.cert_path().read_bytes() == cert


def test_uploaded_key_is_stored_encrypted_and_no_plaintext_is_written(tls_dir):
    cert_pem, key_pem = _pair()
    tls.install_uploaded(cert_pem, key_pem)
    stored = tls.key_path().read_text()
    assert "ENCRYPTED PRIVATE KEY" in stored
    assert key_pem.strip().splitlines()[1] not in stored
    # Nothing left behind besides the cert, the encrypted key, and the check folder's removal.
    assert sorted(p.name for p in tls_dir.iterdir()) == [tls.CERT, tls.KEY]
    assert _loads(tls.key_password())


def test_wrong_secret_key_length_is_still_a_config_error(tls_dir, monkeypatch):
    monkeypatch.setattr(config, "SECRET_KEY", "short")
    with pytest.raises(Exception, match="too short"):
        tls.key_password()
