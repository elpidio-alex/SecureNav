import json
import ssl
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import generate_keys
from middleware.config.settings import Settings, SettingsError
from middleware.core.guards import RateLimiter, ReplayGuard
from middleware.kms.key_provider import KeyProvider, KeyProviderError, _load_aws, load_keys
from shared_crypto import protocol
from shared_crypto.exceptions import ProtocolError

# ── Configuration ────────────────────────────────────────────────────────────


@pytest.fixture
def production(tmp_path):
    for name in ("cert.pem", "key.pem"):
        (tmp_path / name).write_text("x")
    return {
        "TLS_CERT_FILE": str(tmp_path / "cert.pem"),
        "TLS_KEY_FILE": str(tmp_path / "key.pem"),
        "ALLOWED_ORIGINS": "https://a.test",
        "MIDDLEWARE_HOST": "0.0.0.0",
    }


def test_production_is_the_default(production):
    assert Settings.load(production).production


@pytest.mark.parametrize("change", [
    {"TLS_CERT_FILE": "", "TLS_KEY_FILE": ""},
    {"TLS_CERT_FILE": "", "TLS_KEY_FILE": "", "TLS_TERMINATED_UPSTREAM": "true"},
    {"TLS_KEY_FILE": "absent.pem"},
    {"ALLOWED_ORIGINS": ""},
    {"ALLOWED_ORIGINS": "*"},
    {"ALLOWED_ORIGINS": "http://a.test"},
    {"ALLOWED_ORIGINS": "https://a.test/"},
    {"ALLOWED_ORIGINS": "https://A.test"},
    {"ALLOWED_ORIGINS": "https://a.test:443"},
    {"ALLOWED_ORIGINS": "https://a.test:abc"},
    {"BACKEND_URL": "http://127.0.0.1:abc"},
    {"TLS_CERT_FILE": "", "TLS_KEY_FILE": "", "TLS_TERMINATED_UPSTREAM": "true",
     "MIDDLEWARE_HOST": "127.0.0.1"},
    {"BACKEND_URL": "http://10.0.0.5:3000"},
    {"BACKEND_URL": "ftp://x"},
    {"API_PREFIX": "/"},
    {"ADMIN_TOKEN": "court"},
    {"KMS_MODE": "aws"},
    {"KMS_MODE": "autre"},
    {"AI_LOGS_ENABLED": "true"},
    {"AI_LOGS_ENABLED": "peut-être"},
    {"MIDDLEWARE_PORT": "abc"},
    {"APP_ENV": "prod"},
])
def test_dangerous_configuration_is_refused(production, change):
    with pytest.raises(SettingsError):
        Settings.load({**production, **change})


def test_summary_has_no_secret(production):
    secret = "s" * 40
    settings = Settings.load({**production, "ADMIN_TOKEN": secret, "ANTHROPIC_API_KEY": secret})
    assert secret not in str(settings.summary())


# ── Clés ─────────────────────────────────────────────────────────────────────


def key_settings(path, **env):
    return Settings.load({
        "APP_ENV": "development", "RSA_PRIVATE_KEY_PATH": str(path), **env
    })


def test_generated_key_is_loaded_and_never_overwritten(tmp_path, monkeypatch, capsys):
    path = tmp_path / "keys" / "private_key.pem"
    monkeypatch.setenv("RSA_PRIVATE_KEY_PASSPHRASE", "phrase")
    monkeypatch.setattr("sys.argv", ["generate_keys.py", "--bits", "2048", "--out", str(path)])
    assert generate_keys.main() == 0
    provider = load_keys(key_settings(path, RSA_PRIVATE_KEY_PASSPHRASE="phrase"))
    assert capsys.readouterr().out.strip()[-64:-48] == provider.active_kid.hex()

    content = path.read_bytes()
    assert b"ENCRYPTED" in content
    assert generate_keys.main() == 1
    assert path.read_bytes() == content
    with pytest.raises(KeyProviderError):
        load_keys(key_settings(path))


def test_missing_key_is_an_error_not_a_new_key(tmp_path):
    with pytest.raises(KeyProviderError):
        load_keys(key_settings(tmp_path / "absente.pem"))
    assert not list(tmp_path.iterdir())


def test_weak_or_wrong_keys_are_refused():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    for key in (weak, ec.generate_private_key(ec.SECP256R1())):
        with pytest.raises(KeyProviderError):
            KeyProvider().add(key.public_key(), lambda data: data)


def test_aws_kms(private_key):
    class FakeKms:
        def get_public_key(self, KeyId):
            return {"KeyId": "arn:cle", "KeyUsage": "ENCRYPT_DECRYPT",
                    "PublicKey": protocol.spki_bytes(private_key.public_key())}

        def decrypt(self, KeyId, CiphertextBlob, EncryptionAlgorithm):
            assert (KeyId, EncryptionAlgorithm) == ("arn:cle", "RSAES_OAEP_SHA_256")
            try:
                return {"Plaintext": private_key.decrypt(CiphertextBlob, protocol.OAEP)}
            except ValueError:
                raise ClientError(
                    {"Error": {"Code": "InvalidCiphertextException"}}, "Decrypt"
                ) from None

    settings = Settings.load({
        "APP_ENV": "development", "KMS_MODE": "aws", "AWS_KMS_KEY_ID": "alias/x"
    })
    provider = _load_aws(settings, FakeKms())
    encrypted = private_key.public_key().encrypt(b"s" * 32, protocol.OAEP)
    assert provider.decrypt_secret(provider.active_kid, encrypted) == b"s" * 32
    with pytest.raises(ProtocolError):
        provider.decrypt_secret(provider.active_kid, b"\1" * 256)


def test_wrong_secret_size_never_reaches_the_key_service(private_key):
    provider, calls = KeyProvider(), []
    provider.add(private_key.public_key(), calls.append)
    with pytest.raises(ProtocolError, match="decryption_failed"):
        provider.decrypt_secret(provider.active_kid, b"court")
    assert not calls


def test_generate_keys_reads_the_env_file(tmp_path, monkeypatch):
    monkeypatch.setattr(generate_keys, "read_env", lambda: {"RSA_PRIVATE_KEY_PASSPHRASE": "phrase"})
    path = tmp_path / "k.pem"
    monkeypatch.setattr("sys.argv", ["generate_keys.py", "--bits", "2048", "--out", str(path)])
    assert generate_keys.main() == 0 and b"ENCRYPTED" in path.read_bytes()


# ── Protections ──────────────────────────────────────────────────────────────


def test_replay_guard():
    now = [1000.0]
    guard = ReplayGuard(60, capacity=2, clock=lambda: now[0])
    guard.check_time(1_000_000)
    with pytest.raises(ProtocolError):  # émise avant le démarrage
        guard.check_time(999_000)
    guard.register(b"a")
    with pytest.raises(ProtocolError, match="replayed_request"):
        guard.register(b"a")
    guard.register(b"b")
    with pytest.raises(ProtocolError, match="overloaded"):
        guard.register(b"c")
    now[0] += 122  # les entrées expirées libèrent leur place
    guard.register(b"c")


def test_rate_limiter_refills_and_penalizes():
    now = [0.0]
    limiter = RateLimiter(60, clock=lambda: now[0])
    limiter.penalize("ip", 60)
    assert not limiter.allow("ip")
    assert limiter.allow("autre")
    now[0] += 1
    assert limiter.allow("ip")
    assert not limiter.allow("ip")


def test_periodic_report_is_written(make_client, tmp_path):
    client = make_client(LOG_DIR=str(tmp_path / "journaux"), ANALYSIS_INTERVAL_HOURS="24")
    client.http.get("/api/direct")
    report = json.loads(client.app.write_report().read_text(encoding="utf-8"))
    assert report["mode"] == "local"
    assert report["events"] == {"cleartext_refused": 1}


def test_demo_serves_only_the_page(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dev"))
    import demo_https

    authority, cert, key = demo_https.create_certificates("192.168.1.20", tmp_path)
    ssl.create_default_context(cafile=str(authority))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    x509.load_pem_x509_certificate(cert.read_bytes()).verify_directly_issued_by(
        x509.load_pem_x509_certificate(authority.read_bytes())
    )
    http = demo_https.page_app("https://192.168.1.20:8443/api").test_client()
    assert "https://192.168.1.20:8443/api" in http.get("/").text
    for path in ("/keys/private_key.pem", "/.env", "/certs/securenav.key"):
        assert http.get(path).status_code == 404
