"""Serveur cheroot réel, en TLS."""

import datetime
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from middleware.config.settings import Settings
from middleware.server import create_server


@pytest.fixture
def tls_server(tmp_path, private_key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(private_key.public_key()).serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(private_key, hashes.SHA256())
    )
    (tmp_path / "tls.crt").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = create_server(Settings.load({
        "MIDDLEWARE_PORT": str(port),
        "TLS_CERT_FILE": str(tmp_path / "tls.crt"),
        "TLS_KEY_FILE": str(tmp_path / "key.pem"),
        "RSA_PRIVATE_KEY_PATH": str(tmp_path / "key.pem"),
        "ALLOWED_ORIGINS": "https://a.test",
        "TRUSTED_PROXIES": "127.0.0.1",
        "LOG_DIR": str(tmp_path / "logs"),
    }))
    server.prepare()
    threading.Thread(target=server.serve, daemon=True).start()
    yield port, ssl.create_default_context(cafile=str(tmp_path / "tls.crt"))
    server.stop()


def health(port, context, path=b"/securenav/health", header=b"Accept: */*"):
    request = b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    request += header + b"\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.sendall(request)
            return tls.recv(4096)


def test_silent_clients_do_not_block_others(tls_server):
    port, context = tls_server
    silent = [socket.create_connection(("127.0.0.1", port)) for _ in range(5)]
    time.sleep(0.2)
    start = time.monotonic()
    assert health(port, context).startswith(b"HTTP/1.1 200")
    assert time.monotonic() - start < 2
    for s in silent:
        s.close()


def test_plain_http_is_refused_and_server_survives(tls_server):
    port, context = tls_server
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        raw.sendall(b"GET /securenav/pubkey HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            assert b"spki" not in raw.recv(4096)
        except ConnectionError:
            pass
    assert health(port, context).startswith(b"HTTP/1.1 200")


def test_underscore_header_cannot_forge_the_client_ip(tls_server, tmp_path):
    port, context = tls_server
    for name in (b"X_Forwarded_For: 6.6.6.6", b"X-Forwarded-For: 7.7.7.7"):
        assert health(port, context, b"/api/x", name).startswith(b"HTTP/1.1 426")
    log = (tmp_path / "logs" / "middleware.log").read_text(encoding="utf-8")
    assert "6.6.6.6" not in log and "7.7.7.7" in log


def test_old_tls_is_refused(tls_server):
    port, context = tls_server
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises((ssl.SSLError, ConnectionError)):
        health(port, context)
