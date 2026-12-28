"""
Démonstration en HTTPS sur un réseau local, sans certificat d'entreprise :

    python dev/demo_https.py 192.168.1.20

Crée une autorité et un certificat temporaires dans certs/, puis sert la page
de test sur https://192.168.1.20:5500 et le backend sur 127.0.0.1:3000.
La clé de l'autorité n'est jamais enregistrée : elle ne peut rien signer d'autre.
"""

import argparse
import datetime
import ipaddress
import sys
import threading
from pathlib import Path

from cheroot.ssl.builtin import BuiltinSSLAdapter
from cheroot.wsgi import Server
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backend_test  # noqa: E402

CERTS = Path(__file__).resolve().parents[1] / "certs"
DAYS = 30


def usage(*allowed):
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: name in allowed for name in names})


def certificate(subject, issuer, key, signer, extensions):
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=DAYS))
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def create_certificates(host: str, folder: Path):
    paths = [folder / name for name in ("demo-ca.crt", "securenav.crt", "securenav.key")]
    if any(p.exists() for p in paths):
        return paths
    try:
        name = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        name = x509.DNSName(host)
    ca_key, key = (rsa.generate_private_key(public_exponent=65537, key_size=3072) for _ in range(2))
    authority = "SecureNav - autorite de demonstration"
    folder.mkdir(parents=True, exist_ok=True)
    paths[0].write_bytes(certificate(authority, authority, ca_key, ca_key, [
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (usage("key_cert_sign", "crl_sign"), True),
        (x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False),
    ]))
    paths[1].write_bytes(certificate(host, authority, key, ca_key, [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (usage("digital_signature", "key_encipherment"), True),
        (x509.SubjectAlternativeName([name]), False),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False),
    ]))
    paths[2].write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    return paths


def page_app(api: str) -> Flask:
    """Ne sert que la page de test : aucun fichier du serveur n'est accessible."""
    app = Flask(__name__, static_folder=None)
    html = Path(__file__).with_name("test.html").read_text(encoding="utf-8")
    html = html.replace("http://localhost:8080/api", api)
    app.add_url_rule("/", view_func=lambda: html)
    return app


def main():
    parser = argparse.ArgumentParser(description="Démonstration HTTPS de SecureNav")
    parser.add_argument("host", help="adresse IP ou nom du serveur, vu depuis le poste client")
    host = parser.parse_args().host
    authority, cert, key = create_certificates(host, CERTS)
    page = Server(("0.0.0.0", 5500), page_app(f"https://{host}:8443/api"))  # noqa: S104  # nosec B104
    page.ssl_adapter = BuiltinSSLAdapter(str(cert), str(key))
    page.prepare()
    backend = Server(("127.0.0.1", 3000), backend_test.app)
    backend.prepare()
    threading.Thread(target=backend.serve, daemon=True).start()
    print(f"Page de test : https://{host}:5500\nÀ approuver sur le poste client : {authority}")
    try:
        page.serve()
    except KeyboardInterrupt:
        page.stop()


if __name__ == "__main__":
    main()
