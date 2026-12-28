"""
Crée la paire de clés RSA du serveur : python generate_keys.py [--bits 3072]

Affiche l'empreinte à épingler dans l'extension. N'écrase jamais une clé.
"""

import argparse
import hashlib
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from middleware.config.settings import BASE_DIR, read_env
from shared_crypto.protocol import spki_bytes


def main() -> int:
    parser = argparse.ArgumentParser(description="Génère la clé RSA de SecureNav")
    parser.add_argument("--bits", type=int, choices=(2048, 3072, 4096), default=3072)
    parser.add_argument("--out", type=Path, default=BASE_DIR / "keys" / "private_key.pem")
    parser.add_argument("--show", action="store_true", help="affiche l'empreinte d'une clé existante")
    args = parser.parse_args()
    passphrase = (read_env().get("RSA_PRIVATE_KEY_PASSPHRASE") or "").strip().encode()

    if args.show:
        try:
            key = serialization.load_pem_private_key(args.out.read_bytes(), passphrase or None)
        except (OSError, TypeError, ValueError) as e:
            print(f"Clé illisible ({args.out}) : {e}", file=sys.stderr)
            return 1
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=args.bits)
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase)
            if passphrase
            else serialization.NoEncryption(),
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            print(f"{args.out} existe déjà : rien n'a été modifié.", file=sys.stderr)
            return 1
        with os.fdopen(descriptor, "wb") as f:
            f.write(pem)
        print(f"Clé privée créée : {args.out}")
    print(f"Empreinte à épingler : {hashlib.sha256(spki_bytes(key.public_key())).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
