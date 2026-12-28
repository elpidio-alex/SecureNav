"""Démarre le middleware dans la console : python run_middleware.py"""

import sys

from middleware.config.settings import SettingsError
from middleware.kms.key_provider import KeyProviderError
from middleware.server import create_server


def main() -> int:
    try:
        server = create_server()
    except (SettingsError, KeyProviderError) as e:
        print(f"[SecureNav] Démarrage impossible.\n{e}", file=sys.stderr)
        return 1
    try:
        server.prepare()
    except OSError as e:
        print(f"[SecureNav] Port {server.bind_addr[1]} indisponible : {e}", file=sys.stderr)
        return 1
    print(f"[SecureNav] Middleware à l'écoute sur {server.bind_addr[0]}:{server.bind_addr[1]}")
    try:
        server.serve()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
