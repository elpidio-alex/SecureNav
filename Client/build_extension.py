"""
Prépare l'extension pour une entreprise, avec les seuls droits nécessaires.

    python build_extension.py \
        --server-url https://securenav.exemple.com:8443 \
        --page-origin https://intranet.exemple.com \
        --pin <empreinte affichée par Server/generate_keys.py>

Produit dist/securenav/ (à charger) et dist/securenav-<version>.zip. Le dossier
extension_chrome/ ne se charge pas tel quel : il lui manque sa configuration.
"""

import argparse
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

SOURCE = Path(__file__).resolve().parent / "extension_chrome"
LOOPBACK = {"localhost", "127.0.0.1"}


def origin(value: str) -> str:
    parts = urlsplit(value.rstrip("/"))
    try:
        port = parts.port
    except ValueError:
        port = -1
    if not parts.hostname or parts.path or parts.query or parts.username or port == -1:
        raise argparse.ArgumentTypeError(f"'{value}' : attendu https://hote[:port]")
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK):
        raise argparse.ArgumentTypeError(f"'{value}' : https:// est obligatoire")
    # Même forme que location.origin : hôte en minuscules, port par défaut omis.
    default = {"https": 443, "http": 80}[parts.scheme]
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port and port != default else "")


def fingerprint(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value.lower()):
        raise argparse.ArgumentTypeError("une empreinte compte 64 caractères hexadécimaux")
    return value.lower()


def match_pattern(value: str) -> str:
    # Les motifs de Chrome ignorent le port ; l'extension le vérifie elle-même.
    return re.sub(r":\d+$", "", value) + "/*"


def build(server_url: str, page_origins: list[str], pins: list[str], api_prefix: str, out: Path):
    target = out / "securenav"
    if target.exists():
        if not (target / "manifest.json").is_file():
            raise SystemExit(f"{target} n'est pas une extension générée : rien n'a été modifié.")
        shutil.rmtree(target)
    shutil.copytree(SOURCE, target)

    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    manifest["host_permissions"] = [match_pattern(server_url)]
    for script in manifest["content_scripts"]:
        script["matches"] = sorted({match_pattern(o) for o in page_origins})
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    config = {
        "serverUrl": server_url,
        "apiPrefix": "/" + api_prefix.strip("/"),
        "pageOrigins": page_origins,
        "pinnedKeys": pins,
    }
    script = (
        "// Généré par build_extension.py\n"
        "Object.defineProperty(globalThis, 'SECURENAV_CONFIG', "
        f"{{ value: Object.freeze({json.dumps(config)}), configurable: true }});\n"
    )
    # Deux copies : Chrome n'injecte un même fichier qu'une fois par page, alors
    # que le monde isolé et celui de la page en ont chacun besoin.
    for name in ("config.js", "content/page_config.js"):
        (target / name).write_text(script, encoding="utf-8")
    archive = out / f"securenav-{manifest['version']}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        for file in sorted(p for p in target.rglob("*") if p.is_file()):
            z.write(file, file.relative_to(target).as_posix())
    return target, archive


def main() -> int:
    parser = argparse.ArgumentParser(description="Génère l'extension SecureNav d'une entreprise")
    parser.add_argument("--server-url", type=origin, required=True)
    parser.add_argument("--page-origin", type=origin, action="append", required=True)
    parser.add_argument("--pin", type=fingerprint, action="append", default=[])
    parser.add_argument("--api-prefix", default="/api")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "dist")
    args = parser.parse_args()
    target, archive = build(args.server_url, args.page_origin, args.pin, args.api_prefix, args.out)
    print(f"Extension : {target}\nArchive   : {archive}")
    if not args.pin:
        print("Attention : sans --pin, la clé du serveur n'est protégée que par TLS.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
