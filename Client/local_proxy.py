"""
Proxy local FACULTATIF : http://localhost:8080 → middleware SecureNav.

L'extension sait joindre le middleware directement ; ce relais ne sert qu'au
développement ou aux postes qui ne peuvent pas l'atteindre eux-mêmes. Il ne
voit passer que des trames chiffrées et n'écoute que sur la machine locale.
"""

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

import urllib3
from cheroot.wsgi import Server
from dotenv import dotenv_values

ROUTES = {
    "/securenav/pubkey": {"GET"},
    "/securenav/health": {"GET"},
    "/securenav/tunnel": {"POST", "OPTIONS"},
}
REQUEST_HEADERS = (
    "Accept-Language", "Access-Control-Request-Headers", "Access-Control-Request-Method",
    "Cookie", "Origin", "Referer", "User-Agent", "X-SecureNav",
)
RESPONSE_HEADERS = {"cache-control", "content-type", "set-cookie", "vary", "x-content-type-options"}
MAX_BODY = 64 * 2**20


def create_app(middleware_url: str, port: int, ca_file: str | None = None):
    options = {"cert_reqs": "CERT_REQUIRED"} if middleware_url.startswith("https:") else {}
    if ca_file:
        options["ca_certs"] = ca_file
    pool = urllib3.connection_from_url(
        middleware_url, maxsize=10, timeout=urllib3.Timeout(connect=5, read=620), **options
    )
    allowed_hosts = {f"localhost:{port}", f"127.0.0.1:{port}"}

    def app(environ, start_response):
        def reply(status: str, body: bytes = b"", headers=()):
            start_response(status, [*headers, ("Content-Length", str(len(body)))])
            return [body]

        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        # Contre le « DNS rebinding » : seul le nom local est accepté.
        if environ.get("HTTP_HOST") not in allowed_hosts:
            return reply("403 Forbidden")
        if method not in ROUTES.get(path, ()):
            return reply("404 Not Found")

        headers = {}
        for name in REQUEST_HEADERS:
            value = environ.get("HTTP_" + name.upper().replace("-", "_"))
            if value:
                headers[name] = value
        if environ.get("CONTENT_TYPE"):
            headers["Content-Type"] = environ["CONTENT_TYPE"]
        body = environ["wsgi.input"].read() if method == "POST" else None
        try:
            upstream = pool.urlopen(
                method, path, body=body, headers=headers, redirect=False, retries=False
            )
        except (urllib3.exceptions.HTTPError, OSError) as e:
            print(f"[SecureNav Proxy] Middleware injoignable : {type(e).__name__}", file=sys.stderr)
            return reply("502 Bad Gateway", b'{"error":"middleware_unreachable"}',
                         [("Content-Type", "application/json")])
        kept = [
            (name, value) for name, value in upstream.headers.items()
            if name.lower() in RESPONSE_HEADERS or name.lower().startswith("access-control-")
        ]
        return reply(f"{upstream.status} {upstream.reason or 'Status'}", upstream.data, kept)

    return app


def main() -> int:
    env = {**dotenv_values(Path(__file__).with_name(".env")), **os.environ}
    url = (env.get("MIDDLEWARE_URL") or "http://127.0.0.1:8443").rstrip("/")
    port = int(env.get("PROXY_PORT") or 8080)
    parts = urlsplit(url)
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        print("MIDDLEWARE_URL doit être en https:// hors de cette machine.", file=sys.stderr)
        return 1
    server = Server(("127.0.0.1", port), create_app(url, port, env.get("MIDDLEWARE_CA_FILE")))
    server.max_request_body_size = MAX_BODY
    print(f"[SecureNav Proxy] http://localhost:{port} → {url}")
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
