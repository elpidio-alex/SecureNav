import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from middleware.config.settings import Settings  # noqa: E402
from middleware.core.middleware_app import MiddlewareApp  # noqa: E402
from middleware.kms.key_provider import KeyProvider, add_private_key  # noqa: E402
from shared_crypto import protocol  # noqa: E402

ORIGIN = "https://intranet.test"
ADMIN_TOKEN = "jeton-de-test-" + "x" * 32


@pytest.fixture(scope="session")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def backend():
    """Backend HTTP réel, qui mémorise les requêtes reçues."""

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            size = int(self.headers.get("Content-Length", 0))
            server.received.append(
                (self.command, self.path, dict(self.headers.items()), self.rfile.read(size))
            )
            status, headers, body = server.reply
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.received = []
    server.reply = (200, [("Content-Type", "application/json")], b'{"secret":"backend"}')
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


class Client:
    """Client minimal du tunnel, équivalent de l'extension."""

    def __init__(self, app: MiddlewareApp, public_key):
        self.app = app
        self.http = app.flask.test_client(use_cookies=False)
        self.public_key = public_key

    def post(self, frame: bytes, **headers):
        base = {
            "X-SecureNav": "2",
            "Content-Type": "application/octet-stream",
            "Origin": ORIGIN,
        }
        base.update({k.replace("_", "-"): v for k, v in headers.items()})
        return self.http.post("/securenav/tunnel", data=frame, headers=base)

    def call(self, method="POST", path="/api/test", body=b"", headers=(), cookie="", **outer):
        meta = {"m": method, "p": path, "h": [list(h) for h in headers], "c": cookie}
        frame, keys = protocol.seal_request(self.public_key, meta, body)
        response = self.post(frame, **outer)
        if response.status_code != 200:
            return response, None, None
        reply, content = protocol.open_response(keys, response.data)
        return response, reply, content


@pytest.fixture
def make_client(tmp_path, backend, private_key):
    apps = []

    def make(keys=None, **env):
        settings = Settings.load({
            "APP_ENV": "development",
            "BACKEND_URL": backend.url,
            "ALLOWED_ORIGINS": ORIGIN,
            "LOG_DIR": str(tmp_path / "logs"),
            "ADMIN_TOKEN": ADMIN_TOKEN,
            **env,
        })
        if keys is None:
            keys = KeyProvider()
            add_private_key(keys, private_key)
        app = MiddlewareApp(settings, keys)
        apps.append(app)
        return Client(app, private_key.public_key())

    yield make
    for app in apps:
        app.logs.close()


@pytest.fixture
def client(make_client):
    return make_client()
