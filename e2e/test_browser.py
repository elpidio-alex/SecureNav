"""
Bout en bout dans un vrai Chromium : page → extension → middleware → backend.

    pip install -r Server/requirements-dev.txt
    playwright install chromium
    python -m pytest e2e
"""

import datetime
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "Server"), str(ROOT / "Server" / "dev"), str(ROOT / "Client")]

import backend_test  # noqa: E402
from cheroot.ssl.builtin import BuiltinSSLAdapter  # noqa: E402
from cheroot.wsgi import Server  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import build_extension  # noqa: E402
import local_proxy  # noqa: E402
from middleware.config.settings import Settings  # noqa: E402
from middleware.server import create_server  # noqa: E402
from shared_crypto.protocol import spki_bytes  # noqa: E402

SECRET = "DONNEE-CONFIDENTIELLE"


@backend_test.app.get("/debut")
def early_page():
    return f"""<script>window.r = fetch(location.search.slice(1) + '/api/test',
        {{method: 'POST', body: '{SECRET}'}}).then((r) => r.json()).then((d) => d.body)</script>"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_key(path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return key


def write_certificate(path, key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


class Stack:
    """Backend, middleware, proxy éventuel et navigateur muni de l'extension."""

    def __init__(self, tmp, playwright, production, pin=None):
        self.servers = []
        self.requests = []
        page_port, api_port, proxy_port = free_port(), free_port(), free_port()
        scheme = "https" if production else "http"
        self.page_origin = f"{scheme}://localhost:{page_port}"
        self.api = f"{scheme}://localhost:{api_port if production else proxy_port}"
        self.key_path = tmp / "rsa.pem"
        key = write_key(self.key_path)
        write_certificate(tmp / "tls.crt", write_key(tmp / "tls.key"))
        tls = (tmp / "tls.crt", tmp / "tls.key")

        backend_port = free_port()
        self.serve(Server(("127.0.0.1", backend_port), backend_test.app))
        page = Server(("127.0.0.1", page_port), backend_test.app)
        if production:
            page.ssl_adapter = BuiltinSSLAdapter(*map(str, tls))
        self.serve(page)
        self.settings = {
            "APP_ENV": "production" if production else "development",
            "MIDDLEWARE_PORT": str(api_port),
            "BACKEND_URL": f"http://127.0.0.1:{backend_port}",
            "ALLOWED_ORIGINS": self.page_origin,
            "RSA_PRIVATE_KEY_PATH": str(self.key_path),
            "LOG_DIR": str(tmp / "logs"),
            **({"TLS_CERT_FILE": str(tls[0]), "TLS_KEY_FILE": str(tls[1])} if production else {}),
        }
        self.middleware = self.serve(create_server(Settings.load(self.settings)))
        if not production:
            app = local_proxy.create_app(f"http://127.0.0.1:{api_port}", proxy_port)
            self.serve(Server(("127.0.0.1", proxy_port), app))

        digest = hashes.Hash(hashes.SHA256())
        digest.update(spki_bytes(key.public_key()))
        pins = [pin or digest.finalize().hex()]
        extension, _ = build_extension.build(
            build_extension.origin(self.api), [build_extension.origin(self.page_origin)],
            pins, "/api", tmp / "dist",
        )
        self.context = playwright.chromium.launch_persistent_context(
            str(tmp / "profile"),
            channel="chromium",
            headless=True,
            ignore_https_errors=True,
            args=[
                f"--disable-extensions-except={extension}", f"--load-extension={extension}",
                "--ignore-certificate-errors",
            ],
        )
        self.context.set_default_timeout(15_000)
        self.raw = []
        self.context.on("request", self.raw.append)
        self.context.on("request", lambda r: self.requests.append(
            (r.method, r.url, r.post_data_buffer or b"")
        ))
        self.page = self.open_page()

    def serve(self, server):
        server.prepare()
        threading.Thread(target=server.serve, daemon=True).start()
        self.servers.append(server)
        return server

    def open_page(self):
        page = self.context.new_page()
        page.goto(self.page_origin + "/")
        return page

    def run(self, script, argument=None):
        return self.page.evaluate(script, [self.api, argument])

    def close(self):
        self.context.close()
        for server in self.servers:
            server.stop()


@pytest.fixture(scope="module")
def playwright():
    with sync_api.sync_playwright() as p:
        yield p


@pytest.fixture(scope="module", params=["production", "proxy"])
def stack(request, playwright, tmp_path_factory):
    stack = Stack(tmp_path_factory.mktemp("e2e"), playwright, request.param == "production")
    yield stack
    stack.close()


@pytest.fixture(autouse=True)
def nothing_leaks(request):
    """Aucun test ne doit laisser sortir la donnée ou un appel direct à l'API."""
    yield
    if "stack" in request.fixturenames:
        stack = request.getfixturevalue("stack")
        for _, url, body in stack.requests:
            assert not url.startswith(stack.api + "/api"), url
            assert SECRET.encode() not in body and SECRET not in url


def test_fetch(stack):
    result = stack.run("""async ([api, secret]) => {
      const r = await fetch(api + '/api/test?nom=' + secret, {
        method: 'POST', credentials: 'include',
        headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret })
      });
      return { status: r.status, ok: r.ok, url: r.url, type: r.headers.get('content-type'),
               data: await r.json() };
    }""", SECRET)
    assert result["status"] == 200 and result["ok"] and result["type"] == "application/json"
    assert result["url"].endswith(SECRET)
    data = result["data"]
    assert data["query"] == {"nom": SECRET} and data["authorization"] == f"Bearer {SECRET}"
    assert SECRET in data["body"] and data["content_type"] == "application/json"
    assert any(url.endswith("/securenav/tunnel") for _, url, _ in stack.requests)


def test_cookies_follow(stack):
    cookie = stack.run("""async ([api]) => {
      await fetch(api + '/api/test', { credentials: 'include' });
      return (await (await fetch(api + '/api/test', { credentials: 'include' })).json()).cookie;
    }""")
    assert "demo=1" in cookie


def test_session_cookie_never_leaves_the_tunnel(stack):
    start = len(stack.raw)
    result = stack.run("""async ([api]) => {
      const call = (path, init) => fetch(api + '/api' + path, { credentials: 'include', ...init });
      const session = async (init) => (await (await call('/account', init)).json()).session;
      await call('/login', { method: 'POST' });
      const logged = await session();
      const without = await session({ credentials: 'same-origin' });
      await call('/account/logout', { method: 'POST' });
      return [logged, without, await session(), document.cookie];
    }""")
    assert result[:3] == ["SESSION-SECRETE", None, None]
    assert "SESSION-SECRETE" not in result[3]
    tunnels = [r for r in stack.raw[start:] if r.url.endswith("/tunnel")]
    assert len(tunnels) == 5
    for request in tunnels:
        assert "cookie" not in request.all_headers()
        assert "set-cookie" not in request.response().all_headers()


def test_body_types(stack):
    result = stack.run("""async ([api, secret]) => {
      const form = new FormData();
      form.append('champ', secret);
      form.append('fichier', new Blob([secret]), 'a.txt');
      const sent = await (await fetch(api + '/api/test', { method: 'POST', body: form })).json();
      const bytes = new Uint8Array(200000).map((_, i) => i);
      const echo = new Uint8Array(await (await fetch(
        new Request(api + '/api/echo', { method: 'POST', body: bytes }))).arrayBuffer());
      const empty = await fetch(api + '/api/empty');
      return { form: sent, same: echo.length === bytes.length && echo.every((b, i) => b === bytes[i]),
               empty: [empty.status, await empty.text()] };
    }""", SECRET)
    assert result["form"]["content_type"].startswith("multipart/form-data; boundary=")
    assert result["form"]["body"].count(SECRET) == 2 and "a.txt" in result["form"]["body"]
    assert result["same"] and result["empty"] == [204, ""]


def test_redirects(stack):
    result = stack.run("""async ([api, secret]) => {
      const r = await fetch(api + '/api/redirect', { method: 'POST', body: secret });
      const refused = await fetch(api + '/api/redirect', { redirect: 'error' }).catch((e) => e.name);
      return [r.redirected, await r.json(), refused];
    }""", SECRET)
    redirected, data, refused = result
    assert redirected and data["method"] == "GET" and data["query"] == {"redirected": "1"}
    assert data["body"] == "" and refused == "TypeError"


def test_abort(stack):
    assert stack.run("""async ([api]) => {
      const c = new AbortController();
      const call = fetch(api + '/api/test', { signal: c.signal }).catch((e) => e.name);
      c.abort();
      return call;
    }""") == "AbortError"


def test_xhr(stack):
    result = stack.run("""([api, secret]) => new Promise((resolve) => {
      const xhr = new XMLHttpRequest(), events = [];
      for (const n of ['readystatechange', 'loadstart', 'load', 'loadend', 'error'])
        xhr.addEventListener(n, () => events.push(n + xhr.readyState));
      xhr.open('POST', api + '/api/test');
      xhr.setRequestHeader('Content-Type', 'text/x-perso');
      xhr.responseType = 'json';
      xhr.onloadend = () => resolve({ events, status: xhr.status, data: xhr.response,
        type: xhr.getResponseHeader('Content-Type'), all: xhr.getAllResponseHeaders(),
        instance: xhr instanceof XMLHttpRequest, done: XMLHttpRequest.DONE });
      xhr.send(secret);
    })""", SECRET)
    assert result["status"] == 200 and result["data"]["body"] == SECRET
    assert result["data"]["content_type"] == "text/x-perso"
    assert result["type"] == "application/json" and "content-type:" in result["all"]
    assert result["events"] == [
        "readystatechange1", "loadstart1", "readystatechange2", "readystatechange3",
        "readystatechange4", "load4", "loadend4",
    ]
    assert result["instance"] and result["done"] == 4


def test_xhr_abort_and_sync(stack):
    result = stack.run("""async ([api]) => {
      const xhr = new XMLHttpRequest(), events = [];
      xhr.onabort = () => events.push('abort');
      xhr.onload = () => events.push('load');
      xhr.open('GET', api + '/api/test');
      xhr.send();
      xhr.abort();
      await new Promise((r) => setTimeout(r, 300));
      let sync = 'accepté';
      try { new XMLHttpRequest().open('GET', api + '/api/test', false); } catch (e) { sync = e.name; }
      return [events, xhr.readyState, sync];
    }""")
    assert result == [["abort"], 0, "InvalidAccessError"]


def test_beacon(stack):
    before = len(stack.requests)
    assert stack.run("([api, s]) => navigator.sendBeacon(api + '/api/test', s)", SECRET)
    stack.page.wait_for_timeout(500)
    assert any(url.endswith("/tunnel") for _, url, _ in stack.requests[before:])


def test_other_requests_are_untouched(stack):
    before = len(stack.requests)
    result = stack.run("""async () => {
      const viaFetch = await (await fetch('/test', { method: 'POST', body: 'clair' })).json();
      const viaXhr = await new Promise((resolve) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/test');
        xhr.onload = () => resolve(JSON.parse(xhr.responseText));
        xhr.send('clair');
      });
      return [viaFetch.body, viaXhr.body];
    }""")
    assert result == ["clair", "clair"]
    assert [body for *_, body in stack.requests[before:]] == [b"clair", b"clair"]


def test_first_call_during_page_load(stack):
    """Un script en tête de page peut appeler l'API avant la fin du chargement."""
    page = stack.context.new_page()
    page.goto(f"{stack.page_origin}/debut?{stack.api}")
    assert page.evaluate("window.r") == SECRET
    page.close()


def test_popup(stack):
    worker = stack.context.service_workers[0]
    page = stack.context.new_page()
    page.goto(worker.url.replace("background/service_worker.js", "popup/popup.html"))
    page.get_by_text("Protection active").wait_for()
    assert len(page.locator("#fingerprint").inner_text()) == 64
    page.close()


def test_key_rotation_is_transparent(stack):
    """La clé change et le serveur redémarre : l'appel suivant réussit quand même."""
    script = "async ([api]) => (await fetch(api + '/api/test')).status"
    assert stack.run(script) == 200
    stack.middleware.stop()
    failure = "async ([api, s]) => fetch(api + '/api/test', {method:'POST', body:s}).catch(e => e.name)"
    assert stack.run(failure, SECRET) == "TypeError"  # jamais de repli en clair
    stack.middleware = stack.serve(create_server(Settings.load(stack.settings)))
    time.sleep(0.1)
    assert stack.run(script) == 200


def test_wrong_pin_blocks_everything(playwright, tmp_path):
    stack = Stack(tmp_path, playwright, production=True, pin="0" * 64)
    try:
        message = stack.run(
            "async ([api, s]) => fetch(api + '/api/test', {method:'POST', body:s}).catch(e => e.message)",
            SECRET,
        )
        assert "untrusted_key" in message
        assert not any(method == "POST" for method, *_ in stack.requests)
    finally:
        stack.close()


def test_tls_versions(stack):
    if not stack.api.startswith("https"):
        pytest.skip("sans TLS")
    context = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", int(stack.api.rsplit(":", 1)[1]))) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() in ("TLSv1.2", "TLSv1.3")
