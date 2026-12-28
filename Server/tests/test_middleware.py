import time

import pytest
from conftest import ADMIN_TOKEN, ORIGIN

from middleware.kms.key_provider import KeyProvider, add_private_key
from shared_crypto import protocol


def error(response):
    return response.status_code, response.get_json()["error"]


# ── Tunnel ───────────────────────────────────────────────────────────────────


def test_full_round_trip(client, backend):
    backend.reply = (201, [("Content-Type", "text/plain"), ("Set-Cookie", "a=1"),
                           ("Set-Cookie", "b=2"), ("X-Custom", "oui")], b"secret du backend")
    response, reply, body = client.call(
        "PUT", "/api/clients/7?tri=nom&x=%C3%A9", b"\0corps\xff",
        [("Authorization", "Bearer abc"), ("Content-Type", "image/png")], cookie="session=42",
    )
    assert (reply["s"], body) == (201, b"secret du backend")
    assert b"secret" not in response.data
    headers = {name.lower(): value for name, value in reply["h"]}
    assert headers["x-custom"] == "oui" and "set-cookie" not in headers
    assert reply["c"] == ["a=1", "b=2"]
    assert "Set-Cookie" not in response.headers

    method, path, sent, received = backend.received[0]
    assert (method, path, received) == ("PUT", "/clients/7?tri=nom&x=%C3%A9", b"\0corps\xff")
    sent = {name.lower(): value for name, value in sent.items()}
    assert sent["authorization"] == "Bearer abc"
    assert sent["content-type"] == "image/png"
    assert sent["cookie"] == "session=42"
    assert sent["x-forwarded-for"] == "127.0.0.1"


def test_page_cannot_forge_reserved_headers(client, backend):
    client.call(headers=[
        ("Cookie", "admin=1"), ("X-Forwarded-For", "1.2.3.4"), ("Host", "evil"),
        ("X-Real-IP", "1.2.3.4"), ("Origin", "https://evil"), ("Transfer-Encoding", "chunked"),
        ("X-SecureNav-Forwarded", "faux"), ("X_Forwarded_For", "1.2.3.4"),
    ], Host="evil.test")
    sent = {name.lower(): value for name, value in backend.received[0][2].items()}
    assert "cookie" not in sent and "x-real-ip" not in sent and "transfer-encoding" not in sent
    assert sent["x-forwarded-for"] == "127.0.0.1" and sent["origin"] == ORIGIN
    assert "evil" not in str(sent) and "1.2.3.4" not in str(sent)
    assert sent["host"] != "evil" and sent["x-securenav-forwarded"] == "true"


def test_stolen_outer_cookie_is_useless(client, backend):
    """Un proxy qui déchiffre HTTPS ne peut pas rejouer une session dans sa propre trame."""
    client.call(Cookie="session=VOLEE")
    assert "VOLEE" not in str(backend.received)


def test_cookie_paths_become_public(make_client, backend):
    client = make_client(BACKEND_URL=backend.url + "/interne")
    backend.reply = (200, [("Set-Cookie", "a=1; Path=/; HttpOnly"),
                           ("Set-Cookie", "b=2; path=/interne/compte; Secure")], b"")
    assert client.call()[1]["c"] == ["a=1; Path=/; HttpOnly", "b=2; path=/api/compte; Secure"]


def test_replay_is_refused(client, backend):
    frame, _ = protocol.seal_request(client.public_key, {"m": "POST", "p": "/api/x"}, b"")
    assert client.post(frame).status_code == 200
    assert error(client.post(frame)) == (409, "replayed_request")
    assert len(backend.received) == 1


@pytest.mark.parametrize("offset", [-3600, 3600])
def test_wrong_timestamp_is_refused(client, backend, offset):
    frame, _ = protocol.seal_request(
        client.public_key, {"m": "GET", "p": "/api/x"}, b"", int((time.time() + offset) * 1000)
    )
    assert error(client.post(frame)) == (409, "stale_request")
    assert not backend.received


def test_unknown_key_and_rotation(make_client, private_key, other_key, backend):
    only_new = KeyProvider()
    add_private_key(only_new, other_key)
    assert error(make_client(only_new).call()[0]) == (409, "unknown_key")

    both = KeyProvider()
    add_private_key(both, other_key)
    add_private_key(both, private_key)
    client = make_client(both)
    assert client.call()[1]["s"] == 200
    active = client.http.get("/securenav/pubkey").get_json()["kid"]
    assert active == protocol.key_id(protocol.spki_bytes(other_key.public_key())).hex()


def test_tampering_gives_a_single_generic_error(client):
    frame, _ = protocol.seal_request(client.public_key, {"m": "GET", "p": "/api/x"}, b"")
    for position in (30, len(frame) - 1):  # secret RSA, puis étiquette GCM
        altered = bytearray(frame)
        altered[position] ^= 1
        assert error(client.post(bytes(altered))) == (400, "decryption_failed")


@pytest.mark.parametrize("path", [
    "/admin", "/apix", "/api/../admin", "/api/%2e%2e/admin", "/api/%252e%252e/admin",
    "/api/..%2fadmin", "/api/..;/admin", "/api/a%0d%0ab", "/api/..%5cadmin",
])
def test_forbidden_paths(client, backend, path):
    assert error(client.call("GET", path)[0]) == (403, "path_not_allowed")
    assert not backend.received


@pytest.mark.parametrize("meta", [
    {}, {"m": "TRACE", "p": "/api/x"}, {"m": ["GET"], "p": "/api/x"} , {"m": "GET", "p": 1},
    {"m": "GET", "p": "http://evil/api/"}, {"m": "GET", "p": "/api/a b"},
    {"m": "GET", "p": "/api/x\r\nX: y"}, {"m": "GET", "p": "/api/x", "h": "non"},
    {"m": "GET", "p": "/api/x", "h": [["a", "b\r\nc: d"]]},
    {"m": "GET", "p": "/api/x", "c": "a=1\r\nX: y"}, {"m": "GET", "p": "/api/x", "c": ["a=1"]},
    {"m": "GET", "p": "/api/x", "h": [["a b", "c"]]}, {"m": "GET", "p": "/api/x", "h": [["a"]]},
])
def test_invalid_metadata(client, backend, meta):
    frame, _ = protocol.seal_request(client.public_key, meta, b"")
    assert error(client.post(frame)) == (400, "invalid_request")
    assert not backend.received


# ── Backend ──────────────────────────────────────────────────────────────────


def test_redirect_is_returned_not_followed(client, backend):
    backend.reply = (302, [("Location", f"{backend.url}/suite?a=1")], b"")
    _, reply, _ = client.call()
    assert reply["s"] == 302 and ["Location", "/api/suite?a=1"] in reply["h"]
    assert len(backend.received) == 1


def test_backend_base_path(make_client, backend):
    client = make_client(BACKEND_URL=backend.url + "/interne")
    backend.reply = (302, [("Location", "/interne/suite")], b"")
    _, reply, _ = client.call("GET", "/api/x")
    assert backend.received[0][1] == "/interne/x"
    assert ["Location", "/api/suite"] in reply["h"]


def test_backend_down_is_reported_inside_the_tunnel(make_client):
    _, reply, body = make_client(BACKEND_URL="http://127.0.0.1:1").call()
    assert reply["s"] == 502 and body == b'{"error":"backend_unavailable"}'


def test_backend_error_status_is_kept(client, backend):
    backend.reply = (404, [], b"absent")
    _, reply, body = client.call()
    assert (reply["s"], body) == (404, b"absent")


def test_oversized_response(make_client, backend):
    backend.reply = (200, [], b"x" * 5000)
    client = make_client(MAX_RESPONSE_BYTES="1024")
    assert client.call()[1]["s"] == 502
    backend.reply = (200, [], b"ok")
    assert client.call()[2] == b"ok"


# ── Accès ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("path", ["/api", "/api/test", "/%61pi/test"])
def test_cleartext_is_refused(client, backend, path):
    assert error(client.http.post(path, data=b"secret")) == (426, "encryption_required")
    assert not backend.received


def test_foreign_origin_is_refused(client, backend):
    response = client.call(Origin="https://evil.test")[0]
    assert error(response) == (403, "origin_refused")
    assert "Access-Control-Allow-Origin" not in response.headers
    assert not backend.received


def test_cors_preflight(client):
    response = client.http.options("/securenav/tunnel", headers={"Origin": ORIGIN})
    assert response.headers["Access-Control-Allow-Origin"] == ORIGIN
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert "X-SecureNav" in response.headers["Access-Control-Allow-Headers"]


@pytest.mark.parametrize("header", [{"X_SecureNav": ""}, {"Content_Type": "text/plain"}])
def test_requests_that_skip_preflight_are_refused(client, header):
    frame, _ = protocol.seal_request(client.public_key, {"m": "GET", "p": "/api/x"}, b"")
    assert error(client.post(frame, **header)) == (400, "malformed_frame")


def test_admin_routes_need_the_token(client, make_client):
    for method, path in (("GET", "/securenav/stats"), ("POST", "/securenav/analyze")):
        assert client.http.open(path, method=method).status_code == 401
        bad = {"Authorization": "Bearer faux"}
        assert client.http.open(path, method=method, headers=bad).status_code == 401
        good = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
        assert client.http.open(path, method=method, headers=good).status_code == 200
    assert make_client(ADMIN_TOKEN="").http.get("/securenav/stats").status_code == 404


def test_rate_limit(make_client):
    client = make_client(RATE_LIMIT_PER_MINUTE="3")
    statuses = [client.call()[0].status_code for _ in range(5)]
    assert statuses == [200, 200, 200, 429, 429]


def test_oversized_request(make_client):
    client = make_client(MAX_BODY_BYTES="1024")
    assert client.call(body=b"x" * 2000)[0].status_code == 413
    assert client.call(body=b"x" * 500_000)[0].status_code == 413


def test_client_ip_behind_trusted_proxy(make_client, backend):
    make_client(TRUSTED_PROXIES="127.0.0.1").call(X_Forwarded_For="6.6.6.6, 10.0.0.9")
    assert backend.received[0][2]["X-Forwarded-For"] == "10.0.0.9"


# ── Journaux ─────────────────────────────────────────────────────────────────


def test_logs_contain_no_sensitive_data(client):
    client.call(path="/api/x?token=PARAMETRE", body=b"CORPS",
                headers=[("Authorization", "ENTETE")], cookie="s=COOKIE")
    log = client.app.logs.path.read_text(encoding="utf-8")
    assert "Requête traitée" in log
    assert not any(word in log for word in ("PARAMETRE", "CORPS", "ENTETE", "COOKIE"))
    assert ADMIN_TOKEN not in log


def test_logs_cannot_be_flooded(client):
    for _ in range(300):
        client.http.get("/api/x")
    assert client.app.logs.path.read_text(encoding="utf-8").count("cleartext_refused") <= 65
    stats = client.http.get(
        "/securenav/stats", headers={"Authorization": f"Bearer {ADMIN_TOKEN}"}
    ).get_json()
    assert stats["counters"]["cleartext_refused"] == 300


def test_ai_analysis_hides_ip_addresses(client):
    client.post(b"faux")
    entries = client.app._ai._pseudonymize(client.app.logs.recent())
    assert "127.0.0.1" not in str([e.get("details", {}).get("client_ip") for e in entries])
    assert "127.0.0.1" in str(client.app.logs.recent())
