"""
Application du middleware SecureNav.

    GET  /securenav/pubkey   clé publique active et heure du serveur
    GET  /securenav/health   sonde de disponibilité
    POST /securenav/tunnel   requête chiffrée → backend → réponse chiffrée
    GET  /securenav/stats    compteurs            (jeton administrateur)
    POST /securenav/analyze  analyse des journaux (jeton administrateur)

La méthode, l'URL, les en-têtes et le corps d'origine voyagent chiffrés dans
le tunnel. Un appel direct à l'API, donc en clair, est toujours refusé.
"""

import base64
import hmac
import json
import threading
import time
from collections import Counter

from flask import Flask, Response, jsonify, request
from werkzeug.exceptions import HTTPException

from middleware.config.settings import Settings
from middleware.core.guards import RateLimiter, ReplayGuard
from middleware.core.request_forwarder import (
    BROWSER_HEADERS,
    BackendError,
    RequestForwarder,
    parse_meta,
)
from middleware.kms.key_provider import KeyProvider, KeyProviderError, load_keys
from middleware.logging.ai_log_sender import AILogSender, AILogSenderError
from middleware.logging.log_manager import LogManager
from shared_crypto import protocol
from shared_crypto.exceptions import ProtocolError

FRAME_TYPE = "application/octet-stream"
FRAME_OVERHEAD = 128 * 1024  # métadonnées et en-tête de trame
SECURITY_LOGS_PER_MINUTE = 60  # par adresse IP ; les compteurs restent exacts
REPORTS_KEPT = 90
ERROR_STATUS = {
    "rate_limited": 429,
    "overloaded": 503,
    "unknown_key": 409,
    "stale_request": 409,
    "replayed_request": 409,
    "path_not_allowed": 403,
}


class MiddlewareApp:
    def __init__(self, settings: Settings, keys: KeyProvider | None = None):
        self.settings = settings
        self.logs = LogManager(settings)
        self._keys = keys or load_keys(settings)
        self._forwarder = RequestForwarder(settings)
        self._replay = ReplayGuard(settings.max_clock_skew)
        self._limiter = RateLimiter(settings.rate_limit_per_minute)
        # Un client ne doit pas pouvoir noyer ses traces en remplissant le journal.
        self._log_limiter = RateLimiter(SECURITY_LOGS_PER_MINUTE)
        self._ai = AILogSender(settings, self.logs)
        self._ai_lock = threading.Lock()
        self._counters: Counter[str] = Counter()
        self._counters_lock = threading.Lock()
        self._started = time.monotonic()
        self.flask = self._build()
        self.logs.info("MiddlewareApp", "Middleware prêt", **settings.summary())

    # ── Construction ─────────────────────────────────────────────────────────

    def _build(self) -> Flask:
        app = Flask(__name__, static_folder=None)
        app.config["MAX_CONTENT_LENGTH"] = self.settings.max_body_bytes + FRAME_OVERHEAD
        app.add_url_rule("/securenav/pubkey", view_func=self._pubkey)
        app.add_url_rule("/securenav/health", view_func=self._health)
        app.add_url_rule("/securenav/tunnel", view_func=self._tunnel, methods=["POST"])
        app.add_url_rule("/securenav/stats", view_func=self._stats)
        app.add_url_rule("/securenav/analyze", view_func=self._analyze, methods=["POST"])
        app.before_request(self._check_origin)
        app.after_request(self._finish)
        app.register_error_handler(ProtocolError, self._on_protocol_error)
        app.register_error_handler(HTTPException, self._on_http_error)
        app.register_error_handler(Exception, self._on_unexpected_error)
        return app

    def _count(self, name: str):
        with self._counters_lock:
            self._counters[name] += 1

    def _report(self, event: str, client: str, **details):
        self._count(event)
        if self._log_limiter.allow(client):
            self.logs.security(event, client_ip=client, **details)

    def _client_ip(self) -> str:
        peer = request.remote_addr or "unknown"
        if peer in self.settings.trusted_proxies:
            # Seule la dernière valeur a été ajoutée par notre proxy de confiance.
            forwarded = request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
            return forwarded or peer
        return peer

    # ── Filtres communs ──────────────────────────────────────────────────────

    def _check_origin(self):
        # Publics et sans effet : le service worker y accède avec sa propre origine.
        if request.path in ("/securenav/pubkey", "/securenav/health"):
            return None
        origin = request.headers.get("Origin")
        if origin and origin not in self.settings.allowed_origins:
            self._report("origin_refused", self._client_ip(), origin=origin[:200])
            return self._error("origin_refused", 403)
        path = request.path
        if path == self.settings.api_prefix or path.startswith(self.settings.api_prefix + "/"):
            if request.method != "OPTIONS":
                self._report("cleartext_refused", self._client_ip())
            return self._error("encryption_required", 426)
        return None

    def _finish(self, response: Response) -> Response:
        headers = response.headers
        origin = request.headers.get("Origin")
        headers.add("Vary", "Origin")
        if origin in self.settings.allowed_origins:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
            if request.method == "OPTIONS":
                headers["Access-Control-Allow-Methods"] = "GET, POST"
                headers["Access-Control-Allow-Headers"] = "Content-Type, X-SecureNav"
                headers["Access-Control-Max-Age"] = "600"
        headers["Cache-Control"] = "no-store"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if self.settings.served_over_https:
            headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @staticmethod
    def _error(code: str, status: int) -> Response:
        response = jsonify({"error": code})
        response.status_code = status
        return response

    def _on_protocol_error(self, error: ProtocolError) -> Response:
        client = self._client_ip()
        self._report(error.code, client)
        if error.code not in ("rate_limited", "overloaded", "unknown_key", "stale_request"):
            self._limiter.penalize(client)
        return self._error(error.code, ERROR_STATUS.get(error.code, 400))

    def _on_http_error(self, error: HTTPException) -> Response:
        return self._error(error.name.lower().replace(" ", "_"), error.code or 500)

    def _on_unexpected_error(self, error: Exception) -> Response:
        # Le type suffit : le message pourrait contenir des données déchiffrées.
        trace = error.__traceback__
        while trace and trace.tb_next:
            trace = trace.tb_next
        where = f"{trace.tb_frame.f_code.co_name}:{trace.tb_lineno}" if trace else "?"
        self._count("internal_error")
        self.logs.error("MiddlewareApp", "Erreur interne", type=type(error).__name__, where=where)
        return self._error("internal_error", 500)

    # ── Routes publiques ─────────────────────────────────────────────────────

    def _pubkey(self) -> Response:
        return jsonify({
            "v": protocol.VERSION,
            "kid": self._keys.active_kid.hex(),
            "spki": base64.b64encode(self._keys.active_spki).decode(),
            "now": int(time.time() * 1000),
        })

    @staticmethod
    def _health() -> Response:
        return jsonify({"status": "ok"})

    def _tunnel(self) -> Response:
        started = time.monotonic()
        client = self._client_ip()
        if not self._limiter.allow(client):
            raise ProtocolError("rate_limited")
        # Cet en-tête et ce type imposent un contrôle CORS préalable : un site
        # tiers ne peut pas faire émettre cette requête par le navigateur.
        if request.headers.get("X-SecureNav") != "2" or request.mimetype != FRAME_TYPE:
            raise ProtocolError("malformed_frame")

        frame = protocol.parse_request(request.get_data(cache=False))
        self._replay.check_time(frame.timestamp_ms)
        try:
            secret = self._keys.decrypt_secret(frame.kid, frame.encrypted_secret)
        except KeyProviderError as e:
            self.logs.error("KeyProvider", "Service de clés indisponible", error=str(e))
            return self._error("key_service_unavailable", 503)
        session = protocol.derive_keys(secret)
        meta, body = protocol.open_request(frame, session)
        self._replay.register(session.replay_id)
        if len(body) > self.settings.max_body_bytes:
            return self._error("request_entity_too_large", 413)
        backend_request = parse_meta(meta, self.settings.api_prefix)

        context = {name: request.headers[name] for name in BROWSER_HEADERS if name in request.headers}
        context.update({
            "X-Forwarded-For": client,
            "X-Forwarded-Proto": "https" if self.settings.served_over_https else "http",
            "X-SecureNav-Forwarded": "true",
        })
        try:
            answer = self._forwarder.forward(backend_request, body, context)
            # Les cookies restent dans le tunnel : un proxy qui déchiffre HTTPS pourrait
            # sinon les voler et fabriquer ses propres requêtes chiffrées.
            reply = {"s": answer.status, "h": answer.headers, "c": answer.cookies}
            content = answer.body
        except BackendError as e:
            self._count("backend_error")
            self.logs.error("RequestForwarder", "Backend en erreur", error=str(e))
            reply = {"s": 502, "h": [["content-type", "application/json"]]}
            content = b'{"error":"backend_unavailable"}'

        response = Response(protocol.seal_response(session, reply, content), mimetype=FRAME_TYPE)
        self._count("tunneled")
        self.logs.info(
            "MiddlewareApp",
            "Requête traitée",
            client_ip=client,
            method=backend_request.method,
            path=backend_request.target.split("?", 1)[0],  # les paramètres peuvent être sensibles
            status=reply["s"],
            duration_ms=round((time.monotonic() - started) * 1000, 1),
        )
        return response

    # ── Routes d'administration ──────────────────────────────────────────────

    def _require_admin(self) -> Response | None:
        if not self.settings.admin_token:
            return self._error("not_found", 404)
        client = self._client_ip()
        if not self._limiter.allow(client):
            raise ProtocolError("rate_limited")
        expected = f"Bearer {self.settings.admin_token}".encode()
        given = request.headers.get("Authorization", "").encode("utf-8", "replace")
        if not hmac.compare_digest(given, expected):
            self._limiter.penalize(client)
            self._report("admin_refused", client)
            return self._error("unauthorized", 401)
        return None

    def _stats(self) -> Response:
        denied = self._require_admin()
        if denied:
            return denied
        with self._counters_lock:
            counters = dict(self._counters)
        return jsonify({
            "uptime_seconds": int(time.monotonic() - self._started),
            "kid": self._keys.active_kid.hex(),
            "counters": counters,
        })

    def start_periodic_analysis(self):
        """Sans effet si ANALYSIS_INTERVAL_HOURS vaut 0."""
        if self.settings.analysis_interval_hours:
            threading.Thread(target=self._analyze_forever, daemon=True).start()

    def _analyze_forever(self):
        while True:
            time.sleep(self.settings.analysis_interval_hours * 3600)
            try:
                self.write_report()
            except (AILogSenderError, OSError) as e:
                self.logs.error("AILogSender", "Analyse périodique en échec", error=str(e))

    def write_report(self):
        """Enregistre une analyse dans LOG_DIR/reports et garde les derniers rapports."""
        with self._ai_lock:
            report = self._ai.analyze()
        folder = self.settings.log_dir / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / time.strftime("analyse-%Y%m%d-%H%M%S.json")
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        for old in sorted(folder.glob("analyse-*.json"))[:-REPORTS_KEPT]:
            old.unlink()
        return path

    def _analyze(self) -> Response:
        denied = self._require_admin()
        if denied:
            return denied
        if not self._ai_lock.acquire(blocking=False):
            return self._error("analysis_in_progress", 409)
        try:
            return jsonify(self._ai.analyze())
        except AILogSenderError as e:
            self.logs.error("AILogSender", str(e))
            return self._error("analysis_failed", 502)
        finally:
            self._ai_lock.release()
