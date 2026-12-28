"""Transmission des requêtes déchiffrées au backend applicatif."""

import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import urllib3

from middleware.config.settings import Settings
from shared_crypto.exceptions import ProtocolError

METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}")
_BAD_VALUE = re.compile(r"[^\t\x20-\x7e\x80-\xff]")
_COOKIE_PATH = re.compile(r"(;\s*path\s*=\s*)(/[^;]*)", re.IGNORECASE)
_TARGET = re.compile(r"/[\x21-\x5b\x5d-\x7e]*")  # ASCII visible, sans espace ni antislash

HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
})
# Fixés par le navigateur ou par le middleware : jamais acceptés depuis la page.
RESERVED = HOP_BY_HOP | {
    "accept-encoding", "content-length", "cookie", "expect", "forwarded", "host",
    "origin", "referer", "user-agent", "via", "x-real-ip",
}
RESERVED_PREFIXES = ("x-forwarded-", "x-securenav", "sec-", "proxy-")
# Repris de la requête externe, où le navigateur garantit leur valeur.
BROWSER_HEADERS = ("Origin", "Referer", "User-Agent", "Accept-Language")
DROPPED_RESPONSE_HEADERS = HOP_BY_HOP | {
    "content-encoding", "content-length", "server", "set-cookie", "x-powered-by",
}


class BackendError(Exception):
    """Backend injoignable ou réponse inexploitable."""


@dataclass(frozen=True)
class BackendRequest:
    method: str
    target: str
    headers: dict[str, str]


@dataclass(frozen=True)
class BackendResponse:
    status: int
    headers: list[list[str]]
    cookies: list[str]
    body: bytes


def parse_meta(meta: dict, api_prefix: str) -> BackendRequest:
    """Valide les métadonnées déchiffrées : elles restent des données non fiables."""
    method, target, headers = meta.get("m"), meta.get("p"), meta.get("h", [])
    if not isinstance(method, str) or not isinstance(target, str):
        raise ProtocolError("invalid_request")
    if method not in METHODS or len(target) > 16_384:
        raise ProtocolError("invalid_request")
    if not _TARGET.fullmatch(target) or "#" in target:
        raise ProtocolError("invalid_request")

    path = target.split("?", 1)[0]
    if path != api_prefix and not path.startswith(api_prefix + "/"):
        raise ProtocolError("path_not_allowed")
    decoded = path
    for _ in range(3):  # détecte aussi %252e%252e
        if any(part in (".", "..") for part in re.split(r"[/\\;]", decoded)):
            raise ProtocolError("path_not_allowed")
        decoded = unquote(decoded)
    if re.search(r"[\x00-\x1f\\]", decoded):
        raise ProtocolError("path_not_allowed")

    cookie = meta.get("c", "")
    if not isinstance(cookie, str) or len(cookie) > 16_384 or _BAD_VALUE.search(cookie):
        raise ProtocolError("invalid_request")
    if not isinstance(headers, list) or len(headers) > 100:
        raise ProtocolError("invalid_request")
    accepted: dict[str, str] = {}
    for item in headers:
        if not isinstance(item, list) or len(item) != 2 or not all(
            isinstance(part, str) for part in item
        ):
            raise ProtocolError("invalid_request")
        name, value = item[0].lower(), item[1]
        if not _HEADER_NAME.fullmatch(name) or _BAD_VALUE.search(value):
            raise ProtocolError("invalid_request")
        # Beaucoup de backends confondent X_Forwarded_For et X-Forwarded-For : un nom
        # avec « _ » permettrait de falsifier un en-tête réservé.
        if "_" not in name and name not in RESERVED and not name.startswith(RESERVED_PREFIXES):
            accepted[name] = value

    if cookie:
        accepted["cookie"] = cookie  # lu dans le tunnel, jamais dans la requête externe

    stripped = target[len(api_prefix):]
    return BackendRequest(method, stripped if stripped.startswith("/") else "/" + stripped, accepted)


class RequestForwarder:
    """
    Le préfixe d'API est retiré : /api/clients devient {BACKEND_URL}/clients.
    Les redirections ne sont jamais suivies ici, pour ne pas laisser le backend
    désigner une autre cible interne ; le navigateur s'en charge.
    """

    def __init__(self, settings: Settings):
        self._settings = settings
        parts = urlsplit(settings.backend_url)
        self._origin = f"{parts.scheme}://{parts.netloc}"
        self._base_path = parts.path
        options = {}
        if parts.scheme == "https":
            options["cert_reqs"] = "CERT_REQUIRED"
            if settings.backend_ca_file:
                options["ca_certs"] = str(settings.backend_ca_file)
        self._pool = urllib3.connection_from_url(
            self._origin,
            maxsize=settings.threads,
            timeout=urllib3.Timeout(connect=5, read=settings.backend_timeout),
            **options,
        )

    def forward(self, req: BackendRequest, body: bytes, context: dict[str, str]) -> BackendResponse:
        headers = {**req.headers, **context, "Accept-Encoding": "identity"}
        response = None
        try:
            response = self._pool.urlopen(
                req.method,
                self._base_path + req.target,
                body=body or None,
                headers=headers,
                redirect=False,
                retries=False,
                preload_content=False,
            )
            limit = self._settings.max_response_bytes
            data = response.read(limit + 1, decode_content=True)
            if len(data) > limit:
                raise BackendError("Réponse du backend trop volumineuse")
            result = BackendResponse(
                status=response.status,
                headers=[
                    [name, self._public_location(value) if name.lower() == "location" else value]
                    for name, value in response.headers.items()
                    if name.lower() not in DROPPED_RESPONSE_HEADERS
                ],
                cookies=[
                    _COOKIE_PATH.sub(self._public_cookie_path, cookie)
                    for cookie in response.headers.getlist("set-cookie")
                ],
                body=data,
            )
            response.release_conn()
            return result
        except (urllib3.exceptions.HTTPError, OSError) as e:
            raise BackendError(type(e).__name__) from e
        finally:
            # Une réponse lue en partie ne doit pas retourner dans le pool.
            if response is not None and response.connection is not None:
                response.close()

    def _public_cookie_path(self, match: re.Match) -> str:
        path = match[2].strip()
        return match[1] + (path if path == "/" else self._public_location(path))

    def _public_location(self, location: str) -> str:
        """Réécrit une redirection interne vers son adresse publique."""
        path = location.removeprefix(self._origin)
        if not path.startswith("/") or path.startswith("//"):
            return location
        if self._base_path:
            if not path.startswith(self._base_path + "/"):
                return path
            path = path[len(self._base_path):]
        return self._settings.api_prefix + path
