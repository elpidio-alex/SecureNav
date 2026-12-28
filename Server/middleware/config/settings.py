"""
Configuration du middleware : variables d'environnement, puis Server/.env.

Le mode par défaut est `production`, qui refuse de démarrer sur une
configuration dangereuse. `APP_ENV=development` assouplit ces contrôles.
"""

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_PORTS = {"http": 80, "https": 443}


class SettingsError(Exception):
    """Configuration absente, invalide ou dangereuse."""


def is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def read_env() -> dict[str, str | None]:
    """Fichier .env, complété par les variables d'environnement, prioritaires."""
    return {**dotenv_values(BASE_DIR / ".env"), **os.environ}


def _port(url: str) -> int | None:
    """Port d'une URL, ou -1 s'il est invalide."""
    try:
        return urlsplit(url).port
    except ValueError:
        return -1


def _origin(value: str) -> str:
    """Exige la forme exacte envoyée par le navigateur, sinon rien ne correspondrait."""
    parts, port = urlsplit(value), _port(value)
    if (
        parts.scheme not in DEFAULT_PORTS
        or not parts.hostname
        or parts.username is not None
        or value != f"{parts.scheme}://{parts.netloc.lower()}"
        or port in (-1, DEFAULT_PORTS[parts.scheme])
    ):
        raise SettingsError(
            f"ALLOWED_ORIGINS : '{value}' invalide (attendu : https://hote[:port], en "
            "minuscules, sans chemin ni port par défaut)"
        )
    return value


@dataclass(frozen=True)
class Settings:
    production: bool
    host: str
    port: int
    threads: int
    tls_cert_file: Path | None
    tls_key_file: Path | None
    tls_terminated_upstream: bool
    backend_url: str
    backend_ca_file: Path | None
    backend_timeout: int
    api_prefix: str
    allowed_origins: frozenset[str]
    trusted_proxies: frozenset[str]
    kms_mode: str
    private_key_path: Path
    private_key_passphrase: str
    previous_private_key_path: Path | None
    aws_region: str
    aws_kms_key_id: str
    aws_previous_kms_key_id: str
    max_body_bytes: int
    max_response_bytes: int
    max_clock_skew: int
    rate_limit_per_minute: int
    admin_token: str
    log_dir: Path
    log_level: str
    log_max_bytes: int
    log_backup_count: int
    ai_logs_enabled: bool
    anthropic_api_key: str
    ai_model: str
    analysis_interval_hours: int

    @classmethod
    def load(cls, env: Mapping[str, str | None] | None = None) -> "Settings":
        if env is None:
            env = read_env()

        def text(key: str, default: str = "") -> str:
            return (env.get(key) or default).strip()

        def number(key: str, default: int, low: int, high: int) -> int:
            raw = text(key, str(default))
            try:
                value = int(raw)
            except ValueError:
                raise SettingsError(f"{key} doit être un entier, reçu : '{raw}'") from None
            if not low <= value <= high:
                raise SettingsError(f"{key} doit être compris entre {low} et {high}")
            return value

        def flag(key: str) -> bool:
            raw = text(key, "false").lower()
            if raw not in ("true", "false"):
                raise SettingsError(f"{key} doit valoir true ou false, reçu : '{raw}'")
            return raw == "true"

        def path(key: str, default: str = "") -> Path | None:
            raw = text(key, default)
            return (BASE_DIR / raw).resolve() if raw else None

        def items(key: str) -> list[str]:
            return [item.strip() for item in text(key).split(",") if item.strip()]

        app_env = text("APP_ENV", "production").lower()
        if app_env not in ("production", "development"):
            raise SettingsError("APP_ENV doit valoir production ou development")

        settings = cls(
            production=app_env == "production",
            host=text("MIDDLEWARE_HOST", "127.0.0.1"),
            port=number("MIDDLEWARE_PORT", 8443, 1, 65535),
            threads=number("MIDDLEWARE_THREADS", 30, 1, 500),
            tls_cert_file=path("TLS_CERT_FILE"),
            tls_key_file=path("TLS_KEY_FILE"),
            tls_terminated_upstream=flag("TLS_TERMINATED_UPSTREAM"),
            # 127.0.0.1 et non localhost : Windows essaie d'abord ::1 et perd 2 s par requête.
            backend_url=text("BACKEND_URL", "http://127.0.0.1:3000").rstrip("/"),
            backend_ca_file=path("BACKEND_CA_FILE"),
            backend_timeout=number("BACKEND_TIMEOUT", 30, 1, 600),
            api_prefix="/" + text("API_PREFIX", "/api").strip("/"),
            allowed_origins=frozenset(_origin(o) for o in items("ALLOWED_ORIGINS")),
            trusted_proxies=frozenset(items("TRUSTED_PROXIES")),
            kms_mode=text("KMS_MODE", "local").lower(),
            private_key_path=path("RSA_PRIVATE_KEY_PATH", "keys/private_key.pem"),
            private_key_passphrase=text("RSA_PRIVATE_KEY_PASSPHRASE"),
            previous_private_key_path=path("RSA_PREVIOUS_PRIVATE_KEY_PATH"),
            aws_region=text("AWS_REGION"),
            aws_kms_key_id=text("AWS_KMS_KEY_ID"),
            aws_previous_kms_key_id=text("AWS_PREVIOUS_KMS_KEY_ID"),
            max_body_bytes=number("MAX_BODY_BYTES", 10 * 2**20, 1024, 2**30),
            max_response_bytes=number("MAX_RESPONSE_BYTES", 50 * 2**20, 1024, 2**30),
            max_clock_skew=number("MAX_CLOCK_SKEW", 60, 5, 600),
            rate_limit_per_minute=number("RATE_LIMIT_PER_MINUTE", 600, 1, 1_000_000),
            admin_token=text("ADMIN_TOKEN"),
            log_dir=path("LOG_DIR", "logs"),
            log_level=text("LOG_LEVEL", "INFO").upper(),
            log_max_bytes=number("LOG_MAX_BYTES", 10 * 2**20, 1024, 2**30),
            log_backup_count=number("LOG_BACKUP_COUNT", 5, 1, 1000),
            ai_logs_enabled=flag("AI_LOGS_ENABLED"),
            anthropic_api_key=text("ANTHROPIC_API_KEY"),
            ai_model=text("AI_MODEL", "claude-opus-5-6"),
            analysis_interval_hours=number("ANALYSIS_INTERVAL_HOURS", 0, 0, 720),
        )
        settings._validate()
        return settings

    @property
    def tls_enabled(self) -> bool:
        return self.tls_cert_file is not None

    @property
    def served_over_https(self) -> bool:
        return self.tls_enabled or self.tls_terminated_upstream

    def _validate(self):
        errors = []
        backend = urlsplit(self.backend_url)
        if backend.scheme not in DEFAULT_PORTS or not backend.hostname or _port(self.backend_url) == -1:
            errors.append("BACKEND_URL doit être une URL http(s)")
        if backend.query or backend.fragment or backend.username:
            errors.append("BACKEND_URL ne doit contenir ni identifiants, ni paramètres")
        if self.api_prefix in ("/", "/securenav"):
            errors.append("API_PREFIX ne peut valoir ni / ni /securenav")
        if self.kms_mode not in ("local", "aws"):
            errors.append("KMS_MODE doit valoir local ou aws")
        if self.kms_mode == "aws" and not self.aws_kms_key_id:
            errors.append("AWS_KMS_KEY_ID est requis avec KMS_MODE=aws")
        if self.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            errors.append("LOG_LEVEL est invalide")
        if self.admin_token and len(self.admin_token) < 32:
            errors.append("ADMIN_TOKEN doit faire au moins 32 caractères")
        if self.ai_logs_enabled and not self.anthropic_api_key:
            errors.append("ANTHROPIC_API_KEY est requis avec AI_LOGS_ENABLED=true")
        if bool(self.tls_cert_file) != bool(self.tls_key_file):
            errors.append("TLS_CERT_FILE et TLS_KEY_FILE vont ensemble")
        for file in (self.tls_cert_file, self.tls_key_file, self.backend_ca_file):
            if file and not file.is_file():
                errors.append(f"Fichier introuvable : {file}")

        if self.production:
            if not self.served_over_https:
                errors.append(
                    "TLS obligatoire en production : TLS_CERT_FILE + TLS_KEY_FILE, "
                    "ou TLS_TERMINATED_UPSTREAM=true derrière un reverse proxy local"
                )
            if self.tls_terminated_upstream and not self.tls_enabled and not is_loopback(self.host):
                errors.append("TLS_TERMINATED_UPSTREAM impose MIDDLEWARE_HOST=127.0.0.1")
            if self.tls_terminated_upstream and not self.trusted_proxies:
                errors.append(
                    "TLS_TERMINATED_UPSTREAM impose TRUSTED_PROXIES (ex. 127.0.0.1), sinon tous "
                    "les clients partagent la même limite de débit"
                )
            if not self.allowed_origins:
                errors.append("ALLOWED_ORIGINS est obligatoire en production")
            if any(not o.startswith("https://") for o in self.allowed_origins):
                errors.append("ALLOWED_ORIGINS n'accepte que https:// en production")
            if backend.scheme == "http" and not is_loopback(backend.hostname):
                errors.append("BACKEND_URL distant : https:// obligatoire en production")
        if errors:
            raise SettingsError("Configuration refusée :\n  - " + "\n  - ".join(errors))

    def summary(self) -> dict:
        """Résumé journalisable, sans aucun secret."""
        return {
            "env": "production" if self.production else "development",
            "listen": f"{self.host}:{self.port}",
            "tls": self.tls_enabled,
            "backend_url": self.backend_url,
            "kms_mode": self.kms_mode,
            "allowed_origins": sorted(self.allowed_origins),
            "admin_api": bool(self.admin_token),
            "ai_logs": self.ai_logs_enabled,
        }
