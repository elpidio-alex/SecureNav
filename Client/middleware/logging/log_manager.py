# =============================================================================
# log_manager.py — Gestion des logs du middleware SecureNav
#
# LogManager écrit tous les événements du middleware dans des fichiers
# de logs avec rotation automatique (un nouveau fichier tous les 10 MB).
#
# Il structure chaque entrée de log en JSON pour faciliter l'analyse
# par AILogSender qui les enverra à Claude.
#
# Rotation des fichiers :
#   - Taille max par fichier : 10 MB (configurable dans .env)
#   - Nombre de fichiers gardés : 5 (configurable)
#   - Au-delà : le plus ancien est supprimé automatiquement
# =============================================================================

import logging
import json
import os
from datetime import datetime
from logging.handlers import RotatingFileHandler

from middleware.config.settings import Settings


class LogManagerError(Exception):
    """Levée quand LogManager ne peut pas écrire les logs."""
    pass


class LogManager:
    """
    Gère la journalisation structurée du middleware SecureNav.

    Écrit les logs en JSON pour faciliter l'analyse automatique
    par AILogSender (Claude API).

    Chaque entrée de log contient :
        - timestamp    : horodatage ISO 8601
        - level        : DEBUG / INFO / WARNING / ERROR / CRITICAL
        - component    : nom du composant qui a généré le log
        - message      : description de l'événement
        - details      : données supplémentaires (dict, optionnel)

    Attributs :
        __logger      (logging.Logger) : logger Python sous-jacent
        __log_dir     (str)            : répertoire des fichiers de log
        __initialized (bool)           : True si le logger est prêt
    """

    def __init__(self):
        """Initialise LogManager avec la configuration depuis Settings."""
        self._log_dir = Settings.get("LOG_DIR")
        self._log_level = Settings.get("LOG_LEVEL").upper()
        self._max_bytes = Settings.get_int("LOG_MAX_BYTES")
        self._backup_count = Settings.get_int("LOG_BACKUP_COUNT")
        self._logger = None
        self._initialized = False
        self._setup()

    def _setup(self):
        """
        Configure le logger avec rotation de fichiers.
        Méthode privée appelée à l'initialisation.

        Lève :
            LogManagerError : si le répertoire de logs ne peut pas être créé.
        """
        try:
            os.makedirs(self._log_dir, exist_ok=True)

            self._logger = logging.getLogger("SecureNav.Middleware")
            self._logger.setLevel(getattr(logging, self._log_level, logging.DEBUG))

            if not self._logger.handlers:
                # Handler avec rotation automatique des fichiers
                log_path = os.path.join(
                    self._log_dir,
                    f"middleware_{datetime.now().strftime('%Y%m%d')}.log"
                )
                handler = RotatingFileHandler(
                    log_path,
                    maxBytes=self._max_bytes,
                    backupCount=self._backup_count,
                    encoding='utf-8'
                )
                handler.setFormatter(logging.Formatter('%(message)s'))
                self._logger.addHandler(handler)

                # Handler console pour le débogage
                if Settings.is_debug():
                    console = logging.StreamHandler()
                    console.setFormatter(
                        logging.Formatter('[%(asctime)s] %(message)s',
                                          datefmt='%H:%M:%S')
                    )
                    self._logger.addHandler(console)

            self._initialized = True

        except Exception as e:
            raise LogManagerError(f"Impossible d'initialiser LogManager : {e}") from e

    def _write(self, level: str, component: str, message: str, details: dict | None = None):
        """
        Écrit une entrée de log structurée en JSON.
        Méthode privée utilisée par toutes les méthodes publiques.

        Paramètres :
            level     (str)  : niveau de log.
            component (str)  : composant source de l'événement.
            message   (str)  : description de l'événement.
            details   (dict | None) : données supplémentaires (optionnel).
        """
        if not self._initialized:
            return

        entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level":     level,
            "component": component,
            "message":   message,
        }

        if details is not None:
            entry["details"] = details  # type: ignore

        log_line = json.dumps(entry, ensure_ascii=False)

        log_method = getattr(self._logger, level.lower(), self._logger.info)  # type: ignore
        log_method(log_line)

    def info(self, component: str, message: str, details: dict | None = None):
        """Log d'un événement normal."""
        self._write("INFO", component, message, details)

    def warning(self, component: str, message: str, details: dict | None = None):
        """Log d'une anomalie non bloquante."""
        self._write("WARNING", component, message, details)

    def error(self, component: str, message: str, details: dict | None = None):
        """Log d'une erreur récupérable."""
        self._write("ERROR", component, message, details)

    def critical(self, component: str, message: str, details: dict | None = None):
        """Log d'une erreur bloquante."""
        self._write("CRITICAL", component, message, details)

    def debug(self, component: str, message: str, details: dict | None = None):
        """Log de débogage — désactivé en production."""
        self._write("DEBUG", component, message, details)

    def log_request(self, method: str, url: str, status: str,
                    client_ip: str = "", duration_ms: float = 0.0):
        """
        Raccourci pour logger une requête HTTP traitée par le middleware.

        Paramètres :
            method      (str)   : méthode HTTP (GET, POST...).
            url         (str)   : URL de la requête.
            status      (str)   : résultat (success, decryption_failed...).
            client_ip   (str)   : IP du client (optionnel).
            duration_ms (float) : durée de traitement en ms (optionnel).
        """
        self._write(
            level="INFO",
            component="MiddlewareApp",
            message=f"{method} {url} → {status}",
            details={
                "method":      method,
                "url":         url,
                "status":      status,
                "client_ip":   client_ip,
                "duration_ms": round(duration_ms, 2)
            }
        )

    def log_security_event(self, event_type: str, details: dict | None = None):
        """
        Raccourci pour logger un événement de sécurité.
        Ces événements sont prioritaires pour l'analyse IA.

        Exemples d'event_type :
            'decryption_failed', 'invalid_packet', 'unknown_client',
            'repeated_failures', 'malformed_request'

        Paramètres :
            event_type (str)  : type d'événement de sécurité.
            details    (dict | None) : contexte de l'événement.
        """
        self._write(
            level="WARNING",
            component="Security",
            message=f"Événement de sécurité détecté : {event_type}",
            details=details
        )

    def get_recent_logs(self, max_lines: int = 100) -> list[dict]:
        """
        Lit les dernières entrées de log depuis le fichier courant.
        Utilisé par AILogSender pour récupérer les logs à analyser.

        Paramètres :
            max_lines (int) : nombre maximum de lignes à retourner.

        Retourne :
            list[dict] : liste d'entrées de log désérialisées depuis JSON.
        """
        log_path = os.path.join(
            self._log_dir,
            f"middleware_{datetime.now().strftime('%Y%m%d')}.log"
        )

        if not os.path.exists(log_path):
            return []

        entries = []
        try:
            with open(log_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()

            # On prend les dernières max_lines lignes
            for line in lines[-max_lines:]:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        # Ligne mal formée — on ignore
                        continue

        except Exception:
            return []

        return entries