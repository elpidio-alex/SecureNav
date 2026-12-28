# =============================================================================
# request_forwarder.py — Transmission des requêtes au backend applicatif
#
# RequestForwarder prend les requêtes déchiffrées par Decryptor
# et les transmet au backend applicatif (ton app Flask, Django, etc.)
# comme si elles n'avaient jamais été chiffrées.
#
# Le backend ne sait pas que le middleware existe —
# il reçoit des requêtes HTTP normales et répond normalement.
#
# Flux complet :
#   Extension (chiffré) → Middleware → Decryptor (clair)
#   → RequestForwarder → Backend (clair)
#   → RequestForwarder reçoit réponse → Encryptor (chiffré)
#   → Extension (déchiffre et affiche)
# =============================================================================

import json
import time
import urllib.request
import urllib.error
from urllib.parse import urljoin

from middleware.config.settings import Settings
from middleware.logging.log_manager import LogManager


class RequestForwarderError(Exception):
    """Levée quand la transmission au backend échoue."""
    pass


class RequestForwarder:
    """
    Transmet les requêtes déchiffrées au backend applicatif
    et retourne les réponses brutes.

    Attributs :
        __backend_url  (str)        : URL de base du backend
        __timeout      (int)        : timeout des requêtes en secondes
        __log_manager  (LogManager) : journalisation
        __total_forwarded (int)     : compteur de requêtes transmises
        __total_failed    (int)     : compteur d'échecs
    """

    def __init__(self, log_manager: LogManager):
        """
        Initialise RequestForwarder.

        Paramètres :
            log_manager (LogManager) : instance pour la journalisation.
        """
        self._backend_url = Settings.get("BACKEND_URL").rstrip('/')
        self._timeout = Settings.get_int("request_timeout") \
            if Settings.get("request_timeout") else 30
        self._log_manager = log_manager
        self._total_forwarded = 0
        self._total_failed = 0

    def forward(self, method: str, path: str,
                body: bytes | None = None, headers: dict | None = None) -> tuple[bytes, int]:
        """
        Transmet une requête déchiffrée au backend et retourne la réponse.

        Paramètres :
            method  (str)   : méthode HTTP ('GET', 'POST', 'PUT', 'DELETE'...).
            path    (str)   : chemin de la requête (ex: '/api/users').
            body    (bytes) : corps de la requête déchiffré (optionnel pour GET).
            headers (dict)  : headers HTTP à transmettre (optionnel).

        Retourne :
            tuple (response_body, status_code) :
                - response_body (bytes) : réponse du backend.
                - status_code   (int)   : code HTTP retourné par le backend.

        Lève :
            RequestForwarderError : si la transmission échoue.
        """
        target_url = f"{self._backend_url}{path}"
        start_time = time.time()

        try:
            # Construction de la requête vers le backend
            req_headers = self._build_headers(headers)

            req = urllib.request.Request(
                url=target_url,
                data=body if body else None,
                method=method.upper(),
                headers=req_headers
            )

            with urllib.request.urlopen(req, timeout=self._timeout) as response:
                response_body = response.read()
                status_code = response.status

            duration_ms = (time.time() - start_time) * 1000
            self._total_forwarded += 1

            self._log_manager.info(
                component="RequestForwarder",
                message=f"Requête transmise au backend",
                details={
                    "method":      method.upper(),
                    "url":         target_url,
                    "status":      status_code,
                    "duration_ms": round(duration_ms, 2),
                    "taille_réponse": f"{len(response_body)} octets"
                }
            )

            return response_body, status_code

        except urllib.error.HTTPError as e:
            # Le backend a répondu mais avec une erreur HTTP
            # On retourne quand même la réponse — c'est le backend qui décide
            self._total_forwarded += 1
            error_body = e.read() if hasattr(e, 'read') else b''
            return error_body, e.code

        except urllib.error.URLError as e:
            self._total_failed += 1
            self._log_manager.error(
                component="RequestForwarder",
                message="Backend inaccessible",
                details={
                    "url":    target_url,
                    "erreur": str(e.reason)
                }
            )
            raise RequestForwarderError(
                f"Backend inaccessible à {target_url} : {e.reason}\n"
                f"Vérifiez que BACKEND_URL est correct dans .env "
                f"et que votre application backend est démarrée."
            ) from e

        except Exception as e:
            self._total_failed += 1
            self._log_manager.error(
                component="RequestForwarder",
                message="Erreur inattendue lors de la transmission",
                details={"erreur": str(e)}
            )
            raise RequestForwarderError(
                f"Erreur inattendue lors de la transmission : {e}"
            ) from e

    def _build_headers(self, original_headers: dict | None = None) -> dict:
        """
        Construit les headers HTTP pour la requête vers le backend.
        Méthode privée.

        Ajoute un header X-SecureNav-Forwarded pour que le backend
        sache que la requête a transité par le middleware SecureNav.

        Paramètres :
            original_headers (dict) : headers originaux de la requête.

        Retourne :
            dict : headers finaux à envoyer au backend.
        """
        headers = {
            'Content-Type':           'application/json',
            'X-SecureNav-Forwarded':  'true',
            'X-SecureNav-Version':    '1.0',
        }

        # Transmission des headers originaux (sauf ceux liés au chiffrement)
        excluded = {'content-length', 'transfer-encoding', 'x-securenav-encrypted'}
        if original_headers:
            for key, value in original_headers.items():
                if key.lower() not in excluded:
                    headers[key] = value

        return headers

    def get_stats(self) -> dict:
        """
        Retourne les statistiques de transmission.

        Retourne :
            dict : { 'forwarded', 'failed', 'success_rate' }
        """
        total = self._total_forwarded + self._total_failed
        success_rate = (self._total_forwarded / total * 100) if total > 0 else 0.0
        return {
            'forwarded':    self._total_forwarded,
            'failed':       self._total_failed,
            'success_rate': round(success_rate, 2)
        }