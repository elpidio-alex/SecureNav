# =============================================================================
# request_interceptor.py — Interception et chiffrement des requêtes sortantes
#
# RequestInterceptor intercepte toutes les requêtes HTTP qui quittent
# le navigateur avant qu'elles ne soient envoyées au serveur.
#
# Ce qu'il fait concrètement :
#   1. Reçoit le corps brut de la requête (texte, JSON, formulaire...)
#   2. Le chiffre via CryptoEngine (AES + RSA)
#   3. Retourne le corps chiffré à ServiceWorker pour envoi
#
# Ce qu'il ne fait PAS :
#   - Il ne modifie pas les headers HTTP (c'est ServiceWorker qui le fait)
#   - Il ne gère pas la connexion réseau
#   - Il ne connaît pas l'URL de destination
# =============================================================================

import json
from extension.core.crypto_engine import CryptoEngine, CryptoEngineError
from extension.core.key_manager import KeyManager
from extension.utils.logger import Logger


class RequestInterceptorError(Exception):
    """Levée quand l'interception ou le chiffrement d'une requête échoue."""
    pass


class RequestInterceptor:
    """
    Intercepte les requêtes HTTP sortantes et les chiffre avant envoi.

    Attributs :
        __crypto_engine (CryptoEngine) : moteur de chiffrement
        __log           (Logger)       : logger du composant
        __intercepted   (int)          : compteur de requêtes interceptées
        __failed        (int)          : compteur d'échecs
    """

    def __init__(self, key_manager: KeyManager):
        """
        Initialise RequestInterceptor.

        Paramètres :
            key_manager (KeyManager) : instance avec la clé publique RSA chargée.
        """
        self._crypto_engine = CryptoEngine(key_manager)
        self._log = Logger("RequestInterceptor")
        self._intercepted = 0
        self._failed = 0

    def intercept(self, body: str | bytes, url: str = "") -> dict:
        """
        Intercepte et chiffre le corps d'une requête HTTP sortante.

        Paramètres :
            body (str | bytes) : corps de la requête à chiffrer.
                                 Si str, sera encodé en UTF-8.
            url  (str)         : URL de destination — uniquement pour les logs.

        Retourne :
            dict : paquet chiffré prêt à être envoyé
                   { 'encrypted_key': str, 'iv': str, 'ciphertext': str }

        Lève :
            RequestInterceptorError : si le chiffrement échoue.
        """
        try:
            # Conversion str → bytes si nécessaire
            if isinstance(body, str):
                body_bytes = body.encode('utf-8')
            elif isinstance(body, bytes):
                body_bytes = body
            else:
                raise RequestInterceptorError(
                    f"Type de corps invalide : {type(body).__name__}. "
                    f"Attendu : str ou bytes."
                )

            # Chiffrement via CryptoEngine
            encrypted_packet = self._crypto_engine.encrypt_request(body_bytes)

            self._intercepted += 1
            self._log.info(
                "Requête interceptée et chiffrée",
                url=url,
                taille_originale=f"{len(body_bytes)} octets",
                total_interceptées=self._intercepted
            )

            return encrypted_packet

        except CryptoEngineError as e:
            self._failed += 1
            self._log.error(
                "Échec du chiffrement de la requête",
                exception=e,
                url=url,
                total_échecs=self._failed
            )
            raise RequestInterceptorError(
                f"Impossible de chiffrer la requête vers {url} : {e}"
            ) from e

    def intercept_json(self, data: dict, url: str = "") -> dict:
        """
        Chiffre un dictionnaire Python sérialisé en JSON.
        Raccourci pratique pour les requêtes JSON (les plus courantes).

        Paramètres :
            data (dict) : données à sérialiser et chiffrer.
            url  (str)  : URL de destination pour les logs.

        Retourne :
            dict : paquet chiffré.

        Lève :
            RequestInterceptorError : si la sérialisation ou le chiffrement échoue.
        """
        try:
            json_bytes = json.dumps(data, ensure_ascii=False).encode('utf-8')
            return self.intercept(json_bytes, url)
        except json.JSONDecodeError as e:
            raise RequestInterceptorError(f"Impossible de sérialiser les données en JSON : {e}") from e

    def get_stats(self) -> dict:
        """
        Retourne les statistiques d'interception.
        Utile pour les logs et le monitoring.

        Retourne :
            dict : { 'intercepted': int, 'failed': int, 'success_rate': float }
        """
        total = self._intercepted + self._failed
        success_rate = (self._intercepted / total * 100) if total > 0 else 0.0
        return {
            'intercepted': self._intercepted,
            'failed': self._failed,
            'success_rate': round(success_rate, 2)
        }