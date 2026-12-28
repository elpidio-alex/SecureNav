# =============================================================================
# pubkey_fetcher.py — Récupération de la clé publique RSA du serveur
#
# PubKeyFetcher contacte l'endpoint GET /pubkey du middleware SecureNav
# de l'entreprise pour récupérer la clé publique RSA.
#
# L'URL de cet endpoint est définie dans Config (server_url + pubkey_endpoint),
# ce qui permet à chaque entreprise d'avoir son propre serveur.
#
# Gestion des erreurs réseau :
#   On retente jusqu'à pubkey_retry_count fois avec un délai de
#   pubkey_retry_delay secondes entre chaque tentative.
#   Si toutes les tentatives échouent, on lève une exception.
# =============================================================================

import time
import urllib.request
import urllib.error
import ssl

from extension.core.config import Config, ConfigError
from extension.core.key_manager import KeyManager
from shared_crypto.exceptions import RSAError
from extension.utils.logger import Logger


class PubKeyFetcherError(Exception):
    """Levée quand la récupération de la clé publique échoue."""
    pass


class PubKeyFetcher:
    """
    Récupère la clé publique RSA depuis le serveur middleware de l'entreprise.

    Flux :
        1. Lit l'URL du serveur depuis Config
        2. Envoie GET /securenav/pubkey
        3. Reçoit la clé publique PEM en réponse
        4. La passe à KeyManager pour stockage

    Attributs :
        __config      (Config)     : configuration (URL serveur, timeouts...)
        __key_manager (KeyManager) : stockage de la clé publique
        __log         (Logger)     : logger du composant
    """

    def __init__(self, key_manager: KeyManager):
        """
        Initialise PubKeyFetcher.

        Paramètres :
            key_manager (KeyManager) : instance pour stocker la clé récupérée.
        """
        self._config = Config()
        self._key_manager = key_manager
        self._log = Logger("PubKeyFetcher")

    def fetch(self) -> bool:
        """
        Récupère la clé publique RSA depuis le serveur.
        Retente automatiquement en cas d'échec réseau.

        Retourne :
            bool : True si la clé a été récupérée et stockée avec succès.

        Lève :
            PubKeyFetcherError : si toutes les tentatives ont échoué.
        """
        pubkey_url = self._config.get_pubkey_url()
        max_retries = int(self._config.get("pubkey_retry_count", 3) or 3)
        retry_delay = float(self._config.get("pubkey_retry_delay", 2) or 2)
        timeout     = int(self._config.get("request_timeout", 10) or 10)

        self._log.info("Récupération de la clé publique RSA", url=pubkey_url)

        last_error = None

        for attempt in range(1, max_retries + 1):
            try:
                pem_data = self._do_request(pubkey_url, timeout)
                self._key_manager.store_public_key(pem_data)
                self._log.info(
                    "Clé publique récupérée avec succès",
                    tentative=f"{attempt}/{max_retries}"
                )
                return True

            except PubKeyFetcherError as e:
                last_error = e
                self._log.warning(
                    f"Tentative {attempt}/{max_retries} échouée",
                    erreur=str(e)
                )
                if attempt < max_retries:
                    time.sleep(retry_delay)

        # Toutes les tentatives ont échoué
        raise PubKeyFetcherError(
            f"Impossible de récupérer la clé publique après {max_retries} tentatives. "
            f"Vérifiez que le serveur middleware est accessible à : {pubkey_url}\n"
            f"Dernière erreur : {last_error}"
        )

    def _do_request(self, url: str, timeout: int) -> bytes:
        """
        Effectue la requête HTTP GET vers l'endpoint /pubkey.
        Méthode privée.

        Paramètres :
            url     (str) : URL complète de l'endpoint.
            timeout (int) : timeout en secondes.

        Retourne :
            bytes : corps de la réponse (clé publique PEM).

        Lève :
            PubKeyFetcherError : si la requête échoue.
        """
        try:
            # Contexte SSL — en production, vérifier le certificat du serveur
            # En test local avec un certificat auto-signé, on désactive la vérification
            ssl_context = ssl.create_default_context()

            # Si on est en mode debug (test local), on accepte les certs auto-signés
            if self._config.is_debug():
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
                self._log.warning(
                    "Mode debug : vérification SSL désactivée — NE PAS utiliser en production"
                )

            req = urllib.request.Request(
                url,
                method='GET',
                headers={
                    'User-Agent': 'SecureNav-Extension/1.0',
                    'Accept': 'application/x-pem-file, text/plain'
                }
            )

            with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as response:
                if response.status != 200:
                    raise PubKeyFetcherError(
                        f"Serveur a répondu avec le code HTTP {response.status}"
                    )
                pem_data = response.read()
                return pem_data

        except urllib.error.URLError as e:
            raise PubKeyFetcherError(f"Erreur réseau : {e.reason}") from e
        except PubKeyFetcherError:
            raise
        except Exception as e:
            raise PubKeyFetcherError(f"Erreur inattendue : {e}") from e