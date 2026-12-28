# =============================================================================
# service_worker.py — Chef d'orchestre de l'extension SecureNav
#
# ServiceWorker est le point d'entrée principal de l'extension.
# Il coordonne tous les composants dans le bon ordre :
#
#   Démarrage :
#     1. Charge la configuration (URL du serveur de l'entreprise)
#     2. Contacte GET /pubkey pour récupérer la clé publique RSA
#     3. Met en place l'interception des requêtes
#
#   À chaque requête sortante :
#     1. RequestInterceptor chiffre le corps
#     2. La requête chiffrée est envoyée au serveur
#
#   À chaque réponse entrante :
#     1. ResponseHandler déchiffre le corps
#     2. Les données claires sont retournées au navigateur
#
#   En cas d'erreur de clé :
#     1. KeyManager signale que la clé est invalide
#     2. ServiceWorker relance PubKeyFetcher pour récupérer une nouvelle clé
#
# Note : En vrai dans une extension Chrome/Firefox, ce fichier serait
# du JavaScript (service_worker.js). Ce fichier Python simule la même
# logique pour le développement et les tests côté serveur.
# =============================================================================

from extension.core.config import Config, ConfigError
from extension.core.key_manager import KeyManager
from extension.background.pubkey_fetcher import PubKeyFetcher, PubKeyFetcherError
from extension.core.request_interceptor import RequestInterceptor, RequestInterceptorError
from extension.core.response_handler import ResponseHandler, ResponseHandlerError
from extension.utils.logger import Logger


class ServiceWorkerError(Exception):
    """Levée quand le ServiceWorker ne peut pas démarrer ou traiter une requête."""
    pass


class ServiceWorker:
    """
    Chef d'orchestre de l'extension SecureNav.

    Coordonne KeyManager, PubKeyFetcher, RequestInterceptor
    et ResponseHandler dans le bon ordre.

    Attributs :
        __config              (Config)             : configuration de l'extension
        __key_manager         (KeyManager)         : gestion de la clé publique RSA
        __pubkey_fetcher      (PubKeyFetcher)      : récupération de la clé publique
        __request_interceptor (RequestInterceptor) : chiffrement des requêtes
        __response_handler    (ResponseHandler)    : déchiffrement des réponses
        __log                 (Logger)             : logger du composant
        __running             (bool)               : état du service worker
    """

    def __init__(self):
        """
        Initialise tous les composants de l'extension.
        Ne démarre pas le service — appeler start() ensuite.
        """
        self._config = Config()
        self._key_manager = KeyManager()
        self._pubkey_fetcher = PubKeyFetcher(self._key_manager)
        self._request_interceptor = RequestInterceptor(self._key_manager)
        self._response_handler = ResponseHandler(self._key_manager)
        self._log = Logger("ServiceWorker")
        self._running = False

    def start(self):
        """
        Démarre le ServiceWorker.

        Étapes :
            1. Vérifie la configuration
            2. Récupère la clé publique RSA du serveur
            3. Passe en mode actif (interception activée)

        Lève :
            ServiceWorkerError : si le démarrage échoue.
        """
        self._log.info(
            "Démarrage de SecureNav",
            serveur=self._config.get("server_url"),
            debug=self._config.is_debug()
        )

        try:
            # Étape 1 : vérification de la configuration
            pubkey_url = self._config.get_pubkey_url()
            self._log.info("Configuration chargée", pubkey_url=pubkey_url)

            # Étape 2 : récupération de la clé publique RSA
            self._pubkey_fetcher.fetch()

            # Étape 3 : activation
            self._running = True
            self._log.info("SecureNav démarré — interception active")

        except ConfigError as e:
            raise ServiceWorkerError(
                f"Erreur de configuration : {e}\n"
                f"Vérifiez securenav_config.json"
            ) from e

        except PubKeyFetcherError as e:
            raise ServiceWorkerError(
                f"Impossible de récupérer la clé publique RSA : {e}\n"
                f"Vérifiez que le middleware SecureNav est bien démarré sur le serveur."
            ) from e

    def process_request(self, body: str | bytes, url: str = "") -> dict:
        """
        Traite une requête sortante — chiffre son corps.

        À appeler pour chaque requête HTTP qui quitte le navigateur.

        Paramètres :
            body (str | bytes) : corps de la requête.
            url  (str)         : URL de destination (pour les logs).

        Retourne :
            dict : paquet chiffré { 'encrypted_key', 'iv', 'ciphertext' }

        Lève :
            ServiceWorkerError : si le service n'est pas démarré ou si
                                 le chiffrement échoue.
        """
        self._check_running()

        # Si la clé publique a expiré, on en récupère une nouvelle
        if self._key_manager.needs_refresh():
            self._log.info("Renouvellement de la clé publique RSA")
            self._refresh_pubkey()

        try:
            return self._request_interceptor.intercept(body, url)
        except RequestInterceptorError as e:
            raise ServiceWorkerError(f"Échec du traitement de la requête : {e}") from e

    def process_response(self, encrypted_packet: dict, url: str = "") -> bytes:
        """
        Traite une réponse entrante — déchiffre son corps.

        À appeler pour chaque réponse HTTP chiffrée reçue du serveur.

        Paramètres :
            encrypted_packet (dict) : paquet chiffré reçu du serveur.
            url (str)               : URL source (pour les logs).

        Retourne :
            bytes : corps de la réponse déchiffré.

        Lève :
            ServiceWorkerError : si le déchiffrement échoue.
        """
        self._check_running()

        try:
            return self._response_handler.handle(encrypted_packet, url)
        except ResponseHandlerError as e:
            raise ServiceWorkerError(f"Échec du traitement de la réponse : {e}") from e

    def stop(self):
        """
        Arrête le ServiceWorker proprement.
        Log les statistiques finales avant l'arrêt.
        """
        if not self._running:
            return

        self._running = False

        # Log des statistiques finales
        req_stats = self._request_interceptor.get_stats()
        res_stats = self._response_handler.get_stats()

        self._log.info(
            "SecureNav arrêté",
            requêtes_chiffrées=req_stats['intercepted'],
            requêtes_échouées=req_stats['failed'],
            réponses_déchiffrées=res_stats['received'],
            réponses_échouées=res_stats['failed']
        )

    def is_running(self) -> bool:
        """Retourne True si le ServiceWorker est actif."""
        return self._running

    def _refresh_pubkey(self):
        """
        Force un renouvellement de la clé publique RSA.
        Méthode privée appelée automatiquement quand la clé expire.
        """
        try:
            self._pubkey_fetcher.fetch()
        except PubKeyFetcherError as e:
            self._log.error(
                "Échec du renouvellement de la clé publique",
                exception=e
            )
            # On continue avec l'ancienne clé si le renouvellement échoue
            # La prochaine requête retentara

    def _check_running(self):
        """
        Vérifie que le ServiceWorker est bien démarré.
        Méthode privée.

        Lève :
            ServiceWorkerError : si le service n'est pas démarré.
        """
        if not self._running:
            raise ServiceWorkerError(
                "ServiceWorker non démarré. Appeler start() d'abord."
            )