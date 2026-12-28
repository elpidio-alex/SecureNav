# =============================================================================
# key_loader.py — Cache de la clé privée RSA en mémoire
#
# KeyLoader charge les clés via KMSClient au démarrage du middleware
# et les met en cache en mémoire pour éviter des appels répétés
# à AWS KMS (qui sont lents et facturés).
#
# Pattern utilisé : Singleton
#   Une seule instance de KeyLoader existe dans tout le middleware.
#   Toutes les classes qui ont besoin des clés RSA passent par KeyLoader.
# =============================================================================

from middleware.kms.kms_client import KMSClient, KMSClientError
from shared_crypto.rsa_handler import RSAHandler


class KeyLoaderError(Exception):
    """Levée quand KeyLoader ne peut pas initialiser les clés."""
    pass


class KeyLoader:
    """
    Cache singleton des clés RSA pour le middleware.

    Charge les clés une seule fois au démarrage via KMSClient,
    puis les sert en mémoire pour toutes les requêtes suivantes.

    Attributs :
        __kms_client  (KMSClient)  : source des clés (local ou AWS)
        __rsa_handler (RSAHandler) : clés RSA en cache
        __initialized (bool)       : True si les clés sont prêtes
    """

    # Instance unique (pattern Singleton)
    _instance = None

    def __new__(cls):
        """Garantit qu'une seule instance existe."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def initialize(self):
        """
        Charge les clés RSA via KMSClient et les met en cache.
        À appeler une seule fois au démarrage du middleware.

        Lève :
            KeyLoaderError : si le chargement échoue.
        """
        if self._initialized:
            return

        try:
            self._kms_client = KMSClient()
            self._kms_client.load_keys()
            self._rsa_handler = self._kms_client.get_rsa_handler()
            self._initialized = True

        except KMSClientError as e:
            raise KeyLoaderError(
                f"Impossible d'initialiser les clés RSA : {e}"
            ) from e

    def get_rsa_handler(self) -> RSAHandler:
        """
        Retourne le RSAHandler avec les clés en cache.

        Lève :
            KeyLoaderError : si initialize() n'a pas été appelé.
        """
        if not self._initialized:
            raise KeyLoaderError(
                "KeyLoader non initialisé. Appeler initialize() au démarrage."
            )
        return self._rsa_handler

    def get_public_key_pem(self) -> bytes:
        """
        Retourne la clé publique RSA au format PEM.
        Utilisé par PubKeyEndpoint pour répondre à GET /securenav/pubkey.
        """
        return self.get_rsa_handler().get_public_key_pem()

    def is_ready(self) -> bool:
        """Retourne True si les clés sont chargées et prêtes."""
        return self._initialized