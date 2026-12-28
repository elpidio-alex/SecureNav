# =============================================================================
# key_manager.py — Gestion locale de la clé publique RSA du serveur
#
# KeyManager stocke la clé publique RSA reçue du serveur middleware
# de l'entreprise. Il gère aussi le renouvellement automatique de
# cette clé selon l'intervalle configuré dans Config.
#
# Note importante sur l'architecture :
#   L'extension ne génère PAS de paire RSA elle-même.
#   C'est le serveur middleware qui possède la paire RSA.
#   L'extension récupère uniquement la clé PUBLIQUE du serveur
#   pour chiffrer la clé AES avant de l'envoyer.
# =============================================================================

import os
import time
from extension.core.config import Config, ConfigError
from shared_crypto.exceptions import KeyError
from extension.utils.logger import Logger


class KeyManager:
    """
    Gère le cycle de vie de la clé publique RSA du serveur middleware.

    Responsabilités :
        - Stocker la clé publique RSA reçue du serveur
        - Vérifier si la clé doit être renouvelée
        - Fournir la clé publique à CryptoEngine pour le chiffrement

    Attributs :
        __public_key_pem (bytes)  : clé publique RSA au format PEM
        __key_received_at (float) : timestamp de réception de la clé
        __config (Config)         : configuration de l'extension
        __log (Logger)            : logger du composant
    """

    def __init__(self):
        """Initialise KeyManager sans clé — la clé est chargée via store_public_key()."""
        self._public_key_pem = None
        self._key_received_at = None
        self._config = Config()
        self._log = Logger("KeyManager")

    def store_public_key(self, pem_data: bytes):
        """
        Stocke la clé publique RSA reçue du serveur.
        Appelé par PubKeyFetcher après réception de GET /pubkey.

        Paramètres :
            pem_data (bytes) : clé publique RSA au format PEM.

        Lève :
            KeyError : si pem_data est vide ou invalide.
        """
        if not pem_data or not isinstance(pem_data, bytes):
            raise KeyError("La clé publique reçue est vide ou invalide.")

        # Vérification basique du format PEM
        if b'BEGIN PUBLIC KEY' not in pem_data:
            raise KeyError("Format PEM invalide — clé publique attendue.")

        self._public_key_pem = pem_data
        self._key_received_at = time.time()

        self._log.info(
            "Clé publique RSA stockée avec succès",
            taille=f"{len(pem_data)} octets",
            serveur=self._config.get("server_url")
        )

    def get_public_key(self) -> bytes:
        """
        Retourne la clé publique RSA stockée.

        Retourne :
            bytes : clé publique RSA au format PEM.

        Lève :
            KeyError : si aucune clé n'est disponible.
        """
        if self._public_key_pem is None:
            raise KeyError(
                "Aucune clé publique disponible. "
                "PubKeyFetcher doit d'abord contacter le serveur."
            )
        return self._public_key_pem

    def has_key(self) -> bool:
        """
        Vérifie si une clé publique est disponible.

        Retourne :
            bool : True si une clé est stockée, False sinon.
        """
        return self._public_key_pem is not None

    def needs_refresh(self) -> bool:
        """
        Vérifie si la clé publique doit être renouvelée.

        La clé est renouvelée si :
        - Aucune clé n'est stockée
        - L'intervalle de renouvellement configuré est écoulé

        Retourne :
            bool : True si un renouvellement est nécessaire.
        """
        # Pas de clé → renouvellement nécessaire
        if self._public_key_pem is None:
            return True

        # Renouvellement désactivé (0 = jamais)
        # Renouvellement désactivé (0 = jamais)
        refresh_hours = int(self._config.get("pubkey_refresh_hours", 24) or 24)
        if refresh_hours == 0:
            return False

        # Vérification de l'âge de la clé
        if self._key_received_at is None:
            return True

        elapsed_hours = (time.time() - self._key_received_at) / 3600
        if elapsed_hours >= refresh_hours:
            self._log.info(
                "Renouvellement de la clé publique nécessaire",
                age_heures=f"{elapsed_hours:.1f}h",
                seuil=f"{refresh_hours}h"
            )
            return True

        return False

    def clear(self):
        """
        Supprime la clé publique stockée.
        Utilisé lors d'une erreur de déchiffrement côté serveur
        pour forcer une re-récupération de la clé.
        """
        self._public_key_pem = None
        self._key_received_at = None
        self._log.warning("Clé publique supprimée — re-récupération nécessaire.")