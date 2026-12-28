# =============================================================================
# response_handler.py — Réception et déchiffrement des réponses serveur
#
# ResponseHandler reçoit les réponses chiffrées du serveur middleware
# et les déchiffre avant que le navigateur ne les affiche.
#
# Flux :
#   Serveur middleware → réponse chiffrée → ResponseHandler → données claires
#                                                           → navigateur affiche
#
# Gestion des erreurs :
#   Si le déchiffrement échoue, ResponseHandler log l'erreur et
#   notifie ServiceWorker pour qu'il force un renouvellement de clé.
# =============================================================================

import json
from extension.core.crypto_engine import CryptoEngine, CryptoEngineError
from extension.core.key_manager import KeyManager
from extension.utils.logger import Logger


class ResponseHandlerError(Exception):
    """Levée quand le déchiffrement d'une réponse échoue."""
    pass


class ResponseHandler:
    """
    Déchiffre les réponses HTTP chiffrées reçues du serveur middleware.

    Attributs :
        __crypto_engine  (CryptoEngine) : moteur de déchiffrement
        __key_manager    (KeyManager)   : pour signaler les erreurs de clé
        __log            (Logger)       : logger du composant
        __received       (int)          : compteur de réponses reçues
        __failed         (int)          : compteur d'échecs de déchiffrement
    """

    def __init__(self, key_manager: KeyManager):
        """
        Initialise ResponseHandler.

        Paramètres :
            key_manager (KeyManager) : instance partagée avec RequestInterceptor.
        """
        self._crypto_engine = CryptoEngine(key_manager)
        self._key_manager = key_manager
        self._log = Logger("ResponseHandler")
        self._received = 0
        self._failed = 0

    def handle(self, encrypted_packet: dict, url: str = "") -> bytes:
        """
        Déchiffre une réponse chiffrée reçue du serveur.

        Paramètres :
            encrypted_packet (dict) : paquet chiffré en Base64
                                      { 'encrypted_key', 'iv', 'ciphertext' }
            url (str)               : URL source — pour les logs uniquement.

        Retourne :
            bytes : corps de la réponse déchiffré.

        Lève :
            ResponseHandlerError : si le déchiffrement échoue.
        """
        try:
            # Validation basique du paquet reçu
            self._validate_packet(encrypted_packet)

            # Déchiffrement via CryptoEngine
            data = self._crypto_engine.decrypt_response(encrypted_packet)

            self._received += 1
            self._log.info(
                "Réponse déchiffrée avec succès",
                url=url,
                taille=f"{len(data)} octets",
                total_reçues=self._received
            )

            return data

        except CryptoEngineError as e:
            self._failed += 1
            self._log.error(
                "Échec du déchiffrement de la réponse",
                exception=e,
                url=url
            )
            # On vide la clé publique pour forcer un renouvellement
            # Peut indiquer que le serveur a changé sa paire RSA
            self._key_manager.clear()
            self._log.warning(
                "Clé publique invalidée — renouvellement forcé au prochain échange"
            )
            raise ResponseHandlerError(
                f"Impossible de déchiffrer la réponse de {url} : {e}"
            ) from e

    def handle_as_json(self, encrypted_packet: dict, url: str = "") -> dict:
        """
        Déchiffre une réponse et la désérialise depuis JSON.
        Raccourci pour les réponses JSON (les plus courantes en REST API).

        Paramètres :
            encrypted_packet (dict) : paquet chiffré.
            url (str)               : URL source.

        Retourne :
            dict : données JSON désérialisées.

        Lève :
            ResponseHandlerError : si le déchiffrement ou la désérialisation échoue.
        """
        raw_bytes = self.handle(encrypted_packet, url)
        try:
            return json.loads(raw_bytes.decode('utf-8'))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ResponseHandlerError(
                f"La réponse déchiffrée n'est pas du JSON valide : {e}"
            ) from e

    def _validate_packet(self, packet: dict):
        """
        Vérifie que le paquet reçu contient les champs requis.
        Méthode privée.

        Lève :
            ResponseHandlerError : si un champ est manquant.
        """
        if not isinstance(packet, dict):
            raise ResponseHandlerError(
                f"Le paquet reçu doit être un dict, reçu : {type(packet).__name__}"
            )
        for field in ['encrypted_key', 'iv', 'ciphertext']:
            if field not in packet:
                raise ResponseHandlerError(
                    f"Champ manquant dans la réponse chiffrée : '{field}'"
                )

    def get_stats(self) -> dict:
        """
        Retourne les statistiques de traitement des réponses.

        Retourne :
            dict : { 'received': int, 'failed': int, 'success_rate': float }
        """
        total = self._received + self._failed
        success_rate = (self._received / total * 100) if total > 0 else 0.0
        return {
            'received': self._received,
            'failed': self._failed,
            'success_rate': round(success_rate, 2)
        }