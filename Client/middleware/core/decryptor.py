# =============================================================================
# decryptor.py — Déchiffrement des requêtes entrantes
#
# Decryptor reçoit les paquets chiffrés envoyés par l'extension SecureNav
# et les déchiffre en deux étapes :
#
#   Étape 1 : déchiffrement RSA → récupération de la clé AES
#             (utilise la clé privée RSA stockée dans KeyLoader)
#
#   Étape 2 : déchiffrement AES-256-CBC → récupération des données claires
#             (utilise la clé AES récupérée à l'étape 1)
#
# Gestion des erreurs :
#   Chaque échec est logué via LogManager avec le niveau approprié.
#   Les échecs répétés depuis la même IP sont signalés comme
#   événements de sécurité pour analyse par AILogSender.
# =============================================================================

import time
from collections import defaultdict

from shared_crypto.hybrid_cipher import HybridCipher
from shared_crypto.exceptions import HybridCipherError
from extension.utils.base64_helper import Base64Helper
from middleware.kms.key_loader import KeyLoader, KeyLoaderError
from middleware.logging.log_manager import LogManager


class DecryptorError(Exception):
    """Levée quand le déchiffrement d'une requête échoue."""
    pass


class Decryptor:
    """
    Déchiffre les requêtes HTTP entrantes chiffrées par l'extension.

    Utilise HybridCipher avec la clé privée RSA chargée depuis KeyLoader.

    Attributs :
        __key_loader     (KeyLoader)  : source de la clé privée RSA
        __log_manager    (LogManager) : journalisation des événements
        __failure_counts (dict)       : compteur d'échecs par IP cliente
        __total_decrypted (int)       : compteur total de déchiffrements réussis
        __total_failed    (int)       : compteur total d'échecs
    """

    # Seuil d'échecs avant signalement comme événement de sécurité
    FAILURE_THRESHOLD = 5

    def __init__(self, key_loader: KeyLoader, log_manager: LogManager):
        """
        Initialise Decryptor.

        Paramètres :
            key_loader  (KeyLoader)  : instance initialisée avec les clés RSA.
            log_manager (LogManager) : instance pour la journalisation.
        """
        self._key_loader = key_loader
        self._log_manager = log_manager
        self._failure_counts = defaultdict(int)
        self._total_decrypted = 0
        self._total_failed = 0

    def decrypt(self, encoded_packet: dict, client_ip: str = "") -> bytes:
        """
        Déchiffre un paquet chiffré reçu de l'extension SecureNav.

        Paramètres :
            encoded_packet (dict) : paquet en Base64
                                    { 'encrypted_key', 'iv', 'ciphertext' }
            client_ip      (str)  : IP du client pour le suivi des échecs.

        Retourne :
            bytes : données déchiffrées (corps de la requête original).

        Lève :
            DecryptorError : si le déchiffrement échoue.
        """
        start_time = time.time()

        try:
            # Étape 1 : validation du paquet reçu
            self._validate_packet(encoded_packet)

            # Étape 2 : décodage Base64 → bytes
            packet = Base64Helper.decode_packet(encoded_packet)

            # Étape 3 : chargement de la clé privée RSA
            rsa_handler = self._key_loader.get_rsa_handler()

            # Étape 4 : déchiffrement hybride RSA + AES
            cipher = HybridCipher()
            cipher.load_private_key(rsa_handler.get_private_key_pem())
            data = cipher.decrypt(packet)

            # Succès
            duration_ms = (time.time() - start_time) * 1000
            self._total_decrypted += 1
            self._failure_counts[client_ip] = 0  # Reset compteur échecs

            self._log_manager.info(
                component="Decryptor",
                message="Requête déchiffrée avec succès",
                details={
                    "client_ip":   client_ip,
                    "taille":      f"{len(data)} octets",
                    "duration_ms": round(duration_ms, 2),
                    "total":       self._total_decrypted
                }
            )

            return data

        except (HybridCipherError, KeyLoaderError, Exception) as e:
            duration_ms = (time.time() - start_time) * 1000
            self._total_failed += 1
            self._failure_counts[client_ip] += 1

            self._log_manager.error(
                component="Decryptor",
                message="Échec du déchiffrement",
                details={
                    "client_ip": client_ip,
                    "erreur":    str(e),
                    "echecs_ip": self._failure_counts[client_ip]
                }
            )

            # Signalement si seuil d'échecs dépassé pour cette IP
            if self._failure_counts[client_ip] >= self.FAILURE_THRESHOLD:
                self._log_manager.log_security_event(
                    event_type="repeated_decryption_failures",
                    details={
                        "client_ip":    client_ip,
                        "failure_count": self._failure_counts[client_ip],
                        "action":       "Vérifiez si cette IP tente une attaque"
                    }
                )

            raise DecryptorError(
                f"Impossible de déchiffrer la requête de {client_ip} : {e}"
            ) from e

    def _validate_packet(self, packet: dict):
        """
        Vérifie que le paquet reçu est bien formé.
        Méthode privée.

        Lève :
            DecryptorError : si le paquet est malformé.
        """
        if not isinstance(packet, dict):
            raise DecryptorError(
                f"Paquet invalide — dict attendu, reçu : {type(packet).__name__}"
            )

        for field in ['encrypted_key', 'iv', 'ciphertext']:
            if field not in packet:
                self._log_manager.log_security_event(
                    event_type="malformed_request",
                    details={"champ_manquant": field}
                )
                raise DecryptorError(f"Paquet malformé — champ manquant : '{field}'")

            if not isinstance(packet[field], str) or not packet[field]:
                raise DecryptorError(
                    f"Champ '{field}' invalide — str non vide attendue."
                )

    def get_stats(self) -> dict:
        """
        Retourne les statistiques de déchiffrement.

        Retourne :
            dict : { 'decrypted', 'failed', 'success_rate' }
        """
        total = self._total_decrypted + self._total_failed
        success_rate = (self._total_decrypted / total * 100) if total > 0 else 0.0
        return {
            'decrypted':    self._total_decrypted,
            'failed':       self._total_failed,
            'success_rate': round(success_rate, 2)
        }