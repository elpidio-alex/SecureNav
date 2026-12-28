# =============================================================================
# encryptor.py — Rechiffrement des réponses sortantes
#
# Encryptor rechiffre les réponses du backend applicatif avant
# de les renvoyer à l'extension SecureNav.
#
# Flux :
#   Backend (données claires) → Encryptor → réponse chiffrée → Extension
#
# Note sur la clé utilisée pour les réponses :
#   L'extension a envoyé sa clé publique RSA lors de l'échange initial.
#   Le middleware chiffre la réponse avec cette clé publique.
#   Seule l'extension (qui possède la clé privée) peut déchiffrer.
#
#   Si l'extension n'a pas envoyé de clé publique, on utilise
#   un chiffrement symétrique avec une clé de session temporaire.
# =============================================================================

import time
from shared_crypto.hybrid_cipher import HybridCipher
from shared_crypto.aes_handler import AESHandler
from shared_crypto.exceptions import HybridCipherError, AESError
from extension.utils.base64_helper import Base64Helper
from middleware.logging.log_manager import LogManager


class EncryptorError(Exception):
    """Levée quand le rechiffrement d'une réponse échoue."""
    pass


class Encryptor:
    """
    Rechiffre les réponses du backend avant envoi à l'extension.

    Supporte deux modes :
        - Asymétrique (RSA + AES) : si la clé publique de l'extension
          est disponible — chiffrement fort recommandé.
        - Symétrique  (AES seul)  : avec une clé de session temporaire
          si pas de clé publique cliente disponible.

    Attributs :
        __log_manager     (LogManager) : journalisation
        __total_encrypted (int)        : compteur de réponses chiffrées
        __total_failed    (int)        : compteur d'échecs
    """

    def __init__(self, log_manager: LogManager):
        """
        Initialise Encryptor.

        Paramètres :
            log_manager (LogManager) : instance pour la journalisation.
        """
        self._log_manager = log_manager
        self._total_encrypted = 0
        self._total_failed = 0

    def encrypt(self, data: bytes,
                client_public_key_pem: bytes | None = None) -> dict:
        """
        Chiffre une réponse du backend avant envoi à l'extension.

        Paramètres :
            data                   (bytes) : réponse du backend en clair.
            client_public_key_pem  (bytes | None) : clé publique RSA de l'extension
                                             (optionnel — si dispo, chiffrement
                                             asymétrique, sinon symétrique).

        Retourne :
            dict : paquet chiffré encodé en Base64
                   { 'encrypted_key', 'iv', 'ciphertext', 'mode' }

        Lève :
            EncryptorError : si le chiffrement échoue.
        """
        start_time = time.time()

        try:
            if client_public_key_pem:
                packet = self._encrypt_asymmetric(data, client_public_key_pem)
                mode = 'asymmetric'
            else:
                packet = self._encrypt_symmetric(data)
                mode = 'symmetric'

            # Encodage Base64 pour transport HTTP
            encoded = Base64Helper.encode_packet(packet)
            encoded['mode'] = mode

            duration_ms = (time.time() - start_time) * 1000
            self._total_encrypted += 1

            self._log_manager.info(
                component="Encryptor",
                message="Réponse rechiffrée avec succès",
                details={
                    "mode":        mode,
                    "taille":      f"{len(data)} octets",
                    "duration_ms": round(duration_ms, 2),
                    "total":       self._total_encrypted
                }
            )

            return encoded

        except Exception as e:
            self._total_failed += 1
            self._log_manager.error(
                component="Encryptor",
                message="Échec du rechiffrement de la réponse",
                details={"erreur": str(e)}
            )
            raise EncryptorError(f"Impossible de chiffrer la réponse : {e}") from e

    def _encrypt_asymmetric(self, data: bytes,
                              client_public_key_pem: bytes) -> dict:
        """
        Chiffre avec la clé publique RSA de l'extension (mode fort).
        Méthode privée.
        """
        try:
            cipher = HybridCipher()
            cipher.load_public_key(client_public_key_pem)
            return cipher.encrypt(data)
        except HybridCipherError as e:
            raise EncryptorError(
                f"Échec du chiffrement asymétrique : {e}"
            ) from e

    def _encrypt_symmetric(self, data: bytes) -> dict:
        """
        Chiffre avec AES seul et une clé de session aléatoire.
        Mode fallback si pas de clé publique cliente.
        Méthode privée.

        Note : ce mode est moins sécurisé car la clé AES
        est envoyée en clair dans le paquet. À utiliser uniquement
        si le canal est déjà sécurisé par HTTPS.
        """
        try:
            handler = AESHandler()
            ciphertext, iv = handler.encrypt(data)
            return {
                'encrypted_key': handler.get_key(),  # clé AES en clair
                'iv':            iv,
                'ciphertext':    ciphertext
            }
        except AESError as e:
            raise EncryptorError(
                f"Échec du chiffrement symétrique : {e}"
            ) from e

    def get_stats(self) -> dict:
        """
        Retourne les statistiques de chiffrement.

        Retourne :
            dict : { 'encrypted', 'failed', 'success_rate' }
        """
        total = self._total_encrypted + self._total_failed
        success_rate = (self._total_encrypted / total * 100) if total > 0 else 0.0
        return {
            'encrypted':    self._total_encrypted,
            'failed':       self._total_failed,
            'success_rate': round(success_rate, 2)
        }