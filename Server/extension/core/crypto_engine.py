# =============================================================================
# crypto_engine.py — Moteur de chiffrement de l'extension
#
# CryptoEngine est la façade principale utilisée par RequestInterceptor
# et ResponseHandler pour chiffrer/déchiffrer les données.
#
# Il utilise HybridCipher (AES + RSA) et charge la clé publique
# depuis KeyManager.
# =============================================================================

from shared_crypto.hybrid_cipher import HybridCipher
from shared_crypto.exceptions import HybridCipherError
from extension.core.key_manager import KeyManager
from extension.utils.base64_helper import Base64Helper
from extension.utils.logger import Logger


class CryptoEngineError(Exception):
    """Levée quand le moteur de chiffrement échoue."""
    pass


class CryptoEngine:
    """
    Moteur de chiffrement/déchiffrement de l'extension SecureNav.

    Fait le lien entre KeyManager (qui stocke la clé publique RSA)
    et HybridCipher (qui effectue le chiffrement AES+RSA).

    Attributs :
        __key_manager (KeyManager)   : fournit la clé publique RSA
        __cipher      (HybridCipher) : effectue le chiffrement hybride
        __log         (Logger)       : logger du composant
    """

    def __init__(self, key_manager: KeyManager):
        """
        Initialise CryptoEngine.

        Paramètres :
            key_manager (KeyManager) : instance avec la clé publique RSA chargée.
        """
        self._key_manager = key_manager
        self._cipher = HybridCipher()
        self._log = Logger("CryptoEngine")

    def encrypt_request(self, body: bytes) -> dict:
        """
        Chiffre le corps d'une requête HTTP sortante.

        Flux :
            1. Récupère la clé publique RSA depuis KeyManager
            2. Charge la clé dans HybridCipher
            3. Chiffre le corps avec AES + RSA
            4. Encode le paquet en Base64 pour transport HTTP

        Paramètres :
            body (bytes) : corps de la requête HTTP à chiffrer.

        Retourne :
            dict : paquet chiffré encodé en Base64
                   { 'encrypted_key': str, 'iv': str, 'ciphertext': str }

        Lève :
            CryptoEngineError : si le chiffrement échoue.
        """
        try:
            # Récupération de la clé publique RSA du serveur
            public_key_pem = self._key_manager.get_public_key()

            # Chargement de la clé dans le cipher
            self._cipher.load_public_key(public_key_pem)

            # Chiffrement hybride AES + RSA
            packet = self._cipher.encrypt(body)

            # Encodage Base64 pour transport HTTP sans corruption
            encoded_packet = Base64Helper.encode_packet(packet)

            self._log.debug(
                "Requête chiffrée avec succès",
                taille_originale=f"{len(body)} octets"
            )

            return encoded_packet

        except HybridCipherError as e:
            raise CryptoEngineError(f"Échec du chiffrement de la requête : {e}") from e
        except Exception as e:
            raise CryptoEngineError(f"Erreur inattendue lors du chiffrement : {e}") from e

    def decrypt_response(self, encoded_packet: dict) -> bytes:
        """
        Déchiffre le corps d'une réponse HTTP chiffrée reçue du serveur.

        Flux :
            1. Décode le paquet Base64 → bytes
            2. Déchiffre avec HybridCipher (RSA → AES)
            3. Retourne les données en clair

        Note : Pour déchiffrer les réponses, le serveur doit avoir
        rechiffré la réponse avec la clé publique RSA de l'extension.
        Dans l'architecture actuelle, on utilise une clé symétrique
        de session pour les réponses (à implémenter dans une v2).

        Paramètres :
            encoded_packet (dict) : paquet chiffré encodé en Base64.

        Retourne :
            bytes : corps de la réponse déchiffré.

        Lève :
            CryptoEngineError : si le déchiffrement échoue.
        """
        try:
            # Décodage Base64 → bytes
            packet = Base64Helper.decode_packet(encoded_packet)

            # Déchiffrement hybride
            data = self._cipher.decrypt(packet)

            self._log.debug(
                "Réponse déchiffrée avec succès",
                taille=f"{len(data)} octets"
            )

            return data

        except HybridCipherError as e:
            raise CryptoEngineError(f"Échec du déchiffrement de la réponse : {e}") from e
        except Exception as e:
            raise CryptoEngineError(f"Erreur inattendue lors du déchiffrement : {e}") from e