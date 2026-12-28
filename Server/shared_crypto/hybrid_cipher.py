# =============================================================================
# hybrid_cipher.py — Orchestration du chiffrement hybride AES + RSA
# =============================================================================

from shared_crypto.aes_handler import AESHandler
from shared_crypto.rsa_handler import RSAHandler
from shared_crypto.exceptions import HybridCipherError

class HybridCipher:
    """
    Orchestre le chiffrement hybride AES-256-CBC + RSA-2048-OAEP.

    Attributs :
        __rsa (RSAHandler) : gère les opérations RSA
        __aes (AESHandler) : gère les opérations AES
    """

    def __init__(self):
        self._rsa = RSAHandler()
        self._aes = None

    def load_public_key(self, pem_data: bytes):
        """Charge la clé publique RSA pour chiffrer."""
        self._rsa.load_public_key_pem(pem_data)

    def load_private_key(self, pem_data: bytes, password: bytes | None = None):
        """Charge la clé privée RSA pour déchiffrer."""
        self._rsa.load_private_key_pem(pem_data, password)

    def encrypt(self, data: bytes) -> dict:
        """
        Chiffre des données avec le schéma hybride.

        Retourne :
            dict : { 'encrypted_key', 'iv', 'ciphertext' }

        Lève :
            HybridCipherError : si le chiffrement échoue.
        """
        try:
            self._aes = AESHandler()
            ciphertext, iv = self._aes.encrypt(data)
            encrypted_key = self._rsa.encrypt_key(self._aes.get_key())
            return {
                'encrypted_key': encrypted_key,
                'iv': iv,
                'ciphertext': ciphertext
            }
        except Exception as e:
            raise HybridCipherError(f"Échec du chiffrement hybride : {e}") from e

    def decrypt(self, packet: dict) -> bytes:
        """
        Déchiffre un paquet produit par encrypt().

        Paramètres :
            packet (dict) : { 'encrypted_key', 'iv', 'ciphertext' }

        Retourne :
            bytes : données originales.

        Lève :
            HybridCipherError : si le déchiffrement échoue.
        """
        try:
            for field in ['encrypted_key', 'iv', 'ciphertext']:
                if field not in packet:
                    raise HybridCipherError(f"Champ manquant : '{field}'")
            aes_key = self._rsa.decrypt_key(packet['encrypted_key'])
            self._aes = AESHandler(key=aes_key)
            return self._aes.decrypt(packet['ciphertext'], packet['iv'])
        except HybridCipherError:
            raise
        except Exception as e:
            raise HybridCipherError(f"Échec du déchiffrement hybride : {e}") from e