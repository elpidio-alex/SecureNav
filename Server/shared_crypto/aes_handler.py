# =============================================================================
# aes_handler.py — Chiffrement et déchiffrement AES-256-CBC
# =============================================================================

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from shared_crypto.exceptions import AESError, DecryptionError

AES_KEY_SIZE = 32
AES_BLOCK_SIZE = 16

class AESHandler:
    """
    Gère le chiffrement et le déchiffrement AES-256-CBC.

    Attributs :
        __key (bytes) : clé AES de 32 octets (privée)
    """

    def __init__(self, key: bytes | None = None):
        """
        Initialise avec une clé existante ou en génère une nouvelle.

        Paramètres :
            key (bytes, optionnel) : clé AES de 32 octets.

        Lève :
            AESError : si la clé fournie n'a pas la bonne taille.
        """
        if key is None:
            self._key = os.urandom(AES_KEY_SIZE)
        else:
            if len(key) != AES_KEY_SIZE:
                raise AESError(
                    f"La clé AES doit faire {AES_KEY_SIZE} octets, "
                    f"reçu : {len(key)} octets."
                )
            self._key = key

    def get_key(self) -> bytes:
        """Retourne la clé AES."""
        return self._key

    def encrypt(self, data: bytes) -> tuple[bytes, bytes]:
        """
        Chiffre des données en AES-256-CBC.

        Paramètres :
            data (bytes) : données à chiffrer.

        Retourne :
            tuple (ciphertext, iv)

        Lève :
            AESError : si le chiffrement échoue.
        """
        try:
            iv = os.urandom(AES_BLOCK_SIZE)
            padder = padding.PKCS7(AES_BLOCK_SIZE * 8).padder()
            padded_data = padder.update(data) + padder.finalize()
            cipher = Cipher(
                algorithms.AES(self._key),
                modes.CBC(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            return ciphertext, iv
        except Exception as e:
            raise AESError(f"Échec du chiffrement AES : {e}") from e

    def decrypt(self, ciphertext: bytes, iv: bytes) -> bytes:
        """
        Déchiffre des données AES-256-CBC.

        Paramètres :
            ciphertext (bytes) : données chiffrées.
            iv (bytes)         : vecteur d'initialisation.

        Retourne :
            bytes : données originales.

        Lève :
            DecryptionError : si le déchiffrement échoue.
        """
        try:
            cipher = Cipher(
                algorithms.AES(self._key),
                modes.CBC(iv),
                backend=default_backend()
            )
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(ciphertext) + decryptor.finalize()
            unpadder = padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
            data = unpadder.update(padded_data) + unpadder.finalize()
            return data
        except Exception as e:
            raise DecryptionError(f"Échec du déchiffrement AES : {e}") from e