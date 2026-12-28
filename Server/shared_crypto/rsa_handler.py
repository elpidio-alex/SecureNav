# =============================================================================
# rsa_handler.py — Chiffrement RSA de la clé AES
# =============================================================================

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from shared_crypto.exceptions import RSAError, KeyError
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPrivateKey

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537

class RSAHandler:
    """
    Gère la génération de paires de clés RSA et le chiffrement/déchiffrement
    de la clé AES.

    Attributs :
        __private_key : clé privée RSA
        __public_key  : clé publique RSA
    """

    def __init__(self):
        self._private_key = None
        self._public_key = None

    def generate_key_pair(self):
        """
        Génère une nouvelle paire de clés RSA 2048 bits.

        Lève :
            RSAError : si la génération échoue.
        """
        try:
            self._private_key = rsa.generate_private_key(
                public_exponent=RSA_PUBLIC_EXPONENT,
                key_size=RSA_KEY_SIZE,
                backend=default_backend()
            )
            self._public_key = self._private_key.public_key()
        except Exception as e:
            raise RSAError(f"Échec de la génération de clé RSA : {e}") from e

    def get_public_key_pem(self) -> bytes:
        """
        Retourne la clé publique au format PEM.

        Lève :
            KeyError : si aucune clé n'est disponible.
        """
        if self._public_key is None:
            raise KeyError("Aucune clé publique disponible.")
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def get_private_key_pem(self, password: bytes | None = None) -> bytes:
        """
        Retourne la clé privée au format PEM.

        Paramètres :
            password (bytes, optionnel) : chiffre la clé privée si fourni.

        Lève :
            KeyError : si aucune clé privée n'est disponible.
        """
        if self._private_key is None:
            raise KeyError("Aucune clé privée disponible.")
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=encryption
        )

    def load_public_key_pem(self, pem_data: bytes):
        try:
            key = serialization.load_pem_public_key(
                pem_data,
                backend=default_backend()
            )
            # Cast explicite → Pylance sait que c'est une clé RSA
            if not isinstance(key, RSAPublicKey):
                raise KeyError("La clé fournie n'est pas une clé RSA publique.")
            self._public_key = key

        except Exception as e:
            raise KeyError(f"Impossible de charger la clé publique : {e}") from e
        
    def load_private_key_pem(self, pem_data: bytes, password: bytes | None = None):
        try:
            key = serialization.load_pem_private_key(
                pem_data,
                password=password,
                backend=default_backend()
            )
            # Cast explicite → Pylance sait que c'est une clé RSA
            if not isinstance(key, RSAPrivateKey):
                raise KeyError("La clé fournie n'est pas une clé RSA privée.")
            self._private_key = key
            self._public_key  = self._private_key.public_key()

        except Exception as e:
            raise KeyError(f"Impossible de charger la clé privée : {e}") from e

    def encrypt_key(self, aes_key: bytes) -> bytes:
        """
        Chiffre une clé AES avec la clé publique RSA.

        Lève :
            RSAError : si la clé publique est absente ou le chiffrement échoue.
        """
        if self._public_key is None:
            raise RSAError("Clé publique absente.")
        try:
            return self._public_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except Exception as e:
            raise RSAError(f"Échec du chiffrement RSA : {e}") from e

    def decrypt_key(self, encrypted_aes_key: bytes) -> bytes:
        """
        Déchiffre une clé AES avec la clé privée RSA.

        Lève :
            RSAError : si la clé privée est absente ou le déchiffrement échoue.
        """
        if self._private_key is None:
            raise RSAError("Clé privée absente.")
        try:
            return self._private_key.decrypt(
                encrypted_aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except Exception as e:
            raise RSAError(f"Échec du déchiffrement RSA : {e}") from e