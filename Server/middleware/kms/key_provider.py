"""
Accès aux clés RSA du serveur : fichiers PEM (local) ou AWS KMS (aws).

La clé active est publiée aux clients. La clé précédente, facultative, reste
acceptée pendant une rotation. Avec AWS KMS, la clé privée ne quitte jamais
AWS : seul le secret chiffré lui est envoyé.
"""

from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.serialization import (
    load_der_public_key,
    load_pem_private_key,
)

from middleware.config.settings import Settings
from shared_crypto.exceptions import ProtocolError
from shared_crypto.protocol import OAEP, key_id, spki_bytes

MIN_KEY_BITS = 2048


class KeyProviderError(Exception):
    """Clé introuvable, invalide ou service de clés injoignable."""


class KeyProvider:
    def __init__(self):
        self._keys: dict[bytes, tuple[int, Callable[[bytes], bytes]]] = {}
        self.active_spki = b""

    def add(self, public_key, decrypt: Callable[[bytes], bytes]):
        if not isinstance(public_key, RSAPublicKey) or public_key.key_size < MIN_KEY_BITS:
            raise KeyProviderError(f"Une clé RSA d'au moins {MIN_KEY_BITS} bits est requise")
        spki = spki_bytes(public_key)
        self._keys[key_id(spki)] = (public_key.key_size // 8, decrypt)
        self.active_spki = self.active_spki or spki

    @property
    def active_kid(self) -> bytes:
        return key_id(self.active_spki)

    def decrypt_secret(self, kid: bytes, encrypted: bytes) -> bytes:
        if kid not in self._keys:
            raise ProtocolError("unknown_key")
        size, decrypt = self._keys[kid]
        if len(encrypted) != size:  # évite un appel AWS inutile et facturé
            raise ProtocolError("decryption_failed")
        return decrypt(encrypted)


def add_private_key(provider: KeyProvider, private_key):
    if not isinstance(private_key, RSAPrivateKey):
        raise KeyProviderError("Le fichier ne contient pas une clé privée RSA")

    def decrypt(encrypted: bytes) -> bytes:
        try:
            return private_key.decrypt(encrypted, OAEP)
        except ValueError:
            raise ProtocolError("decryption_failed") from None

    provider.add(private_key.public_key(), decrypt)


def _load_local(settings: Settings) -> KeyProvider:
    provider = KeyProvider()
    password = settings.private_key_passphrase.encode() or None
    for path in filter(None, (settings.private_key_path, settings.previous_private_key_path)):
        try:
            key = load_pem_private_key(path.read_bytes(), password)
        except FileNotFoundError:
            raise KeyProviderError(
                f"Clé privée introuvable : {path}\nCréez-la avec : python generate_keys.py"
            ) from None
        except (OSError, TypeError, ValueError) as e:
            raise KeyProviderError(f"Clé privée illisible ({path}) : {e}") from None
        add_private_key(provider, key)
    return provider


def _load_aws(settings: Settings, client=None) -> KeyProvider:
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise KeyProviderError("KMS_MODE=aws nécessite : pip install boto3") from None

    client = client or boto3.client(
        "kms",
        region_name=settings.aws_region or None,
        config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}),
    )
    provider = KeyProvider()

    def make_decrypt(key_arn: str) -> Callable[[bytes], bytes]:
        def decrypt(encrypted: bytes) -> bytes:
            try:
                return client.decrypt(
                    KeyId=key_arn,
                    CiphertextBlob=encrypted,
                    EncryptionAlgorithm="RSAES_OAEP_SHA_256",
                )["Plaintext"]
            except ClientError as e:
                if e.response["Error"]["Code"] == "InvalidCiphertextException":
                    raise ProtocolError("decryption_failed") from None
                raise KeyProviderError(f"AWS KMS : {e}") from e
            except BotoCoreError as e:
                raise KeyProviderError(f"AWS KMS : {e}") from e

        return decrypt

    for kms_id in filter(None, (settings.aws_kms_key_id, settings.aws_previous_kms_key_id)):
        try:
            info = client.get_public_key(KeyId=kms_id)
        except (ClientError, BotoCoreError) as e:
            raise KeyProviderError(f"AWS KMS : {e}") from e
        if info["KeyUsage"] != "ENCRYPT_DECRYPT":
            raise KeyProviderError(f"La clé KMS {kms_id} doit être de type ENCRYPT_DECRYPT")
        provider.add(load_der_public_key(info["PublicKey"]), make_decrypt(info["KeyId"]))
    return provider


def load_keys(settings: Settings) -> KeyProvider:
    return _load_aws(settings) if settings.kms_mode == "aws" else _load_local(settings)
