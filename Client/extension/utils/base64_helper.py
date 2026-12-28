# =============================================================================
# base64_helper.py — Encodage Base64 URL-safe pour transport HTTP
# =============================================================================

import base64
from shared_crypto.exceptions import CryptoBaseError

class Base64HelperError(CryptoBaseError):
    """Exception spécifique à Base64Helper."""
    pass

class Base64Helper:
    """
    Encode et décode des données binaires en Base64 URL-safe.
    Toutes les méthodes sont statiques.
    """

    @staticmethod
    def encode(data: bytes) -> str:
        """
        Encode des bytes en Base64 URL-safe.

        Paramètres :
            data (bytes) : données à encoder.

        Retourne :
            str : chaîne Base64 URL-safe.

        Lève :
            Base64HelperError : si l'encodage échoue.
        """
        if not isinstance(data, bytes):
            raise Base64HelperError(f"encode() attend des bytes, reçu : {type(data).__name__}")
        try:
            return base64.urlsafe_b64encode(data).decode('utf-8')
        except Exception as e:
            raise Base64HelperError(f"Échec de l'encodage Base64 : {e}") from e

    @staticmethod
    def decode(data: str) -> bytes:
        """
        Décode une chaîne Base64 URL-safe en bytes.

        Paramètres :
            data (str) : chaîne Base64 à décoder.

        Retourne :
            bytes : données originales.

        Lève :
            Base64HelperError : si le décodage échoue.
        """
        if not isinstance(data, str):
            raise Base64HelperError(f"decode() attend une str, reçu : {type(data).__name__}")
        try:
            missing_padding = len(data) % 4
            if missing_padding:
                data += '=' * (4 - missing_padding)
            return base64.urlsafe_b64decode(data.encode('utf-8'))
        except Exception as e:
            raise Base64HelperError(f"Échec du décodage Base64 : {e}") from e

    @staticmethod
    def encode_packet(packet: dict) -> dict:
        """
        Encode tous les champs bytes d'un paquet HybridCipher en Base64.

        Paramètres :
            packet (dict) : { 'encrypted_key', 'iv', 'ciphertext' } en bytes.

        Retourne :
            dict : même structure avec valeurs en Base64 str.
        """
        for field in ['encrypted_key', 'iv', 'ciphertext']:
            if field not in packet:
                raise Base64HelperError(f"Champ manquant : '{field}'")
        return {
            'encrypted_key': Base64Helper.encode(packet['encrypted_key']),
            'iv':            Base64Helper.encode(packet['iv']),
            'ciphertext':    Base64Helper.encode(packet['ciphertext'])
        }

    @staticmethod
    def decode_packet(packet: dict) -> dict:
        """
        Décode tous les champs Base64 d'un paquet en bytes.

        Paramètres :
            packet (dict) : { 'encrypted_key', 'iv', 'ciphertext' } en Base64 str.

        Retourne :
            dict : même structure avec valeurs en bytes.
        """
        for field in ['encrypted_key', 'iv', 'ciphertext']:
            if field not in packet:
                raise Base64HelperError(f"Champ manquant : '{field}'")
        return {
            'encrypted_key': Base64Helper.decode(packet['encrypted_key']),
            'iv':            Base64Helper.decode(packet['iv']),
            'ciphertext':    Base64Helper.decode(packet['ciphertext'])
        }