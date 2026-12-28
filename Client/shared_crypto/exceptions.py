# =============================================================================
# exceptions.py — Exceptions personnalisées du module shared_crypto
# =============================================================================

class CryptoBaseError(Exception):
    """Classe mère de toutes les exceptions cryptographiques de SecureNav."""
    pass

class AESError(CryptoBaseError):
    """Levée quand une opération AES échoue."""
    pass

class RSAError(CryptoBaseError):
    """Levée quand une opération RSA échoue."""
    pass

class KeyError(CryptoBaseError):
    """Levée quand la gestion des clés échoue."""
    pass

class DecryptionError(CryptoBaseError):
    """Levée spécifiquement lors d'un échec de déchiffrement."""
    pass

class HybridCipherError(CryptoBaseError):
    """Levée quand le pipeline hybride AES+RSA échoue globalement."""
    pass