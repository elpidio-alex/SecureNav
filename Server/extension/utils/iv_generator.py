# =============================================================================
# iv_generator.py — Génération d'IV aléatoires pour AES-CBC
# =============================================================================

import os
from shared_crypto.exceptions import AESError

IV_SIZE = 16

class IVGenerator:
    """
    Génère des vecteurs d'initialisation (IV) sécurisés pour AES-CBC.
    Toutes les méthodes sont statiques — pas besoin d'instancier.
    """

    @staticmethod
    def generate() -> bytes:
        """
        Génère un IV aléatoire de 16 octets.

        Retourne :
            bytes : IV de 16 octets.

        Lève :
            AESError : si la génération échoue.
        """
        try:
            return os.urandom(IV_SIZE)
        except Exception as e:
            raise AESError(f"Échec de la génération de l'IV : {e}") from e

    @staticmethod
    def validate(iv: bytes) -> bool:
        """
        Vérifie qu'un IV est valide.

        Retourne :
            bool : True si valide, False sinon.
        """
        return isinstance(iv, bytes) and len(iv) == IV_SIZE

    @staticmethod
    def generate_multiple(count: int) -> list[bytes]:
        """
        Génère plusieurs IVs uniques.

        Paramètres :
            count (int) : nombre d'IVs à générer.

        Lève :
            AESError : si count est invalide.
        """
        if count <= 0:
            raise AESError(f"Le nombre d'IVs doit être positif, reçu : {count}")
        return [IVGenerator.generate() for _ in range(count)]