# =============================================================================
# kms_client.py — Interface avec AWS KMS ou fichiers PEM locaux
#
# KMSClient abstrait complètement la source des clés RSA.
# En phase de test  → lit les clés depuis des fichiers .pem locaux
# En production     → les récupère depuis AWS KMS
#
# Cette abstraction permet de développer et tester sans AWS,
# puis de basculer en production avec un simple changement
# dans le fichier .env (KMS_MODE=aws).
#
# AWS KMS (Key Management Service) :
#   Service cloud d'Amazon qui stocke les clés cryptographiques
#   de façon sécurisée. Les clés ne quittent jamais AWS —
#   on demande à KMS de signer ou déchiffrer, il retourne le résultat.
# =============================================================================

import os
from middleware.config.settings import Settings, SettingsError
from shared_crypto.rsa_handler import RSAHandler
from shared_crypto.exceptions import RSAError, KeyError


class KMSClientError(Exception):
    """Levée quand KMSClient ne peut pas charger les clés RSA."""
    pass


class KMSClient:
    """
    Interface unifiée pour la récupération des clés RSA.

    Selon KMS_MODE dans .env :
        - 'local' → lit les fichiers .pem dans ./keys/
        - 'aws'   → contacte AWS KMS via boto3

    Attributs :
        __rsa_handler (RSAHandler) : gère les opérations RSA
        __mode        (str)        : 'local' ou 'aws'
        __loaded      (bool)       : True si les clés sont chargées
    """

    def __init__(self):
        """Initialise KMSClient selon le mode configuré dans .env."""
        self._rsa_handler = RSAHandler()
        self._mode = Settings.get("KMS_MODE").strip().lower()
        self._loaded = False

    def load_keys(self):
        """
        Charge la paire de clés RSA selon le mode configuré.

        En mode 'local' : lit les fichiers PEM.
        En mode 'aws'   : contacte AWS KMS.

        Lève :
            KMSClientError : si le chargement échoue.
        """
        if self._mode == "local":
            self._load_from_files()
        elif self._mode == "aws":
            self._load_from_aws()
        else:
            raise KMSClientError(
                f"KMS_MODE invalide : '{self._mode}'. "
                f"Valeurs acceptées : 'local', 'aws'."
            )
        self._loaded = True

    def _load_from_files(self):
        """
        Charge les clés RSA depuis des fichiers PEM locaux.
        Mode test — pas besoin d'AWS.
        Méthode privée.

        Lève :
            KMSClientError : si les fichiers sont introuvables ou invalides.
        """
        private_key_path = Settings.get("RSA_PRIVATE_KEY_PATH")
        public_key_path  = Settings.get("RSA_PUBLIC_KEY_PATH")

        # Si les fichiers n'existent pas encore, on génère une nouvelle paire
        if not os.path.exists(private_key_path):
            self._generate_and_save_keys(private_key_path, public_key_path)
            return

        try:
            with open(private_key_path, 'rb') as f:
                private_pem = f.read()
            self._rsa_handler.load_private_key_pem(private_pem)

        except (KeyError, IOError) as e:
            raise KMSClientError(
                f"Impossible de charger la clé privée depuis : {private_key_path}\n"
                f"Erreur : {e}"
            ) from e

    def _generate_and_save_keys(self, private_path: str, public_path: str):
        """
        Génère une nouvelle paire RSA et la sauvegarde dans ./keys/.
        Appelé automatiquement si les fichiers PEM n'existent pas encore.
        Méthode privée.
        """
        # Création du dossier keys/ si nécessaire
        os.makedirs(os.path.dirname(private_path), exist_ok=True)

        self._rsa_handler.generate_key_pair()

        # Sauvegarde de la clé privée
        with open(private_path, 'wb') as f:
            f.write(self._rsa_handler.get_private_key_pem())

        # Sauvegarde de la clé publique
        with open(public_path, 'wb') as f:
            f.write(self._rsa_handler.get_public_key_pem())

    def _load_from_aws(self):
        """
        Charge les clés RSA depuis AWS KMS.
        Mode production.
        Méthode privée.

        Lève :
            KMSClientError : si boto3 n'est pas installé ou si AWS échoue.
        """
        try:
            import boto3
        except ImportError:
            raise KMSClientError(
                "boto3 n'est pas installé. "
                "En mode AWS, installez-le avec : pip install boto3"
            )

        try:
            kms_key_id = Settings.get("AWS_KMS_KEY_ID", required=True)
            region     = Settings.get("AWS_REGION")

            client = boto3.client('kms', region_name=region)

            # Récupération de la clé publique depuis KMS
            response = client.get_public_key(KeyId=kms_key_id)
            public_key_der = response['PublicKey']

            # Conversion DER → PEM
            from cryptography.hazmat.primitives.serialization import (
                Encoding, PublicFormat, load_der_public_key
            )
            public_key = load_der_public_key(public_key_der)
            public_pem = public_key.public_bytes(
                encoding=Encoding.PEM,
                format=PublicFormat.SubjectPublicKeyInfo
            )
            self._rsa_handler.load_public_key_pem(public_pem)

        except Exception as e:
            raise KMSClientError(f"Échec de la connexion à AWS KMS : {e}") from e

    def get_rsa_handler(self) -> RSAHandler:
        """
        Retourne le RSAHandler avec les clés chargées.

        Lève :
            KMSClientError : si les clés ne sont pas encore chargées.
        """
        if not self._loaded:
            raise KMSClientError(
                "Clés non chargées. Appeler load_keys() d'abord."
            )
        return self._rsa_handler

    def get_public_key_pem(self) -> bytes:
        """
        Retourne la clé publique RSA au format PEM.
        C'est cette valeur qui est exposée via GET /securenav/pubkey.

        Lève :
            KMSClientError : si les clés ne sont pas chargées.
        """
        return self.get_rsa_handler().get_public_key_pem()