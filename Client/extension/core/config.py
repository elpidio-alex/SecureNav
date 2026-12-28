# =============================================================================
# config.py — Configuration de l'extension SecureNav
#
# C'est ici que l'admin système de l'entreprise configure l'URL de son
# propre serveur middleware. Sans cette configuration, l'extension ne
# sait pas vers quel serveur pointer pour récupérer la clé publique RSA.
#
# En pratique, l'admin remplit ces valeurs lors du déploiement de
# l'extension dans son entreprise via les politiques de groupe (GPO)
# ou en modifiant directement ce fichier avant packaging.
# =============================================================================

import json
import os

# Chemin vers le fichier de configuration externe (optionnel)
# L'admin peut fournir un securenav_config.json à côté de l'extension
CONFIG_FILE_PATH = os.path.join(os.path.dirname(__file__), '..', 'securenav_config.json')

# Valeurs par défaut — à modifier avant déploiement en entreprise
DEFAULT_CONFIG = {
    # URL complète du middleware SecureNav de l'entreprise
    # Exemple : "https://securenav.monentreprise.com"
    "server_url": "https://localhost:8443",

    # Endpoint pour récupérer la clé publique RSA du serveur
    "pubkey_endpoint": "/securenav/pubkey",

    # Timeout en secondes pour les requêtes vers le middleware
    "request_timeout": 10,

    # Nombre de tentatives en cas d'échec de récupération de la clé publique
    "pubkey_retry_count": 3,

    # Délai entre les tentatives (secondes)
    "pubkey_retry_delay": 2,

    # Renouveler la clé publique toutes les X heures (0 = jamais)
    # Utile si le serveur renouvelle ses clés RSA périodiquement
    "pubkey_refresh_hours": 24,

    # Activer les logs de débogage (False en production)
    "debug_mode": False
}


class ConfigError(Exception):
    """Levée quand la configuration est invalide ou manquante."""
    pass


class Config:
    """
    Gère la configuration de l'extension SecureNav.

    Charge les paramètres depuis securenav_config.json si présent,
    sinon utilise les valeurs par défaut. Permet à chaque entreprise
    de personnaliser l'URL de son serveur middleware sans modifier
    le code source de l'extension.

    Attributs :
        __config (dict) : dictionnaire de configuration (privé)

    Utilisation :
        config = Config()
        url = config.get("server_url")
        # → "https://securenav.monentreprise.com"
    """

    def __init__(self):
        """
        Initialise la configuration.
        Charge depuis le fichier JSON si disponible,
        sinon utilise DEFAULT_CONFIG.
        """
        self._config = DEFAULT_CONFIG.copy()
        self._load_from_file()

    def _load_from_file(self):
        """
        Tente de charger la configuration depuis securenav_config.json.
        Si le fichier n'existe pas, on garde les valeurs par défaut.
        Méthode privée.
        """
        if not os.path.exists(CONFIG_FILE_PATH):
            # Pas de fichier config → on utilise les valeurs par défaut
            # C'est normal en phase de test local
            return

        try:
            with open(CONFIG_FILE_PATH, 'r', encoding='utf-8') as f:
                file_config = json.load(f)

            # On fusionne : les valeurs du fichier écrasent les valeurs par défaut
            # Les clés non présentes dans le fichier gardent leur valeur par défaut
            self._config.update(file_config)

        except json.JSONDecodeError as e:
            raise ConfigError(
                f"Fichier de configuration JSON invalide : {CONFIG_FILE_PATH}\n"
                f"Erreur : {e}"
            )
        except Exception as e:
            raise ConfigError(f"Impossible de lire la configuration : {e}") from e

    def get(self, key: str, default=None):
        """
        Récupère une valeur de configuration.

        Paramètres :
            key     (str) : clé de configuration.
            default       : valeur retournée si la clé n'existe pas.

        Retourne :
            La valeur associée à la clé, ou default.
        """
        return self._config.get(key, default)

    def get_pubkey_url(self) -> str:
        """
        Retourne l'URL complète de l'endpoint de clé publique.

        Retourne :
            str : ex. "https://securenav.monentreprise.com/securenav/pubkey"

        Lève :
            ConfigError : si server_url n'est pas configuré.
        """
        server_url = self._config.get("server_url", "").rstrip('/')
        pubkey_endpoint = self._config.get("pubkey_endpoint", "/securenav/pubkey")

        if not server_url:
            raise ConfigError(
                "server_url n'est pas configuré. "
                "Modifier securenav_config.json avec l'URL de votre serveur middleware."
            )

        return f"{server_url}{pubkey_endpoint}"

    def is_debug(self) -> bool:
        """Retourne True si le mode débogage est activé."""
        return bool(self._config.get("debug_mode", False))

    def to_dict(self) -> dict:
        """
        Retourne une copie du dictionnaire de configuration.
        Utile pour les logs et le débogage.

        Retourne :
            dict : copie de la configuration courante.
        """
        return self._config.copy()