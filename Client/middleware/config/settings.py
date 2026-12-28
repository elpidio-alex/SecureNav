# =============================================================================
# settings.py — Configuration centralisée du middleware SecureNav
#
# Charge toutes les variables d'environnement depuis le fichier .env
# et les expose via la classe Settings.
#
# L'admin système remplit le fichier .env lors du déploiement.
# En phase de test, on utilise .env.example comme base.
#
# Hiérarchie de configuration :
#   1. Variables d'environnement système (priorité maximale)
#   2. Fichier .env (déploiement)
#   3. Valeurs par défaut dans DEFAULT_SETTINGS (fallback)
# =============================================================================

import os
from dotenv import load_dotenv

# Chargement du fichier .env depuis la racine du projet
load_dotenv()

# Valeurs par défaut — suffisantes pour tourner en test local
DEFAULT_SETTINGS = {

    # ── Serveur middleware ────────────────────────────────────────────────
    # Port d'écoute du middleware
    "MIDDLEWARE_HOST": "0.0.0.0",
    "MIDDLEWARE_PORT": "8443",

    # ── Backend applicatif ────────────────────────────────────────────────
    # Le serveur applicatif derrière le middleware (ton app Flask, Django...)
    "BACKEND_URL": "http://localhost:3000",

    # ── Clés RSA ──────────────────────────────────────────────────────────
    # En test local : chemin vers les fichiers PEM générés localement
    # En production : ces valeurs sont ignorées, on utilise AWS KMS
    "RSA_PRIVATE_KEY_PATH": "./keys/private_key.pem",
    "RSA_PUBLIC_KEY_PATH":  "./keys/public_key.pem",

    # ── AWS KMS (production uniquement) ───────────────────────────────────
    "AWS_REGION":       "us-east-1",
    "AWS_KMS_KEY_ID":   "",   # ARN de la clé KMS — vide en test local
    "AWS_ACCESS_KEY_ID":     "",
    "AWS_SECRET_ACCESS_KEY": "",

    # ── Logs ──────────────────────────────────────────────────────────────
    "LOG_DIR":          "./logs",
    "LOG_LEVEL":        "DEBUG",
    "LOG_MAX_BYTES":    "10485760",   # 10 MB par fichier
    "LOG_BACKUP_COUNT": "5",          # 5 fichiers de backup max

    # ── Analyse IA (Claude API) ───────────────────────────────────────────
    # false en phase de test → logs écrits localement
    # true en production  → logs envoyés à Claude pour analyse
    "AI_LOGS_ENABLED":  "false",
    "ANTHROPIC_API_KEY": "",
    "AI_MODEL":         "claude-sonnet-4-20250514",
    "AI_MAX_TOKENS":    "1000",

    # ── Mode de fonctionnement ────────────────────────────────────────────
    # local    → clés RSA depuis fichiers PEM locaux (phase de test)
    # aws      → clés RSA depuis AWS KMS (production)
    "KMS_MODE": "local",

    # true = logs détaillés, SSL non vérifié, etc.
    "DEBUG_MODE": "true",
}


class SettingsError(Exception):
    """Levée quand une variable de configuration critique est manquante."""
    pass


class Settings:
    """
    Charge et expose la configuration du middleware SecureNav.

    Lit les variables depuis l'environnement système ou le fichier .env,
    avec fallback sur DEFAULT_SETTINGS.

    Toutes les méthodes sont statiques — on n'instancie pas Settings,
    on appelle directement Settings.get() ou Settings.get_int().

    Utilisation :
        port = Settings.get_int("MIDDLEWARE_PORT")
        api_key = Settings.get("ANTHROPIC_API_KEY")
    """

    @staticmethod
    def get(key: str, required: bool = False) -> str:
        """
        Récupère une variable de configuration sous forme de string.

        Paramètres :
            key      (str)  : nom de la variable.
            required (bool) : si True, lève une exception si la valeur est vide.

        Retourne :
            str : valeur de la variable.

        Lève :
            SettingsError : si required=True et la valeur est vide.
        """
        value = os.environ.get(key, DEFAULT_SETTINGS.get(key, ""))

        if required and not value:
            raise SettingsError(
                f"Variable de configuration requise manquante : '{key}'\n"
                f"Ajoutez-la dans votre fichier .env"
            )
        return value

    @staticmethod
    def get_int(key: str, required: bool = False) -> int:
        """
        Récupère une variable de configuration sous forme d'entier.

        Lève :
            SettingsError : si la valeur ne peut pas être convertie en int.
        """
        value = Settings.get(key, required)
        try:
            return int(value)
        except ValueError:
            raise SettingsError(
                f"La variable '{key}' doit être un entier, reçu : '{value}'"
            )

    @staticmethod
    def get_bool(key: str) -> bool:
        """
        Récupère une variable de configuration sous forme de booléen.
        Valeurs acceptées pour True : 'true', '1', 'yes', 'on' (insensible à la casse).

        Retourne :
            bool : True ou False.
        """
        value = Settings.get(key)
        return value.strip().lower() in ('true', '1', 'yes', 'on')

    @staticmethod
    def is_debug() -> bool:
        """Retourne True si le mode debug est activé."""
        return Settings.get_bool("DEBUG_MODE")

    @staticmethod
    def is_aws_mode() -> bool:
        """Retourne True si on utilise AWS KMS (production)."""
        return Settings.get("KMS_MODE").strip().lower() == "aws"

    @staticmethod
    def is_ai_enabled() -> bool:
        """Retourne True si l'analyse IA des logs est activée."""
        return Settings.get_bool("AI_LOGS_ENABLED")

    @staticmethod
    def summary() -> dict:
        """
        Retourne un résumé de la configuration courante.
        Utile au démarrage pour logger l'état de la configuration.
        Ne retourne JAMAIS les valeurs sensibles (clés API, secrets).

        Retourne :
            dict : configuration non sensible.
        """
        return {
            "host":           Settings.get("MIDDLEWARE_HOST"),
            "port":           Settings.get("MIDDLEWARE_PORT"),
            "backend_url":    Settings.get("BACKEND_URL"),
            "kms_mode":       Settings.get("KMS_MODE"),
            "ai_logs":        Settings.get("AI_LOGS_ENABLED"),
            "debug":          Settings.get("DEBUG_MODE"),
            "log_dir":        Settings.get("LOG_DIR"),
        }