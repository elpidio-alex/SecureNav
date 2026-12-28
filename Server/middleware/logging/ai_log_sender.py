# =============================================================================
# ai_log_sender.py — Analyse des logs par Claude API
#
# AILogSender envoie les logs du middleware à Claude pour analyse
# de sécurité automatique.
#
# DEUX MODES selon AI_LOGS_ENABLED dans .env :
#
#   Mode LOCAL (AI_LOGS_ENABLED=false) — phase de test, gratuit :
#     → Les logs sont écrits dans un fichier ai_analysis.log local
#     → Simule ce que Claude aurait analysé
#     → Aucun appel API, aucun coût
#
#   Mode IA (AI_LOGS_ENABLED=true) — production :
#     → Les logs sont envoyés à Claude via l'API Anthropic
#     → Claude analyse les patterns suspects et retourne un rapport
#     → Nécessite une clé API Anthropic dans .env
#
# Claude est utilisé pour détecter :
#   - Tentatives répétées de déchiffrement échouées
#   - Paquets malformés (tentatives d'injection ?)
#   - Comportements réseau anormaux
#   - Patterns d'attaque connus
# =============================================================================

import json
import os
import urllib.request
import urllib.error
from datetime import datetime

from middleware.config.settings import Settings
from middleware.logging.log_manager import LogManager


class AILogSenderError(Exception):
    """Levée quand l'envoi des logs à l'IA échoue."""
    pass


class AILogSender:
    """
    Analyse les logs du middleware via Claude API ou en mode local.

    Selon AI_LOGS_ENABLED dans .env, bascule automatiquement
    entre analyse IA réelle et simulation locale gratuite.

    Attributs :
        __log_manager  (LogManager) : source des logs à analyser
        __ai_enabled   (bool)       : True = appel API, False = local
        __api_key      (str)        : clé API Anthropic
        __model        (str)        : modèle Claude à utiliser
        __max_tokens   (int)        : tokens max pour la réponse
        __analysis_dir (str)        : répertoire des analyses locales
    """

    # Prompt système envoyé à Claude pour l'analyse de sécurité
    SYSTEM_PROMPT = """Tu es un expert en cybersécurité analysant les logs 
d'un middleware de chiffrement (SecureNav). 

Ton rôle est d'identifier :
1. Les tentatives d'attaque (force brute, injection, replay attacks)
2. Les erreurs de déchiffrement répétées (clé compromise ?)
3. Les comportements réseau anormaux (IP suspectes, fréquence inhabituelle)
4. Les paquets malformés (tentatives de contournement du chiffrement)

Pour chaque problème détecté, fournis :
- Niveau de risque : FAIBLE / MOYEN / ÉLEVÉ / CRITIQUE
- Description du problème
- Action recommandée

Réponds en français, de façon concise et structurée."""

    def __init__(self, log_manager: LogManager):
        """
        Initialise AILogSender.

        Paramètres :
            log_manager (LogManager) : instance pour récupérer les logs.
        """
        self._log_manager = log_manager
        self._ai_enabled = Settings.is_ai_enabled()
        self._api_key = Settings.get("ANTHROPIC_API_KEY")
        self._model = Settings.get("AI_MODEL")
        self._max_tokens = Settings.get_int("AI_MAX_TOKENS")
        self._analysis_dir = Settings.get("LOG_DIR")

    def analyze(self, max_logs: int = 100) -> dict:
        """
        Lance l'analyse des logs récents.

        Récupère les derniers logs via LogManager et les envoie
        à Claude (mode IA) ou les écrit localement (mode local).

        Paramètres :
            max_logs (int) : nombre de logs récents à analyser.

        Retourne :
            dict : rapport d'analyse avec les champs :
                   - 'mode'      : 'ai' ou 'local'
                   - 'timestamp' : horodatage de l'analyse
                   - 'logs_analyzed' : nombre de logs analysés
                   - 'analysis'  : texte du rapport
                   - 'warnings'  : liste des événements suspects détectés

        Lève :
            AILogSenderError : si l'analyse échoue complètement.
        """
        # Récupération des logs récents
        recent_logs = self._log_manager.get_recent_logs(max_logs)

        if not recent_logs:
            return {
                'mode':          'local' if not self._ai_enabled else 'ai',
                'timestamp':     datetime.utcnow().isoformat() + "Z",
                'logs_analyzed': 0,
                'analysis':      "Aucun log disponible pour analyse.",
                'warnings':      []
            }

        # Extraction des événements suspects pour analyse rapide locale
        warnings = self._extract_warnings(recent_logs)

        if self._ai_enabled:
            return self._analyze_with_claude(recent_logs, warnings)
        else:
            return self._analyze_locally(recent_logs, warnings)

    def _analyze_with_claude(self, logs: list[dict], warnings: list[dict]) -> dict:
        """
        Envoie les logs à Claude API pour analyse approfondie.
        Mode production — nécessite une clé API Anthropic.
        Méthode privée.

        Paramètres :
            logs     (list) : logs récents à analyser.
            warnings (list) : événements suspects pré-filtrés.

        Retourne :
            dict : rapport d'analyse complet.

        Lève :
            AILogSenderError : si l'appel API échoue.
        """
        if not self._api_key:
            raise AILogSenderError(
                "ANTHROPIC_API_KEY manquante dans .env\n"
                "Soit ajoutez votre clé API, soit passez AI_LOGS_ENABLED=false"
            )

        # Construction du prompt avec les logs
        logs_text = json.dumps(logs, ensure_ascii=False, indent=2)
        user_message = (
            f"Voici les {len(logs)} derniers logs du middleware SecureNav.\n"
            f"Analyse-les et identifie tout comportement suspect :\n\n"
            f"```json\n{logs_text}\n```"
        )

        try:
            payload = json.dumps({
                "model":      self._model,
                "max_tokens": self._max_tokens,
                "system":     self.SYSTEM_PROMPT,
                "messages": [
                    {"role": "user", "content": user_message}
                ]
            }).encode('utf-8')

            req = urllib.request.Request(
                "https://api.anthropic.com/v1/messages",
                data=payload,
                method='POST',
                headers={
                    "Content-Type":      "application/json",
                    "x-api-key":         self._api_key,
                    "anthropic-version": "2023-06-01"
                }
            )

            with urllib.request.urlopen(req, timeout=30) as response:
                result = json.loads(response.read().decode('utf-8'))
                analysis_text = result['content'][0]['text']

            report = {
                'mode':          'ai',
                'timestamp':     datetime.utcnow().isoformat() + "Z",
                'logs_analyzed': len(logs),
                'analysis':      analysis_text,
                'warnings':      warnings
            }

            # Sauvegarde du rapport dans un fichier
            self._save_report(report)
            return report

        except urllib.error.HTTPError as e:
            raise AILogSenderError(
                f"Erreur HTTP lors de l'appel à Claude API : {e.code} {e.reason}"
            ) from e
        except Exception as e:
            raise AILogSenderError(
                f"Échec de l'analyse IA : {e}"
            ) from e

    def _analyze_locally(self, logs: list[dict], warnings: list[dict]) -> dict:
        """
        Analyse locale des logs sans appel API — mode test gratuit.
        Applique des règles simples pour détecter les patterns suspects.
        Méthode privée.

        Paramètres :
            logs     (list) : logs récents.
            warnings (list) : événements suspects pré-filtrés.

        Retourne :
            dict : rapport d'analyse local.
        """
        # Génération d'un rapport textuel basique
        lines = [
            "=== ANALYSE LOCALE SecureNav (mode test — sans IA) ===",
            f"Logs analysés   : {len(logs)}",
            f"Événements suspects : {len(warnings)}",
            ""
        ]

        if not warnings:
            lines.append("✓ Aucun événement suspect détecté.")
        else:
            lines.append("⚠ Événements suspects détectés :")
            for w in warnings:
                lines.append(
                    f"  [{w['level']}] {w['component']} — {w['message']}"
                )

        # Statistiques basiques
        error_count = sum(1 for l in logs if l.get('level') in ('ERROR', 'CRITICAL'))
        warning_count = sum(1 for l in logs if l.get('level') == 'WARNING')

        lines += [
            "",
            f"Erreurs/Critiques : {error_count}",
            f"Avertissements   : {warning_count}",
            "",
            "Note : Activez AI_LOGS_ENABLED=true dans .env pour",
            "une analyse approfondie par Claude API."
        ]

        analysis_text = "\n".join(lines)

        report = {
            'mode':          'local',
            'timestamp':     datetime.utcnow().isoformat() + "Z",
            'logs_analyzed': len(logs),
            'analysis':      analysis_text,
            'warnings':      warnings
        }

        # Sauvegarde du rapport local
        self._save_report(report)
        return report

    def _extract_warnings(self, logs: list[dict]) -> list[dict]:
        """
        Extrait les événements suspects des logs sans IA.
        Utilisé dans les deux modes pour le pré-filtrage.
        Méthode privée.

        Règles appliquées :
            - Niveau ERROR ou CRITICAL → suspect
            - Message contenant 'failed', 'invalid', 'malformed' → suspect
            - Composant 'Security' → toujours inclus

        Paramètres :
            logs (list) : logs bruts.

        Retourne :
            list[dict] : entrées de log suspectes.
        """
        suspicious_keywords = [
            'failed', 'invalid', 'malformed',
            'error', 'unauthorized', 'rejected'
        ]

        warnings = []
        for entry in logs:
            level = entry.get('level', '')
            component = entry.get('component', '')
            message = entry.get('message', '').lower()

            is_suspicious = (
                level in ('ERROR', 'CRITICAL') or
                component == 'Security' or
                any(kw in message for kw in suspicious_keywords)
            )

            if is_suspicious:
                warnings.append(entry)

        return warnings

    def _save_report(self, report: dict):
        """
        Sauvegarde le rapport d'analyse dans un fichier JSON.
        Méthode privée.

        Paramètres :
            report (dict) : rapport à sauvegarder.
        """
        try:
            os.makedirs(self._analysis_dir, exist_ok=True)
            filename = f"ai_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath = os.path.join(self._analysis_dir, filename)

            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)

        except Exception:
            # Échec de sauvegarde — on continue sans bloquer
            pass