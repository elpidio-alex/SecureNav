# =============================================================================
# middleware_app.py — Point d'entrée et orchestrateur du middleware
#
# MiddlewareApp est le chef d'orchestre côté serveur.
# Il initialise tous les composants dans le bon ordre et
# orchestre le pipeline complet pour chaque requête :
#
#   1. Réception de la requête chiffrée de l'extension
#   2. Decryptor → déchiffrement du corps
#   3. RequestForwarder → transmission au backend
#   4. Encryptor → rechiffrement de la réponse
#   5. Envoi de la réponse chiffrée à l'extension
#
# Il expose aussi :
#   - GET /securenav/pubkey  → clé publique RSA (via PubKeyEndpoint)
#   - GET /securenav/health  → état du service
#   - POST /securenav/analyze → déclenche une analyse IA des logs
#
# Démarrage :
#   python middleware_app.py
#   → démarre Flask sur MIDDLEWARE_HOST:MIDDLEWARE_PORT
# =============================================================================

import json
import time
from flask import Flask, request, jsonify, Response
from typing import Union
from flask_cors import CORS

from middleware.config.settings import Settings, SettingsError
from middleware.kms.key_loader import KeyLoader, KeyLoaderError
from middleware.kms.pubkey_endpoint import PubKeyEndpoint
from middleware.logging.log_manager import LogManager
from middleware.logging.ai_log_sender import AILogSender, AILogSenderError
from middleware.core.decryptor import Decryptor, DecryptorError
from middleware.core.encryptor import Encryptor, EncryptorError
from middleware.core.request_forwarder import RequestForwarder, RequestForwarderError


class MiddlewareAppError(Exception):
    """Levée quand MiddlewareApp ne peut pas démarrer."""
    pass


class MiddlewareApp:
    """
    Point d'entrée et orchestrateur du middleware SecureNav.

    Initialise tous les composants et gère le pipeline
    de déchiffrement/rechiffrement pour chaque requête.

    Attributs :
        __app              (Flask)            : application Flask
        __key_loader       (KeyLoader)        : clés RSA en cache
        __log_manager      (LogManager)       : journalisation
        __ai_sender        (AILogSender)      : analyse IA des logs
        __decryptor        (Decryptor)        : déchiffrement requêtes
        __encryptor        (Encryptor)        : rechiffrement réponses
        __forwarder        (RequestForwarder) : transmission au backend
        __pubkey_endpoint  (PubKeyEndpoint)   : endpoint clé publique
        __start_time       (float)            : timestamp de démarrage
    """

    def __init__(self):
        """
        Initialise tous les composants du middleware.
        Ne démarre pas Flask — appeler run() ensuite.
        """
        self._app = Flask(__name__) 
        CORS(self._app)
        self._start_time = time.time()

        # Initialisation dans l'ordre des dépendances
        self._log_manager = LogManager()
        self._key_loader = KeyLoader()
        self._ai_sender = AILogSender(self._log_manager)
        self._decryptor = Decryptor(self._key_loader, self._log_manager)
        self._encryptor = Encryptor(self._log_manager)
        self._forwarder = RequestForwarder(self._log_manager)
        self._pubkey_endpoint = None  # Initialisé dans setup()

        self._log_manager.info(
            component="MiddlewareApp",
            message="Composants initialisés"
        )

    def setup(self):
        """
        Prépare le middleware avant le démarrage.

        Étapes :
            1. Chargement des clés RSA via KeyLoader
            2. Enregistrement des routes Flask
            3. Vérification de la configuration

        Lève :
            MiddlewareAppError : si le setup échoue.
        """
        self._log_manager.info(
            component="MiddlewareApp",
            message="Démarrage du middleware SecureNav",
            details=Settings.summary()
        )

        try:
            # Chargement des clés RSA
            self._key_loader.initialize()
            self._log_manager.info(
                component="MiddlewareApp",
                message="Clés RSA chargées",
                details={"mode": Settings.get("KMS_MODE")}
            )

            # Enregistrement des routes
            self._register_routes()
            self._pubkey_endpoint = PubKeyEndpoint(
                self._app, self._key_loader
            )

            self._log_manager.info(
                component="MiddlewareApp",
                message="Routes enregistrées — middleware prêt"
            )

        except KeyLoaderError as e:
            raise MiddlewareAppError(
                f"Impossible de charger les clés RSA : {e}"
            ) from e

    def _register_routes(self):
        """
        Enregistre toutes les routes Flask du middleware.
        Méthode privée appelée dans setup().
        """

        @self._app.route('/securenav/analyze', methods=['POST'])
        def trigger_analysis():
            """Déclenche une analyse IA des logs à la demande."""
            return self._handle_analysis()

        @self._app.route('/securenav/stats', methods=['GET'])
        def get_stats():
            """Retourne les statistiques du middleware."""
            return self._handle_stats()

        # Route principale — intercepte TOUTES les requêtes chiffrées
        # Le préfixe /api/ est transmis au backend après déchiffrement
        @self._app.route('/api/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
        def handle_encrypted_request(path):
            """Pipeline principal : déchiffre → transmet → rechiffre."""
            return self._handle_request(path)

    def _handle_request(self, path: str) -> Union[Response, tuple]:
        """
        Pipeline principal de traitement d'une requête chiffrée.
        Méthode privée.

        Paramètres :
            path (str) : chemin de la requête (après /api/).

        Retourne :
            Response : réponse chiffrée prête à être envoyée à l'extension.
        """
        client_ip = request.remote_addr or "unknown"
        start_time = time.time()

        try:
            # Étape 1 : lecture du paquet chiffré depuis le corps de la requête
            # GET sans body → pas de chiffrement requis
            if request.method == 'GET' and not request.data:
                response_body, status_code = self._forwarder.forward(
                    method=request.method,
                    path=f"/{path}",
                    body=None,
                    headers=dict(request.headers)
                )
                return Response(response_body, status=status_code)

            encrypted_packet = request.get_json(force=True, silent=True)
            if not encrypted_packet:
                return jsonify({'error': 'Corps de requête vide ou invalide'}), 400

            # Étape 2 : déchiffrement du corps
            clear_body = self._decryptor.decrypt(encrypted_packet, client_ip)

            # Étape 3 : transmission au backend
            response_body, status_code = self._forwarder.forward(
                method=request.method,
                path=f"/{path}",
                body=clear_body,
                headers=dict(request.headers)
            )

            # Étape 4 : rechiffrement de la réponse
            encrypted_response = self._encryptor.encrypt(response_body)

            # Étape 5 : log de la transaction complète
            duration_ms = (time.time() - start_time) * 1000
            self._log_manager.log_request(
                method=request.method,
                url=f"/api/{path}",
                status="success",
                client_ip=client_ip,
                duration_ms=duration_ms
            )

            return jsonify(encrypted_response), status_code

        except DecryptorError as e:
            self._log_manager.log_request(
                method=request.method,
                url=f"/api/{path}",
                status="decryption_failed",
                client_ip=client_ip
            )
            return jsonify({'error': 'Déchiffrement échoué', 'detail': str(e)}), 400

        except RequestForwarderError as e:
            self._log_manager.log_request(
                method=request.method,
                url=f"/api/{path}",
                status="backend_unreachable",
                client_ip=client_ip
            )
            return jsonify({'error': 'Backend inaccessible', 'detail': str(e)}), 502

        except EncryptorError as e:
            self._log_manager.log_request(
                method=request.method,
                url=f"/api/{path}",
                status="encryption_failed",
                client_ip=client_ip
            )
            return jsonify({'error': 'Rechiffrement échoué', 'detail': str(e)}), 500

        except Exception as e:
            self._log_manager.error(
                component="MiddlewareApp",
                message="Erreur inattendue",
                details={"erreur": str(e), "path": path}
            )
            return jsonify({'error': 'Erreur interne'}), 500

    def _handle_analysis(self) -> Union[Response, tuple]:
        """
        Déclenche une analyse IA des logs à la demande.
        Méthode privée.

        Retourne :
            Response : rapport d'analyse JSON.
        """
        try:
            report = self._ai_sender.analyze(max_logs=100)
            return jsonify(report), 200
        except AILogSenderError as e:
            return jsonify({'error': str(e)}), 500

    def _handle_stats(self) -> Union[Response, tuple]  :
        """
        Retourne les statistiques globales du middleware.
        Méthode privée.

        Retourne :
            Response : statistiques JSON.
        """
        uptime_seconds = int(time.time() - self._start_time)
        return jsonify({
            'uptime_seconds':  uptime_seconds,
            'keys_loaded':     self._key_loader.is_ready(),
            'decryptor':       self._decryptor.get_stats(),
            'encryptor':       self._encryptor.get_stats(),
            'forwarder':       self._forwarder.get_stats(),
            'ai_logs_enabled': Settings.is_ai_enabled(),
            'kms_mode':        Settings.get("KMS_MODE"),
            'version':         '1.0'
        }), 200

    def run(self):
        """
        Démarre le serveur Flask.
        À appeler après setup().
        """
        host = Settings.get("MIDDLEWARE_HOST")
        port = Settings.get_int("MIDDLEWARE_PORT")
        debug = Settings.is_debug()

        self._log_manager.info(
            component="MiddlewareApp",
            message=f"SecureNav middleware démarré sur {host}:{port}"
        )

        self._app.run(
            host=host,
            port=port,
            debug=debug,
	    use_reloader=False,
            ssl_context='adhoc' if not debug else None
        )


# =============================================================================
# Point d'entrée — lancez avec : python middleware_app.py
# =============================================================================
if __name__ == '__main__':
    try:
        middleware = MiddlewareApp()
        middleware.setup()
        middleware.run()
    except MiddlewareAppError as e:
        print(f"[ERREUR CRITIQUE] Impossible de démarrer SecureNav : {e}")
        exit(1)