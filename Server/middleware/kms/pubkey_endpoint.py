# =============================================================================
# pubkey_endpoint.py — Endpoint GET /securenav/pubkey
#
# Expose la clé publique RSA du serveur à l'extension SecureNav.
# C'est le premier échange qui se produit quand l'extension démarre :
#
#   Extension → GET /securenav/pubkey → Middleware
#   Middleware → clé publique RSA PEM  → Extension
#
# Après cet échange, l'extension peut chiffrer la clé AES
# avec cette clé publique avant chaque requête.
#
# Sécurité :
#   Cet endpoint est public (pas d'authentification requise)
#   car la clé PUBLIQUE n'est pas secrète par définition.
#   Seule la clé PRIVÉE est secrète et ne quitte jamais le serveur.
# =============================================================================

from flask import Flask, jsonify, Response
from middleware.kms.key_loader import KeyLoader, KeyLoaderError
from middleware.config.settings import Settings
from typing import Union


class PubKeyEndpoint:
    """
    Expose la clé publique RSA via un endpoint HTTP GET.

    Enregistre la route /securenav/pubkey sur l'application Flask.

    Attributs :
        __key_loader (KeyLoader) : source de la clé publique en cache
        __app        (Flask)     : application Flask parente
    """

    def __init__(self, app: Flask, key_loader: KeyLoader):
        """
        Initialise et enregistre l'endpoint sur l'app Flask.

        Paramètres :
            app        (Flask)     : application Flask du middleware.
            key_loader (KeyLoader) : instance initialisée avec les clés RSA.
        """
        self._key_loader = key_loader
        self._app = app
        self._register_route()

    def _register_route(self):
        """
        Enregistre la route GET /securenav/pubkey sur Flask.
        Méthode privée appelée à l'initialisation.
        """
        @self._app.route('/securenav/pubkey', methods=['GET'])
        def get_public_key():
            return self._handle_pubkey_request()

        @self._app.route('/securenav/health', methods=['GET'])
        def health_check():
            return self._handle_health_check()

    def _handle_pubkey_request(self) -> Union[Response, tuple]:
        """..."""
        try:
            public_key_pem = self._key_loader.get_public_key_pem()
            return Response(
                response=public_key_pem,
                status=200,
                mimetype='application/x-pem-file',
                headers={
                    'Cache-Control': 'no-store, no-cache, must-revalidate',
                    'X-SecureNav-Version': '1.0'
                }
            )
        except KeyLoaderError as e:
            return jsonify({
                'error': 'Clé publique non disponible',
                'detail': str(e) if Settings.is_debug() else 'Erreur serveur'
            }), 503

    def _handle_health_check(self) -> tuple:
        """..."""
        return jsonify({
            'status': 'ok',
            'keys_loaded': self._key_loader.is_ready(),
            'version': '1.0'
        }), 200