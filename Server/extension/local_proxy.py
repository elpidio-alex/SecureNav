# =============================================================================
# local_proxy.py — Proxy local Python entre l'extension et le middleware
#
# Ce proxy tourne sur le PC de l'utilisateur.
# Il reçoit les requêtes chiffrées de l'extension Chrome
# et les transmet au middleware SecureNav sur le serveur de l'entreprise.
#
# Pourquoi un proxy local ?
#   Chrome ne permet pas à une extension de modifier directement
#   le corps des requêtes vers des serveurs externes.
#   Le proxy local contourne cette limitation :
#     Extension → proxy local (localhost:8080) → middleware (serveur)
#
# Démarrage :
#   python local_proxy.py
#   → écoute sur http://localhost:8080
#
# Dépendances : flask (pip install flask)
# =============================================================================

import os
import json
import urllib.request
import urllib.error
from flask import Flask, request, jsonify, Response
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

from flask_cors import CORS
CORS(app)

# URL du middleware SecureNav sur le serveur de l'entreprise
# Configurée dans .env ou variable d'environnement
MIDDLEWARE_URL = os.environ.get(
    "MIDDLEWARE_URL",
    "http://localhost:8443"  # Défaut : même machine (test local)
).rstrip('/')

PROXY_PORT = int(os.environ.get("PROXY_PORT", "8080"))


@app.route('/securenav/pubkey', methods=['GET'])
def proxy_pubkey():
    """
    Relaye GET /securenav/pubkey vers le middleware.
    L'extension appelle ce proxy qui contacte le vrai serveur.
    """
    try:
        url = f"{MIDDLEWARE_URL}/securenav/pubkey"
        req = urllib.request.Request(url, method='GET')

        with urllib.request.urlopen(req, timeout=10) as resp:
            pem_data = resp.read()

        return Response(pem_data, status=200, mimetype='application/x-pem-file')

    except Exception as e:
        return jsonify({'error': str(e)}), 503


@app.route('/securenav/health', methods=['GET'])
def proxy_health():
    """Vérifie que le proxy et le middleware sont accessibles."""
    try:
        url = f"{MIDDLEWARE_URL}/securenav/health"
        urllib.request.urlopen(url, timeout=5)
        return jsonify({
            'proxy':      'ok',
            'middleware': 'ok',
            'middleware_url': MIDDLEWARE_URL
        }), 200
    except Exception as e:
        return jsonify({
            'proxy':      'ok',
            'middleware': 'unreachable',
            'error':      str(e)
        }), 200


@app.route('/api/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'])
def proxy_api(path):
    try:
        target_url = f"{MIDDLEWARE_URL}/api/{path}"
        body = request.get_data()
        
        print(f"[PROXY DEBUG] {request.method} {target_url}")
        print(f"[PROXY DEBUG] Body size: {len(body)} bytes")

        req = urllib.request.Request(
            url=target_url,
            data=body if body else None,
            method=request.method,
            headers={
                'Content-Type': request.content_type or 'application/json',
                'X-Forwarded-For': request.remote_addr or '127.0.0.1',
                'X-SecureNav-Proxy': 'local'
            }
        )

        with urllib.request.urlopen(req, timeout=30) as resp:
            response_body = resp.read()
            status_code = resp.status
            content_type = resp.headers.get('Content-Type', 'application/json')
            print(f"[PROXY DEBUG] Middleware response: {status_code}")
            print(f"[PROXY DEBUG] Response body: {response_body[:200]}")

        return Response(
            response_body,
            status=status_code,
            mimetype=content_type,
            headers={
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Headers': '*',
                'Access-Control-Allow-Methods': '*'
            }
        )

    except urllib.error.HTTPError as e:
        error_body = e.read() if hasattr(e, 'read') else b''
        print(f"[PROXY DEBUG] HTTPError: {e.code} - {error_body[:200]}")
        return Response(error_body, status=e.code,
            headers={'Access-Control-Allow-Origin': '*'})

    except Exception as e:
        print(f"[PROXY DEBUG] Exception: {e}")
        return jsonify({'error': f'Proxy error : {e}'}), 502


if __name__ == '__main__':
    print(f"[SecureNav Proxy] Démarrage sur http://localhost:{PROXY_PORT}")
    print(f"[SecureNav Proxy] Middleware cible : {MIDDLEWARE_URL}")
    print(f"[SecureNav Proxy] Configurez MIDDLEWARE_URL dans .env pour changer la cible")
    app.run(host='127.0.0.1', port=PROXY_PORT, debug=False)