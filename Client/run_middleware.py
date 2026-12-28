import sys
import os

# Ajoute la racine du projet au chemin Python
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Lance le middleware
from middleware.core.middleware_app import MiddlewareApp

if __name__ == '__main__':
    try:
        middleware = MiddlewareApp()
        middleware.setup()
        middleware.run()
    except Exception as e:
        print(f"[ERREUR] {e}")