# SecureNav

Extension Chrome B2B qui chiffre le trafic HTTP entre le navigateur et le serveur
via AES-256-CBC + RSA-2048-OAEP (chiffrement applicatif au-dessus de HTTPS).

> Projet académique — iPNet, PPE 300, Promo 2025.

## Structure du repo

```
securenav/
├── client/     # Code exécuté sur le PC employé (extension Chrome + proxy local)
└── serveur/    # Code exécuté sur le Windows Server (middleware + backend)
```

## Documentation

Le manuel de déploiement complet (architecture, prérequis, configuration
des tâches planifiées Windows, tests du pipeline) est fourni séparément
et n'est pas versionné ici (voir avec l'auteur du repo).

## Configuration requise avant utilisation

Ce repo ne contient **ni clés RSA, ni fichiers `.env` réels, ni logs**
pour des raisons de sécurité, même en dépôt privé.

1. Copier `client/.env.example` → `client/.env` et `serveur/.env.example` → `serveur/.env`,
   puis renseigner les valeurs réelles (IP serveur, chemins, etc.).
2. Générer une nouvelle paire de clés RSA-2048 pour chaque déploiement
   (ne jamais réutiliser une paire de clés d'un environnement à un autre) :

   ```bash
   python -c "from shared_crypto.rsa_handler import generate_keypair; generate_keypair()"
   ```
   ou via le script fourni dans `middleware/kms/` selon la version.

3. Placer les clés générées dans `client/keys/` et `serveur/keys/`
   (ce dossier est ignoré par Git, `.gitkeep` conservé uniquement pour la structure).

## Stack technique

- Python 3.14, Flask, flask-cors, cryptography, python-dotenv, pytest, pywin32
- JavaScript ES6 modules, Web Crypto API
- Chrome Manifest V3, content scripts dual-world

## Licence / usage

Projet académique — usage interne, ne pas redistribuer sans autorisation.
