# SecureNav

Extension Chrome et middleware Python qui chiffrent de bout en bout les appels
d'une application web à son API, **en plus de HTTPS** : AES-256-GCM pour les
données, RSA-OAEP pour l'échange de clé.

> Projet académique — iPNet, PPE 300, Promo 2025.

```
Page web ──► extension Chrome ═══ tunnel chiffré ═══► middleware ──► backend
             chiffre / déchiffre        HTTPS          déchiffre / rechiffre
```

L'URL, la méthode, les en-têtes et le corps de chaque appel sont chiffrés, dans
les deux sens. Seuls les appels à l'API configurée sont concernés : les autres
sites ne sont jamais touchés. Si le chiffrement est impossible, l'appel échoue ;
il n'est **jamais** renvoyé en clair, et le serveur refuse tout appel en clair.

## Contenu

| Dossier | Rôle |
|---|---|
| `Client/extension_chrome/` | Sources de l'extension (Manifest V3) |
| `Client/build_extension.py` | Prépare l'extension pour une entreprise |
| `Client/local_proxy.py` | Relais local facultatif |
| `Server/` | Middleware, service Windows et tests |
| `e2e/` | Tests dans un vrai navigateur |
| `docs/` | [Déploiement](docs/DEPLOIEMENT.md) et [sécurité](docs/SECURITE.md) |

## Essai sur une machine

Python 3.11 ou plus récent est nécessaire.

```powershell
cd Server
python -m venv venv
venv\Scripts\pip install -r requirements.txt
copy .env.development.example .env
venv\Scripts\python generate_keys.py
```

Lancez ensuite, depuis `Server`, chacun dans son terminal :

```powershell
venv\Scripts\python dev\backend_test.py
venv\Scripts\python run_middleware.py
venv\Scripts\python ..\Client\local_proxy.py
```

Préparez l'extension :

```powershell
venv\Scripts\python ..\Client\build_extension.py --server-url http://localhost:8080 --page-origin http://localhost:3000
```

Dans `chrome://extensions`, activez le mode développeur, chargez
`Client/dist/securenav`, puis ouvrez <http://localhost:3000>.

## Tests

```powershell
cd Server
venv\Scripts\pip install -r requirements-dev.txt
venv\Scripts\playwright install chromium
venv\Scripts\python -m pytest tests
venv\Scripts\python -m pytest ..\e2e
```

## Licence

Projet académique — usage interne, ne pas redistribuer sans autorisation.
