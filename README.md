# SecureNav

[![Tests](https://github.com/elpidio-alex/SecureNav/actions/workflows/ci.yml/badge.svg)](https://github.com/elpidio-alex/SecureNav/actions/workflows/ci.yml)

SecureNav chiffre les échanges entre une application web et son API, **en plus
de HTTPS**. Une extension Chrome chiffre chaque appel dans le navigateur ; un
middleware le déchiffre sur le serveur, juste devant l'API.

Un équipement qui déchiffre HTTPS pour **observer** le trafic (proxy d'inspection,
répartiteur de charge) ne voit ni les données, ni l'URL, ni les en-têtes, ni les
cookies de l'API.

SecureNav protège les **appels à l'API**, pas le chargement des pages. Il ne
protège donc pas d'un proxy malveillant qui **modifierait** la page elle-même
([limites](docs/SECURITE.md#limites-connues)).

> Projet académique — iPNet, PPE 300, Promo 2025.
> Avant un usage sur des données sensibles, faites auditer le projet par un tiers.

## Sommaire

1. [Fonctionnement](#1-fonctionnement)
2. [Essai sur une seule machine](#2-essai-sur-une-seule-machine)
3. [Préparer la production](#3-préparer-la-production)
4. [Installer le serveur](#4-installer-le-serveur)
5. [Adapter l'application web](#5-adapter-lapplication-web)
6. [Générer et distribuer l'extension](#6-générer-et-distribuer-lextension)
7. [Vérifier l'installation](#7-vérifier-linstallation)
8. [Configuration](#8-configuration)
9. [Dépannage](#9-dépannage)
10. [Tests et structure du projet](#10-tests-et-structure-du-projet)

Pour la suite : [exploitation](docs/EXPLOITATION.md) (rotation des clés, mises à
jour, supervision, désinstallation) et [sécurité](docs/SECURITE.md) (protocole,
menaces couvertes, limites).

## 1. Fonctionnement

```
 Poste de l'utilisateur                         Serveur
┌──────────────────────────┐                  ┌────────────────────────────┐
│ Page web ─► Extension    │  trame chiffrée  │ Middleware ─► API (backend)│
│             chiffre      │ ═══════════════► │ déchiffre                  │
│             déchiffre    │ ◄═══════════════ │ rechiffre la réponse       │
└──────────────────────────┘      HTTPS       └────────────────────────────┘
```

1. La page appelle son API normalement, avec `fetch` ou `XMLHttpRequest`.
2. L'extension intercepte l'appel et le chiffre avec une clé AES-256 à usage
   unique, elle-même protégée par la clé publique RSA du serveur.
3. Le middleware vérifie, déchiffre et transmet la requête au backend.
4. La réponse revient chiffrée ; seule l'extension peut l'ouvrir.

Si le chiffrement est impossible, l'appel **échoue** : il n'est jamais renvoyé en
clair. Les autres sites ne sont pas touchés.

## 2. Essai sur une seule machine

**Prérequis :** Windows, [Python](https://www.python.org/downloads/) 3.11 ou plus
récent, Git et Google Chrome.

**1. Récupérer et préparer le projet**

```powershell
git clone https://github.com/elpidio-alex/SecureNav.git
cd SecureNav\Server
python -m venv venv
venv\Scripts\pip install -r requirements.txt
copy .env.development.example .env
venv\Scripts\python generate_keys.py
```

**2. Lancer les trois programmes**, chacun dans son terminal, depuis `Server` :

```powershell
venv\Scripts\python dev\backend_test.py
```
```powershell
venv\Scripts\python run_middleware.py
```
```powershell
venv\Scripts\python ..\Client\local_proxy.py
```

**3. Générer l'extension**, dans un quatrième terminal, depuis `Server` :

```powershell
venv\Scripts\python ..\Client\build_extension.py --server-url http://localhost:8080 --page-origin http://localhost:3000
```

**4. Charger l'extension :** ouvrez `chrome://extensions`, activez le **mode
développeur**, cliquez sur **Charger l'extension non empaquetée** et choisissez
`Client\dist\securenav`.

**5. Tester :** ouvrez <http://localhost:3000> et cliquez sur **Tester le
chiffrement**. La réponse du backend s'affiche. Dans les outils de développement
(F12, onglet Réseau), le seul appel visible va vers `/securenav/tunnel` et son
contenu est illisible.

### Démonstration sur deux machines

Pour montrer SecureNav entre un serveur et un poste, sans certificat
d'entreprise. Exemple avec un serveur en `192.168.1.20`.

**Sur le serveur**, dans `Server`, après l'étape 1 ci-dessus :

```powershell
venv\Scripts\python dev\demo_https.py 192.168.1.20
```

Laissez-le tourner : il sert la page de test et le backend, et crée un
certificat valable 30 jours dans `certs\`. Remplacez le contenu de `.env` par :

```ini
MIDDLEWARE_HOST=0.0.0.0
TLS_CERT_FILE=certs/securenav.crt
TLS_KEY_FILE=certs/securenav.key
ALLOWED_ORIGINS=https://192.168.1.20:5500
BACKEND_URL=http://127.0.0.1:3000
```

Dans un second terminal, lancez `venv\Scripts\python run_middleware.py`, puis
ouvrez les ports 8443 et 5500 aux seuls postes de la démonstration.

**Sur le poste**, copiez `certs\demo-ca.crt` (et rien d'autre de ce dossier), puis
approuvez-le pour votre compte :

```powershell
certutil -user -addstore Root demo-ca.crt
```

Générez l'extension avec `--server-url https://192.168.1.20:8443`,
`--page-origin https://192.168.1.20:5500` et `--pin EMPREINTE`, chargez-la, puis
ouvrez <https://192.168.1.20:5500>.

**Après la démonstration**, retirez l'autorité du poste et fermez les ports :

```powershell
certutil -user -delstore Root "SecureNav - autorite de demonstration"
```

## 3. Préparer la production

### Ce qu'il faut réunir

| Élément | Exemple utilisé dans ce guide |
|---|---|
| Un serveur Windows, avec un compte administrateur | `C:\securenav` |
| Python 3.11+ installé **pour tous les utilisateurs** | `C:\Program Files\Python314` |
| Un nom DNS pour SecureNav, qui pointe vers ce serveur | `securenav.exemple.com` |
| Un certificat TLS à ce nom, reconnu par les postes | `securenav.pfx` |
| L'adresse de l'application web, en HTTPS | `https://intranet.exemple.com` |
| L'adresse de l'API, vue depuis le serveur | `http://127.0.0.1:3000` |
| Le réseau des postes utilisateurs | `10.0.0.0/8` |

Remplacez ces exemples par vos valeurs dans toutes les commandes.

### Deux règles à respecter

- **L'API ne doit être joignable que par le middleware.** Faites-la écouter sur
  `127.0.0.1`, ou bloquez les autres accès au pare-feu. Sinon, il suffit de
  l'appeler directement pour contourner SecureNav. Si elle est sur une autre
  machine, elle doit être en `https://`.
- **La session doit être ouverte à travers SecureNav** si l'API utilise des
  cookies : la connexion se fait par un appel `fetch` à l'API. L'extension garde
  ces cookies hors de portée du réseau. Un cookie posé autrement (page de
  connexion classique, SSO par redirection) n'est **pas** transmis à l'API ;
  utilisez alors un jeton dans l'en-tête `Authorization`.

Pour Python, cochez **Install Python for all users** dans l'installeur : le
service tourne sous un compte qui n'a pas accès aux profils utilisateurs.

## 4. Installer le serveur

Ouvrez **PowerShell en administrateur** sur le serveur.

### Étape 1 — Copier les fichiers

Seul le dossier `Server` est nécessaire. Téléchargez ou clonez le projet, puis :

```powershell
Copy-Item .\SecureNav\Server C:\securenav -Recurse
cd C:\securenav
```

Ne copiez jamais une clé ou un `.env` provenant d'un poste de développement.

### Étape 2 — Installer les dépendances

```powershell
python -m venv venv
venv\Scripts\pip install -r requirements.txt
```

### Étape 3 — Installer le certificat TLS

SecureNav attend deux fichiers PEM dans `C:\securenav\certs` :

- `securenav.crt` : le certificat du serveur, **suivi** des certificats
  intermédiaires ;
- `securenav.key` : sa clé privée, **sans mot de passe**.

Si vous avez un fichier `.pfx`, convertissez-le avec `openssl` (fourni avec Git,
dans `C:\Program Files\Git\usr\bin`). Son mot de passe vous est demandé à chaque
commande :

```powershell
mkdir certs
openssl pkcs12 -in securenav.pfx -clcerts -nokeys -out certs\serveur.crt
openssl pkcs12 -in securenav.pfx -cacerts -nokeys -out certs\chaine.crt
openssl pkcs12 -in securenav.pfx -nocerts -nodes -out certs\securenav.key
Get-Content certs\serveur.crt, certs\chaine.crt | Set-Content certs\securenav.crt
```

Rangez ensuite le `.pfx` en lieu sûr, hors du serveur.

### Étape 4 — Configurer

```powershell
copy .env.example .env
notepad .env
```

Renseignez au minimum :

```ini
ALLOWED_ORIGINS=https://intranet.exemple.com
BACKEND_URL=http://127.0.0.1:3000
```

`ALLOWED_ORIGINS` est l'adresse de l'**application web**, telle qu'elle s'affiche
dans Chrome, sans chemin ni `/` final. Les autres réglages sont décrits
[plus bas](#8-configuration).

### Étape 5 — Créer la clé RSA

```powershell
venv\Scripts\python generate_keys.py
```

**Notez l'empreinte affichée** (64 caractères) : elle permet à l'extension de
reconnaître votre serveur. Elle n'est pas secrète. Pour la revoir :

```powershell
venv\Scripts\python generate_keys.py --show
```

La clé privée `keys\private_key.pem`, elle, ne doit jamais quitter le serveur.
Prévoyez-en une sauvegarde chiffrée, ou recréez-la en cas de perte (il faudra
alors redistribuer l'extension).

### Étape 6 — Vérifier avant d'installer

```powershell
venv\Scripts\python run_middleware.py
```

Le message `Middleware à l'écoute` confirme que la configuration est bonne. Si
elle est dangereuse ou incomplète, le démarrage est refusé et chaque problème est
listé. Arrêtez avec `Ctrl+C`.

### Étape 7 — Installer le service Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install.ps1 -AllowFrom 10.0.0.0/8
```

Le script :

- installe le service `SecureNavMiddleware`, démarré avec Windows et relancé en
  cas de panne ;
- le fait tourner sous un compte dédié sans privilège ;
- réserve le dossier aux administrateurs et à ce service ;
- ouvre le port au seul réseau indiqué par `-AllowFrom` (séparez plusieurs
  réseaux par des virgules).

Il peut être relancé sans risque : il ne remplace ni les clés, ni la
configuration. Après une modification de `.env`, redémarrez le service :

```powershell
Restart-Service SecureNavMiddleware
```

## 5. Adapter l'application web

L'application doit appeler son API à l'adresse de SecureNav. Le préfixe `/api`
est retiré avant la transmission :

| Appel dans la page | Requête reçue par le backend |
|---|---|
| `https://securenav.exemple.com:8443/api/clients?id=7` | `http://127.0.0.1:3000/clients?id=7` |

```js
await fetch('https://securenav.exemple.com:8443/api/clients?id=7', {
  credentials: 'include' // seulement si l'API utilise des cookies
});
```

Les cookies de l'API restent dans la mémoire de l'extension : les pages ne peuvent
pas les lire et ils disparaissent à la fermeture de Chrome.

Le backend n'a rien d'autre à changer. Il reçoit l'adresse IP de l'utilisateur dans
`X-Forwarded-For`, et reste responsable de l'authentification.

**Non pris en charge :** formulaires HTML envoyés directement à l'API, WebSocket,
EventSource, `XMLHttpRequest` synchrone, appels depuis un Web Worker et suivi de
progression des envois. Les appels de ces types vers l'API sont refusés.

## 6. Générer et distribuer l'extension

### Générer

Sur un poste d'administration, depuis la racine du projet (Python suffit) :

```powershell
python Client\build_extension.py --server-url https://securenav.exemple.com:8443 --page-origin https://intranet.exemple.com --pin EMPREINTE
```

Remplacez `EMPREINTE` par celle de l'étape 5. Répétez `--page-origin` s'il y a
plusieurs applications. Le résultat, dans `Client\dist`, n'a de droits que sur ces
adresses et refuse tout serveur dont la clé diffère.

### Essayer sur un poste

Chargez `Client\dist\securenav` dans `chrome://extensions`, comme pour
[l'essai local](#2-essai-sur-une-seule-machine), et faites les
[vérifications](#7-vérifier-linstallation).

### Déployer sur tous les postes

1. Envoyez `Client\dist\securenav-2.1.0.zip` au
   [Chrome Web Store](https://chrome.google.com/webstore/devconsole), avec une
   visibilité **privée**, limitée à votre organisation.
2. Une fois l'extension validée, copiez son identifiant (32 lettres).
3. Dans la stratégie de groupe, ouvrez **Google Chrome › Extensions ›
   Configurer la liste des applications et extensions installées de force** et
   ajoutez :

   ```
   IDENTIFIANT;https://clients2.google.com/service/update2/crx
   ```

4. Sur un poste, lancez `gpupdate /force`, redémarrez Chrome et contrôlez
   `chrome://policy`.

L'extension s'installe alors seule, et les utilisateurs ne peuvent pas la
désactiver. Les [modèles de stratégie de Chrome](https://chromeenterprise.google/browser/download/)
doivent être présents sur le contrôleur de domaine.

## 7. Vérifier l'installation

| Vérification | Résultat attendu |
|---|---|
| Ouvrir `https://securenav.exemple.com:8443/securenav/health` depuis un poste | `{"status":"ok"}`, sans alerte de certificat |
| Cliquer sur l'icône SecureNav | « Protection active », clé vérifiée : Oui |
| Utiliser l'application, onglet Réseau ouvert | Seulement des appels à `/securenav/tunnel` |
| Ouvrir `https://securenav.exemple.com:8443/api/` directement | Erreur 426 `encryption_required` |
| Appeler l'API elle-même depuis un poste | Connexion impossible |

## 8. Configuration

Tous les réglages sont dans `Server\.env`. Le modèle
[.env.example](Server/.env.example) les commente.

| Variable | Défaut | Rôle |
|---|---|---|
| `APP_ENV` | `production` | `development` autorise HTTP ; jamais sur un vrai serveur |
| `MIDDLEWARE_HOST` | `127.0.0.1` | `0.0.0.0` pour accepter les autres machines |
| `MIDDLEWARE_PORT` | `8443` | Port d'écoute |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | – | Certificat et clé, en PEM |
| `BACKEND_URL` | `http://127.0.0.1:3000` | Adresse de l'API |
| `BACKEND_CA_FILE` | – | Autorité du certificat de l'API, si elle est interne |
| `BACKEND_TIMEOUT` | `30` | Attente maximale de l'API, en secondes |
| `API_PREFIX` | `/api` | S'il change, ajoutez `--api-prefix` à la génération de l'extension |
| `ALLOWED_ORIGINS` | – | Applications autorisées, séparées par des virgules |
| `RSA_PRIVATE_KEY_PASSPHRASE` | – | Chiffre la clé privée ; à définir avant de la créer |
| `KMS_MODE` | `local` | `aws` pour garder la clé dans AWS KMS |
| `MAX_BODY_BYTES` | 10 Mo | Taille maximale d'une requête |
| `MAX_RESPONSE_BYTES` | 50 Mo | Taille maximale d'une réponse |
| `RATE_LIMIT_PER_MINUTE` | `600` | Appels par minute et par adresse IP |
| `ADMIN_TOKEN` | – | Active les pages d'administration (32 caractères au moins) |
| `LOG_DIR`, `LOG_LEVEL` | `logs`, `INFO` | Journaux |
| `AI_LOGS_ENABLED` | `false` | Envoie des journaux à l'API Claude pour analyse |
| `ANALYSIS_INTERVAL_HOURS` | `0` | Rapport d'analyse régulier dans `logs\reports` ; `0` : à la demande |

**Derrière IIS ou nginx sur le même serveur :** retirez les deux lignes `TLS_…`,
puis ajoutez `MIDDLEWARE_HOST=127.0.0.1`, `TLS_TERMINATED_UPSTREAM=true` et
`TRUSTED_PROXIES=127.0.0.1`. Le proxy doit ajouter l'adresse du client à
`X-Forwarded-For`.

**Avec AWS KMS :** `venv\Scripts\pip install -r requirements-optional.txt`, puis
`KMS_MODE=aws`, `AWS_REGION` et `AWS_KMS_KEY_ID`. La clé KMS doit être une clé
RSA d'usage « chiffrer et déchiffrer ».

## 9. Dépannage

Les erreurs de l'extension apparaissent dans la console de la page (F12) et dans
son menu.

| Message | Cause probable |
|---|---|
| `Configuration refusée` | Corrigez les points listés sous le message |
| Le service ne démarre pas | Journal d'événements Windows › Application ; relancez l'étape 6 |
| `server_unavailable` | Service arrêté, pare-feu, DNS ou certificat non reconnu |
| `untrusted_key` | L'empreinte `--pin` n'est pas celle de la clé du serveur |
| `origin_refused` | Adresse de l'application absente de `ALLOWED_ORIGINS` |
| `encryption_required` (426) | Extension absente, ou page absente de `--page-origin` |
| `path_not_allowed` | Appel hors de `API_PREFIX` |
| `rate_limited` | Augmentez `RATE_LIMIT_PER_MINUTE` si les postes partagent une adresse IP |
| `backend_unavailable` (502) | API arrêtée ou `BACKEND_URL` incorrect |
| `extension_unavailable`, `context invalidated` | L'extension vient d'être mise à jour : rechargez la page |
| L'utilisateur n'est pas reconnu | `credentials: 'include'` absent, ou session ouverte hors de SecureNav ([explication](#deux-règles-à-respecter)) |

Le détail est dans `logs\middleware.log`, au format JSON.

## 10. Tests et structure du projet

```powershell
cd Server
venv\Scripts\pip install -r requirements-dev.txt
venv\Scripts\playwright install chromium
venv\Scripts\python -m pytest tests
venv\Scripts\python -m pytest ..\e2e
```

Les tests couvrent le protocole, le serveur TLS et un parcours complet dans un
vrai Chromium. GitHub les relance à chaque envoi de code.

| Dossier | Contenu |
|---|---|
| `Client/extension_chrome/` | Sources de l'extension (à générer avant usage) |
| `Client/build_extension.py` | Génération de l'extension d'une entreprise |
| `Client/local_proxy.py` | Relais local, pour le développement |
| `Server/middleware/` | Middleware : configuration, clés, protections, transmission |
| `Server/shared_crypto/` | Protocole de chiffrement |
| `Server/deploy/` | Installation du service Windows |
| `Server/tests/`, `e2e/` | Tests |
| `docs/` | Exploitation et sécurité |

## Licence

Projet académique — usage interne, ne pas redistribuer sans autorisation.
