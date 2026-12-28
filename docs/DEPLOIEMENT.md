# Déploiement

## 1. Prérequis

- Windows Server avec Python 3.11+ installé **pour tous les utilisateurs** : le
  service tourne sous un compte dédié qui n'a pas accès aux profils.
- Un certificat TLS reconnu par les postes (autorité interne ou publique).
- L'application web et son API : `https://intranet.exemple.com` appelle
  `https://securenav.exemple.com:8443/api/…`, que le middleware transmet à
  `BACKEND_URL/…`.
- Le backend ne doit être joignable **que** par le middleware (pare-feu ou
  écoute sur `127.0.0.1`), sinon le chiffrement se contourne.

## 2. Serveur

1. Copiez `Server` à son emplacement définitif, par exemple `C:\securenav`.
2. Copiez `.env.example` vers `.env` et complétez-le. Placez le certificat et sa
   clé dans `certs\`.
3. Créez l'environnement et la clé RSA, puis notez l'**empreinte** affichée :

   ```powershell
   python -m venv venv
   venv\Scripts\pip install -r requirements.txt
   venv\Scripts\python generate_keys.py
   ```

4. Installez le service, en administrateur :

   ```powershell
   .\deploy\install.ps1 -AllowFrom 10.0.0.0/8
   ```

Le middleware refuse de démarrer si la configuration est dangereuse (pas de TLS,
origines absentes, backend distant en HTTP…) ; le motif est affiché.

N'exécutez **qu'une instance** : la protection anti-rejeu est en mémoire.

## 3. Extension

```powershell
python Client\build_extension.py `
  --server-url https://securenav.exemple.com:8443 `
  --page-origin https://intranet.exemple.com `
  --pin EMPREINTE_DE_LA_CLE
```

L'extension obtenue n'a de droits que sur ces adresses. Publiez l'archive ZIP
en privé sur le Chrome Web Store, puis imposez-la par la stratégie de groupe
`ExtensionInstallForcelist`. Cette stratégie empêche aussi sa désactivation.

L'application doit appeler l'API à l'adresse `--server-url`, avec
`credentials: 'include'` si elle utilise des cookies.

## 4. Vérifier

- `https://securenav.exemple.com:8443/securenav/health` répond `{"status":"ok"}`.
- Le bouton de l'extension affiche « Protection active ».
- Dans les outils de développement, onglet Réseau, seuls des appels à
  `/securenav/tunnel` apparaissent.
- Sans l'extension, un appel à `/api/…` renvoie l'erreur 426.

## 5. Exploitation

**Rotation de la clé RSA**

1. `generate_keys.py --out keys\new_key.pem` et notez l'empreinte.
2. Distribuez l'extension avec **les deux** empreintes (`--pin A --pin B`).
3. Quand les postes sont à jour, faites pointer `RSA_PRIVATE_KEY_PATH` vers la
   nouvelle clé et `RSA_PREVIOUS_PRIVATE_KEY_PATH` vers l'ancienne, puis
   redémarrez le service.
4. Après 24 h, retirez l'ancienne clé, puis son empreinte.

Si la clé est **compromise**, passez directement à la nouvelle sans période de
transition.

**Supervision** — les journaux JSON sont dans `LOG_DIR\middleware.log`.
Surveillez les entrées `Security`. Avec `ADMIN_TOKEN` :

```powershell
$h = @{ Authorization = "Bearer $env:SECURENAV_ADMIN_TOKEN" }
Invoke-RestMethod https://securenav.exemple.com:8443/securenav/stats -Headers $h
Invoke-RestMethod https://securenav.exemple.com:8443/securenav/analyze -Method Post -Headers $h
```

**Mise à jour** — remplacez les fichiers sauf `.env`, `keys\` et `certs\`, puis
relancez `install.ps1`.

## 6. Dépannage

| Message | Cause probable |
|---|---|
| `server_unavailable` | Middleware arrêté, pare-feu ou certificat non reconnu |
| `untrusted_key` | L'empreinte `--pin` ne correspond pas à la clé du serveur |
| `origin_refused` | Adresse de la page absente de `ALLOWED_ORIGINS` |
| `encryption_required` (426) | Extension absente, ou page absente de `--page-origin` |
| `path_not_allowed` | Appel hors de `API_PREFIX` |
| `rate_limited` | Augmentez `RATE_LIMIT_PER_MINUTE` (postes derrière une même IP) |

Si la page est publique et le middleware sur le réseau interne, Chrome peut
demander l'autorisation d'accéder au réseau local.
