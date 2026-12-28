# Sécurité

## Protocole (version 2)

Pour chaque appel, l'extension tire un secret aléatoire de 32 octets, le chiffre
avec la clé publique du serveur (RSA-OAEP-SHA256) et en dérive par HKDF-SHA256
une clé AES-256-GCM par sens. La clé de réponse ne circule jamais. Le format des
trames est décrit dans `Server/shared_crypto/protocol.py`.

| Menace | Protection |
|---|---|
| Lecture par un intermédiaire qui termine TLS | Contenu, URL et en-têtes chiffrés |
| Modification d'une requête ou d'une réponse | Authentification AES-GCM |
| Rejeu | Horodatage authentifié et identifiant à usage unique |
| Substitution de la clé du serveur | TLS et empreinte épinglée (`--pin`) |
| Retour forcé au clair | Échec côté extension, erreur 426 côté serveur |
| Requête forgée par un autre site (CSRF) | Origines déclarées et contrôle CORS préalable |
| Sortie du préfixe d'API, SSRF | Chemin validé, redirections non suivies |
| Usurpation d'IP, d'hôte ou d'en-têtes | En-têtes réservés et noms avec « _ » filtrés, hôte du client non transmis |
| Force brute, saturation | Débit limité par IP, tailles bornées |
| Journal noyé pour effacer des traces | Entrées de sécurité limitées par IP, compteurs exacts |
| Fuite par les journaux | Ni corps, ni en-têtes, ni paramètres d'URL |

## Limites connues

- **L'authentification des utilisateurs reste au backend.** SecureNav protège le
  transport ; il ne prouve pas l'identité du client.
- **Pas de confidentialité persistante** : qui vole la clé privée RSA peut
  déchiffrer un trafic v2 enregistré, s'il a aussi percé TLS. Une clé AWS KMS non
  exportable réduit ce risque.
- **Le poste et la page restent de confiance** : un script malveillant dans la
  page (XSS) ou un logiciel espion voit les données avant chiffrement.
- **Visible malgré tout** : la taille et l'heure des appels, les cookies (qui
  suivent la requête HTTPS externe) et l'adresse du serveur.
- **Non pris en charge, donc refusés par le serveur** : formulaires HTML envoyés
  directement à l'API, WebSocket, EventSource, XHR synchrone et appels depuis un
  Web Worker. Les réponses ne sont pas diffusées en continu.
- **Saturation** : un serveur à threads reste sensible à un grand nombre de
  connexions lentes. Limitez l'accès par pare-feu (`-AllowFrom`) et, s'il est
  exposé à Internet, placez-le derrière un proxy inverse.
- L'anti-rejeu suppose une seule instance du middleware.
- Avec `AI_LOGS_ENABLED=true`, des journaux aux adresses IP masquées sont envoyés
  à Anthropic. Les chemins d'URL y figurent.

## Secrets

`.env`, `keys/`, `certs/` et les journaux sont exclus de Git. La clé privée ne
doit exister que sur le serveur, jamais sur un poste client.
