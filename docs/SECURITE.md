# Sécurité

## Protocole (version 2)

Pour chaque appel, l'extension tire un secret aléatoire de 32 octets, le chiffre
avec la clé publique du serveur (RSA-OAEP-SHA256) et en dérive par HKDF-SHA256
une clé AES-256-GCM par sens. La clé de réponse ne circule jamais. Le format des
trames est décrit dans `Server/shared_crypto/protocol.py`.

| Menace | Protection |
|---|---|
| Lecture par un intermédiaire qui termine TLS | Contenu, URL, en-têtes et cookies chiffrés |
| Vol de session par cet intermédiaire | Cookies transportés dans le tunnel, gardés en mémoire par l'extension |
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

- **Un intermédiaire actif qui termine TLS n'est pas arrêté.** Il peut modifier la
  page HTML ou son JavaScript, donc lire les données avant leur chiffrement.
  SecureNav protège d'un équipement qui *observe*, pas d'un équipement qui
  *attaque*. Un agent de sécurité installé sur le poste (EDR) voit aussi les
  données.
- **Seuls les appels à l'API sont chiffrés.** Les pages, images et scripts passent
  par HTTPS ordinaire : n'y placez pas de données sensibles.
- **L'authentification des utilisateurs reste au backend.** SecureNav protège le
  transport ; il ne prouve pas l'identité du client.
- **Pas de confidentialité persistante** : qui vole la clé privée RSA peut
  déchiffrer un trafic v2 enregistré, s'il a aussi percé TLS. Une clé AWS KMS non
  exportable réduit ce risque.
- **Le poste et la page restent de confiance** : un script malveillant dans la
  page (XSS) ou un logiciel espion voit les données avant chiffrement.
- **Visible malgré tout** : la taille et l'heure des appels, l'adresse du serveur
  et les cookies que l'application pose elle-même, hors de l'API.
- **Cookies de l'API** : toutes les pages autorisées dans l'extension partagent la
  même session, et `SameSite` ne s'applique pas. N'autorisez que des applications
  de confiance.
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
