# Spécifications — SecMsg v0.1.0-beta

## 1. Contexte et périmètre

Fonction de sécurité choisie : **messagerie multipoints sécurisée** (architecture client lourd +
serveur, Python). Le MVP (version β) permet à plusieurs utilisateurs authentifiés d'échanger en
temps réel dans des salons, avec historique, sur un canal chiffré.

Utilisateur cible : un utilisateur non formé doit pouvoir s'inscrire, se connecter et discuter en
moins de 2 minutes avec `/help` comme seule documentation.

## 2. Spécifications fonctionnelles

| ID | Exigence | Priorité |
|---|---|---|
| FR-01 | Un utilisateur peut créer un compte (nom + mot de passe) | Must |
| FR-02 | Un utilisateur peut s'authentifier ; les commandes de messagerie exigent l'authentification | Must |
| FR-03 | Un utilisateur authentifié peut rejoindre / quitter un salon (créé à la 1ʳᵉ arrivée) | Must |
| FR-04 | Un message envoyé dans un salon est diffusé en temps réel à tous ses membres | Must |
| FR-05 | Les membres sont notifiés des arrivées et départs | Should |
| FR-06 | L'historique d'un salon est fourni à l'arrivée (20 derniers) et sur demande (≤ 50) | Should |
| FR-07 | Un utilisateur peut lister les salons existants et leur nombre de connectés | Could |
| FR-08 | Le serveur persiste comptes, salons et messages (SQLite) | Must |

Règles métier : nom d'utilisateur insensible à la casse ; 1 compte = 1 nom ; un utilisateur peut
être dans au plus 10 salons ; message : 1 à 2000 caractères, une seule ligne.

## 3. Spécifications techniques

| ID | Exigence |
|---|---|
| TR-01 | Python ≥ 3.10, `asyncio`, une connexion TCP par client |
| TR-02 | Transport : **TLS 1.3 minimum**, certificat du serveur vérifié par le client (épinglage + nom d'hôte) |
| TR-03 | Protocole : un objet JSON par ligne (UTF-8, ligne ≤ 4096 octets) |
| TR-04 | Mots de passe : Argon2id, jamais stockés ni journalisés en clair |
| TR-05 | Persistance SQLite en requêtes paramétrées, fichier en mode 0600 |
| TR-06 | Configuration par variables d'environnement, aucun secret dans le code |
| TR-07 | Dépendances limitées à des bibliothèques de sécurité reconnues : `cryptography`, `argon2-cffi` |

## 4. Architecture

```
┌────────────┐   TLS 1.3 + JSON-lignes   ┌────────────────────────────────────┐
│  Client    │ ────────────────────────▶ │ ChatServer (asyncio)               │
│ (console / │ ◀──────────────────────── │  protocol.decode → _dispatch       │
│  ChatClient)│                          │  ├─ validation.py (entrées)        │
└────────────┘                           │  ├─ security.py (Argon2, throttle) │
                                         │  ├─ sessions + salons (mémoire)    │
                                         │  └─ storage.py → SQLite (0600)     │
                                         └────────────────────────────────────┘
```

Une `Session` = une connexion (utilisateur, salons rejoints, limiteur de débit). L'authentification
est **liée à la connexion** (pas de jeton à voler ou rejouer) ; la déconnexion détruit la session.

## 5. Protocole

Requêtes (client → serveur) :

| `type` | Champs | Réponse |
|---|---|---|
| `register` | `username`, `password` | `ok` |
| `login` | `username`, `password` | `ok` (+`username`) |
| `join` | `room` | `ok` (+`members`, `history`) |
| `leave` | `room` | `ok` |
| `msg` | `room`, `text` | diffusion `message` à tous les membres |
| `history` | `room`, `limit`(≤50, optionnel) | `ok` (+`history`) |
| `rooms` | — | `ok` (+`rooms`) |
| `quit` | — | fermeture |

Serveur → client : `{"type":"ok","action":…}`, `{"type":"error","code":…,"message":…}`,
`{"type":"message","room","from","text","ts"}`, `{"type":"event","event":"join|leave","room","user"}`.

Codes d'erreur : `bad_json`, `unknown_type`, `too_large`, `auth_required`, `invalid_credentials`,
`too_many_attempts` (+`retry_after`), `already_logged_in`, `username_taken`, `invalid_username`,
`weak_password`, `invalid_room`, `invalid_text`, `invalid_limit`, `not_member`, `already_member`,
`too_many_rooms`, `rate_limited`, `server_busy`, `timeout`, `internal`.

## 6. Cycle de vie du logiciel

| Phase | Pratiques mises en place |
|---|---|
| Spécification | Ce document ; objectifs de sécurité (`SECURITY.md`) ; backlog (`BACKLOG.md`) |
| Développement | Git, branches + merge requests, tickets GitLab, revue avant fusion |
| Qualité | `ruff` (lint + règles de sécurité `S`), `bandit`, tests `pytest` avec couverture |
| Intégration continue | `.gitlab-ci.yml` : lint → tests+couverture → sécurité (bandit, pip-audit, gitleaks) |
| Dépendances | Déclarées dans `pyproject.toml`, auditées par `pip-audit` à chaque pipeline |
| Livraison | Archive du dépôt + documentation ; version `0.1.0-beta` (SemVer) |
| Maintenance | Backlog par sprints mensuels ; journal d'audit exploitable en exploitation |
| Déploiement (V1.0) | Conteneur non-root, certificat de confiance, exécution en service durci (voir backlog) |
