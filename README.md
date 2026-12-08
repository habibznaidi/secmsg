# SecMsg — messagerie multipoints sécurisée

Projet DevSecOps EPITA 2026-2027 — **version β (MVP)**.

SecMsg est une messagerie en salons (multipoints) : un serveur central, des clients console.
Priorité du projet : la **sécurité** (transport chiffré, authentification robuste, validation
stricte des entrées, journal d'audit) et la **démontrabilité** (tests, CI, preuves pour l'audit).

> ⚠️ À utiliser **uniquement sur vos propres machines / VMs** (cadre du projet).

## Installation (Python ≥ 3.10)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Démarrage rapide

```bash
# Terminal 1 — serveur (écoute sur 127.0.0.1:8443 par défaut ; génère son certificat au 1er lancement)
secmsg server

# Terminal 2 et 3 — clients (le certificat du serveur est « épinglé » : data/server.crt)
secmsg client
> /register alice          # mot de passe demandé (masqué), 12 caractères minimum
> /login alice
> /join general
> Bonjour tout le monde !
```

Commandes du client : `/register`, `/login`, `/join`, `/leave`, `/use`, `/rooms`, `/history`,
`/help`, `/quit`. Tout autre texte est envoyé au salon courant.

**Client sur une autre machine / VM** : copier `data/server.crt` du serveur, puis
`secmsg client --host <ip> --port 8443 --cafile server.crt`. Pour écouter hors de la machine :
`secmsg server --host 0.0.0.0` avec un certificat contenant le bon nom
(`secmsg gen-cert --hostname <nom-dns>`). Le nom utilisé par le client doit figurer dans le
certificat (vérification d'hôte activée).

Configuration par variables d'environnement : `SECMSG_HOST`, `SECMSG_PORT`, `SECMSG_DB`,
`SECMSG_CERT`, `SECMSG_KEY`, `SECMSG_LOG_LEVEL`.

## Qualité et sécurité du code

```bash
pytest --cov                 # 117 tests, couverture ≥ 85 % exigée (89 % mesurée)
ruff check . && ruff format --check .
bandit -r src -c pyproject.toml
pip-audit                    # dépendances vulnérables (à lancer dans un venv propre)
```

La CI GitLab (`.gitlab-ci.yml`) exécute ces contrôles + `gitleaks` (détection de secrets).

## Organisation du code

| Module | Rôle |
|---|---|
| `server.py` | Serveur asyncio TLS : sessions, commandes, autorisations, journal d'audit |
| `client.py` | Bibliothèque cliente asynchrone (réutilisable) |
| `interactive.py` / `cli.py` | Interface console / point d'entrée `secmsg` |
| `validation.py` | Validation centralisée de toutes les entrées (liste blanche) |
| `security.py` | Argon2id, anti brute-force, limiteur de débit |
| `storage.py` | SQLite, requêtes paramétrées uniquement |
| `tlsutil.py` | Certificat auto-signé, contextes TLS 1.3 |
| `protocol.py` | Format JSON-lignes borné |

## Documentation

- [`docs/SPECIFICATIONS.md`](docs/SPECIFICATIONS.md) — spécifications fonctionnelles, techniques, protocole, cycle de vie
- [`docs/SECURITY.md`](docs/SECURITY.md) — objectifs de sécurité, menaces, mesures (avec preuves), limites connues
- [`docs/TEST_CASES.md`](docs/TEST_CASES.md) — cas de test fonctionnels et sécurité
- [`docs/BACKLOG.md`](docs/BACKLOG.md) — backlog et sprints
- [`docs/CR_reunions.md`](docs/CR_reunions.md) — comptes rendus de réunion
