# Sécurité — objectifs, menaces, mesures, limites

## 1. Objectifs de sécurité

| ID | Objectif |
|---|---|
| SO-1 | **Confidentialité en transit** : un attaquant sur le réseau ne lit ni ne modifie les échanges |
| SO-2 | **Authentification** : seuls les comptes valides accèdent à la messagerie ; les mots de passe résistent à une fuite de base |
| SO-3 | **Autorisation** : un utilisateur ne lit/écrit que dans les salons qu'il a rejoints |
| SO-4 | **Intégrité des entrées** : aucune entrée utilisateur ne peut provoquer d'injection (SQL, log, terminal) |
| SO-5 | **Disponibilité** : le serveur résiste aux abus simples (brute-force, flood, messages géants, connexions en masse) |
| SO-6 | **Traçabilité** : les événements de sécurité sont journalisés sans fuite de secrets |

## 2. Menaces considérées (STRIDE simplifié)

| Menace | Exemple | Contre-mesure |
|---|---|---|
| Spoofing | Faux serveur, usurpation de compte | TLS + certificat épinglé + vérif. du nom ; Argon2id ; verrouillage |
| Tampering | Modification en transit, injection SQL | TLS 1.3 ; requêtes paramétrées ; validation |
| Repudiation | Nier une action | Journal d'audit (connexions, échecs, salons) |
| Information disclosure | Fuite de la base, des logs, lecture d'un salon tiers | Hash salé Argon2id ; DB en 0600 ; logs sans secret ; contrôle d'appartenance |
| Denial of service | Brute-force, flood, ligne géante, hash de mot de passe de 1 Mo | Throttle, token bucket, `MAX_LINE`, plafonds de longueur, `max_connections`, timeouts |
| Elevation of privilege | Accès à un salon sans y être | `room in session.rooms` vérifié pour msg/history |

## 3. Mesures implémentées et preuves (module → fonction)

À utiliser pour le tableur SAMM (colonne « Proof ») et la revue de code.

| Contrôle (grille de revue) | Mesure | Preuve dans le code | Preuve de test |
|---|---|---|---|
| Authentification — mot de passe fort | Longueur 12–128, liste noire, ≠ nom d'utilisateur | `validation.validate_password` | `test_validation::test_password_*` |
| Authentification — stockage | Argon2id salé, aucun clair | `security.PasswordService.hash` | `test_security::test_hash_is_argon2id_and_not_plaintext`, `…_is_salted` |
| Authentification — énumération | Même erreur pour compte inconnu/mauvais mot de passe ; hash factice pour égaliser les temps | `security.PasswordService.verify`, `server._cmd_login` | `test_login_errors_do_not_reveal_whether_user_exists` |
| Authentification — brute-force | Verrou 60 s après 5 échecs (par compte et par IP) | `security.LoginThrottle`, `server._cmd_login` | `test_bruteforce_lockout_blocks_even_correct_password` |
| Session | Session liée à la connexion TLS, expiration sur inactivité (300 s), détruite à la déconnexion | `server._handle`, `server._cleanup` | `test_idle_timeout`, `test_cannot_login_twice_on_same_connection` |
| Autorisation | Authentification requise ; appartenance au salon requise | `server._dispatch`, `_cmd_msg`, `_cmd_history` | `test_commands_require_authentication`, `test_non_member_cannot_write_or_read_history`, `test_rooms_are_isolated` |
| Cryptographie en transit | TLS 1.3 minimum, vérification du certificat et du nom | `tlsutil.server_context`, `client_context` | `test_tls12_client_is_refused`, `test_client_rejects_untrusted_certificate`, `test_plaintext_connection_gets_nothing` |
| Cryptographie — clés | Clé privée en 0600, courbe P-256 | `tlsutil.generate_self_signed` | `test_generated_cert_and_key` |
| Validation des entrées | Liste blanche + longueurs bornées, caractères de contrôle et bidi interdits | `validation.*` | `test_validation.py` |
| Injection SQL | Requêtes paramétrées uniquement | `storage.Storage` | `test_sql_injection_payloads_are_stored_literally`, `test_sql_injection_in_message_is_harmless` |
| Injection de logs | Valeurs nettoyées avant journalisation | `server._clean`, `server.audit` | `test_log_injection_is_neutralised` |
| Débordement / taille | Ligne ≤ 4096 octets, JSON profond rejeté | `protocol.decode`, `start_server(limit=…)` | `test_decode_rejects`, `test_oversized_line_closes_connection` |
| Gestion d'erreurs | Messages génériques au client, détail uniquement dans les logs | `server._handle` (filet `internal`) | `test_unknown_message_type_and_bad_json_keep_connection_alive` |
| Déni de service | Token bucket, `max_connections`, plafond de salons | `security.TokenBucket`, `server._handle`, `_cmd_join` | `test_rate_limit`, `test_connection_limit`, `test_room_limit_per_user` |
| Journalisation | Événements d'audit structurés, sans secret | `server.audit` | `test_logs_never_contain_passwords_or_message_content` |
| Intégration continue | lint, tests, couverture, bandit, pip-audit, gitleaks | `.gitlab-ci.yml`, `pyproject.toml` | pipeline GitLab |
| Dépendances | Bibliothèques renforcées, auditées | `pyproject.toml`, job `pip-audit` | pipeline GitLab |

## 4. Limites connues (V1.0 à traiter — transparence pour l'audit)

1. **Pas de chiffrement de bout en bout** : le serveur voit et stocke les messages en clair (SQLite). Un serveur compromis lit tout.
2. **Salons publics** : tout utilisateur authentifié peut rejoindre n'importe quel salon (pas de salon privé, d'invitation ni de modération).
3. ~~**Verrouillage ciblé**~~ **corrigé le 2026-12-14** : le verrou est désormais séparé par IP (seuil bas, 5 échecs) et par compte (seuil haut, 20 échecs) ; un tiers qui ignore le mot de passe d'autrui ne verrouille plus que sa propre IP (`security.LoginThrottle` ×2, `server._cmd_login`). Limite restante : un attaquant distribué sur ≥20 IP peut encore verrouiller un compte (accepté pour le MVP).
4. **Inscription ouverte** sans limitation par IP (DoS possible par hachage Argon2 en rafale, cf. §5 scénario 2 — reste ouvert). ~~`username_taken` permet d'énumérer les noms existants~~ **corrigé le 2026-12-14** : `register` renvoie désormais toujours `{"type":"ok"}`, sans créer de second compte en cas de collision (`server._cmd_register`).
5. **Pas de changement/réinitialisation de mot de passe**, ni suppression de compte.
6. **Client console** : n'assainit pas les séquences d'échappement terminal venant d'un serveur malveillant (le serveur légitime les filtre).
7. **Certificat auto-signé** distribué manuellement ; pas de rotation automatique.
8. **Logs** sans rotation ni signature ; SQLite accédé de façon synchrone depuis la boucle asyncio (suffisant pour le MVP, pas pour une forte charge).
9. Rate limiting de messages par connexion (un attaquant peut ouvrir plusieurs connexions, bornées par `max_connections`).

Ces points alimentent le backlog (`BACKLOG.md`) et la phase « allez jusqu'au bout » de la V1.0.

## 5. Auto-pentest (2026-12-14) — preuves de concept sur les limites ci-dessus

Auto-audit réalisé sur une instance de test lancée en local (127.0.0.1), avant l'audit
croisé. Chaque scénario correspond à une limite de la section 4 et a été rejoué avec un
script Python contre un vrai serveur TLS (`audit/poc_tests.py` du dossier d'audit). Les 5
scénarios ci-dessous sont des faiblesses **confirmées**, pas des hypothèses.

| # | Scénario | Résultat observé (14/12, avant correctif) | Statut |
|---|---|---|---|
| 1 | Un attaquant qui ne connaît pas le mot de passe de `victime` envoie 5 mauvais mots de passe **depuis sa propre IP** | Le compte `victime` était verrouillé 60 s, y compris pour son propriétaire légitime (connecté depuis une autre IP) | ✅ **Corrigé** (voir §4.3) |
| 2 | Une seule connexion envoie 30 `register` d'affilée | Les 30 comptes sont créés sans ralentissement ; avec le vrai profil Argon2id (non allégé), ce flot consommerait le CPU du serveur | 🟡 Ouvert — backlog V1.0 |
| 3 | 5 connexions occupent tout `max_connections` (=5) | Un 6ᵉ client légitime reçoit `server_busy` ; aucune distinction entre IP attaquante et IP légitime | 🟡 Ouvert — compromis assumé pour le MVP |
| 4 | 10 connexions (10 comptes) envoient chacune un message dans un salon limité à 2 messages/connexion | Les 10 messages passent : la limite de débit est par connexion, pas par utilisateur ni par IP | 🟡 Ouvert — backlog V1.0 |
| 5 | `register` avec un nom déjà pris vs un nom nouveau | Réponses différentes (`username_taken` vs `ok`) : un attaquant énumérait les comptes sans jamais se connecter | ✅ **Corrigé** (voir §4.4) |

**Portée de cet auto-pentest :** ce sont des abus de logique métier et de disponibilité,
reproductibles en boîte noire sans accès au code. Ils ne remettent pas en cause le
chiffrement du transport (TLS 1.3, testé en §3) ni l'absence d'injection SQL/log (également
testée). Ils ont confirmé que le rate limiting et l'anti-brute-force, corrects *par
connexion*, ne protégeaient pas contre un attaquant ouvrant plusieurs connexions ou
plusieurs comptes — exactement le type de défaut qu'un audit externe est censé trouver.

**Correctifs appliqués le 2026-12-14** (voir `tests/test_integration.py` pour les tests de
non-régression dédiés, et `audit/poc_tests.py` pour le rejeu des preuves de concept) :
1. **Scénario 1 :** `LoginThrottle` est désormais instancié deux fois dans `ChatServer`
   (`self.ip_throttle`, `self.user_throttle`) avec des seuils différents
   (`Config.max_failures=5` pour l'IP, `Config.user_max_failures=20` pour le compte). Un
   attaquant isolé est bloqué par son propre verrou IP bien avant d'atteindre le seuil du
   compte visé. Limite restante, assumée : un attaquant réparti sur ≥20 IP distinctes peut
   encore verrouiller un compte précis.
2. **Scénario 5 :** `_cmd_register` renvoie désormais systématiquement `{"type":"ok"}`
   (aucun second compte n'est créé en cas de collision ; le mot de passe d'origine reste
   seul valide). Le détail (`register_failed`, raison `exists`) reste dans le journal
   serveur, jamais dans la réponse réseau.

**Restent à corriger pour la V1.0** (scénarios 2, 3, 4, non traités dans ce correctif) :
- Limiter `register` par IP (ex. 5 inscriptions / 10 min), comme le login.
- Faire porter le `TokenBucket` de messages sur l'IP (ou sur le compte), pas uniquement sur
  la connexion.
- `max_connections` global reste un compromis simple ; une limite par IP (ex. 10
  connexions/IP) réduirait l'impact d'un attaquant isolé sans complexifier le MVP.
