# Cas de tests fonctionnels et sécurité (format « Acceptance Testing Cases »)

Projet : SecMsg · Version : 0.1.0-beta · Testeur : à compléter (date, nom)
Exécution automatique : `pytest --cov` → 117 tests, couverture 89 % (seuil CI : 85 %).
Les cas **M-xx** sont manuels (interface console, non couverte par la couverture automatique).

## Fonctionnels

| ID | Description | Préconditions / données | Étapes | Résultat attendu | Test automatique |
|---|---|---|---|---|---|
| F-01 | Inscription valide | Serveur démarré | `register alice` + mot de passe de 12+ car. | `ok` | `test_two_users_exchange_messages` |
| F-02 | Inscription : nom déjà pris (casse ignorée) | alice existe | `register ALICE` | `username_taken` | `test_duplicate_username_rejected` |
| F-03 | Connexion valide | Compte créé | `login` | `ok` | `test_two_users_exchange_messages` |
| F-04 | Diffusion de message | alice, bob dans `general` | alice écrit | alice et bob reçoivent | `test_two_users_exchange_messages` |
| F-05 | Notification arrivée/départ | alice dans le salon | bob rejoint puis quitte | alice reçoit `join` puis `leave` | `test_rooms_listing_and_leave_notifies_others` |
| F-06 | Notification déconnexion brutale | alice et bob dans le salon | bob ferme la connexion | alice reçoit `leave` | `test_disconnect_notifies_room` |
| F-07 | Historique à l'arrivée et sur demande | 1 message existant | bob rejoint, puis `history` | message d'alice présent | `test_history_returned_on_join_and_on_demand` |
| F-08 | Liste des salons | salon actif | `rooms` | nom + nombre de connectés | `test_rooms_listing_and_leave_notifies_others` |
| F-09 | JSON invalide / type inconnu | connecté | envoyer `{not json}` puis `sudo` | erreurs `bad_json` / `unknown_type`, connexion conservée | `test_unknown_message_type_and_bad_json_keep_connection_alive` |

## Sécurité

| ID | Description | Préconditions / données | Étapes | Résultat attendu | Test automatique |
|---|---|---|---|---|---|
| S-01 | Commandes sans authentification | connexion anonyme | join/msg/history/rooms/leave | `auth_required` | `test_commands_require_authentication` |
| S-02 | Pas d'énumération de comptes | alice existe | login (mauvais mdp / inconnu / format piégé) | réponses identiques | `test_login_errors_do_not_reveal_whether_user_exists` |
| S-03 | Anti brute-force | alice existe | 5 échecs puis bon mdp | `too_many_attempts` + `retry_after` | `test_bruteforce_lockout_blocks_even_correct_password` |
| S-04 | Mot de passe faible refusé | — | `register` avec `short` | `weak_password` | `test_weak_password_rejected_at_registration` |
| S-05 | Autorisation salon | bob hors du salon `secret` | `msg` et `history` sur `secret` | `not_member` | `test_non_member_cannot_write_or_read_history` |
| S-06 | Isolation entre salons | alice/room-a, bob/room-b | alice écrit | bob ne reçoit rien | `test_rooms_are_isolated` |
| S-07 | Injection SQL | alice dans `general` | message `'; DROP TABLE users; --` | stocké tel quel, base intacte | `test_sql_injection_in_message_is_harmless` |
| S-08 | Entrées invalides | alice dans `general` | texte multi-lignes, > 2000 car., salon `../x`, majuscules | rejet (`invalid_*`) | `test_invalid_message_input_rejected` |
| S-09 | Ligne géante | connexion | envoyer 12 Ko sans retour | `too_large` puis fermeture | `test_oversized_line_closes_connection` |
| S-10 | Flood de messages | alice, burst = 3 | 4ᵉ message immédiat | `rate_limited` | `test_rate_limit` |
| S-11 | Saturation de connexions | `max_connections` atteint | nouvelle connexion | `server_busy` | `test_connection_limit` |
| S-12 | Inactivité | connexion muette | attendre `idle_timeout` | `timeout` + fermeture | `test_idle_timeout` |
| S-13 | Transport en clair refusé | — | connexion TCP sans TLS | aucune réponse applicative | `test_plaintext_connection_gets_nothing` |
| S-14 | TLS < 1.3 refusé | — | client TLS 1.2 | échec de handshake | `test_tls12_client_is_refused` |
| S-15 | Certificat non fiable refusé | — | client épinglant un autre certificat | `SSLCertVerificationError` | `test_client_rejects_untrusted_certificate` |
| S-16 | Pas de secret dans les logs | — | login ok/ko + message | mot de passe et contenu absents | `test_logs_never_contain_passwords_or_message_content` |
| S-17 | Injection de logs | — | nom contenant `\n` | pas de fausse ligne d'événement | `test_log_injection_is_neutralised` |
| S-18 | JSON profond (« bombe ») | — | 2000 `[` imbriqués | `bad_json`, pas de crash | `test_decode_rejects` |
| S-19 | Permissions fichiers | — | clé privée et base créées | mode 0600 | `test_generated_cert_and_key`, `test_db_file_is_private` |

## Manuels (interface console)

| ID | Étapes | Résultat attendu |
|---|---|---|
| M-01 | `secmsg server` puis 2 × `secmsg client` ; `/register`, `/login`, `/join general`, écrire | Messages visibles des deux côtés ; mot de passe non affiché à la saisie |
| M-02 | `/help`, `/rooms`, `/history general`, `/leave general` | Aide et listes affichées, pas d'exception |
| M-03 | Lancer le client sans certificat valide (`--cafile` incorrect) | Message « Connexion impossible » ou erreur de certificat, pas de connexion |
| M-04 | Arrêter le serveur pendant une session | Le client affiche « Connexion fermée par le serveur » |

Colonnes de suivi à remplir lors de la recette : Pass / Fail · Date de re-test · Défauts / commentaires.
