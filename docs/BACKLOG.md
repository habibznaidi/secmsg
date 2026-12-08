# Backlog SecMsg (1 sprint = 1 mois)

Sprint 1 : décembre 2026 → livraison version β (17/12/2026)
Sprint 2 : janvier 2027 → version 1.0 (livrables 12/01, soutenance 14/01 — dates à confirmer)

Légende : ✅ fait et démontré · 🟡 à faire · Priorité 1 = indispensable, 3 = bonus.
Chaque ligne doit devenir un **ticket GitLab** (même travail en solo) lié à une branche et une merge request ; noter le temps passé sur chaque ticket (indicateur « dépasse les attentes »).

| ID | Catégorie | Description | Critère de validation | Prio | Sprint | Statut |
|---|---|---|---|---|---|---|
| 1 | Spécification | Objectifs de sécurité, menaces, spécifications | `SPECIFICATIONS.md` + `SECURITY.md` relus | 1 | 1 | ✅ |
| 2 | Transport | TLS 1.3, certificat épinglé, vérif. du nom | tests S-13, S-14, S-15 | 1 | 1 | ✅ |
| 3 | Auth | Inscription/connexion, Argon2id, politique de mot de passe | tests F-01…03, S-04 | 1 | 1 | ✅ |
| 4 | Auth | Anti brute-force + anti-énumération | tests S-02, S-03 | 1 | 1 | ✅ |
| 5 | Messagerie | Salons, diffusion, notifications, historique | tests F-04…F-08 | 1 | 1 | ✅ |
| 6 | Autorisation | Contrôle d'appartenance aux salons | tests S-05, S-06 | 1 | 1 | ✅ |
| 7 | Validation | Validation centralisée des entrées | `test_validation.py` | 1 | 1 | ✅ |
| 8 | Robustesse | Limites de taille, débit, connexions, inactivité | tests S-09…S-12 | 1 | 1 | ✅ |
| 9 | Journalisation | Journal d'audit sans secret, anti-injection de logs | tests S-16, S-17 | 1 | 1 | ✅ |
| 10 | Qualité | Tests unitaires + intégration, couverture ≥ 85 % | `pytest --cov` vert | 1 | 1 | ✅ |
| 11 | CI | Pipeline GitLab (lint, tests, bandit, pip-audit, gitleaks) | pipeline vert sur la branche principale | 1 | 1 | 🟡 à pousser sur GitLab |
| 12 | Processus | Tickets GitLab, branches, merge requests, comptes rendus | historique visible dans GitLab | 1 | 1 | 🟡 |
| 13 | Audit | Remplir le tableur SAMM (preuves module + ligne) | tableur complété | 2 | 1→2 | 🟡 |
| 14 | Livraison | Archive Moodle + accès Git en lecture au prof | dépôt accessible, archive déposée | 1 | 1 | 🟡 |
| 15 | Sécurité | Chiffrement de bout en bout (clés par utilisateur/salon) | le serveur ne stocke que du chiffré | 2 | 2 | 🟡 |
| 16 | Autorisation | Salons privés + invitations + rôles (propriétaire/modérateur) | tests d'autorisation étendus | 2 | 2 | 🟡 |
| 17 | Auth | Changement de mot de passe, suppression de compte, rehash Argon2 | tests dédiés | 2 | 2 | 🟡 |
| 18 | Robustesse | Limitation des inscriptions par IP, CAPTCHA/délai | test dédié | 2 | 2 | 🟡 |
| 19 | Déploiement | Image Docker non-root, healthcheck, guide de durcissement | image construite en CI | 2 | 2 | 🟡 |
| 20 | Qualité | Mesure de couverture des outils de sécurité, mutation testing | rapport dans le dossier | 3 | 2 | 🟡 |
| 21 | Client | Assainissement des séquences d'échappement côté client | test dédié | 3 | 2 | 🟡 |
| 22 | Audit | Rapport d'audit du logiciel tiers : revue de code (xlsx) + ≥ 2 exploits | rapport + PoC reproductibles | 1 | 2 | 🟡 |
| 23 | Rapport | Rédaction du rapport (parties 1, 2, 3 + annexe de preuves) | rapport relu | 1 | 2 | 🟡 |
| 24 | Soutenance | Support de présentation (10 min) + démo (5 min) | répétition faite | 1 | 2 | 🟡 |
