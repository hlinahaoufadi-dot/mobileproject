# TODO - Auth & Session Security Analyzer (tokens, refresh, logout)

## Étapes (plan approuvé)
- [x] Implémenter une gestion de session JWT/refresh cohérente (rotation par `session_id`, stockage par session, détection reuse).

- [x] Corriger `/refresh` pour extraire le refresh token via `flask_jwt_extended` (pas de parsing fragile de header) et valider la cohérence session.

- [x] Implémenter un `/logout` robuste : révocation de l’access token + invalidation de la session (donc refresh inutilisable).

- [x] Ajouter `/analyze-auth` : analyse token (access/refresh), revocation, expiration/claims, session management.
- [x] Ajouter `/security-checklist` : checklist dynamique selon `auth_type` (au minimum `jwt`).

- [x] Harmoniser les handlers d’erreurs JWT pour réduire les “Invalid token” / “Token expired” non diagnostiques.

- [ ] Lancer/Tester les endpoints (login -> protected -> refresh -> logout -> analyze-checklist).

