# jwt-auth (ForwardAuth for Traefik)

Service **ForwardAuth** pour **Traefik**.  
Vérifie les **JWT** (issuer/JWKS) et **enforce** des rôles/scopes selon le chemin appelé.

---

## Rôle dans la plateforme
```
[Client] -> [Traefik] -> [jwt-auth /auth] -> 200/401/403
                                 |
                                 +--> [upstream API] si autorisé
```

---

## Principes
- Vérification **signature** via **JWKS** Keycloak
- Validation **claims** (iss, aud, exp)
- **Autorisations** basées sur rôles/scopes (`?required_role=...`) ou règles par préfixe d’URL
- Expose `/metrics` et `/health`

---

## Variables d’environnement (ex.)
```
ISSUER_URL=http://keycloak:8080/realms/payetonkawa
JWKS_URL=http://keycloak:8080/realms/payetonkawa/protocol/openid-connect/certs
EXPECTED_AUDIENCE=api
REQUIRED_ROLE_DEFAULT=authenticated
LOG_LEVEL=INFO
PORT=8000
```

---

## ▶Démarrage
```bash
pip install -r requirements.txt
uvicorn app.main:app --port 8000
# ou via docker compose (service jwt-auth)
```

## Intégration Traefik (ex. labels)
```yaml
- traefik.http.middlewares.fa.forwardauth.address=http://jwt-auth:8000/auth?required_role=authenticated
- traefik.http.middlewares.fa.forwardauth.trustForwardHeader=true
- traefik.http.routers.api.middlewares=fa@docker
```

---

## Tests
```bash
pytest --cov=app --cov-report=xml:coverage.xml
```

## Metrics
- `/metrics` Prometheus : latences, compteurs requêtes `/auth`, codes retour
