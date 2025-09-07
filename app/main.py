# gateway-auth/app/main.py
import os
import httpx
from jose import jwt
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from functools import lru_cache

ISSUER = os.getenv("KEYCLOAK_ISSUER", "").rstrip("/")
JWKS_URL = os.getenv("KEYCLOAK_JWKS_URL", "")
# Facultatif si tu veux contrôler l'audience attendue au niveau gateway :
EXPECTED_AUD = os.getenv("EXPECTED_AUD", None)

app = FastAPI()

@lru_cache(maxsize=1)
def load_jwks():
    r = httpx.get(JWKS_URL, timeout=10)
    r.raise_for_status()
    return r.json()["keys"]

def verify_jwt(token: str):
    # 1) Header non vérifié -> kid
    unverified = jwt.get_unverified_header(token)
    kid = unverified.get("kid")
    keys = load_jwks()
    key = next((k for k in keys if k.get("kid") == kid), None)
    if not key:
        raise ValueError("Unknown kid")

    # 2) Vérification complète
    options = {"verify_aud": EXPECTED_AUD is not None}
    claims = jwt.decode(
        token,
        key,
        algorithms=[key.get("alg", "RS256"), "RS256"],
        issuer=ISSUER,
        audience=EXPECTED_AUD if EXPECTED_AUD else None,
        options=options,
    )
    return claims

@app.get("/auth")
async def auth(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return PlainTextResponse("missing bearer", status_code=401)
    token = auth.split(" ", 1)[1]
    try:
        claims = verify_jwt(token)
    except Exception as e:
        return PlainTextResponse(f"invalid: {e}", status_code=401)

    # OK -> renvoie 200 + entêtes pass-through
    username = claims.get("preferred_username") or claims.get("sub", "unknown")
    email = claims.get("email", "")
    resp = Response(status_code=200)
    resp.headers["X-Authenticated-User"] = username
    resp.headers["X-Authenticated-Email"] = email
    # NB: Traefik forwardAuth forwardera Authorization d'après tes labels
    return resp
