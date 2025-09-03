# gateway_auth/auth.py
import os, time, requests
from jose import jwt

KEYCLOAK_JWKS_URL = os.getenv("KEYCLOAK_JWKS_URL")
KEYCLOAK_ISSUER   = os.getenv("KEYCLOAK_ISSUER_URL")

_JWKS = {"keys": None, "ts": 0}

def _get_jwks():
    now = time.time()
    if not _JWKS["keys"] or now - _JWKS["ts"] > 300:
        _JWKS["keys"] = requests.get(KEYCLOAK_JWKS_URL, timeout=5).json()["keys"]
        _JWKS["ts"] = now
    return {k["kid"]: k for k in _JWKS["keys"]}

def verify_jwt(token: str) -> dict:
    jwks = _get_jwks()
    hdr = jwt.get_unverified_header(token)
    key = jwks.get(hdr["kid"])
    if not key:
        raise Exception("JWK introuvable pour kid")

    # pas de vérif d’audience ici (les tokens password flow n’ont pas toujours aud attendu)
    payload = jwt.decode(
        token,
        key,  # jose sait utiliser un JWK dict
        algorithms=[key.get("alg", "RS256")],
        issuer=KEYCLOAK_ISSUER,
        options={"verify_aud": False},
    )
    return payload
