import os
import time
import httpx
import traceback
import json
import jwt
from jwt.algorithms import RSAAlgorithm
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

# =========================
# Config & variables globales
# =========================
ISSUER = os.getenv("KEYCLOAK_ISSUER", "").rstrip("/")
JWKS_URL = os.getenv("KEYCLOAK_JWKS_URL", "")
EXPECTED_AUD = os.getenv("EXPECTED_AUD", None)
jwks_cache = None

app = FastAPI()

# =========================
# Récupération des clés JWKS
# =========================
def load_jwks(force=False):
    global jwks_cache
    if force or not jwks_cache:
        try:
            r = httpx.get(JWKS_URL, timeout=30)
            r.raise_for_status()
            data = r.json()
            jwks_cache = [k for k in data.get("keys", []) if k.get("use") == "sig"]
        except Exception:
            traceback.print_exc()
            jwks_cache = []
    return jwks_cache

# =========================
# Vérification du JWT
# =========================
def verify_jwt(token: str):
    unverified = jwt.get_unverified_header(token)
    kid = unverified.get("kid")
    keys = load_jwks()

    key = next((k for k in keys if k.get("kid") == kid), None)
    if not key:
        keys = load_jwks(force=True)
        key = next((k for k in keys if k.get("kid") == kid), None)

    if not key:
        raise ValueError(f"Unknown kid {kid}")
    public_key = RSAAlgorithm.from_jwk(json.dumps(key))

    alg = key.get("alg", "RS256")
    algs = [alg]
    if "RS256" not in algs:
        algs.append("RS256")

    claims = jwt.decode(
        token,
        key=public_key,
        algorithms=algs,
        issuer=ISSUER,
        audience=EXPECTED_AUD if EXPECTED_AUD else None,
        options={"verify_aud": EXPECTED_AUD is not None},
    )
    return claims

# =========================
# Vérification des rôles
# =========================
def verify_roles(claims, required_roles=None):
    roles = claims.get("realm_access", {}).get("roles", [])
    if required_roles:
        for r in required_roles:
            if r not in roles:
                raise PermissionError(f"Missing role: {r}")
    return True

# =========================
# Endpoint /auth (Traefik ForwardAuth)
# =========================
@app.get("/auth")
async def auth(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return PlainTextResponse("missing bearer", status_code=401)

    token = auth.split(" ", 1)[1]
    try:
        claims = verify_jwt(token)

        path = request.headers.get("X-Forwarded-Uri", "")
        if path.startswith("/api/product"):
            verify_roles(claims, ["product:read"])
        elif path.startswith("/api/order"):
            verify_roles(claims, ["order:read"])
        elif path.startswith("/api/customer"):
            verify_roles(claims, ["customer:read"])

    except Exception as e:
        return PlainTextResponse(f"invalid: {e}", status_code=401)

    username = claims.get("preferred_username") or claims.get("sub", "unknown")
    email = claims.get("email", "")

    resp = Response(status_code=200)
    resp.headers["X-Authenticated-User"] = username
    resp.headers["X-Authenticated-Email"] = email
    return resp

# =========================
# Prometheus
# =========================
REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total des requêtes HTTP",
    ["method", "path", "status"]
)
REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds",
    "Latence des requêtes HTTP",
    ["method", "path"]
)

@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    start = time.time()
    response: Response = await call_next(request)
    duration = time.time() - start
    REQUEST_COUNT.labels(request.method, request.url.path, str(response.status_code)).inc()
    REQUEST_LATENCY.labels(request.method, request.url.path).observe(duration)
    return response

@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.get("/health")
def health():
    return {"status": "ok"}
