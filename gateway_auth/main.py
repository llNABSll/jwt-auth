# gateway_auth/main.py
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from auth import verify_jwt
from proxy import proxy_request

app = FastAPI()

@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    auth = request.headers.get("authorization")
    if not auth or not auth.startswith("Bearer "):
        return JSONResponse(status_code=401, content={"detail": "Missing token"})

    token = auth.split(" ", 1)[1]
    try:
        claims = verify_jwt(token)
    except Exception as e:
        return JSONResponse(status_code=401, content={"detail": f"Invalid token: {e}"})

    # Prépare les entêtes que ton API attend
    roles = (
        claims.get("realm_access", {}).get("roles")
        or claims.get("roles")
        or []
    )
    request.state.user_headers = {
        "X-Auth-Request-User":  claims.get("preferred_username") or claims.get("sub", ""),
        "X-Auth-Request-Email": claims.get("email", ""),
        "X-Auth-Request-Groups": ",".join(roles),
    }

    return await call_next(request)

@app.api_route("/{service}/{path:path}", methods=["GET","POST","PUT","DELETE","PATCH"])
async def gateway(service: str, path: str, request: Request):
    return await proxy_request(service, path, request)
