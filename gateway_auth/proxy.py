# gateway_auth/proxy.py
import httpx
from fastapi import Request
from fastapi.responses import Response, JSONResponse

SERVICE_MAP = {
    "product": "product-api-product-1:8000",
    # "order": "order:8000",
    # "user":  "user:8000",
}

HOP_BY_HOP = {
    "connection","keep-alive","proxy-authenticate","proxy-authorization",
    "te","trailers","transfer-encoding","upgrade","host"
}

async def proxy_request(service: str, path: str, request: Request):
    target = SERVICE_MAP.get(service)
    if not target:
        return JSONResponse(status_code=404, content={"detail": "Service not found"})

    url = f"http://{target}/{path.lstrip('/')}"
    # on propage l’Authorization + ajoute les X-Auth-Request-*
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP}
    extra = getattr(request.state, "user_headers", {})
    headers.update(extra)

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(
                request.method, url,
                headers=headers,
                content=await request.body()
            )
    except httpx.HTTPError as e:
        return JSONResponse(status_code=502, content={"detail": f"Upstream error: {e}"})

    resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in HOP_BY_HOP}
    return Response(
        content=resp.content,
        status_code=resp.status_code,
        headers=resp_headers,
        media_type=resp.headers.get("content-type")
    )
