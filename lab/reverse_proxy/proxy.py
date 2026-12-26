import os
from collections import defaultdict
import hmac
import time
from typing import Any, Dict

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

TARGET_URL = os.getenv("TARGET_URL", "http://target:3000").rstrip("/")
SENTRIX_TELEMETRY_URL = os.getenv("SENTRIX_TELEMETRY_URL", "http://backend:8000/api/v1/command-centre/telemetry/ingest")
PROXY_ADMIN_TOKEN = os.getenv("PROXY_ADMIN_TOKEN", "").strip()

app = FastAPI(title="SENTRIX Authorized Reverse Proxy")


def require_admin_token(authorization: str | None = Header(default=None)) -> None:
    """Require Bearer token authentication for administrative policy endpoints."""
    if not PROXY_ADMIN_TOKEN:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer admin token.",
        )
    provided = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(provided, PROXY_ADMIN_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid proxy admin token.",
        )

# Active defensive policies keyed by action_id
POLICIES: Dict[str, Dict[str, Any]] = {}
REQUEST_COUNTS: Dict[str, list[float]] = defaultdict(list)


@app.post("/policies", status_code=201, dependencies=[Depends(require_admin_token)])
async def add_policy(payload: Dict[str, Any]) -> Dict[str, Any]:
    POLICIES[payload["action_id"]] = payload
    return {"status": "applied", "policy": payload}


@app.get("/policies", dependencies=[Depends(require_admin_token)])
async def list_policies() -> list[Dict[str, Any]]:
    return list(POLICIES.values())


@app.delete("/policies/{action_id}", dependencies=[Depends(require_admin_token)])
async def delete_policy(action_id: str) -> Dict[str, Any]:
    removed = POLICIES.pop(action_id, None)
    return {"deleted": removed is not None, "action_id": action_id}


async def _emit_telemetry(method: str, path: str, status_code: int, source_ip: str) -> None:
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            await client.post(
                SENTRIX_TELEMETRY_URL,
                json={
                    "method": method,
                    "path": path,
                    "status_code": status_code,
                    "source_ip": source_ip,
                    "source": "reverse_proxy",
                },
            )
    except Exception:
        pass


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"])
async def proxy_request(request: Request, full_path: str) -> Response:
    path = f"/{full_path}"
    client_ip = request.client.host if request.client else "127.0.0.1"

    # Enforce active policies
    for pol in POLICIES.values():
        ep = pol.get("endpoint", "/")
        ptype = pol.get("action_type")
        if ptype == "endpoint_protection" and path.startswith(ep):
            await _emit_telemetry(request.method, path, 403, client_ip)
            return JSONResponse({"detail": "Blocked by SENTRIX endpoint protection"}, status_code=403)
        if ptype == "rate_limit" and path.startswith(ep):
            now = time.time()
            REQUEST_COUNTS[ep] = [t for t in REQUEST_COUNTS[ep] if now - t < 60]
            REQUEST_COUNTS[ep].append(now)
            if len(REQUEST_COUNTS[ep]) > 3:
                await _emit_telemetry(request.method, path, 429, client_ip)
                return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)

    async with httpx.AsyncClient(timeout=5.0) as client:
        upstream = await client.request(
            method=request.method,
            url=f"{TARGET_URL}{path}",
            params=request.query_params,
            content=await request.body(),
        )

    headers = dict(upstream.headers)
    for pol in POLICIES.values():
        if pol.get("action_type") == "security_headers":
            headers["X-Frame-Options"] = "DENY"
            headers["X-Content-Type-Options"] = "nosniff"
            headers["Content-Security-Policy"] = "default-src 'self'"
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    await _emit_telemetry(request.method, path, upstream.status_code, client_ip)
    return Response(content=upstream.content, status_code=upstream.status_code, headers=headers)
