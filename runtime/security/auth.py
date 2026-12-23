"""
Runtime authentication for the local WebSocket and sensitive HTTP endpoints.

A random per-process token is generated at startup (or supplied by the host via
OPENSARTHI_RUNTIME_TOKEN, e.g. by the Android RuntimeService). Only the trusted
host shell (Tauri sidecar manager / Android Capacitor plugin) learns it and hands
it to the bundled frontend.

Transport:
  * WebSocket: Sec-WebSocket-Protocol header ["opensarthi.v1", "opensarthi.token.<token>"]
    (browsers cannot set custom headers on WebSocket, and this keeps the token
    out of URLs / access logs).
  * HTTP: "X-OpenSarthi-Token: <token>" or "Authorization: Bearer <token>".
"""
from __future__ import annotations

import hmac
import os
import re
import secrets
from typing import Iterable, Optional
from urllib.parse import urlparse

from fastapi import HTTPException, Request

TOKEN_ENV_VAR = "OPENSARTHI_RUNTIME_TOKEN"
ALLOWED_ORIGINS_ENV_VAR = "OPENSARTHI_ALLOWED_ORIGINS"
WS_SUBPROTOCOL = "opensarthi.v1"
WS_TOKEN_PROTOCOL_PREFIX = "opensarthi.token."
HTTP_TOKEN_HEADER = "x-opensarthi-token"

_MIN_TOKEN_LENGTH = 32
_generated_token: Optional[str] = None

# Origins used by the bundled frontends:
#   Tauri v2: tauri://localhost (macOS/Linux), http(s)://tauri.localhost (Windows)
#   Tauri dev server: http://localhost:1420
#   Capacitor Android: https://localhost (androidScheme default) / http://localhost
_DEFAULT_ALLOWED_ORIGINS = {
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
    "capacitor://localhost",
    "http://localhost",
    "https://localhost",
}
_LOOPBACK_DEV_ORIGIN_RE = re.compile(r"^http://(localhost|127\.0\.0\.1):\d{1,5}$")


def get_runtime_token() -> str:
    """Return the runtime auth token (host-supplied via env, or generated once)."""
    global _generated_token
    env_token = os.environ.get(TOKEN_ENV_VAR, "").strip()
    if len(env_token) >= _MIN_TOKEN_LENGTH:
        return env_token
    if _generated_token is None:
        _generated_token = secrets.token_urlsafe(32)
    return _generated_token


def verify_token(candidate: Optional[str]) -> bool:
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), get_runtime_token().encode("utf-8"))


def allowed_origins() -> set[str]:
    extra = os.environ.get(ALLOWED_ORIGINS_ENV_VAR, "")
    origins = set(_DEFAULT_ALLOWED_ORIGINS)
    origins.update(o.strip().rstrip("/") for o in extra.split(",") if o.strip())
    return origins


def is_origin_allowed(origin: Optional[str]) -> bool:
    """
    Allow requests without an Origin header (non-browser local clients still need
    the token) and requests from the known app origins. Reject every other web
    origin so arbitrary websites cannot drive the runtime from a browser.
    """
    if origin is None or origin == "":
        return True
    origin = origin.strip().rstrip("/")
    if origin in allowed_origins():
        return True
    if _LOOPBACK_DEV_ORIGIN_RE.match(origin):
        parsed = urlparse(origin)
        return parsed.hostname in ("localhost", "127.0.0.1")
    return False


def token_from_subprotocols(protocols: Iterable[str]) -> Optional[str]:
    for proto in protocols:
        proto = proto.strip()
        if proto.startswith(WS_TOKEN_PROTOCOL_PREFIX):
            return proto[len(WS_TOKEN_PROTOCOL_PREFIX):]
    return None


def parse_subprotocol_header(header_value: Optional[str]) -> list[str]:
    if not header_value:
        return []
    return [p.strip() for p in header_value.split(",") if p.strip()]


def token_from_request(request: Request) -> Optional[str]:
    header_token = request.headers.get(HTTP_TOKEN_HEADER)
    if header_token:
        return header_token.strip()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


async def require_runtime_token(request: Request) -> None:
    """FastAPI dependency for sensitive HTTP endpoints."""
    if not is_origin_allowed(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    if not verify_token(token_from_request(request)):
        raise HTTPException(status_code=401, detail="Missing or invalid runtime token")
