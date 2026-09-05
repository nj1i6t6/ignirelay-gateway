"""IgniRelay gateway — LAN HTTP API server (C2, FastAPI).

Implements `docs/API_V1.md` rev `gateway-api-v1-1` (frozen, C1): a token-gated,
LAN-only, read + single-ack JSON API over the B4 SQLite store, plus static
hosting of the frozen `webapp/` shell.

Run:
    python -m ignirelay_gateway.cli config-init   # writes admin_token (once)
    uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088

Design notes:
- Auth (§4): `Authorization: Bearer <admin_token>` (from gateway_config.json,
  constant-time compare, never logged). `/api/health` and static are exempt; all
  other `/api/*` require the token, else `401 {"error":"unauthorized"}`.
- The API only READS `events`/`event_routes`/`packet_logs` and passes through the
  B4 `security_check_status` — it never recomputes verification (G4/G14).
- Query params are validated manually so every error is the §5 `{error,detail}`
  envelope with the right status (e.g. limit>500 → 400, not FastAPI's 422).
- One fresh sqlite connection per request (opened/closed in the handler) — simple
  and thread-safe under the TestClient/uvicorn threadpool.
"""

from __future__ import annotations

import hmac
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import apistore, db
from .config import DEFAULT_CONFIG_PATH, GatewayConfig

API_VERSION = "v1"
CONFIG_ENV = "IGNIRELAY_GATEWAY_CONFIG"
_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_WEBAPP = _REPO_ROOT / "webapp"

_STATUS_CODE_TO_ERROR = {
    400: "bad_request",
    401: "unauthorized",
    404: "not_found",
    405: "method_not_allowed",
}


# ── error envelope (API_V1.md §5) ────────────────────────────────────────────
class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: Optional[str] = None,
                 headers: Optional[dict] = None):
        self.status = status
        self.code = code
        self.detail = detail
        # E3: optional response headers (e.g. Retry-After on 429). LAN never
        # sets this and the LAN handler ignores it → C1 behavior unchanged.
        self.headers = headers


class IgniJSONResponse(JSONResponse):
    """JSON with an explicit `application/json; charset=utf-8` (API_V1.md §3.4)."""

    media_type = "application/json; charset=utf-8"


def _error_response(status: int, code: str, detail: Optional[str] = None,
                    headers: Optional[dict] = None) -> IgniJSONResponse:
    body: dict[str, Any] = {"error": code}
    if detail:
        body["detail"] = detail
    return IgniJSONResponse(body, status_code=status, headers=headers)


# ── query-param validation ───────────────────────────────────────────────────
def _parse_int(raw: str, name: str, *, minimum: Optional[int] = None,
               maximum: Optional[int] = None) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ApiError(400, "bad_request", f"{name} must be an integer")
    if minimum is not None and value < minimum:
        raise ApiError(400, "bad_request", f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ApiError(400, "bad_request", f"{name} must be <= {maximum}")
    return value


def _now_ms() -> int:
    from datetime import datetime, timezone
    return round(datetime.now(timezone.utc).timestamp() * 1000)


# ── app factory ──────────────────────────────────────────────────────────────
def load_runtime_config() -> GatewayConfig:
    """Load config from $IGNIRELAY_GATEWAY_CONFIG or the default path.

    Missing file → a default config (empty token ⇒ every protected endpoint is
    401, fail-closed) so importing the module never crashes before `config-init`.
    """
    path = Path(os.environ.get(CONFIG_ENV, str(DEFAULT_CONFIG_PATH)))
    if path.exists():
        return GatewayConfig.load(path)
    return GatewayConfig()


def create_app(config: Optional[GatewayConfig] = None,
               webapp_dir: Optional[Path] = None) -> FastAPI:
    cfg = config if config is not None else load_runtime_config()

    # E3: one codebase, deployment form selected by config (cloud_api_v1.md §2).
    # The LAN builder below is unchanged; cloud is a separate app object.
    if cfg.is_cloud():
        from . import cloud
        return cloud.create_cloud_app(cfg, webapp_dir)

    cfg.fields_by_tag()  # F20: refuse to start with ambiguous LoRa tags

    webapp = (webapp_dir or _DEFAULT_WEBAPP).resolve()

    app = FastAPI(
        title="IgniRelay Gateway LAN API",
        version=API_VERSION,
        default_response_class=IgniJSONResponse,
        docs_url=None, redoc_url=None, openapi_url=None,  # §2: nothing else served
    )
    app.state.config = cfg
    app.state.webapp_dir = webapp

    # one-time schema init (idempotent) so the file + sos_acks table exist.
    conn = db.connect(Path(cfg.db_path))
    db.init_db(conn)
    apistore.ensure_sos_acks(conn)
    conn.close()

    _register_middleware(app)
    _register_handlers(app)
    _register_routes(app)
    return app


def _open_db(request: Request):
    cfg: GatewayConfig = request.app.state.config
    conn = db.connect(Path(cfg.db_path))
    return conn


# ── auth (API_V1.md §4) ──────────────────────────────────────────────────────
def _token_valid(request: Request) -> bool:
    """True iff the request carries a valid `Authorization: Bearer <token>`.

    Fail-closed if no token is configured; constant-time compare; never logged.
    A malformed header (missing/other-scheme) is simply invalid.
    """
    cfg: GatewayConfig = request.app.state.config
    expected = cfg.admin_token or ""
    header = request.headers.get("authorization", "")
    prefix = "Bearer "
    if not header.startswith(prefix):
        return False
    token = header[len(prefix):]
    if not expected or not hmac.compare_digest(token, expected):
        return False
    return True


def require_token(request: Request) -> None:
    """Dependency form for the known endpoints (defence in depth alongside the
    pre-routing `/api/*` gate in `_api_auth_gate`)."""
    if not _token_valid(request):
        raise ApiError(401, "unauthorized")


def _register_middleware(app: FastAPI) -> None:
    """Gate the whole `/api/*` namespace BEFORE routing (API_V1.md §4).

    Without this, an unknown `/api/...` path or a wrong-method request falls
    through to the static catch-all / a partial route match and is answered
    `404`/`405` with no auth check. C1/C7 require every `/api/*` except
    `/api/health` to answer `401 {"error":"unauthorized"}` when the token is
    missing/wrong/malformed — regardless of whether the endpoint exists or the
    method is correct. Only a *valid* token may proceed to routing (which then
    yields the real handler, a `404 not_found`, or a `405 method_not_allowed`).

    Returns the §5 envelope directly: exceptions raised in middleware bypass the
    app's exception handlers, so we must not raise `ApiError` here.
    """

    @app.middleware("http")
    async def _api_auth_gate(request: Request, call_next):  # noqa: ANN202
        path = request.url.path
        if (path == "/api" or path.startswith("/api/")) and path != "/api/health":
            if not _token_valid(request):
                return _error_response(401, "unauthorized")
        return await call_next(request)


def _register_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _on_api_error(request: Request, exc: ApiError):  # noqa: ANN202
        return _error_response(exc.status, exc.code, exc.detail)

    @app.exception_handler(StarletteHTTPException)
    async def _on_http_exc(request: Request, exc: StarletteHTTPException):  # noqa: ANN202
        code = _STATUS_CODE_TO_ERROR.get(exc.status_code, "error")
        headers = getattr(exc, "headers", None)  # preserve Allow on 405
        return _error_response(exc.status_code, code, headers=headers)

    @app.exception_handler(Exception)
    async def _on_unexpected(request: Request, exc: Exception):  # noqa: ANN202
        return _error_response(500, "internal", "internal server error")


def _register_routes(app: FastAPI) -> None:
    # ── health (no token) ────────────────────────────────────────────────────
    @app.get("/api/health")
    async def health():  # noqa: ANN202
        return {"status": "ok", "version": API_VERSION, "now_ms": _now_ms()}

    # ── events list ──────────────────────────────────────────────────────────
    @app.get("/api/events")
    async def events(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        q = request.query_params
        type_, priority, since_ms = _common_filters(q)
        limit = (_parse_int(q["limit"], "limit", minimum=1,
                            maximum=cfg.events_max_limit)
                 if "limit" in q else cfg.events_default_limit)
        offset = _parse_int(q["offset"], "offset", minimum=0) \
            if "offset" in q else 0
        conn = _open_db(request)
        try:
            objs = apistore.filtered_events(
                conn, type_=type_, priority=priority, since_ms=since_ms,
                order="desc")
        finally:
            conn.close()
        total = len(objs)
        return {"events": objs[offset:offset + limit], "total": total}

    # ── event detail ─────────────────────────────────────────────────────────
    @app.get("/api/events/{event_id}")
    async def event_detail(event_id: str, request: Request,
                           _: None = Depends(require_token)):  # noqa: ANN202
        conn = _open_db(request)
        try:
            detail = apistore.event_detail(conn, event_id)
        finally:
            conn.close()
        if detail is None:
            raise ApiError(404, "not_found")
        return detail

    # ── SOS active ───────────────────────────────────────────────────────────
    @app.get("/api/sos/active")
    async def sos_active(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        now = _now_ms()
        conn = _open_db(request)
        try:
            active = apistore.sos_active(conn, now)
        finally:
            conn.close()
        return {"active": active, "total": len(active), "now_ms": now}

    # ── SOS ack (the one write) ──────────────────────────────────────────────
    @app.post("/api/sos/{event_id}/ack")
    async def sos_ack(event_id: str, request: Request,
                      _: None = Depends(require_token)):  # noqa: ANN202
        note = await _parse_ack_note(request)
        conn = _open_db(request)
        try:
            if not apistore.sos_event_exists(conn, event_id):
                raise ApiError(404, "not_found")
            ack_id, acked_at = apistore.insert_sos_ack(conn, event_id, note)
        finally:
            conn.close()
        return IgniJSONResponse(
            {
                "ack_id": ack_id,
                "event_id": event_id,
                "acked_at_ms": apistore.iso_to_ms(acked_at),
                "note": note,
            },
            status_code=201,
        )

    # ── presence ─────────────────────────────────────────────────────────────
    @app.get("/api/presence")
    async def presence(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        conn = _open_db(request)
        try:
            rows = apistore.presence(conn)
        finally:
            conn.close()
        return {"presence": rows, "total": len(rows)}

    # ── nodes ────────────────────────────────────────────────────────────────
    @app.get("/api/nodes")
    async def nodes(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        now = _now_ms()
        conn = _open_db(request)
        try:
            rows = apistore.nodes(
                conn, now,
                heartbeat_interval_ms=cfg.node_heartbeat_interval_ms,
                stale_factor=cfg.node_stale_factor)
        finally:
            conn.close()
        return {"nodes": rows, "total": len(rows), "now_ms": now}

    # ── exports ──────────────────────────────────────────────────────────────
    @app.get("/api/export.csv")
    async def export_csv(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        type_, priority, since_ms = _common_filters(request.query_params)
        conn = _open_db(request)
        try:
            objs = apistore.filtered_events(
                conn, type_=type_, priority=priority, since_ms=since_ms,
                order="asc")
        finally:
            conn.close()
        return Response(
            content=apistore.export_csv_text(objs),
            media_type="text/csv",
            headers={"content-disposition":
                     'attachment; filename="ignirelay-events.csv"'},
        )

    @app.get("/api/export.json")
    async def export_json(request: Request, _: None = Depends(require_token)):  # noqa: ANN202
        type_, priority, since_ms = _common_filters(request.query_params)
        conn = _open_db(request)
        try:
            objs = apistore.filtered_events(
                conn, type_=type_, priority=priority, since_ms=since_ms,
                order="asc")
        finally:
            conn.close()
        return IgniJSONResponse(
            {"events": objs, "total": len(objs), "exported_ms": _now_ms()},
            headers={"content-disposition":
                     'attachment; filename="ignirelay-events.json"'},
        )

    # ── static web (no token) — registered LAST so /api owns its namespace ────
    @app.get("/")
    async def index(request: Request):  # noqa: ANN202
        return _serve_static(request, "index.html")

    @app.get("/{asset:path}")
    async def static_asset(asset: str, request: Request):  # noqa: ANN202
        # An unknown /api/* path lands here (no API route matched) → JSON 404.
        if asset == "api" or asset.startswith("api/"):
            raise ApiError(404, "not_found")
        return _serve_static(request, asset)


def _common_filters(q) -> tuple[Optional[str], Optional[str], Optional[int]]:
    type_ = q.get("type")
    if type_ is not None and not apistore.is_valid_type(type_):
        raise ApiError(400, "bad_request", f"unknown type: {type_}")
    priority = q.get("priority")
    if priority is not None and not apistore.is_valid_priority(priority):
        raise ApiError(400, "bad_request", f"unknown priority: {priority}")
    since_ms = _parse_int(q["since_ms"], "since_ms", minimum=0) \
        if "since_ms" in q else None
    return type_, priority, since_ms


async def _parse_ack_note(request: Request) -> Optional[str]:
    raw = await request.body()
    if not raw or not raw.strip():
        return None
    import json
    try:
        body = json.loads(raw)
    except json.JSONDecodeError:
        raise ApiError(400, "bad_request", "body must be a JSON object")
    if not isinstance(body, dict):
        raise ApiError(400, "bad_request", "body must be a JSON object")
    note = body.get("note")
    if note is None:
        return None
    if not isinstance(note, str):
        raise ApiError(400, "bad_request", "note must be a string")
    if len(note) > 1000:
        raise ApiError(400, "bad_request", "note must be <= 1000 chars")
    return note


def _serve_static(request: Request, rel: str) -> FileResponse:
    webapp_dir: Path = request.app.state.webapp_dir
    target = (webapp_dir / rel).resolve()
    if webapp_dir not in target.parents and target != webapp_dir:
        raise ApiError(404, "not_found")
    if not target.is_file():
        raise ApiError(404, "not_found")
    return FileResponse(target)


# Module-level ASGI app for `uvicorn ignirelay_gateway.api:app`.
app = create_app()
