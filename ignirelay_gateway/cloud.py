"""IgniRelay gateway — cloud form (E3, FastAPI). Implements cloud_api_v1.md
(rev cloud-api-v1-1, frozen): multi-field `/api/v1/*` — envelope ingest, member
join, owner/staff login + sessions, and the C1 read twins scoped per field.

ONE codebase: `api.create_app` returns this app when `deployment_form=="cloud"`.
The error envelope, param validation, and static serving are reused verbatim
from `api.py` (C1 §5), so cloud responses are C1-shaped. Verification is the
VENDORED envelope/keys modules via `cloud_ingest` — the SAME code path the App
dispatcher + B2 reference use, not a re-implementation (§8.1 / §12.5).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import (apistore, cloud_ingest, cloudauth, cloudstore, db, keys,
               map_calibration)
from .api import (ApiError, IgniJSONResponse, _error_response, _now_ms,
                  _parse_int, _STATUS_CODE_TO_ERROR)
from .cloud_ingest import FieldVerifier
from .config import GatewayConfig

CLOUD_VERSION = "cloud-v1"
SESSION_COOKIE = "ig_cloud_session"
CLOUD_JOIN_HKDF_INFO = b"ignirelay/cloud-join/v1"
JOIN_REPLAY_WINDOW_MS = 48 * 60 * 60 * 1000
_MAP_MAX_UPLOAD_BYTES = 8 * 1024 * 1024        # §10.1 hard cap on the raw upload
_MAP_MAX_DECODE_PIXELS = 64_000_000            # decompression-bomb ceiling (§10.1)
_JSON_MAX_BODY_BYTES = 64 * 1024               # §10.1 cap on a control JSON body
# Batch endpoints (/ingest, /gateway-sync): the contract allows 1..100 items, each
# derived from a decoded envelope ≤ 4096 bytes. A base64/JSON-wrapped item of that
# size fits well under 8 KiB; derive the streaming cap so EVERY contract-legal
# 100-item batch reaches per-item validation, while a body beyond it is still
# streaming-413'd before buffering. Kept SEPARATE from the tight control cap so
# raising it never loosens node/calibration/login/patch bodies (E3 §8 / E5 §8.2).
_BATCH_MAX_ITEMS = 100
_BATCH_MAX_ITEM_BYTES = 8 * 1024
_BATCH_MAX_BODY_BYTES = _BATCH_MAX_ITEMS * _BATCH_MAX_ITEM_BYTES + 16 * 1024
_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_WEBAPP = _REPO_ROOT / "webapp"
_FID_RE = __import__("re").compile(r"^[0-9a-f]{32}$")
_NODE_API_RE = __import__("re").compile(r"^node-(\d+)$")


# ── app factory ──────────────────────────────────────────────────────────────
def create_cloud_app(cfg: GatewayConfig,
                     webapp_dir: Optional[Path] = None) -> FastAPI:
    webapp = (webapp_dir or _DEFAULT_WEBAPP).resolve()
    app = FastAPI(title="IgniRelay Gateway Cloud API", version=CLOUD_VERSION,
                  default_response_class=IgniJSONResponse,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = cfg
    app.state.webapp_dir = webapp
    app.state.rl = cloudauth.RateLimiter()
    rl = cfg.rate_limits
    app.state.login_throttle = cloudauth.LoginThrottle(
        rl["login_fail_window_s"], rl["login_fail_max"])

    conn = db.connect(Path(cfg.db_path))
    cloudstore.init_cloud_schema(conn)
    conn.close()

    _register_handlers(app)
    _register_routes(app)
    return app


def _open_db(request: Request):
    return db.connect(Path(request.app.state.config.db_path))


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _register_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _on_api_error(request: Request, exc: ApiError):  # noqa: ANN202
        return _error_response(exc.status, exc.code, exc.detail,
                               headers=getattr(exc, "headers", None))

    @app.exception_handler(StarletteHTTPException)
    async def _on_http_exc(request: Request, exc: StarletteHTTPException):  # noqa: ANN202
        code = _STATUS_CODE_TO_ERROR.get(exc.status_code, "error")
        return _error_response(exc.status_code, code,
                               headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _on_unexpected(request: Request, exc: Exception):  # noqa: ANN202
        return _error_response(500, "internal", "internal server error")


# ── auth helpers ─────────────────────────────────────────────────────────────
def _session_username(request: Request, conn) -> Optional[str]:
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None
    return cloudstore.session_user(conn, sid, _now_ms())


def _require_session(request: Request, conn) -> str:
    user = _session_username(request, conn)
    if user is None:
        raise ApiError(401, "unauthorized")
    return user


def _require_field_role(request: Request, conn, fid: str,
                        owner_only: bool = False,
                        mutation: bool = False) -> tuple[str, str, dict]:
    """Session + a binding for {fid}. Returns (username, role, field_row).
    Enforces §4: archived is owner-only for READS, and (per the §4 status matrix,
    line "archived … any mutating field endpoint → 403") archived is fully
    read-only — a `mutation=True` endpoint on an archived field is refused even
    for the owner with `403 field_closed`. `owner_only` gates owner-only
    endpoints."""
    if not _FID_RE.match(fid):
        raise ApiError(404, "not_found")
    field = cloudstore.get_field(conn, fid)
    if field is None:
        raise ApiError(404, "not_found")
    user = _require_session(request, conn)
    role = cloudstore.role_for(conn, user, fid)
    if role is None:
        raise ApiError(403, "forbidden")
    if owner_only and role != "owner":
        raise ApiError(403, "forbidden")
    if field["status"] == "archived":
        if role != "owner":
            raise ApiError(403, "forbidden")       # §4: archived read is owner-only
        if mutation:
            raise ApiError(403, "field_closed")    # §4: archived is terminal read-only
    return user, role, field


def _bearer_token(request: Request) -> Optional[str]:
    h = request.headers.get("authorization", "")
    if h.startswith("Bearer "):
        return h[7:].strip() or None
    return None


def _require_member(request: Request, conn, fid: str) -> tuple[dict, dict]:
    """§10.4 app-bundle auth: a `member_token` Bearer of exactly {fid}. Returns
    (roster_row, field_row). Missing/invalid/rotated-away token → 401 (the App
    re-joins via §6.1); a token for another field does not match this field's
    roster → 401 (no cross-field oracle); `archived` field → 403 field_closed
    (the §4 status matrix: member tokens are cut off at archived)."""
    if not _FID_RE.match(fid):
        raise ApiError(401, "unauthorized")
    token = _bearer_token(request)
    if token is None:
        raise ApiError(401, "unauthorized")
    field = cloudstore.get_field(conn, fid)
    if field is None:
        raise ApiError(401, "unauthorized")   # don't leak field existence
    row = cloudstore.roster_by_member_token(conn, fid, token)
    if row is None:
        raise ApiError(401, "unauthorized")
    if field["status"] == "archived":
        raise ApiError(403, "field_closed")
    return row, field


def _require_gateway_sync(request: Request, conn, fid: str) -> dict:
    """§8.2 auth: `Authorization: Bearer <gateway_sync_token>` for exactly {fid}.

    Returns the field row. Every auth failure — missing/malformed token, a token
    that is not this field's, a token for a *different* field, or an unknown/
    malformed fid — answers a uniform `401` with no body distinction. This
    mirrors the app-bundle member auth (`_require_member`) and honours the §8.2
    "tokens are per-field; no cross-field oracle" rule: an attacker holding a
    valid token for field X must not be able to tell (401 vs 404) whether some
    other fid exists. (The spec lists 404 as an *allowed* response for an unknown
    fid; the stronger no-oracle guarantee is chosen here.) The stored value is a
    SHA-256 digest only; comparison is constant-time (`cloudauth.token_matches`)."""
    if not _FID_RE.match(fid):
        raise ApiError(401, "unauthorized")
    token = _bearer_token(request)
    if token is None:
        raise ApiError(401, "unauthorized")
    field = cloudstore.get_field(conn, fid)
    if field is None:
        raise ApiError(401, "unauthorized")            # no existence oracle
    digest = cloudstore.gateway_sync_token_digest(conn, fid)
    if digest is None or not cloudauth.token_matches(token, digest):
        raise ApiError(401, "unauthorized")
    return field


def _rate(request: Request, bucket: str, key: str) -> None:
    cfg: GatewayConfig = request.app.state.config
    rl = cfg.rate_limits
    burst = rl[f"{bucket}_burst"] if f"{bucket}_burst" in rl else rl.get(
        f"{bucket}_per_min", 60)
    per_min = rl.get(f"{bucket}_per_min", 60)
    ok, retry = request.app.state.rl.check(bucket, key, burst, per_min)
    if not ok:
        raise ApiError(429, "rate_limited", headers={"Retry-After": str(retry)})


# ── routes ───────────────────────────────────────────────────────────────────
def _register_routes(app: FastAPI) -> None:

    @app.get("/api/v1/health")
    async def health():  # noqa: ANN202
        return {"status": "ok", "version": CLOUD_VERSION, "now_ms": _now_ms()}

    # ── auth ─────────────────────────────────────────────────────────────────
    @app.post("/api/v1/auth/login")
    async def login(request: Request):  # noqa: ANN202
        body = await _json_object(request)
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            raise ApiError(400, "bad_request", "username and password required")
        throttle = request.app.state.login_throttle
        if throttle.is_locked(username):
            raise ApiError(429, "rate_limited", headers={"Retry-After": "60"})
        conn = _open_db(request)
        try:
            stored = cloudstore.account_hash(conn, username)
            ok = stored is not None and cloudauth.verify_password(password, stored)
            if not ok:
                throttle.record_failure(username)
                raise ApiError(401, "unauthorized")
            throttle.reset(username)
            cfg: GatewayConfig = request.app.state.config
            sid = secrets.token_urlsafe(32)
            cloudstore.create_session(conn, sid, username, _now_ms(),
                                      cfg.rate_limits["session_lifetime_s"])
            fields = cloudstore.bindings_for(conn, username)
        finally:
            conn.close()
        resp = IgniJSONResponse({"username": username,
                                 "fields": _binding_view(fields)})
        resp.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=True,
                        samesite="lax", path="/")
        return resp

    @app.post("/api/v1/auth/logout")
    async def logout(request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_session(request, conn)
            sid = request.cookies.get(SESSION_COOKIE)
            if sid:
                cloudstore.delete_session(conn, sid)
        finally:
            conn.close()
        resp = Response(status_code=204)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.get("/api/v1/auth/session")
    async def session(request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            user = _require_session(request, conn)
            fields = cloudstore.bindings_for(conn, user)
        finally:
            conn.close()
        return {"username": user, "fields": _binding_view(fields)}

    # ── ingest (no credential; self-certifying) ──────────────────────────────
    @app.post("/api/v1/ingest")
    async def ingest(request: Request):  # noqa: ANN202
        _rate(request, "ingest_ip", _client_ip(request))
        # Batch cap (NOT the 64 KiB control cap): a legal 1..100-item batch must
        # reach per-item verification; only a body beyond the batch bound → 413.
        body = await _json_object(request, cap=_BATCH_MAX_BODY_BYTES)
        envelopes = body.get("envelopes")
        if not isinstance(envelopes, list) or not envelopes:
            raise ApiError(400, "bad_request", "envelopes must be a non-empty array")
        if len(envelopes) > 100:
            raise ApiError(413, "payload_too_large")

        cfg: GatewayConfig = request.app.state.config
        conn = _open_db(request)
        try:
            verifiers = _field_verifiers(conn, cfg)
            now_ms = _now_ms()
            seen_iso = db.now_iso()
            results: list[dict[str, Any]] = []
            accepted = duplicates = rejected = 0
            for item in envelopes:
                res = cloud_ingest.verify_envelope(item, verifiers, now_ms)
                if res.reason is not None:
                    results.append({"status": "rejected", "reason": res.reason})
                    rejected += 1
                    continue
                _rate(request, "ingest_field", res.env.field_id.hex())
                canonical = cloud_ingest.decode_canonical(res.env)
                status, event_id = cloudstore.store_envelope(
                    conn, res.env.field_id.hex(), res.env, canonical,
                    res.raw.hex(), seen_iso)
                results.append({"status": status, "event_id": event_id})
                if status == "accepted":
                    accepted += 1
                else:
                    duplicates += 1
        finally:
            conn.close()
        return {"results": results, "accepted": accepted,
                "duplicates": duplicates, "rejected": rejected}

    # ── gateway-sync (Bearer gateway_sync_token; trusted uplink; §8.2) ────────
    @app.post("/api/v1/fields/{fid}/gateway-sync")
    async def gateway_sync(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            # Auth first, so batch handling is never revealed to an
            # unauthenticated caller (401 outranks 400/413).
            field = _require_gateway_sync(request, conn, fid)
            # Batch cap (NOT the 64 KiB control cap): a legal 1..100 C1 §8.2
            # canonical-record batch must reach per-item validation (§8.2).
            body = await _json_object(request, cap=_BATCH_MAX_BODY_BYTES)
            events = body.get("events")
            if not isinstance(events, list) or not events:
                raise ApiError(400, "bad_request", "events must be a non-empty array")
            if len(events) > 100:
                raise ApiError(413, "payload_too_large")

            now_iso = db.now_iso()
            active = field["status"] == "active"        # §4: only active accepts
            results: list[dict[str, Any]] = []
            accepted = duplicates = rejected = 0
            for item in events:
                reason = cloudstore.validate_gateway_event(item)  # shape first
                if reason is not None:
                    results.append({"status": "rejected", "reason": reason})
                    rejected += 1
                    continue
                if not active:
                    results.append({"status": "rejected",
                                    "reason": "field-not-active"})
                    rejected += 1
                    continue
                status, event_id = cloudstore.store_gateway_event(
                    conn, fid, item, now_iso)
                results.append({"status": status, "event_id": event_id})
                if status == "accepted":
                    accepted += 1
                else:
                    duplicates += 1
        finally:
            conn.close()
        return {"results": results, "accepted": accepted,
                "duplicates": duplicates, "rejected": rejected}

    # ── join (no credential; join_mac is the proof) ──────────────────────────
    @app.post("/api/v1/fields/{fid}/join")
    async def join(fid: str, request: Request):  # noqa: ANN202
        _rate(request, "join_ip", _client_ip(request))
        if not _FID_RE.match(fid):
            raise ApiError(404, "not_found")
        body = await _json_object(request)
        try:
            anon8 = bytes.fromhex(str(body["anon8"]))
            pubkey = bytes.fromhex(str(body["author_pubkey"]))
            ts_ms = int(body["ts_ms"])
            join_mac = bytes.fromhex(str(body["join_mac"]))
        except (KeyError, ValueError, TypeError):
            raise ApiError(400, "bad_request", "malformed join body")
        if len(anon8) != 8 or len(pubkey) != 32 or len(join_mac) != 32:
            raise ApiError(400, "bad_request", "field length")
        staff_token = body.get("staff_invite_token")

        cfg: GatewayConfig = request.app.state.config
        conn = _open_db(request)
        try:
            field = cloudstore.get_field(conn, fid)
            if field is None:
                raise ApiError(404, "not_found")
            if field["status"] not in ("created", "active"):
                raise ApiError(403, "field_closed")
            if abs(_now_ms() - ts_ms) > JOIN_REPLAY_WINDOW_MS:
                raise ApiError(401, "join_rejected", "replay-window")
            secret = _field_secret(cfg, fid)
            if secret is None or not _verify_join_mac(
                    secret, fid, anon8, pubkey, ts_ms, join_mac):
                raise ApiError(401, "join_rejected")
            role = "member"
            if staff_token is not None:
                digest = cloudstore.staff_token_digest(conn, fid)
                if not isinstance(staff_token, str) or digest is None or \
                        not cloudauth.token_matches(staff_token, digest):
                    raise ApiError(403, "staff_token_invalid")
                role = "staff"
            member_token, mt_digest = cloudauth.new_token()
            cloudstore.upsert_roster(conn, fid, pubkey.hex(), anon8.hex(), role,
                                     _now_ms(), mt_digest)
            eff_role = cloudstore.roster_row(conn, fid, pubkey.hex())["role"]
        finally:
            conn.close()
        return {"member_token": member_token, "role": eff_role,
                "field": {"field_id_hex": fid, "name": field["name"],
                          "status": field["status"]},
                "policy": {"peer_visibility": field["peer_visibility"]}}

    # ── field metadata + config (session) ────────────────────────────────────
    @app.get("/api/v1/fields/{fid}")
    async def field_meta(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            field = cloudstore.get_field(conn, fid)
            map_block = _map_meta_block(conn, fid)
            calib_block = _calibration_block(conn, fid)
        finally:
            conn.close()
        return _field_meta_obj(fid, field, map_block, calib_block)

    @app.patch("/api/v1/fields/{fid}")
    async def patch_field(fid: str, request: Request):  # noqa: ANN202
        body = await _json_object(request)
        conn = _open_db(request)
        try:
            # `mutation=True`: archived fields are read-only (403 field_closed).
            _, _, field = _require_field_role(request, conn, fid,
                                              owner_only=True, mutation=True)
            # ── validate the WHOLE request first — NO writes yet, so a later
            #    invalid field cannot leave an earlier one partially applied. ──
            updates: dict = {}
            if "status" in body:
                new = body["status"]
                if new not in cloudstore.VALID_STATUSES:
                    raise ApiError(400, "bad_request", "invalid status")
                if cloudstore.status_transition_error(field["status"], new):
                    raise ApiError(409, "invalid_transition")
                if new != field["status"]:
                    updates["status"] = new
                    updates["status_now_ms"] = _now_ms()
            if "peer_visibility" in body:
                pv = body["peer_visibility"]
                if pv not in ("all", "staff_only"):
                    raise ApiError(400, "bad_request", "invalid peer_visibility")
                updates["peer_visibility"] = pv
            if "name" in body:
                name = body["name"]
                if not isinstance(name, str) or not (1 <= len(name) <= 80):
                    raise ApiError(400, "bad_request", "name 1..80 chars")
                updates["name"] = name
            if "ecare_base_url" in body:
                url = body["ecare_base_url"]
                if url is not None and (not isinstance(url, str)
                                        or not url.startswith("https://")):
                    raise ApiError(400, "bad_request",
                                   "ecare_base_url must be https:// or null")
                updates["ecare_base_url"] = url
            if "ecare_api_key" in body:
                key = body["ecare_api_key"]
                if key is not None and (not isinstance(key, str) or len(key) > 256):
                    raise ApiError(400, "bad_request",
                                   "ecare_api_key must be a string <= 256 or null")
                updates["ecare_api_key"] = key
            # ── everything is valid → apply as ONE atomic transaction. ──
            cloudstore.apply_field_patch(conn, fid, **updates)
            field = cloudstore.get_field(conn, fid)
            map_block = _map_meta_block(conn, fid)
            calib_block = _calibration_block(conn, fid)
        finally:
            conn.close()
        return _field_meta_obj(fid, field, map_block, calib_block)

    # ── field map & calibration (E7 §10.1–10.3) ──────────────────────────────
    @app.put("/api/v1/fields/{fid}/map")
    async def put_map(fid: str, request: Request):  # noqa: ANN202
        ctype = (request.headers.get("content-type") or "").split(";")[0].strip()
        if ctype not in ("image/png", "image/jpeg"):
            raise ApiError(415, "unsupported_media_type",
                           "Content-Type must be image/png or image/jpeg")
        conn = _open_db(request)
        try:
            # AUTHENTICATE BEFORE READING THE BODY (E7-follow-up upload hardening):
            # owner-only mutation (archived ⇒ 403 field_closed). An unauthenticated
            # / non-owner caller must never get us to buffer their upload or spend
            # Pillow CPU — cookie/header auth reads no body, so it runs first.
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            # STREAMING bounded read: accumulate chunks and abort at the 8 MiB hard
            # cap. This holds with NO Content-Length or a chunked body — we never
            # materialise more than the cap, so a lying/absent length cannot bypass
            # the limit (§10.1).
            raw = await _read_capped_body(request, _MAP_MAX_UPLOAD_BYTES)
            if not raw:
                raise ApiError(400, "bad_request", "empty body")
            out, width, height, out_ctype = _reencode_map_image(raw, ctype)
            sha = hashlib.sha256(out).hexdigest()
            now = _now_ms()
            prev = cloudstore.get_field_map_meta(conn, fid)
            # §10.1: a changed pixel frame invalidates the old pins — clear them
            # in the SAME write; same dimensions ⇒ calibration retained.
            dims_changed = prev is not None and (
                prev["width"] != width or prev["height"] != height)
            cloudstore.set_field_map(
                conn, fid, sha256=sha, width=width, height=height,
                content_type=out_ctype, image=out, now_ms=now,
                clear_calibration=dims_changed)
        finally:
            conn.close()
        return {"sha256": sha, "width": width, "height": height,
                "content_type": out_ctype, "updated_ms": now}

    @app.get("/api/v1/fields/{fid}/map")
    async def get_map(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            # §10.2 auth: session owner/staff OR a member_token of {fid}. Members
            # send a Bearer token; the console uses the session cookie — disjoint
            # in practice, so a Bearer selects the member path (archived ⇒ 403).
            if _bearer_token(request) is not None:
                _require_member(request, conn, fid)
            else:
                _require_field_role(request, conn, fid)
            row = cloudstore.get_field_map_blob(conn, fid)
        finally:
            conn.close()
        if row is None:
            raise ApiError(404, "not_found")
        etag = '"' + row["sha256"] + '"'
        headers = {"ETag": etag, "Cache-Control": "private, max-age=86400"}
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers=headers)
        return Response(content=row["image"], media_type=row["content_type"],
                        headers=headers)

    @app.put("/api/v1/fields/{fid}/map/calibration")
    async def put_calibration(fid: str, request: Request):  # noqa: ANN202
        now = _now_ms()
        conn = _open_db(request)
        try:
            # AUTHENTICATE BEFORE READING / PARSING THE BODY (E7-follow-up upload
            # hardening): owner-only mutation (archived ⇒ 403 field_closed). An
            # unauthenticated / non-owner caller never gets us to read the body or
            # run the fit — cookie/header auth reads no body, so it runs first.
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            if cloudstore.get_field_map_meta(conn, fid) is None:
                raise ApiError(409, "no_map")     # §10.3: calibrate needs a map
            body = await _json_object(request)    # bounded read AFTER auth
            try:
                points = map_calibration.parse_control_points(
                    body.get("control_points"))
            except ValueError as e:
                raise ApiError(400, "bad_request", str(e))
            # Validate by running the ONE normative fit (map_calibration_v1.md).
            res = map_calibration.fit_calibration(points)
            if not res.ok:
                raise ApiError(400, "bad_request", res.reason)
            # SINGLE-SOURCE: store ONLY the control points (never coefficients).
            cp_json = json.dumps(
                [{"px": p.px, "py": p.py, "lat": p.lat, "lng": p.lng}
                 for p in points], separators=(",", ":"))
            cloudstore.set_field_calibration(conn, fid, control_points_json=cp_json,
                                             now_ms=now)
        finally:
            conn.close()
        return _calibration_full_response(points, now)

    @app.get("/api/v1/fields/{fid}/map/calibration")
    async def get_calibration(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)     # session owner/staff
            row = cloudstore.get_field_calibration(conn, fid)
        finally:
            conn.close()
        if row is None:
            raise ApiError(404, "not_found")
        points = map_calibration.parse_control_points(
            json.loads(row["control_points_json"]))
        return _calibration_full_response(points, row["updated_ms"])

    # NOTE: there is deliberately NO HTTP endpoint that renders a field's join
    # QR. §12.4 is explicit — `field_join_secret` has "no read-back endpoint at
    # all". The join QR (which embeds that secret) is a one-time issuance
    # artefact printed by the CLI at `field-add` / `staff-token-rotate` (§4.1);
    # the console only shows issuance *status*, never the secret/token.

    # ── read twins (session, owner/staff; scoped to {fid}) ────────────────────
    @app.get("/api/v1/fields/{fid}/events")
    async def events(fid: str, request: Request):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        q = request.query_params
        type_, priority, since_ms = _common_filters(q)
        limit = (_parse_int(q["limit"], "limit", minimum=1,
                            maximum=cfg.events_max_limit)
                 if "limit" in q else cfg.events_default_limit)
        offset = _parse_int(q["offset"], "offset", minimum=0) if "offset" in q else 0
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            objs = apistore.filtered_events(conn, type_=type_, priority=priority,
                                            since_ms=since_ms, order="desc",
                                            field_id_hex=fid)
        finally:
            conn.close()
        return {"events": objs[offset:offset + limit], "total": len(objs)}

    @app.get("/api/v1/fields/{fid}/events/{event_id}")
    async def event_detail(fid: str, event_id: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            detail = apistore.event_detail(conn, event_id, field_id_hex=fid)
        finally:
            conn.close()
        if detail is None:
            raise ApiError(404, "not_found")
        return detail

    @app.get("/api/v1/fields/{fid}/sos/active")
    async def sos_active(fid: str, request: Request):  # noqa: ANN202
        now = _now_ms()
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            active = apistore.sos_active(conn, now, field_id_hex=fid)
        finally:
            conn.close()
        return {"active": active, "total": len(active), "now_ms": now}

    @app.post("/api/v1/fields/{fid}/sos/{event_id}/ack")
    async def sos_ack(fid: str, event_id: str, request: Request):  # noqa: ANN202
        note = await _ack_note(request)
        conn = _open_db(request)
        try:
            # ack writes an sos_ack row → a mutation (archived ⇒ 403 field_closed).
            _require_field_role(request, conn, fid, mutation=True)
            if not cloudstore.sos_event_exists(conn, fid, event_id):
                raise ApiError(404, "not_found")
            ack_id, acked_at = cloudstore.insert_sos_ack(conn, fid, event_id, note)
        finally:
            conn.close()
        return IgniJSONResponse(
            {"ack_id": ack_id, "event_id": event_id,
             "acked_at_ms": apistore.iso_to_ms(acked_at), "note": note},
            status_code=201)

    @app.get("/api/v1/fields/{fid}/presence")
    async def presence(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            rows = apistore.presence(conn, field_id_hex=fid)
        finally:
            conn.close()
        return {"presence": rows, "total": len(rows)}

    @app.get("/api/v1/fields/{fid}/nodes")
    async def nodes(fid: str, request: Request):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        now = _now_ms()
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            rows = apistore.nodes(conn, now,
                                  heartbeat_interval_ms=cfg.node_heartbeat_interval_ms,
                                  stale_factor=cfg.node_stale_factor,
                                  field_id_hex=fid)
        finally:
            conn.close()
        return {"nodes": rows, "total": len(rows), "now_ms": now}

    # ── node deployment registry (E7-follow-up §15, cloud-api-v1-2) ───────────
    @app.get("/api/v1/fields/{fid}/nodes/registry")
    async def node_registry(fid: str, request: Request):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        now = _now_ms()
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)     # session owner/staff
            view = _node_registry_view(conn, cfg, fid, now)
        finally:
            conn.close()
        return {"nodes": view, "total": len(view), "now_ms": now}

    @app.put("/api/v1/fields/{fid}/nodes/registry/{node_id}")
    async def put_node(fid: str, node_id: str, request: Request):  # noqa: ANN202
        cfg: GatewayConfig = request.app.state.config
        nid = _parse_int(node_id, "node_id", minimum=1, maximum=65535)
        now = _now_ms()
        conn = _open_db(request)
        try:
            # AUTHENTICATE BEFORE READING / PARSING THE BODY (E7-follow-up upload
            # hardening): owner-only mutation (archived ⇒ 403 field_closed).
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            body = await _json_object(request)    # bounded read AFTER auth
            # PRESENCE-AWARE (§15.3): only the fields the body actually carries are
            # updated; an ABSENT field keeps its stored value, an EXPLICIT null
            # clears it — so "從地圖選點" (lat/lng only) never wipes the name/accuracy.
            fields = _validate_node_body(body)
            cloudstore.upsert_field_node(conn, fid, nid, fields=fields, now_ms=now)
            view = _node_registry_view(conn, cfg, fid, now)
        finally:
            conn.close()
        for entry in view:
            if entry["node_id"] == nid:
                return entry
        raise ApiError(500, "internal", "node not found after upsert")

    @app.delete("/api/v1/fields/{fid}/nodes/registry/{node_id}")
    async def delete_node(fid: str, node_id: str, request: Request):  # noqa: ANN202
        nid = _parse_int(node_id, "node_id", minimum=1, maximum=65535)
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            ok = cloudstore.delete_field_node(conn, fid, nid)
        finally:
            conn.close()
        if not ok:
            raise ApiError(404, "not_found")
        return Response(status_code=204)

    @app.get("/api/v1/fields/{fid}/export.csv")
    async def export_csv(fid: str, request: Request):  # noqa: ANN202
        type_, priority, since_ms = _common_filters(request.query_params)
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            objs = apistore.filtered_events(conn, type_=type_, priority=priority,
                                            since_ms=since_ms, order="asc",
                                            field_id_hex=fid)
        finally:
            conn.close()
        return Response(content=apistore.export_csv_text(objs),
                        media_type="text/csv",
                        headers={"content-disposition":
                                 'attachment; filename="ignirelay-events.csv"'})

    @app.get("/api/v1/fields/{fid}/export.json")
    async def export_json(fid: str, request: Request):  # noqa: ANN202
        type_, priority, since_ms = _common_filters(request.query_params)
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            objs = apistore.filtered_events(conn, type_=type_, priority=priority,
                                            since_ms=since_ms, order="asc",
                                            field_id_hex=fid)
        finally:
            conn.close()
        return IgniJSONResponse(
            {"events": objs, "total": len(objs), "exported_ms": _now_ms()},
            headers={"content-disposition":
                     'attachment; filename="ignirelay-events.json"'})

    # ── roster + staff token (§6.2 / §6.3) ───────────────────────────────────
    @app.get("/api/v1/fields/{fid}/roster")
    async def roster(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid)
            rows = cloudstore.list_roster(conn, fid)
        finally:
            conn.close()
        return {"roster": rows, "total": len(rows)}

    @app.patch("/api/v1/fields/{fid}/roster/{anon8}")
    async def patch_roster(fid: str, anon8: str, request: Request):  # noqa: ANN202
        body = await _json_object(request)
        role = body.get("role")
        if role is not None and role not in ("member", "staff"):
            raise ApiError(400, "bad_request", "invalid role")
        set_note = "note" in body
        note = body.get("note")
        if set_note and note is not None and (not isinstance(note, str)
                                              or len(note) > 200):
            raise ApiError(400, "bad_request", "note <= 200 chars")
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            ok = cloudstore.update_roster_entry(conn, fid, anon8, role, note,
                                                set_note)
        finally:
            conn.close()
        if not ok:
            raise ApiError(404, "not_found")
        return {"anon8": anon8, "role": role, "note": note}

    @app.post("/api/v1/fields/{fid}/staff-token/rotate")
    async def rotate_staff_token(fid: str, request: Request):  # noqa: ANN202
        conn = _open_db(request)
        try:
            _require_field_role(request, conn, fid, owner_only=True, mutation=True)
            plain, digest = cloudauth.new_token()
            now = _now_ms()
            cloudstore.set_staff_token(conn, fid, digest, now)
        finally:
            conn.close()
        # Response carries the plaintext token ONCE (the console shows only its
        # masked tail). It does NOT embed a QR SVG: a QR would re-materialise the
        # field secret over an HTTP read path (§12.4 — the join secret has no
        # read-back). The printable staff QR is issued by the CLI
        # `staff-token-rotate --qr-out` at rotation time (§4.1).
        return {"staff_invite_token": plain, "rotated_ms": now}

    # ── app-bundle downlink (member_token; §10.4) ────────────────────────────
    @app.get("/api/v1/fields/{fid}/app-bundle")
    async def app_bundle(fid: str, request: Request):  # noqa: ANN202
        _rate(request, "bundle_ip", _client_ip(request))
        now = _now_ms()
        conn = _open_db(request)
        try:
            row, field = _require_member(request, conn, fid)
            broadcasts = cloudstore.admin_broadcasts(conn, fid, now)
            map_block = _map_meta_block(conn, fid)
            calib_block = _calibration_block(conn, fid)
            node_markers = _bundle_nodes(conn, fid)
        finally:
            conn.close()
        body = {
            "field": {"field_id_hex": fid, "name": field["name"],
                      "status": field["status"]},
            "role": row["role"],
            "policy": {"peer_visibility": field["peer_visibility"]},
            # E7 §10.4: map metadata (sha256/dims — App verifies + caches to disk)
            # and calibration CONTROL POINTS ONLY (§10.3 single-source — the App
            # refits locally). `null` until the owner uploads / calibrates. Both
            # ride the stable ETag content, so an update yields a fresh ETag.
            "map": map_block,
            "calibration": calib_block,
            # E7-follow-up §10.4 additive (cloud-api-v1-2): the field's REGISTERED
            # deployment nodes with their AUTHORITATIVE fixed install coordinates,
            # so the App overlay draws node markers from real positions — never
            # from a person/SOS/guessed coordinate (§15.7). `[]` when none.
            "nodes": node_markers,
            "admin_broadcasts": broadcasts,
            # §10.4: the app-bundle is the ONE authorized full-key delivery path
            # (the App is the intended holder; over TLS, to an authenticated
            # member only). Every console/GET/log surface stays masked (§12.4).
            # `null` (either value) ⇒ the App hides the AI-chat entry (EC-1). The
            # values ride the ETag stable content below, so a rotation → new ETag.
            "ecare": cloudstore.ecare_full(field),
            "min_poll_interval_s": 60,
            "now_ms": now,
        }
        # ETag over the STABLE content (exclude the server clock) so 60 s polling
        # can 304 when nothing changed (§10.4 ETag semantics).
        stable = {k: v for k, v in body.items() if k != "now_ms"}
        etag = '"' + hashlib.sha256(
            json.dumps(stable, sort_keys=True, separators=(",", ":"))
            .encode("utf-8")).hexdigest() + '"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return IgniJSONResponse(body, headers={"ETag": etag})

    # ── static webapp (no token; last) ───────────────────────────────────────
    @app.get("/")
    async def index(request: Request):  # noqa: ANN202
        return _serve(request, "index.html")

    @app.get("/{asset:path}")
    async def static_asset(asset: str, request: Request):  # noqa: ANN202
        if asset == "api" or asset.startswith("api/"):
            raise ApiError(404, "not_found")
        return _serve(request, asset)


# ── shared join / verifier helpers ───────────────────────────────────────────
def _field_verifiers(conn, cfg: GatewayConfig) -> dict[str, FieldVerifier]:
    """field_id_hex → FieldVerifier(status, field_mac_key) for every config
    secret that also has a provisioned `fields` row."""
    out: dict[str, FieldVerifier] = {}
    for fid, mac_key in cfg.field_verifiers().items():
        field = cloudstore.get_field(conn, fid)
        if field is not None:
            out[fid] = FieldVerifier(status=field["status"], field_mac_key=mac_key)
    return out


def _field_secret(cfg: GatewayConfig, fid: str) -> Optional[bytes]:
    import base64
    for b64 in cfg.field_secrets_b64:
        secret = base64.b64decode(b64)
        if keys.derive_field_id(secret).hex() == fid:
            return secret
    return None


def cloud_join_key(field_secret: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"",
                info=CLOUD_JOIN_HKDF_INFO).derive(field_secret)


def join_mac(field_secret: bytes, fid: str, anon8: bytes, pubkey: bytes,
             ts_ms: int) -> bytes:
    import hashlib
    import hmac
    preimage = (CLOUD_JOIN_HKDF_INFO + b"\x00" + bytes.fromhex(fid) + anon8
                + pubkey + ts_ms.to_bytes(8, "big"))
    return hmac.new(cloud_join_key(field_secret), preimage, hashlib.sha256).digest()


def _verify_join_mac(field_secret: bytes, fid: str, anon8: bytes, pubkey: bytes,
                     ts_ms: int, provided: bytes) -> bool:
    import hmac
    return hmac.compare_digest(
        join_mac(field_secret, fid, anon8, pubkey, ts_ms), provided)


def _binding_view(bindings: list[dict]) -> list[dict]:
    return [{"field_id_hex": b["field_id_hex"], "name": b.get("name"),
             "status": b.get("status"), "role": b["role"]} for b in bindings]


def _map_meta_block(conn, fid: str) -> Optional[dict]:
    """The §9/§10 `map` block (metadata only, no image bytes) or None."""
    m = cloudstore.get_field_map_meta(conn, fid)
    if m is None:
        return None
    return {"sha256": m["sha256"], "width": m["width"], "height": m["height"],
            "content_type": m["content_type"], "updated_ms": m["updated_ms"]}


def _calibration_block(conn, fid: str) -> Optional[dict]:
    """The §9/§10 `calibration` block — control POINTS only (§10.3 single-source;
    every consumer refits) or None. The stored JSON is emitted as-is."""
    row = cloudstore.get_field_calibration(conn, fid)
    if row is None:
        return None
    return {"control_points": json.loads(row["control_points_json"])}


def _health_block(h: Optional[dict]) -> Optional[dict]:
    """The HEARTBEAT-derived health sub-object for a merged node (§15.5), or None
    when the node has never sent a heartbeat (§15.6 never-seen)."""
    if h is None:
        return None
    return {"last_heartbeat_ms": h["last_heartbeat_ms"], "battery": h["battery"],
            "solar": h["solar"], "uptime_h": h["uptime_h"],
            "queue_depth": h["queue_depth"], "storage_pct": h["storage_pct"],
            "fw": h["fw"], "stale": h["stale"]}


def _parse_node_api_id(api_id: Optional[str]) -> Optional[int]:
    """`node-{N}` → N (1..65535), else None. An unregistered heartbeat node whose
    `source_node_id` is not `node-<u16>` (e.g. a mule/author id) has no node_id."""
    m = _NODE_API_RE.match(api_id or "")
    if not m:
        return None
    v = int(m.group(1))
    return v if 1 <= v <= 65535 else None


def _node_registry_view(conn, cfg: GatewayConfig, fid: str,
                        now_ms: int) -> list[dict]:
    """The MERGED node deployment model (§15.5): every REGISTERED node — its
    authoritative fixed install coordinate — joined to its latest-HEARTBEAT
    health on the canonical id `node-{node_id}`. A registered node that has never
    sent a heartbeat still appears with `health:null`, `never_seen:true` (§15.6),
    so it can be drawn on the deployment map. Every UNREGISTERED node that HAS
    sent a heartbeat is listed too (health only) but carries NO install
    coordinate — the map never fabricates a position for it (§15.7). Registered
    first (by node_id ASC), then unregistered (by api id ASC)."""
    registered = cloudstore.list_field_nodes(conn, fid)
    health_rows = apistore.nodes(
        conn, now_ms, heartbeat_interval_ms=cfg.node_heartbeat_interval_ms,
        stale_factor=cfg.node_stale_factor, field_id_hex=fid)
    health_by_id = {h["node_id"]: h for h in health_rows}
    out: list[dict] = []
    for r in registered:
        api_id = cloudstore.node_api_id(r["node_id"])
        h = health_by_id.pop(api_id, None)
        mappable = (r["install_lat_e7"] is not None
                    and r["install_lng_e7"] is not None)
        out.append({
            "node_id": r["node_id"], "api_id": api_id,
            "display_name": r["display_name"],
            "install_lat_e7": r["install_lat_e7"],
            "install_lng_e7": r["install_lng_e7"],
            "install_accuracy_m": r["install_accuracy_m"],
            "registered": True, "mappable": mappable,
            "never_seen": h is None, "health": _health_block(h),
            "updated_ms": r["updated_ms"],
        })
    for api_id in sorted(health_by_id):
        out.append({
            "node_id": _parse_node_api_id(api_id), "api_id": api_id,
            "display_name": None, "install_lat_e7": None, "install_lng_e7": None,
            "install_accuracy_m": None, "registered": False, "mappable": False,
            "never_seen": False, "health": _health_block(health_by_id[api_id]),
            "updated_ms": None,
        })
    return out


def _validate_node_body(body: dict) -> dict:
    """§15.3 PRESENCE-AWARE node-registry PUT body validation. Returns a dict of
    ONLY the columns the body actually carries (a key PRESENT ⇒ set to that value,
    which may be an explicit `null` to CLEAR; a key ABSENT ⇒ the caller keeps the
    stored value on upsert). Every present value is range-checked, else
    `ApiError(400)`. The coordinate is all-or-nothing: `install_lat_e7` and
    `install_lng_e7` must be supplied TOGETHER — either both present (both values,
    or both null to clear the position) or both absent; a lone one → 400."""
    def _int_in(v, lo, hi) -> bool:
        return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi

    out: dict = {}
    if "display_name" in body:
        name = body["display_name"]
        if name is not None and (not isinstance(name, str) or len(name) > 64):
            raise ApiError(400, "bad_request", "display_name must be ≤ 64 chars")
        out["display_name"] = name
    has_lat = "install_lat_e7" in body
    has_lng = "install_lng_e7" in body
    if has_lat != has_lng:
        raise ApiError(400, "bad_request",
                       "install_lat_e7 and install_lng_e7 must be set together")
    if has_lat:                                    # both keys present
        lat = body["install_lat_e7"]
        lng = body["install_lng_e7"]
        if (lat is None) != (lng is None):         # one null, one value → lone
            raise ApiError(400, "bad_request",
                           "install_lat_e7 and install_lng_e7 must be set together")
        if lat is not None and not _int_in(lat, -900000000, 900000000):
            raise ApiError(400, "bad_request", "install_lat_e7 out of range")
        if lng is not None and not _int_in(lng, -1800000000, 1800000000):
            raise ApiError(400, "bad_request", "install_lng_e7 out of range")
        out["install_lat_e7"] = lat
        out["install_lng_e7"] = lng
    if "install_accuracy_m" in body:
        acc = body["install_accuracy_m"]
        if acc is not None and not _int_in(acc, 0, 100000):
            raise ApiError(400, "bad_request", "install_accuracy_m out of range")
        out["install_accuracy_m"] = acc
    return out


def _bundle_nodes(conn, fid: str) -> list[dict]:
    """The member-downlink node list (§10.4 additive, cloud-api-v1-2): every
    REGISTERED node that has an authoritative install coordinate, as the fixed
    deployment markers the App overlay draws. Only the fixed position + label
    ride the bundle — health/never-seen is an owner/staff console concern and is
    NOT delivered to members. A node without a coordinate is omitted (not
    mappable). A node's install location is fixed infrastructure already broadcast
    locally over GATT HELLO 11/12/13 — it is not PII (§12.2)."""
    out = []
    for r in cloudstore.list_field_nodes(conn, fid):
        if r["install_lat_e7"] is None or r["install_lng_e7"] is None:
            continue
        out.append({"node_id": r["node_id"], "display_name": r["display_name"],
                    "install_lat_e7": r["install_lat_e7"],
                    "install_lng_e7": r["install_lng_e7"],
                    "install_accuracy_m": r["install_accuracy_m"]})
    return out


def _calibration_full_response(points: list, updated_ms: int) -> dict:
    """The PUT/GET /map/calibration response: control points PLUS the recomputed
    DISPLAY fit summary (rms_px/rms_m/scale). The summary is recomputed on demand
    from the points and is NEVER stored/transmitted as an input (§10.3). Callers
    pass points that already passed the fit, so `res.ok` holds here."""
    res = map_calibration.fit_calibration(points)
    t = res.transform
    return {
        "control_points": [{"px": p.px, "py": p.py, "lat": p.lat, "lng": p.lng}
                           for p in points],
        "rms_px": res.rms_px, "rms_m": res.rms_m,
        "scale_px_per_m": t.scale_px_per_m, "updated_ms": updated_ms,
    }


async def _read_capped_body(request: Request, cap: int,
                            message: str = "map must be ≤ 8 MiB") -> bytes:
    """Stream the request body, aborting with `413` as soon as it WOULD exceed
    `cap` bytes. The cap is checked BEFORE each chunk is appended, so an
    oversized frame is never even copied into our buffer — a single 100 MiB chunk
    is refused without a 100 MiB allocation on our side (the previous
    `extend`-then-check let one giant chunk through before the check). Bounds
    memory even when the client sends no Content-Length, or a chunked body whose
    declared length lies (E7-follow-up upload hardening §10.1)."""
    buf = bytearray()
    async for chunk in request.stream():
        if len(chunk) > cap - len(buf):
            raise ApiError(413, "payload_too_large", message)
        buf.extend(chunk)
    return bytes(buf)


def _reencode_map_image(raw: bytes, declared_type: str) -> tuple[bytes, int, int, str]:
    """Re-encode an uploaded map (§10.1): validate the ACTUAL decoded format
    matches the declared Content-Type, reject decompression bombs, downscale so
    the longest edge ≤ 4096 px (preserve aspect), STRIP all metadata (EXIF on a
    photographed paper map may carry the photographer's GPS position), output PNG
    or JPEG matching the declared class. Returns (out_bytes, width, height,
    out_content_type). Pillow is imported HERE — cloud form only (附錄 F); the LAN
    form never reaches this path. A non-decodable body → 415; a decompression
    bomb → 413; a format that disagrees with the declared MIME → 415."""
    import io
    import warnings

    from PIL import Image

    # Cap the DECODED pixel count so a small, highly compressible file cannot
    # expand into gigabytes of raster (a decompression bomb). A legitimate map is
    # far under this (a 8000×6000 photo = 48 Mpx); the cap sits above that and
    # below the pathological (e.g. a 9000×9000 solid PNG = 81 Mpx). Warnings are
    # promoted to errors so the "> MAX" warning band is refused too, not just the
    # "> 2×MAX" hard error.
    Image.MAX_IMAGE_PIXELS = _MAP_MAX_DECODE_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(raw))
            img.load()
    except (Image.DecompressionBombWarning, Image.DecompressionBombError):
        raise ApiError(413, "payload_too_large", "image dimensions too large")
    except ApiError:
        raise
    except Exception:
        raise ApiError(415, "unsupported_media_type", "not a decodable image")

    # The decoded format MUST match the declared Content-Type — a JPEG mislabelled
    # image/png (or vice-versa), or any other container, is refused (§10.1 forged
    # format check). Pillow's `format` is the sniffed container, not the header.
    fmt = (img.format or "").upper()
    to_png = declared_type == "image/png"
    if to_png and fmt != "PNG":
        raise ApiError(415, "unsupported_media_type",
                       "declared image/png but content is not PNG")
    if not to_png and fmt not in ("JPEG", "JPG", "MPO"):
        raise ApiError(415, "unsupported_media_type",
                       "declared image/jpeg but content is not JPEG")

    w, h = img.size
    longest = max(w, h)
    if longest > 4096:
        s = 4096 / longest
        img = img.resize((max(1, round(w * s)), max(1, round(h * s))),
                         Image.LANCZOS)
    # Re-create the pixel data in a clean mode, then save with NO exif/pnginfo —
    # so no source metadata survives into the stored artefact.
    out = img.convert("RGB") if to_png is False else (
        img.convert("RGBA") if img.mode in ("RGBA", "LA", "P") else img.convert("RGB"))
    buf = io.BytesIO()
    if to_png:
        out.save(buf, format="PNG")
        ctype = "image/png"
    else:
        out.save(buf, format="JPEG", quality=90)
        ctype = "image/jpeg"
    return buf.getvalue(), out.width, out.height, ctype


def _field_meta_obj(fid: str, field: dict, map_block: Optional[dict],
                    calibration_block: Optional[dict]) -> dict:
    """The §9 field metadata object (GET + PATCH response). `map`/`calibration`
    carry the stored state (E7) or `null` when unset; `calibration` is control
    POINTS only (§10.3). `ecare` is masked (§12.4 — the full key never leaves via
    a read path)."""
    return {"field_id_hex": fid, "name": field["name"],
            "status": field["status"],
            "peer_visibility": field["peer_visibility"],
            "created_ms": field["created_ms"],
            "status_changed_ms": field["status_changed_ms"],
            "map": map_block, "calibration": calibration_block,
            "ecare": cloudstore.ecare_view(field)}


async def _json_object(request: Request,
                       cap: int = _JSON_MAX_BODY_BYTES) -> dict:
    """Read + parse a JSON object body under a small hard cap. A control body
    (calibration ≤10 points, a roster patch, a node upsert) is tiny; an oversized
    one is refused with `413` via the streaming capped reader, so no absent
    Content-Length / chunked body can make us buffer megabytes before parsing
    (§10.1). Callers that must authenticate first do so BEFORE awaiting this."""
    raw = await _read_capped_body(request, cap, message="request body too large")
    try:
        body = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        raise ApiError(400, "bad_request", "body must be a JSON object")
    if not isinstance(body, dict):
        raise ApiError(400, "bad_request", "body must be a JSON object")
    return body


async def _ack_note(request: Request) -> Optional[str]:
    body = await _json_object(request)
    note = body.get("note")
    if note is None:
        return None
    if not isinstance(note, str) or len(note) > 1000:
        raise ApiError(400, "bad_request", "note must be a string <= 1000 chars")
    return note


def _common_filters(q):
    type_ = q.get("type")
    if type_ is not None and not apistore.is_valid_type(type_):
        raise ApiError(400, "bad_request", f"unknown type: {type_}")
    priority = q.get("priority")
    if priority is not None and not apistore.is_valid_priority(priority):
        raise ApiError(400, "bad_request", f"unknown priority: {priority}")
    since_ms = _parse_int(q["since_ms"], "since_ms", minimum=0) \
        if "since_ms" in q else None
    return type_, priority, since_ms


def _serve(request: Request, rel: str) -> FileResponse:
    webapp_dir: Path = request.app.state.webapp_dir
    target = (webapp_dir / rel).resolve()
    if webapp_dir not in target.parents and target != webapp_dir:
        raise ApiError(404, "not_found")
    if not target.is_file():
        raise ApiError(404, "not_found")
    return FileResponse(target)
