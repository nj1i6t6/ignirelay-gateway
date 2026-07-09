"""Shared helpers for the E3 cloud tests: build a cloud app on a temp DB,
provision the TEST-ONLY corpus field, mint fresh signed EventEnvelope v3 bytes,
and drive login/session. No production secret is ever used — the field secret is
the frozen corpus TEST-ONLY `field_join_secret` (see _corpus)."""

from __future__ import annotations

import base64
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ignirelay_gateway import api, cloud, cloudauth, cloudstore, db, envelope, keys
from ignirelay_gateway import cloud_ingest
from ignirelay_gateway.config import GatewayConfig

import _corpus

SESSION_COOKIE = cloud.SESSION_COOKIE


def now_ms() -> int:
    return round(time.time() * 1000)


def build(tmp_path: Path, *, provision_active: bool = True):
    """Return (TestClient, cfg, field_id_hex, field_secret). Provisions the
    corpus TEST field (status active unless provision_active=False)."""
    from fastapi.testclient import TestClient
    secret = _corpus.test_field_secret()
    fid = keys.derive_field_id(secret).hex()
    cfg = GatewayConfig(
        deployment_form="cloud",
        db_path=str(tmp_path / "cloud.sqlite"),
        field_secrets_b64=[base64.b64encode(secret).decode()],
    )
    app = api.create_app(cfg)
    conn = db.connect(Path(cfg.db_path))
    cloudstore.add_field(conn, fid, "Test Field", now_ms())
    if provision_active:
        cloudstore.set_field_status(conn, fid, "active", now_ms())
    conn.close()
    return TestClient(app), cfg, fid, secret


def add_owner(cfg: GatewayConfig, username: str, fid: str, role: str = "owner",
              password: str = "correct horse battery staple") -> None:
    conn = db.connect(Path(cfg.db_path))
    cloudstore.upsert_account(conn, username, cloudauth.hash_password(password), now_ms())
    cloudstore.add_binding(conn, username, fid, role)
    conn.close()


def login(client, username: str,
          password: str = "correct horse battery staple") -> str:
    """Return the session id (extracted so Secure cookies work over http)."""
    r = client.post("/api/v1/auth/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.cookies.get(SESSION_COOKIE) or _sid_from_headers(r)


def _sid_from_headers(r) -> str:
    for k, v in r.headers.items():
        if k.lower() == "set-cookie" and v.startswith(SESSION_COOKIE + "="):
            return v.split("=", 1)[1].split(";", 1)[0]
    raise AssertionError("no session cookie in login response")


def sess(sid: str) -> dict:
    return {SESSION_COOKIE: sid}


# ── fresh signed envelopes (current HLC, so they pass the ±48h window) ────────
def make_envelope(secret: bytes, *, event_type: int, priority: int,
                  payload: bytes, created_ms: int | None = None,
                  expires_ms: int | None = None, sign: bool = True,
                  break_mac: bool = False, break_sig: bool = False,
                  field_id: bytes | None = None,
                  protocol_version: int = 3, sig_algo: int = 1,
                  priv: Ed25519PrivateKey | None = None) -> bytes:
    created = now_ms() if created_ms is None else created_ms
    expires = (created + 3_600_000) if expires_ms is None else expires_ms
    fid = keys.derive_field_id(secret) if field_id is None else field_id
    priv = priv or Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    envelope_id = secrets.token_bytes(16)
    canonical = envelope.canonical_sig_input_v3(
        protocol_version=protocol_version, envelope_id=envelope_id, field_id=fid,
        event_type=event_type, priority=priority, created_ms=created,
        created_counter=0, expires_ms=expires, expires_counter=0, max_hops=0,
        author_key=pub, sig_algo=sig_algo, payload_sha256=envelope.payload_hash(payload))
    signature = priv.sign(canonical) if sign else b"\x00" * 64
    if break_sig:
        signature = bytes(b ^ 0xFF for b in signature[:1]) + signature[1:]
    fmk = keys.derive_field_mac_key(secret)
    field_mac = keys.compute_field_mac(fmk, canonical)
    if break_mac:
        field_mac = bytes(b ^ 0xFF for b in field_mac[:1]) + field_mac[1:]
    env = envelope.EventEnvelopeV2(
        protocol_version=protocol_version, envelope_id=envelope_id,
        event_type=event_type, priority=priority,
        created_at_hlc=envelope.HlcTimestamp(created, 0),
        expires_at_hlc=envelope.HlcTimestamp(expires, 0),
        max_hops=0, author_key=pub, sig_algo=sig_algo, signature=signature,
        payload=payload, field_id=fid, field_mac=field_mac)
    return env.encode()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def sos_payload(safety_state: int = 4) -> bytes:
    loc = envelope.LocationEvidence(lat_e7=250339805, lng_e7=1215654177,
                                    accuracy_m=12)
    return envelope.StatusUpdateData(safety_state=safety_state,
                                     location=loc).encode()


def presence_payload(anon16: bytes | None = None) -> bytes:
    anon = anon16 or secrets.token_bytes(16)
    loc = envelope.LocationEvidence(lat_e7=250000000, lng_e7=1210000000,
                                    accuracy_m=8)
    return envelope.PresenceData(anon_user_id=anon, location=loc,
                                 battery_hint=80).encode()
