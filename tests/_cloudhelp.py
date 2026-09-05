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

from ignirelay_gateway import api, cloud, cloud_join, cloudauth, cloudstore, db, envelope, keys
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


def set_gateway_sync_token(cfg: GatewayConfig, fid: str) -> str:
    """Provision a per-field gateway_sync_token on the cloud DB (E5 §8.2). Only
    the SHA-256 digest is stored; returns the plaintext once (as `field-add`
    would print it)."""
    plain, digest = cloudauth.new_token()
    conn = db.connect(Path(cfg.db_path))
    cloudstore.set_gateway_sync_token(conn, fid, digest)
    conn.close()
    return plain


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


def provision_field(cfg: GatewayConfig, name: str = "Field 2",
                    active: bool = True):
    """Add a SECOND field (fresh random secret) to a live cloud app's config +
    DB. Mutates cfg.field_secrets_b64 in place (the app holds the same object).
    Returns (field_id_hex, secret)."""
    secret = secrets.token_bytes(32)
    fid = keys.derive_field_id(secret).hex()
    cfg.field_secrets_b64.append(base64.b64encode(secret).decode())
    conn = db.connect(Path(cfg.db_path))
    cloudstore.add_field(conn, fid, name, now_ms())
    if active:
        cloudstore.set_field_status(conn, fid, "active", now_ms())
    conn.close()
    return fid, secret


def join_member(client, fid: str, secret: bytes, *,
                priv: Ed25519PrivateKey | None = None,
                anon16: bytes | None = None, staff_token: str | None = None):
    """Join a member with a real join_mac. Returns
    (priv, pubkey, anon8_hex, member_token). The SOS/app-bundle tests sign
    envelopes with the returned `priv` so the author_key matches the roster row."""
    priv = priv or Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    anon16 = anon16 or secrets.token_bytes(16)
    anon8 = anon16[:8]
    ts = now_ms()
    mac = cloud.join_mac(secret, fid, anon8, pub, ts)
    action = "staff-join" if staff_token is not None else "join"
    request_id = secrets.token_bytes(16)
    fid_b = bytes.fromhex(fid)
    chal_in = cloud_join.challenge_request_input(
        fid_b, anon8, pub, ts, action, request_id)
    chal_body = {
        "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
        "action": action, "join_mac": mac.hex(),
        "request_sig": priv.sign(chal_in).hex(),
        "request_id": request_id.hex(),
    }
    cr = client.post(f"/api/v1/fields/{fid}/join-challenge", json=chal_body)
    assert cr.status_code == 200, cr.text
    ch = cr.json()
    proof_in = cloud_join.proof_input(
        fid_b, anon8, pub, bytes.fromhex(ch["nonce"]), ch["ts_ms"], ch["action"])
    join_body = {
        "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ch["ts_ms"],
        "action": ch["action"], "join_mac": mac.hex(),
        "challenge_id": ch["challenge_id"],
        "possession_sig": priv.sign(proof_in).hex(),
    }
    if staff_token is not None:
        join_body["staff_invite_token"] = staff_token
    r = client.post(f"/api/v1/fields/{fid}/join", json=join_body)
    assert r.status_code == 200, r.text
    return priv, pub, anon8.hex(), r.json()["member_token"]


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


def admin_payload(message: str = "shelter open at hall B", scope: int = 0) -> bytes:
    return envelope.AdminBroadcastData(scope=scope, message=message).encode()


def presence_payload(anon16: bytes | None = None) -> bytes:
    anon = anon16 or secrets.token_bytes(16)
    loc = envelope.LocationEvidence(lat_e7=250000000, lng_e7=1210000000,
                                    accuracy_m=8)
    return envelope.PresenceData(anon_user_id=anon, location=loc,
                                 battery_hint=80).encode()
