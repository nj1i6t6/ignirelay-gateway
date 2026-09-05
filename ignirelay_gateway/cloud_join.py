"""Cloud join proof (W1 / F10). Canonical bytes match w0_shared_contract_v1.2.

HTTP handlers in cloud.py call issue_challenge / complete_join. This module
owns parsing, Ed25519, immutable challenges, and the roster transaction.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from collections.abc import Callable
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import cloudauth, cloudstore
from .cloudstore import BindingConflict
from .api import ApiError

CHALLENGE_DOMAIN = b"ignirelay/cloud-join-challenge/v1"
PROOF_DOMAIN = b"ignirelay/cloud-join-proof/v1"
CLOUD_JOIN_HKDF_INFO = b"ignirelay/cloud-join/v1"
JOIN_REPLAY_WINDOW_MS = 48 * 60 * 60 * 1000
CHALLENGE_TTL_MS = 120_000
ACTIONS = frozenset({"join", "rejoin", "staff-join"})
TS_MAX = (1 << 63) - 1
LEGACY_SENTINEL = hashlib.sha256(
    b"ignirelay/legacy-revoked-member-token/v1").hexdigest()
HEX_LOWER = set("0123456789abcdef")


def parse_hex_exact(value: object, n_bytes: int, *, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != n_bytes * 2:
        raise ApiError(400, "bad_request", f"{field} length")
    if any(c not in HEX_LOWER for c in value):
        raise ApiError(400, "bad_request", f"{field} encoding")
    try:
        out = bytes.fromhex(value)
    except ValueError:
        raise ApiError(400, "bad_request", f"{field} encoding")
    if len(out) != n_bytes:
        raise ApiError(400, "bad_request", f"{field} length")
    return out


def parse_ts_ms(value: object) -> int:
    if type(value) is not int:
        raise ApiError(400, "bad_request", "ts_ms")
    if value < 0 or value > TS_MAX:
        raise ApiError(400, "bad_request", "ts_ms")
    return value


def parse_action(value: object, *, required: bool) -> Optional[str]:
    if value is None:
        if required:
            raise ApiError(400, "bad_request", "action")
        return None
    if not isinstance(value, str) or value not in ACTIONS:
        raise ApiError(400, "bad_request", "action")
    return value


def challenge_request_input(field_id: bytes, anon8: bytes, pubkey: bytes,
                            ts_ms: int, action: str,
                            request_id: bytes) -> bytes:
    return (CHALLENGE_DOMAIN + b"\x00" + field_id + anon8 + pubkey
            + ts_ms.to_bytes(8, "big") + action.encode("ascii") + request_id)


def proof_input(field_id: bytes, anon8: bytes, pubkey: bytes, nonce: bytes,
                ts_ms: int, action: str) -> bytes:
    return (PROOF_DOMAIN + b"\x00" + field_id + anon8 + pubkey + nonce
            + ts_ms.to_bytes(8, "big") + action.encode("ascii"))


def verify_ed25519(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pubkey).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def cloud_join_key(field_secret: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"",
                info=CLOUD_JOIN_HKDF_INFO).derive(field_secret)


def join_mac(field_secret: bytes, fid: str, anon8: bytes, pubkey: bytes,
             ts_ms: int) -> bytes:
    preimage = (CLOUD_JOIN_HKDF_INFO + b"\x00" + bytes.fromhex(fid) + anon8
                + pubkey + ts_ms.to_bytes(8, "big"))
    return hmac.new(cloud_join_key(field_secret), preimage, hashlib.sha256).digest()


def verify_join_mac(field_secret: bytes, fid: str, anon8: bytes, pubkey: bytes,
                    ts_ms: int, provided: bytes) -> bool:
    return hmac.compare_digest(
        join_mac(field_secret, fid, anon8, pubkey, ts_ms), provided)


def _challenge_response(row: dict) -> dict:
    return {
        "challenge_id": row["challenge_id_hex"],
        "nonce": row["nonce_hex"],
        "expires_ms": row["expires_ms"],
        "ts_ms": row["ts_ms"],
        "action": row["action"],
        "field_id_hex": row["field_id_hex"],
    }


def _clock(clock: Optional[Callable[[], int]],
           now_ms: Optional[int]) -> Callable[[], int]:
    if clock is not None:
        return clock
    if now_ms is not None:
        frozen = int(now_ms)
        return lambda: frozen
    from .api import _now_ms
    return _now_ms


def _replay_same_request(conn: sqlite3.Connection, *, fid: str, req_hex: str,
                         pub_hex: str, anon8_hex: str, ts_ms: int, action: str,
                         now_ms: int) -> Optional[dict]:
    existing = conn.execute(
        "SELECT challenge_id_hex FROM join_challenge_requests "
        "WHERE field_id_hex = ? AND request_id_hex = ?",
        (fid, req_hex),
    ).fetchone()
    if existing is None:
        return None
    row = conn.execute(
        "SELECT * FROM join_challenges WHERE challenge_id_hex = ?",
        (existing["challenge_id_hex"],),
    ).fetchone()
    if row is None or row["status"] != "unused":
        raise ApiError(401, "challenge_replay")
    stored = dict(row)
    if (stored["author_pubkey_hex"] != pub_hex
            or stored["anon8_hex"] != anon8_hex
            or stored["ts_ms"] != ts_ms
            or stored["action"] != action):
        raise ApiError(401, "challenge_mismatch")
    if now_ms > stored["expires_ms"]:
        raise ApiError(401, "challenge_replay")
    return _challenge_response(stored)


def issue_challenge(conn: sqlite3.Connection, *, fid: str, field_id: bytes,
                    secret: bytes, body: dict, now_ms: Optional[int] = None,
                    clock: Optional[Callable[[], int]] = None) -> dict:
    anon8 = parse_hex_exact(body.get("anon8"), 8, field="anon8")
    pubkey = parse_hex_exact(body.get("author_pubkey"), 32, field="author_pubkey")
    ts_ms = parse_ts_ms(body.get("ts_ms"))
    action = parse_action(body.get("action"), required=True)
    join_mac_b = parse_hex_exact(body.get("join_mac"), 32, field="join_mac")
    if body.get("request_sig") is None:
        raise ApiError(401, "join_proof_required")
    request_sig = parse_hex_exact(body.get("request_sig"), 64, field="request_sig")
    request_id = parse_hex_exact(body.get("request_id"), 16, field="request_id")
    assert action is not None

    tick = _clock(clock, now_ms)
    now_ms = tick()
    if abs(now_ms - ts_ms) > JOIN_REPLAY_WINDOW_MS:
        raise ApiError(401, "join_rejected", "replay-window")
    if not verify_join_mac(secret, fid, anon8, pubkey, ts_ms, join_mac_b):
        raise ApiError(401, "join_rejected")
    msg = challenge_request_input(field_id, anon8, pubkey, ts_ms, action,
                                  request_id)
    if not verify_ed25519(pubkey, msg, request_sig):
        raise ApiError(401, "join_proof_required")

    pub_hex = pubkey.hex()
    req_hex = request_id.hex()
    anon8_hex = anon8.hex()
    prev_iso = conn.isolation_level
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        now_ms = tick()
        field = cloudstore.get_field(conn, fid)
        if field is None:
            raise ApiError(404, "not_found")
        if field["status"] not in ("created", "active"):
            raise ApiError(403, "field_closed")
        replayed = _replay_same_request(
            conn, fid=fid, req_hex=req_hex, pub_hex=pub_hex,
            anon8_hex=anon8_hex, ts_ms=ts_ms, action=action, now_ms=now_ms)
        if replayed is not None:
            conn.commit()
            return replayed

        challenge_id = secrets.token_bytes(16).hex()
        nonce = secrets.token_bytes(16).hex()
        expires_ms = now_ms + CHALLENGE_TTL_MS
        prev = conn.execute(
            "SELECT challenge_id_hex FROM join_challenges "
            "WHERE field_id_hex = ? AND author_pubkey_hex = ? AND status = 'unused'",
            (fid, pub_hex),
        ).fetchall()
        for p in prev:
            conn.execute(
                "UPDATE join_challenges SET status = 'replaced', "
                "replaced_by_hex = ? WHERE challenge_id_hex = ? AND status = 'unused'",
                (challenge_id, p["challenge_id_hex"]),
            )
        conn.execute(
            "INSERT INTO join_challenges (challenge_id_hex, field_id_hex, "
            "author_pubkey_hex, anon8_hex, action, ts_ms, nonce_hex, expires_ms, "
            "status, replaced_by_hex, request_id_hex, created_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'unused', NULL, ?, ?)",
            (challenge_id, fid, pub_hex, anon8_hex, action, ts_ms, nonce,
             expires_ms, req_hex, now_ms),
        )
        conn.execute(
            "INSERT INTO join_challenge_requests (field_id_hex, request_id_hex, "
            "author_pubkey_hex, challenge_id_hex, ts_ms) VALUES (?, ?, ?, ?, ?)",
            (fid, req_hex, pub_hex, challenge_id, ts_ms),
        )
        conn.commit()
    except ApiError:
        conn.rollback()
        raise
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.execute("BEGIN IMMEDIATE")
        try:
            now_ms = tick()
            replayed = _replay_same_request(
                conn, fid=fid, req_hex=req_hex, pub_hex=pub_hex,
                anon8_hex=anon8_hex, ts_ms=ts_ms, action=action, now_ms=now_ms)
            if replayed is None:
                raise ApiError(401, "challenge_replay")
            conn.commit()
            return replayed
        except ApiError:
            conn.rollback()
            raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.isolation_level = prev_iso
    return {
        "challenge_id": challenge_id,
        "nonce": nonce,
        "expires_ms": expires_ms,
        "ts_ms": ts_ms,
        "action": action,
        "field_id_hex": fid,
    }


def complete_join(conn: sqlite3.Connection, *, fid: str, field_id: bytes,
                  secret: bytes, field_row: dict, body: dict,
                  now_ms: Optional[int] = None,
                  clock: Optional[Callable[[], int]] = None) -> dict:
    if "challenge_id" not in body or "possession_sig" not in body:
        raise ApiError(401, "join_proof_required")
    anon8 = parse_hex_exact(body.get("anon8"), 8, field="anon8")
    pubkey = parse_hex_exact(body.get("author_pubkey"), 32, field="author_pubkey")
    ts_ms = parse_ts_ms(body.get("ts_ms"))
    join_mac_b = parse_hex_exact(body.get("join_mac"), 32, field="join_mac")
    challenge_id = parse_hex_exact(body.get("challenge_id"), 16,
                                   field="challenge_id").hex()
    possession_sig = parse_hex_exact(body.get("possession_sig"), 64,
                                     field="possession_sig")
    action_opt = parse_action(body.get("action"), required=False)
    staff_token = body.get("staff_invite_token")

    tick = _clock(clock, now_ms)
    now_ms = tick()
    if abs(now_ms - ts_ms) > JOIN_REPLAY_WINDOW_MS:
        raise ApiError(401, "join_rejected", "replay-window")
    if not verify_join_mac(secret, fid, anon8, pubkey, ts_ms, join_mac_b):
        raise ApiError(401, "join_rejected")

    prev_iso = conn.isolation_level
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        now_ms = tick()
        field = cloudstore.get_field(conn, fid)
        if field is None:
            raise ApiError(404, "not_found")
        if field["status"] not in ("created", "active"):
            raise ApiError(403, "field_closed")

        row = conn.execute(
            "SELECT * FROM join_challenges WHERE challenge_id_hex = ?",
            (challenge_id,),
        ).fetchone()
        if row is None:
            raise ApiError(401, "challenge_not_found")
        stored = dict(row)
        if stored["field_id_hex"] != fid or stored["author_pubkey_hex"] != pubkey.hex():
            raise ApiError(401, "challenge_mismatch")
        if stored["anon8_hex"] != anon8.hex() or stored["ts_ms"] != ts_ms:
            raise ApiError(401, "challenge_mismatch")
        if action_opt is not None and action_opt != stored["action"]:
            raise ApiError(401, "challenge_mismatch")
        if stored["status"] != "unused":
            raise ApiError(401, "challenge_replay")
        if now_ms > stored["expires_ms"]:
            raise ApiError(401, "challenge_expired")

        nonce = bytes.fromhex(stored["nonce_hex"])
        msg = proof_input(field_id, anon8, pubkey, nonce, stored["ts_ms"],
                          stored["action"])
        if not verify_ed25519(pubkey, msg, possession_sig):
            raise ApiError(401, "join_proof_required")

        cas = conn.execute(
            "UPDATE join_challenges SET status = 'consumed' "
            "WHERE challenge_id_hex = ? AND status = 'unused' AND nonce_hex = ?",
            (challenge_id, stored["nonce_hex"]),
        )
        if cas.rowcount != 1:
            raise ApiError(401, "challenge_replay")

        role = "member"
        if staff_token is not None:
            digest = cloudstore.staff_token_digest(conn, fid)
            if not isinstance(staff_token, str) or digest is None or \
                    not cloudauth.token_matches(staff_token, digest):
                raise ApiError(403, "staff_token_invalid")
            role = "staff"

        member_token, mt_digest = cloudauth.new_token()
        cloudstore.apply_proved_roster(
            conn, fid, pubkey.hex(), anon8.hex(), role, now_ms, mt_digest)
        eff = cloudstore.roster_row(conn, fid, pubkey.hex())
        conn.commit()
    except BindingConflict:
        conn.rollback()
        raise ApiError(409, "binding_conflict")
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ApiError(409, "binding_conflict")
    except ApiError:
        conn.rollback()
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.isolation_level = prev_iso

    return {
        "member_token": member_token,
        "role": eff["role"],
        "proof_version": 1,
        "field": {"field_id_hex": fid, "name": field_row["name"],
                  "status": field["status"]},
        "policy": {"peer_visibility": field["peer_visibility"]},
    }
