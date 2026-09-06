"""Multi-field data layer for the cloud form (E3, cloud_api_v1.md).

Additive to the B4 store: the cloud tables (`fields`, `owner_accounts`,
`account_bindings`, `sessions`, `staff_tokens`, `gateway_sync_tokens`, `roster`)
live alongside `events`/`event_routes`/`packet_logs`, which gain the additive
`field_id_hex`/`origin`/`raw_envelope_hex` columns (db.py). Field secrets are NOT
stored here — they live in the gitignored config file (§4.1); this layer stores
only public/metadata + token DIGESTS.

Read twins reuse the C1 `apistore` query functions with the additive
`field_id_hex` scope, so §9 is C1-verbatim behavior on one field's rows.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from . import apistore, cloud_ingest, db
from .cloud_ingest import Canonical

LEGACY_TOKEN_SENTINEL = __import__("hashlib").sha256(
    b"ignirelay/legacy-revoked-member-token/v1").hexdigest()


class BindingConflict(Exception):
    """Proved anon8 is already bound to another proof-v1 pubkey."""

VALID_STATUSES = ("created", "active", "closed", "archived")
_LEGAL_TRANSITIONS = {
    ("created", "active"), ("active", "closed"),
    ("closed", "active"), ("closed", "archived"),
}


# ── schema ───────────────────────────────────────────────────────────────────
def init_cloud_schema(conn: sqlite3.Connection) -> None:
    """Create the cloud tables + add the field dimension to sos_acks. Idempotent;
    touches no B4 verification path."""
    db.init_db(conn)                 # events/routes/packets + B4/E3 columns
    apistore.ensure_sos_acks(conn)   # C2 audit table
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS fields (
            field_id_hex TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            status TEXT NOT NULL,
            peer_visibility TEXT NOT NULL DEFAULT 'all',
            created_ms INTEGER NOT NULL,
            status_changed_ms INTEGER NOT NULL,
            ecare_base_url TEXT,
            ecare_api_key TEXT
        );
        CREATE TABLE IF NOT EXISTS owner_accounts (
            username TEXT PRIMARY KEY,
            pw_hash TEXT NOT NULL,
            created_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS account_bindings (
            username TEXT NOT NULL,
            field_id_hex TEXT NOT NULL,
            role TEXT NOT NULL,
            PRIMARY KEY (username, field_id_hex)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created_ms INTEGER NOT NULL,
            expires_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS staff_tokens (
            field_id_hex TEXT PRIMARY KEY,
            token_sha256 TEXT NOT NULL,
            rotated_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gateway_sync_tokens (
            field_id_hex TEXT PRIMARY KEY,
            token_sha256 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS roster (
            field_id_hex TEXT NOT NULL,
            author_pubkey_hex TEXT NOT NULL,
            anon8 TEXT,
            role TEXT NOT NULL,
            joined_ms INTEGER NOT NULL,
            note TEXT,
            member_token_sha256 TEXT NOT NULL,
            PRIMARY KEY (field_id_hex, author_pubkey_hex)
        );
        -- E7 §10.1: one re-encoded map image per field, addressed by its
        -- post-encode SHA-256. The bytes live here (cloud DB); the App verifies
        -- the sha256 before caching to disk. No derived pixels/coords stored.
        CREATE TABLE IF NOT EXISTS field_maps (
            field_id_hex TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            width INTEGER NOT NULL,
            height INTEGER NOT NULL,
            content_type TEXT NOT NULL,
            image BLOB NOT NULL,
            updated_ms INTEGER NOT NULL
        );
        -- E7 §10.3 SINGLE-SOURCE rule: the calibration row stores ONLY the
        -- control-point array (as JSON). No a/b/tx/ty/s/theta column may exist
        -- — every consumer refits from the points (map_calibration_v1.md §9).
        CREATE TABLE IF NOT EXISTS field_calibrations (
            field_id_hex TEXT PRIMARY KEY,
            control_points_json TEXT NOT NULL,
            updated_ms INTEGER NOT NULL
        );
        -- E7-follow-up §15 (cloud-api-v1-2, Owner G6): a SERVICE-LAYER node
        -- deployment registry. Owner records each installed node's AUTHORITATIVE
        -- fixed install coordinate (captured beside the node with phone GPS / a
        -- map pick — the SAME triple that Stage D writes to USB provisioning +
        -- GATT HELLO 11/12/13). This touches NO wire/GATT/provisioning byte: the
        -- registry is a cloud read model only. `node_id` is the u16 LoRa
        -- `src_node` (1..65535); the canonical API id is `node-{node_id}`, which
        -- MUST equal the heartbeat `source_node_id` so the health merge joins.
        -- install_* are nullable (a node may be registered before its coordinate
        -- is captured — it just is not mappable until then).
        CREATE TABLE IF NOT EXISTS field_nodes (
            field_id_hex TEXT NOT NULL,
            node_id INTEGER NOT NULL,
            display_name TEXT,
            install_lat_e7 INTEGER,
            install_lng_e7 INTEGER,
            install_accuracy_m INTEGER,
            updated_ms INTEGER NOT NULL,
            PRIMARY KEY (field_id_hex, node_id)
        );
        """
    )
    # sos_acks: add the field dimension (§9 delta 4). Additive; LAN acks NULL.
    have = {r[1] for r in conn.execute("PRAGMA table_info(sos_acks)")}
    if "field_id_hex" not in have:
        conn.execute("ALTER TABLE sos_acks ADD COLUMN field_id_hex TEXT")
    # fields: E6 adds the nullable per-field E-CARE settings columns
    # (cloud_api_v1.md §9.1). Additive; a pre-E6 fields table gains them here.
    have_fields = {r[1] for r in conn.execute("PRAGMA table_info(fields)")}
    if "ecare_base_url" not in have_fields:
        conn.execute("ALTER TABLE fields ADD COLUMN ecare_base_url TEXT")
    if "ecare_api_key" not in have_fields:
        conn.execute("ALTER TABLE fields ADD COLUMN ecare_api_key TEXT")
    _migrate_join_proof(conn)
    conn.commit()


def _migrate_join_proof(conn: sqlite3.Connection) -> None:
    """W1 F10: proof_version, challenge tables, one-shot legacy token revoke."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS join_challenges (
            challenge_id_hex TEXT PRIMARY KEY,
            field_id_hex TEXT NOT NULL,
            author_pubkey_hex TEXT NOT NULL,
            anon8_hex TEXT NOT NULL,
            action TEXT NOT NULL,
            ts_ms INTEGER NOT NULL,
            nonce_hex TEXT NOT NULL,
            expires_ms INTEGER NOT NULL,
            status TEXT NOT NULL,
            replaced_by_hex TEXT,
            request_id_hex TEXT NOT NULL,
            created_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS join_challenge_requests (
            field_id_hex TEXT NOT NULL,
            request_id_hex TEXT NOT NULL,
            author_pubkey_hex TEXT NOT NULL,
            challenge_id_hex TEXT NOT NULL,
            ts_ms INTEGER NOT NULL,
            PRIMARY KEY (field_id_hex, request_id_hex)
        );
        CREATE TABLE IF NOT EXISTS revoked_member_tokens (
            field_id_hex TEXT NOT NULL,
            token_sha256 TEXT NOT NULL,
            revoked_ms INTEGER NOT NULL,
            PRIMARY KEY (field_id_hex, token_sha256)
        );
        CREATE TABLE IF NOT EXISTS join_proof_meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        """
    )
    have_roster = {r[1] for r in conn.execute("PRAGMA table_info(roster)")}
    if "proof_version" not in have_roster:
        conn.execute(
            "ALTER TABLE roster ADD COLUMN proof_version INTEGER NOT NULL DEFAULT 0"
        )
    done = conn.execute(
        "SELECT v FROM join_proof_meta WHERE k = 'schema'").fetchone()
    if done is None or done["v"] != "1":
        now = 0
        try:
            from .api import _now_ms
            now = _now_ms()
        except Exception:
            now = 0
        rows = conn.execute(
            "SELECT field_id_hex, member_token_sha256 FROM roster "
            "WHERE proof_version = 0 AND member_token_sha256 != ?",
            (LEGACY_TOKEN_SENTINEL,),
        ).fetchall()
        for r in rows:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_member_tokens "
                "(field_id_hex, token_sha256, revoked_ms) VALUES (?, ?, ?)",
                (r["field_id_hex"], r["member_token_sha256"], now),
            )
        conn.execute(
            "UPDATE roster SET member_token_sha256 = ? WHERE proof_version = 0",
            (LEGACY_TOKEN_SENTINEL,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO join_proof_meta (k, v) VALUES ('schema', '1')"
        )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS roster_proof_v1_anon8 "
        "ON roster(field_id_hex, anon8) "
        "WHERE proof_version >= 1 AND anon8 IS NOT NULL"
    )


# ── fields ───────────────────────────────────────────────────────────────────
def add_field(conn: sqlite3.Connection, field_id_hex: str, name: str,
              now_ms: int) -> None:
    conn.execute(
        "INSERT INTO fields (field_id_hex, name, status, peer_visibility, "
        "created_ms, status_changed_ms) VALUES (?, ?, 'created', 'all', ?, ?)",
        (field_id_hex, name, now_ms, now_ms),
    )
    conn.commit()


def get_field(conn: sqlite3.Connection, field_id_hex: str) -> Optional[dict]:
    r = conn.execute("SELECT * FROM fields WHERE field_id_hex = ?",
                     (field_id_hex,)).fetchone()
    return dict(r) if r else None


def list_fields(conn: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM fields ORDER BY created_ms ASC, field_id_hex ASC")]


def set_field_status(conn: sqlite3.Connection, field_id_hex: str, new: str,
                     now_ms: int) -> Optional[str]:
    """Apply an owner status transition (§4). Returns None on success, or an
    error code ('not_found' | 'invalid_transition')."""
    row = get_field(conn, field_id_hex)
    if row is None:
        return "not_found"
    cur = row["status"]
    if new == cur:
        return None
    if (cur, new) not in _LEGAL_TRANSITIONS:
        return "invalid_transition"
    conn.execute(
        "UPDATE fields SET status = ?, status_changed_ms = ? WHERE field_id_hex = ?",
        (new, now_ms, field_id_hex),
    )
    conn.commit()
    return None


# NOTE: field name / peer_visibility / status / E-CARE mutations all go through
# `apply_field_patch` below (single atomic transaction). `set_field_status`
# remains as a standalone helper for the CLI `field-set-status` and test setup.


def _field_col(field_row: dict, col: str) -> Optional[str]:
    """Read a column that predates the E6 migration safely (a `fields` row read
    before the ALTER lacks the key)."""
    return field_row.get(col) if field_row else None


def mask_api_key(key: Optional[str]) -> Optional[str]:
    """Display masking (§12.4): at most the last 4 chars, else None. The full
    key never leaves the server through a read path (the app-bundle §10.4 full
    delivery is a separate, deliberate exception handled in cloud.py)."""
    if not key:
        return None
    return "…" + key[-4:]


def ecare_view(field_row: dict) -> dict:
    """The masked `ecare` block for the §9 field object: base_url as stored (not
    a secret) + api_key_masked (last-4 only). Unset ⇒ both None."""
    return {"base_url": _field_col(field_row, "ecare_base_url"),
            "api_key_masked": mask_api_key(_field_col(field_row, "ecare_api_key"))}


def ecare_full(field_row: dict) -> dict:
    """The FULL `ecare` block for the app-bundle (§10.4) — the single deliberate
    exception to §12.4 masking: base_url + full api_key as stored. Delivered ONLY
    on the authenticated member app-bundle path (cloud.py `app_bundle`); every
    console/GET/log surface uses `ecare_view` (masked). Unset ⇒ both None."""
    return {"base_url": _field_col(field_row, "ecare_base_url"),
            "api_key": _field_col(field_row, "ecare_api_key")}


def status_transition_error(current: str, new: str) -> Optional[str]:
    """Validate a §4 status transition WITHOUT writing (for the atomic PATCH
    pre-check). None ⇒ legal (incl. a no-op `new == current`); otherwise the
    error code 'invalid_transition'."""
    if new == current:
        return None
    if (current, new) not in _LEGAL_TRANSITIONS:
        return "invalid_transition"
    return None


# Sentinel for apply_field_patch: distinguishes "column omitted" from "set None".
_UNSET = object()


def apply_field_patch(conn: sqlite3.Connection, field_id_hex: str, *,
                      name=_UNSET, peer_visibility=_UNSET, status=_UNSET,
                      status_now_ms: Optional[int] = None,
                      ecare_base_url=_UNSET, ecare_api_key=_UNSET) -> None:
    """Apply a field PATCH ATOMICALLY: every supplied column is written in a
    SINGLE UPDATE + one commit, so a request is all-or-nothing. Callers MUST have
    validated each value AND the status transition first (cloud.py `patch_field`)
    — this function does no validation. Omitted columns (`_UNSET`) are untouched;
    passing `None` clears a nullable E-CARE column. When `status` is supplied,
    `status_changed_ms` is set from `status_now_ms`."""
    sets: list[str] = []
    params: list = []
    if name is not _UNSET:
        sets.append("name = ?"); params.append(name)
    if peer_visibility is not _UNSET:
        sets.append("peer_visibility = ?"); params.append(peer_visibility)
    if status is not _UNSET:
        sets.append("status = ?"); params.append(status)
        sets.append("status_changed_ms = ?"); params.append(status_now_ms)
    if ecare_base_url is not _UNSET:
        sets.append("ecare_base_url = ?"); params.append(ecare_base_url)
    if ecare_api_key is not _UNSET:
        sets.append("ecare_api_key = ?"); params.append(ecare_api_key)
    if not sets:
        return
    params.append(field_id_hex)
    conn.execute("UPDATE fields SET " + ", ".join(sets)
                 + " WHERE field_id_hex = ?", params)
    conn.commit()


# ── map & calibration (E7 §10.1–10.3) ────────────────────────────────────────
def set_field_map(conn: sqlite3.Connection, field_id_hex: str, *, sha256: str,
                  width: int, height: int, content_type: str, image: bytes,
                  now_ms: int, clear_calibration: bool) -> None:
    """Store (replace) the re-encoded map for a field. When the pixel frame
    changes (§10.1: new width/height differ), the caller passes
    `clear_calibration=True` and the old control points are dropped in the SAME
    transaction — old pins are meaningless on a resized image."""
    conn.execute(
        "INSERT INTO field_maps (field_id_hex, sha256, width, height, "
        "content_type, image, updated_ms) VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(field_id_hex) DO UPDATE SET sha256=excluded.sha256, "
        "width=excluded.width, height=excluded.height, "
        "content_type=excluded.content_type, image=excluded.image, "
        "updated_ms=excluded.updated_ms",
        (field_id_hex, sha256, width, height, content_type, image, now_ms),
    )
    if clear_calibration:
        conn.execute("DELETE FROM field_calibrations WHERE field_id_hex = ?",
                     (field_id_hex,))
    conn.commit()


def get_field_map_meta(conn: sqlite3.Connection,
                       field_id_hex: str) -> Optional[dict]:
    """Map metadata (no blob) for the §9 field object / app-bundle, or None."""
    r = conn.execute(
        "SELECT sha256, width, height, content_type, updated_ms "
        "FROM field_maps WHERE field_id_hex = ?", (field_id_hex,)).fetchone()
    return dict(r) if r else None


def get_field_map_blob(conn: sqlite3.Connection,
                       field_id_hex: str) -> Optional[dict]:
    """Full map row incl. `image` bytes for the GET /map download, or None."""
    r = conn.execute(
        "SELECT sha256, width, height, content_type, image, updated_ms "
        "FROM field_maps WHERE field_id_hex = ?", (field_id_hex,)).fetchone()
    return dict(r) if r else None


def set_field_calibration(conn: sqlite3.Connection, field_id_hex: str, *,
                          control_points_json: str, now_ms: int) -> None:
    """Store the control-point array (JSON) for a field. SINGLE-SOURCE (§10.3):
    the caller has already validated the points via the map_calibration fit and
    passes ONLY the points — never fitted coefficients."""
    conn.execute(
        "INSERT INTO field_calibrations (field_id_hex, control_points_json, "
        "updated_ms) VALUES (?, ?, ?) ON CONFLICT(field_id_hex) DO UPDATE SET "
        "control_points_json=excluded.control_points_json, "
        "updated_ms=excluded.updated_ms",
        (field_id_hex, control_points_json, now_ms),
    )
    conn.commit()


def get_field_calibration(conn: sqlite3.Connection,
                          field_id_hex: str) -> Optional[dict]:
    """The stored calibration row `{control_points_json, updated_ms}`, or None."""
    r = conn.execute(
        "SELECT control_points_json, updated_ms FROM field_calibrations "
        "WHERE field_id_hex = ?", (field_id_hex,)).fetchone()
    return dict(r) if r else None


# ── node deployment registry (E7-follow-up §15, cloud-api-v1-2) ───────────────
def node_api_id(node_id: int) -> str:
    """The canonical read-model id for a node: ``node-{node_id}`` (API_V1.md
    §8.7 `node-<src_node>`). This is the key that joins the registry's fixed
    install coordinate to the HEARTBEAT-derived health (`source_node_id`)."""
    return f"node-{node_id}"


_NODE_COLS = ("display_name", "install_lat_e7", "install_lng_e7",
              "install_accuracy_m")


def upsert_field_node(conn: sqlite3.Connection, field_id_hex: str, node_id: int,
                      *, fields: dict, now_ms: int) -> None:
    """PRESENCE-AWARE owner upsert of one node registry row (§15.3). `fields`
    holds ONLY the columns the request carried (validated by cloud.py
    `_validate_node_body`); a column that is ABSENT from `fields` KEEPS its stored
    value on an update and defaults to NULL on a brand-new insert, while a column
    PRESENT with `None` explicitly clears it.

    Atomic partial update: this is ONE `INSERT … ON CONFLICT DO UPDATE`
    statement, so two concurrent single-field PUTs cannot lose an update through a
    read-modify-write gap — the UPDATE only touches the supplied columns, so a
    coordinate-only save never overwrites the name (and vice-versa)."""
    insert_vals = [fields.get(c) for c in _NODE_COLS]
    set_clauses = ["updated_ms=excluded.updated_ms"]
    set_clauses += [f"{c}=excluded.{c}" for c in _NODE_COLS if c in fields]
    conn.execute(
        "INSERT INTO field_nodes (field_id_hex, node_id, display_name, "
        "install_lat_e7, install_lng_e7, install_accuracy_m, updated_ms) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(field_id_hex, node_id) DO UPDATE SET "
        + ", ".join(set_clauses),
        (field_id_hex, node_id, *insert_vals, now_ms),
    )
    conn.commit()


def get_field_node(conn: sqlite3.Connection, field_id_hex: str,
                   node_id: int) -> Optional[dict]:
    r = conn.execute(
        "SELECT node_id, display_name, install_lat_e7, install_lng_e7, "
        "install_accuracy_m, updated_ms FROM field_nodes "
        "WHERE field_id_hex = ? AND node_id = ?",
        (field_id_hex, node_id)).fetchone()
    return dict(r) if r else None


def list_field_nodes(conn: sqlite3.Connection, field_id_hex: str) -> list[dict]:
    """Every registered node for a field, ordered by node_id. Field-scoped — a
    query never crosses `field_id_hex`, so cross-field reads return nothing."""
    rows = conn.execute(
        "SELECT node_id, display_name, install_lat_e7, install_lng_e7, "
        "install_accuracy_m, updated_ms FROM field_nodes WHERE field_id_hex = ? "
        "ORDER BY node_id ASC", (field_id_hex,))
    return [dict(r) for r in rows]


def delete_field_node(conn: sqlite3.Connection, field_id_hex: str,
                      node_id: int) -> bool:
    """Retire/delete one registry row (§15, owner). Returns False if absent."""
    cur = conn.execute(
        "DELETE FROM field_nodes WHERE field_id_hex = ? AND node_id = ?",
        (field_id_hex, node_id))
    conn.commit()
    return cur.rowcount > 0


# ── accounts / bindings / sessions ───────────────────────────────────────────
def upsert_account(conn: sqlite3.Connection, username: str, pw_hash: str,
                   now_ms: int) -> None:
    conn.execute(
        "INSERT INTO owner_accounts (username, pw_hash, created_ms) "
        "VALUES (?, ?, ?) ON CONFLICT(username) DO UPDATE SET pw_hash = excluded.pw_hash",
        (username, pw_hash, now_ms),
    )
    conn.commit()


def account_hash(conn: sqlite3.Connection, username: str) -> Optional[str]:
    r = conn.execute("SELECT pw_hash FROM owner_accounts WHERE username = ?",
                     (username,)).fetchone()
    return r["pw_hash"] if r else None


def add_binding(conn: sqlite3.Connection, username: str, field_id_hex: str,
                role: str) -> None:
    conn.execute(
        "INSERT INTO account_bindings (username, field_id_hex, role) VALUES (?, ?, ?) "
        "ON CONFLICT(username, field_id_hex) DO UPDATE SET role = excluded.role",
        (username, field_id_hex, role),
    )
    conn.commit()


def remove_binding(conn: sqlite3.Connection, username: str,
                   field_id_hex: str) -> None:
    conn.execute("DELETE FROM account_bindings WHERE username = ? AND "
                 "field_id_hex = ?", (username, field_id_hex))
    conn.commit()


def bindings_for(conn: sqlite3.Connection, username: str) -> list[dict]:
    rows = conn.execute(
        "SELECT b.field_id_hex, b.role, f.name, f.status FROM account_bindings b "
        "LEFT JOIN fields f ON f.field_id_hex = b.field_id_hex "
        "WHERE b.username = ? ORDER BY b.field_id_hex ASC", (username,))
    return [dict(r) for r in rows]


def role_for(conn: sqlite3.Connection, username: str,
             field_id_hex: str) -> Optional[str]:
    r = conn.execute(
        "SELECT role FROM account_bindings WHERE username = ? AND field_id_hex = ?",
        (username, field_id_hex)).fetchone()
    return r["role"] if r else None


def create_session(conn: sqlite3.Connection, session_id: str, username: str,
                   now_ms: int, lifetime_s: int) -> None:
    conn.execute(
        "INSERT INTO sessions (session_id, username, created_ms, expires_ms) "
        "VALUES (?, ?, ?, ?)",
        (session_id, username, now_ms, now_ms + lifetime_s * 1000),
    )
    conn.commit()


def session_user(conn: sqlite3.Connection, session_id: str,
                 now_ms: int) -> Optional[str]:
    r = conn.execute(
        "SELECT username, expires_ms FROM sessions WHERE session_id = ?",
        (session_id,)).fetchone()
    if r is None:
        return None
    if r["expires_ms"] <= now_ms:
        conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
        conn.commit()
        return None
    return r["username"]


def delete_session(conn: sqlite3.Connection, session_id: str) -> None:
    conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
    conn.commit()


# ── tokens ───────────────────────────────────────────────────────────────────
def set_staff_token(conn: sqlite3.Connection, field_id_hex: str, digest: str,
                    now_ms: int) -> None:
    conn.execute(
        "INSERT INTO staff_tokens (field_id_hex, token_sha256, rotated_ms) "
        "VALUES (?, ?, ?) ON CONFLICT(field_id_hex) DO UPDATE SET "
        "token_sha256 = excluded.token_sha256, rotated_ms = excluded.rotated_ms",
        (field_id_hex, digest, now_ms),
    )
    conn.commit()


def staff_token_digest(conn: sqlite3.Connection,
                       field_id_hex: str) -> Optional[str]:
    r = conn.execute("SELECT token_sha256 FROM staff_tokens WHERE field_id_hex = ?",
                     (field_id_hex,)).fetchone()
    return r["token_sha256"] if r else None


def set_gateway_sync_token(conn: sqlite3.Connection, field_id_hex: str,
                           digest: str) -> None:
    conn.execute(
        "INSERT INTO gateway_sync_tokens (field_id_hex, token_sha256) VALUES (?, ?) "
        "ON CONFLICT(field_id_hex) DO UPDATE SET token_sha256 = excluded.token_sha256",
        (field_id_hex, digest),
    )
    conn.commit()


def gateway_sync_token_digest(conn: sqlite3.Connection,
                              field_id_hex: str) -> Optional[str]:
    """The stored SHA-256 digest of this field's `gateway_sync_token` (§8.2 auth),
    or None if the field has no token. Only the digest is ever stored; the
    plaintext lives on the on-site gateway (§12.3)."""
    r = conn.execute(
        "SELECT token_sha256 FROM gateway_sync_tokens WHERE field_id_hex = ?",
        (field_id_hex,)).fetchone()
    return r["token_sha256"] if r else None


# ── roster / join ────────────────────────────────────────────────────────────
def roster_row(conn: sqlite3.Connection, field_id_hex: str,
               author_pubkey_hex: str) -> Optional[dict]:
    r = conn.execute(
        "SELECT * FROM roster WHERE field_id_hex = ? AND author_pubkey_hex = ?",
        (field_id_hex, author_pubkey_hex)).fetchone()
    return dict(r) if r else None


def upsert_roster(conn: sqlite3.Connection, field_id_hex: str,
                  author_pubkey_hex: str, anon8: str, role: str, joined_ms: int,
                  member_token_digest: str) -> None:
    """Legacy helper. W1 join uses apply_proved_roster (no inner commit)."""
    apply_proved_roster(conn, field_id_hex, author_pubkey_hex, anon8, role,
                        joined_ms, member_token_digest)
    conn.commit()


def apply_proved_roster(conn: sqlite3.Connection, field_id_hex: str,
                        author_pubkey_hex: str, anon8: str, role: str,
                        joined_ms: int, member_token_digest: str) -> None:
    """Proof-v1 roster write. MUST NOT commit — caller owns the transaction."""
    occupiers = conn.execute(
        "SELECT author_pubkey_hex, proof_version FROM roster "
        "WHERE field_id_hex = ? AND anon8 = ? AND author_pubkey_hex != ?",
        (field_id_hex, anon8, author_pubkey_hex),
    ).fetchall()
    if any(int(r["proof_version"] or 0) >= 1 for r in occupiers):
        raise BindingConflict()
    if occupiers:
        conn.execute(
            "UPDATE roster SET anon8 = NULL WHERE field_id_hex = ? AND "
            "anon8 = ? AND author_pubkey_hex != ?",
            (field_id_hex, anon8, author_pubkey_hex),
        )
    existing = roster_row(conn, field_id_hex, author_pubkey_hex)
    if existing is not None and existing["role"] == "staff":
        role = "staff"
    note = existing["note"] if existing else None
    conn.execute(
        "INSERT INTO roster (field_id_hex, author_pubkey_hex, anon8, role, "
        "joined_ms, note, member_token_sha256, proof_version) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 1) "
        "ON CONFLICT(field_id_hex, author_pubkey_hex) DO UPDATE SET "
        "anon8 = excluded.anon8, role = excluded.role, "
        "member_token_sha256 = excluded.member_token_sha256, "
        "proof_version = 1",
        (field_id_hex, author_pubkey_hex, anon8, role, joined_ms, note,
         member_token_digest),
    )


def roster_by_member_token(conn: sqlite3.Connection, field_id_hex: str,
                           token: str) -> Optional[dict]:
    """Resolve a member_token (plaintext) to its roster row within this field
    (§10.4 app-bundle auth). The stored value is the SHA-256 digest only; a
    rotated-away token no longer matches any row. None ⇒ 401."""
    from . import cloudauth
    digest = cloudauth.token_digest(token)
    revoked = conn.execute(
        "SELECT 1 FROM revoked_member_tokens WHERE field_id_hex = ? AND "
        "token_sha256 = ?", (field_id_hex, digest)).fetchone()
    if revoked is not None:
        return None
    r = conn.execute(
        "SELECT * FROM roster WHERE field_id_hex = ? AND member_token_sha256 = ?",
        (field_id_hex, digest)).fetchone()
    if r is None:
        return None
    row = dict(r)
    if int(row.get("proof_version") or 0) < 1:
        return None
    return row


def list_roster(conn: sqlite3.Connection, field_id_hex: str) -> list[dict]:
    rows = conn.execute(
        "SELECT anon8, role, joined_ms, note FROM roster WHERE field_id_hex = ? "
        "ORDER BY joined_ms ASC, anon8 ASC", (field_id_hex,))
    return [dict(r) for r in rows]


def update_roster_entry(conn: sqlite3.Connection, field_id_hex: str, anon8: str,
                        role: Optional[str], note: Optional[str],
                        set_note: bool) -> bool:
    """PATCH one roster row by anon8 (§6.2, owner). Returns False if not found."""
    row = conn.execute(
        "SELECT author_pubkey_hex FROM roster WHERE field_id_hex = ? AND anon8 = ?",
        (field_id_hex, anon8)).fetchone()
    if row is None:
        return False
    if role is not None:
        conn.execute("UPDATE roster SET role = ? WHERE field_id_hex = ? AND "
                     "anon8 = ?", (role, field_id_hex, anon8))
    if set_note:
        conn.execute("UPDATE roster SET note = ? WHERE field_id_hex = ? AND "
                     "anon8 = ?", (note, field_id_hex, anon8))
    conn.commit()
    return True


# ── envelope ingest storage (§8.1 check 12: dedupe/store per field) ───────────
def store_envelope(conn: sqlite3.Connection, field_id_hex: str, env, canonical:
                   Canonical, raw_hex: str, seen_iso: str) -> tuple[str, str]:
    """Check 12: canonical dedupe/store for `event_id` within this field.
    Returns (status, event_id) where status is 'accepted' | 'duplicate'."""
    event_id = env.envelope_id.hex()
    source_node = env.last_relay_id or ("author-" + env.author_key[:8].hex())
    # anon8 backfill (E3-follow-up): STATUS/SOS envelopes carry no anon8 in their
    # payload, so the SOS-active twin (which groups by anon8, apistore §8.4) would
    # never see a direct-cloud SOS. Resolve it from the ROSTER, keyed by
    # (field_id, author_pubkey): the member declared this anon8 at join and PROVED
    # the anon8↔pubkey↔field binding with the join_mac (§6.1). This is NOT derived
    # from the author key — it is the member's own join-declared value — so the
    # privacy decoupling (anon8 must not be *computed* from the signing identity)
    # is intact. Payload-carried anon8 (PRESENCE/CHECKPOINT) is never overridden;
    # an unjoined author stays NULL (stored for audit, absent from sos/active).
    anon8 = canonical.anon8
    if anon8 is None:
        rr = roster_row(conn, field_id_hex, env.author_key.hex())
        if rr is not None and rr["anon8"]:
            anon8 = rr["anon8"]
    exists = conn.execute(
        "SELECT created_ms, created_counter, author_subject FROM events "
        "WHERE event_id = ? AND field_id_hex = ?",
        (event_id, field_id_hex)).fetchone()
    import json
    if exists:
        sets = ["last_seen_at = ?", "last_hop_node_id = ?"]
        params: list = [seen_iso, source_node]
        if exists["created_ms"] is None:
            sets.extend(["created_ms = ?", "created_counter = ?"])
            params.extend([env.created_at_hlc.ms, env.created_at_hlc.counter])
        if not exists["author_subject"]:
            sets.append("author_subject = ?")
            params.append(db.envelope_author_subject(env.author_key))
        params.extend([event_id, field_id_hex])
        conn.execute(
            f"UPDATE events SET {', '.join(sets)} "
            "WHERE event_id = ? AND field_id_hex = ?",
            params)
        _route(conn, event_id, seen_iso, source_node, "dedupe", "event-id-seen")
        conn.commit()
        return "duplicate", event_id
    conn.execute(
        """
        INSERT INTO events (
            event_id, event_type, priority, first_seen_at, last_seen_at,
            source_node_id, last_hop_node_id, expires_at_ms, replay_epoch,
            payload_json, anon8, safety_state, lat_1e7, lng_1e7, acc_m,
            field_id_hex, origin, raw_envelope_hex, created_ms, created_counter,
            author_subject
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'envelope', ?, ?, ?, ?)
        """,
        (event_id, canonical.event_type, canonical.priority, seen_iso, seen_iso,
         source_node, source_node, env.expires_at_hlc.ms or None, None,
         json.dumps(canonical.payload, sort_keys=True), anon8,
         canonical.safety_state, canonical.lat_1e7, canonical.lng_1e7,
         canonical.acc_m, field_id_hex, raw_hex,
         env.created_at_hlc.ms, env.created_at_hlc.counter,
         db.envelope_author_subject(env.author_key)),
    )
    _route(conn, event_id, seen_iso, source_node, "store", "canonical-event")
    conn.execute(
        """
        INSERT INTO packet_logs (
            event_id, packet_seq, received_at, src, dst, last_hop_node_id,
            priority, ttl, security_check_status, security_check_reason,
            raw_frame_hex, action, reason
        ) VALUES (?, 0, ?, ?, 'Cloud', ?, ?, 0, 'ok', 'accepted', ?, 'store',
                  'canonical-event')
        """,
        (event_id, seen_iso, source_node, source_node, canonical.priority,
         raw_hex),
    )
    conn.commit()
    return "accepted", event_id


def _route(conn: sqlite3.Connection, event_id: str, seen_iso: str,
           source_node: str, action: str, reason: str) -> None:
    conn.execute(
        "INSERT INTO event_routes (event_id, seen_at, src, dst, hop_node_id, "
        "packet_seq, action, reason) VALUES (?, ?, ?, 'Cloud', ?, 0, ?, ?)",
        (event_id, seen_iso, source_node, source_node, action, reason),
    )


# ── gateway-sync ingest (§8.2 — trusted on-site gateway uplink, E5) ───────────
_EVENT_ID_RE = __import__("re").compile(r"^[0-9a-f]{32}$")


def _is_int(value: object) -> bool:
    """True for a real int (bool is NOT accepted — JSON `true`/`false` must not
    pass an int check)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _opt_int(value: object) -> bool:
    return value is None or _is_int(value)


def validate_gateway_event(obj: object) -> Optional[str]:
    """§8.2 per-item shape check for a gateway-sync record (the C1 §8.2 event
    object the gateway's own LAN API emits). Returns None when the item is
    well-formed, or the reject reason ``"malformed-record"``. No verification
    re-run happens here (the record was already B4-verified on-site, §14.1) — this
    only pins the transport shape so a corrupt row cannot poison the field."""
    if not isinstance(obj, dict):
        return "malformed-record"
    eid = obj.get("event_id")
    if not isinstance(eid, str) or not _EVENT_ID_RE.match(eid):
        return "malformed-record"
    et = obj.get("event_type")
    if not isinstance(et, str) or not apistore.is_valid_type(et):
        return "malformed-record"
    prio = obj.get("priority")
    if not isinstance(prio, str) or not apistore.is_valid_priority(prio):
        return "malformed-record"
    if not (_is_int(obj.get("first_seen_ms")) and _is_int(obj.get("last_seen_ms"))):
        return "malformed-record"
    if obj["first_seen_ms"] < 0 or obj["last_seen_ms"] < 0:
        return "malformed-record"
    if not isinstance(obj.get("source_node"), str) \
            or not isinstance(obj.get("last_hop"), str):
        return "malformed-record"
    anon8 = obj.get("anon8")
    if anon8 is not None and not isinstance(anon8, str):
        return "malformed-record"
    if not (_opt_int(obj.get("safety_state")) and _opt_int(obj.get("lat_1e7"))
            and _opt_int(obj.get("lng_1e7")) and _opt_int(obj.get("acc_m"))):
        return "malformed-record"
    payload = obj.get("payload")
    if payload is not None and not isinstance(payload, dict):
        return "malformed-record"
    if not _opt_int(obj.get("created_ms")) or not _opt_int(obj.get("created_counter")):
        return "malformed-record"
    if obj.get("created_ms") is not None and obj["created_ms"] < 0:
        return "malformed-record"
    if obj.get("created_counter") is not None and obj["created_counter"] < 0:
        return "malformed-record"
    subj = obj.get("author_subject")
    if subj is not None and not isinstance(subj, str):
        return "malformed-record"
    return None


def store_gateway_event(conn: sqlite3.Connection, field_id_hex: str,
                        obj: dict, now_iso: str) -> tuple[str, str]:
    """§8.2 storage for one VALIDATED gateway-sync record. Idempotent by
    `event_id` within the field:

    - **New** → INSERT a canonical row marked ``origin='gateway'`` (no envelope
      bytes exist for a LoRa-derived record — that is the whole reason §8.2 is a
      separate endpoint, OD-2). Returns ``("accepted", event_id)``.
    - **Existing** (either origin) → ``duplicate``: the first stored record stays
      canonical (payload / first_seen_ms are never rewritten — first-accepted-wins,
      §14.4); `last_seen_ms` advances only if the incoming sighting is newer, and a
      provenance sighting row is recorded. Returns ``("duplicate", event_id)``.
    """
    import json
    event_id = obj["event_id"]
    source_node = obj["source_node"]
    exists = conn.execute(
        "SELECT last_seen_at, created_ms, created_counter, author_subject "
        "FROM events WHERE event_id = ? AND field_id_hex = ?",
        (event_id, field_id_hex)).fetchone()
    if exists is not None:
        incoming_last = obj["last_seen_ms"]
        stored_last = apistore.iso_to_ms(exists["last_seen_at"])
        sets: list[str] = []
        params: list = []
        if incoming_last > stored_last:
            sets.extend(["last_seen_at = ?", "last_hop_node_id = ?"])
            params.extend([apistore.ms_to_iso(incoming_last), obj["last_hop"]])
        # Verified metadata backfill: fill NULL HLC / subject from a later
        # resubmission of the same id. Payload / first_seen stay canonical.
        if exists["created_ms"] is None and obj.get("created_ms") is not None:
            sets.extend(["created_ms = ?", "created_counter = ?"])
            params.extend([obj["created_ms"], obj.get("created_counter") or 0])
        incoming_subj = obj.get("author_subject") or db.compact_author_subject(
            obj.get("anon8"))
        stored_subj = exists["author_subject"]
        if incoming_subj:
            upgrade = (not stored_subj) or (
                str(stored_subj).startswith("a8:")
                and str(incoming_subj).startswith("ak:"))
            if upgrade:
                sets.append("author_subject = ?")
                params.append(incoming_subj)
                stored_subj = incoming_subj
        trusted = db.trusted_author_subject(
            conn, field_id_hex, stored_subj, obj.get("anon8"))
        if trusted and stored_subj != trusted and (
                stored_subj is None or str(stored_subj).startswith("a8:")):
            sets.append("author_subject = ?")
            params.append(trusted)
        if sets:
            params.extend([event_id, field_id_hex])
            conn.execute(
                f"UPDATE events SET {', '.join(sets)} "
                "WHERE event_id = ? AND field_id_hex = ?",
                params)
        _route(conn, event_id, now_iso, source_node, "dedupe",
               "gateway-sync-sighting")
        conn.commit()
        return "duplicate", event_id

    first_iso = apistore.ms_to_iso(obj["first_seen_ms"])
    last_iso = apistore.ms_to_iso(obj["last_seen_ms"])
    payload = obj.get("payload") or {}
    conn.execute(
        """
        INSERT INTO events (
            event_id, event_type, priority, first_seen_at, last_seen_at,
            source_node_id, last_hop_node_id, expires_at_ms, replay_epoch,
            payload_json, anon8, safety_state, lat_1e7, lng_1e7, acc_m,
            field_id_hex, origin, raw_envelope_hex, created_ms, created_counter,
            author_subject
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'gateway', NULL,
                  ?, ?, ?)
        """,
        (event_id, obj["event_type"], obj["priority"], first_iso, last_iso,
         source_node, obj["last_hop"], None, None,
         json.dumps(payload, sort_keys=True), obj.get("anon8"),
         obj.get("safety_state"), obj.get("lat_1e7"), obj.get("lng_1e7"),
         obj.get("acc_m"), field_id_hex,
         obj.get("created_ms"), obj.get("created_counter"),
         db.trusted_author_subject(
             conn, field_id_hex,
             obj.get("author_subject") or db.compact_author_subject(obj.get("anon8")),
             obj.get("anon8"))),
    )
    _route(conn, event_id, now_iso, source_node, "store", "gateway-sync")
    # A gateway-synced record was B4-verified on-site; the trust anchor is the
    # per-field gateway_sync_token, not a re-run here. The packet log records
    # that provenance (status 'ok', reason 'gateway-sync') so the read twins'
    # detail view stays populated — never claiming the cloud re-verified bytes.
    conn.execute(
        """
        INSERT INTO packet_logs (
            event_id, packet_seq, received_at, src, dst, last_hop_node_id,
            priority, ttl, security_check_status, security_check_reason,
            raw_frame_hex, action, reason
        ) VALUES (?, 0, ?, ?, 'Cloud', ?, ?, 0, 'ok', 'gateway-sync', '',
                  'store', 'gateway-sync')
        """,
        (event_id, now_iso, source_node, obj["last_hop"], obj["priority"]),
    )
    conn.commit()
    return "accepted", event_id


# ── app-bundle downlink (§10.4) ──────────────────────────────────────────────
def admin_broadcasts(conn: sqlite3.Connection, field_id_hex: str, now_ms: int,
                     limit: int = 50) -> list[dict]:
    """The newest ≤`limit` ADMIN_BROADCAST events of this field still within
    their own envelope TTL, returned as the ORIGINAL envelope bytes (b64),
    ordered `first_seen_ms ASC` (§10.4). Only stored envelope events have
    `raw_envelope_hex`; gateway-sync/LAN rows are excluded."""
    import base64
    rows = conn.execute(
        "SELECT event_id, first_seen_at, raw_envelope_hex FROM events "
        "WHERE field_id_hex = ? AND event_type = 'ADMIN_BROADCAST' "
        "AND raw_envelope_hex IS NOT NULL "
        "AND (expires_at_ms IS NULL OR expires_at_ms > ?) "
        "ORDER BY first_seen_at DESC, event_id ASC LIMIT ?",
        (field_id_hex, now_ms, limit)).fetchall()
    out = []
    for r in reversed(rows):        # newest ≤limit, then present chronologically
        out.append({
            "envelope_b64": base64.b64encode(bytes.fromhex(r["raw_envelope_hex"])
                                             ).decode(),
            "event_id": r["event_id"],
            "first_seen_ms": apistore.iso_to_ms(r["first_seen_at"]),
        })
    return out


# ── field-scoped ack (§9 delta 4) ────────────────────────────────────────────
def insert_sos_ack(conn: sqlite3.Connection, field_id_hex: str, event_id: str,
                   note: Optional[str]) -> tuple[int, str]:
    acked_at = db.now_iso()
    cur = conn.execute(
        "INSERT INTO sos_acks (event_id, acked_at, note, field_id_hex) "
        "VALUES (?, ?, ?, ?)", (event_id, acked_at, note, field_id_hex))
    conn.commit()
    return int(cur.lastrowid), acked_at


def sos_event_exists(conn: sqlite3.Connection, field_id_hex: str,
                     event_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM events WHERE event_id = ? AND field_id_hex = ? AND "
        "event_type = 'SOS'", (event_id, field_id_hex)).fetchone() is not None
