"""Gateway SQLite store — real LORA-WIRE frame ingest (B4).

The gateway receives **real LORA-WIRE v1 frames** (hex, one JSON record per
line), runs the full §8 receive pipeline (CRC → MAC → ttl → hlc-window) using a
hosted field's `lora_mac_key`, and only upserts a canonical `events` row for a
frame that passed every check. A frame that fails verification is recorded in
`packet_logs` with the real `security_check_status` and is **never** allowed to
touch `events` (MASTER §6 B4 红线).

Canonical de-duplication is by `event_id` (the table PK): a valid frame whose
event_id was already stored is a legitimate multi-hop duplicate → it updates
`last_seen_at` and appends an `event_routes` row, but creates no second canonical
event. (The §8 in-frame replay ring is the *node*'s job and is exercised by the
vectors test; the gateway must accept honest duplicates, not reject them.)
"""

from __future__ import annotations

import csv
import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import envelope as ev
from . import wire
from .wire import LoraField


def envelope_author_subject(author_key: bytes) -> str:
    """LWW subject for a verified EventEnvelope v3 (Ed25519 author_key)."""
    return "ak:" + author_key.hex()


def compact_author_subject(anon8: Optional[str]) -> Optional[str]:
    """LWW subject for a compact/LoRa frame: the only identity on that wire.

    Compact STATUS/SOS has no Ed25519 author. Grouping by display anon8 is
    defined here as the compact-wire subject — not interchangeable with
    envelope `ak:` subjects.
    """
    if not anon8:
        return None
    return "a8:" + anon8


def lww_author_subject(author_subject: Optional[str],
                       anon8: Optional[str]) -> Optional[str]:
    """Prefer the stored verified subject; fall back to compact anon8."""
    if author_subject:
        return author_subject
    return compact_author_subject(anon8)


def trusted_author_subject(conn: sqlite3.Connection,
                           field_id_hex: Optional[str],
                           author_subject: Optional[str],
                           anon8: Optional[str]) -> Optional[str]:
    """LWW subject after trusted compact↔envelope correlation.

    Envelope `ak:` is canonical. Compact `a8:` is rewritten to `ak:` only
    when exactly one possession-proof (`proof_version >= 1`) roster row in
    THIS field binds that anon8. Self-reported anon on Presence / other
    events is never a binding. Unknown field, proof-v0 rows, and conflicting
    matches leave the compact subject unchanged.
    """
    raw = lww_author_subject(author_subject, anon8)
    if not raw:
        return None
    if raw.startswith("ak:"):
        return raw
    anon = raw[3:] if raw.startswith("a8:") else anon8
    if not anon:
        return raw
    ak = _trusted_ak_for_anon(conn, field_id_hex, anon)
    return ak or raw


def _trusted_ak_for_anon(conn: sqlite3.Connection,
                         field_id_hex: Optional[str],
                         anon8: str) -> Optional[str]:
    if not field_id_hex or not _table_exists(conn, "roster"):
        return None
    try:
        rows = conn.execute(
            "SELECT DISTINCT author_pubkey_hex FROM roster "
            "WHERE field_id_hex = ? AND anon8 = ? "
            "AND proof_version >= 1 AND author_pubkey_hex IS NOT NULL",
            (field_id_hex, anon8),
        ).fetchall()
    except sqlite3.OperationalError:
        return None
    pubs = []
    for r in rows:
        pk = r["author_pubkey_hex"]
        if pk and pk not in pubs:
            pubs.append(pk)
    if len(pubs) != 1:
        return None
    try:
        return envelope_author_subject(bytes.fromhex(pubs[0]))
    except ValueError:
        return None

DEFAULT_DB = Path("data/gateway.sqlite")

# Only emits on the rare scope-collision path (§必修2); no hot-path logging.
_LOG = logging.getLogger("ignirelay.gateway.db")

# events columns added by B4 (decoded from the §5 compact payload) and E3 (cloud
# form: per-field scoping + provenance + raw envelope audit — additive, NULL on
# LAN rows so the C1 read shape and every LAN query are byte-identical).
_EVENTS_NEW_COLUMNS = {
    "anon8": "TEXT",
    "safety_state": "INTEGER",
    "lat_1e7": "INTEGER",
    "lng_1e7": "INTEGER",
    "acc_m": "INTEGER",
    # E3 cloud form (cloud_api_v1.md §8.1 storage). LAN ingest never sets these.
    "field_id_hex": "TEXT",
    "origin": "TEXT",             # 'envelope' | 'gateway' (cloud); NULL on LAN
    "raw_envelope_hex": "TEXT",   # accepted envelope bytes (hex), audit
    # W3 / F11: author HLC for current-state LWW (not receipt time).
    "created_ms": "INTEGER",
    "created_counter": "INTEGER",
    # W3 / F11: LWW subject. Envelope = verified Ed25519 author (`ak:` + 64 hex).
    # Compact/LoRa has no author key — subject is the compact anon8 (`a8:` + hex).
    # Display anon8 is NEVER the envelope LWW subject (it can change).
    "author_subject": "TEXT",
}

_EVENT_COLUMNS = [
    "event_id", "event_type", "priority", "first_seen_at", "last_seen_at",
    "source_node_id", "last_hop_node_id", "expires_at_ms", "replay_epoch",
    "payload_json", "anon8", "safety_state", "lat_1e7", "lng_1e7", "acc_m",
]


# ── connection / schema ──────────────────────────────────────────────────────
def connect(path: Path = DEFAULT_DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {r[1] for r in rows}


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone() is not None


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            priority TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            source_node_id TEXT NOT NULL,
            last_hop_node_id TEXT NOT NULL,
            expires_at_ms INTEGER,
            replay_epoch TEXT,
            payload_json TEXT NOT NULL,
            anon8 TEXT,
            safety_state INTEGER,
            lat_1e7 INTEGER,
            lng_1e7 INTEGER,
            acc_m INTEGER
        );

        CREATE TABLE IF NOT EXISTS event_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            src TEXT NOT NULL,
            dst TEXT NOT NULL,
            hop_node_id TEXT NOT NULL,
            packet_seq INTEGER NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL,
            FOREIGN KEY(event_id) REFERENCES events(event_id)
        );

        CREATE TABLE IF NOT EXISTS packet_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL,
            packet_seq INTEGER NOT NULL,
            received_at TEXT NOT NULL,
            src TEXT NOT NULL,
            dst TEXT NOT NULL,
            last_hop_node_id TEXT NOT NULL,
            priority TEXT NOT NULL,
            ttl INTEGER NOT NULL,
            security_check_status TEXT NOT NULL,
            security_check_reason TEXT NOT NULL,
            raw_frame_hex TEXT NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL
        );
        """
    )
    migrate(conn)
    conn.commit()


def migrate(conn: sqlite3.Connection) -> list[str]:
    """Bring an existing DB up to the B4 schema. Idempotent.

    - `events`: additive `ALTER TABLE ADD COLUMN` for the new compact columns
      (guarded by a column-existence check so re-running is a no-op; existing
      rows keep their data and get NULL in the new columns).
    - `packet_logs`: a pre-B4 DB has the placeholder `raw_json` column instead of
      `raw_frame_hex`. The log table is append-only debug data (the old rows were
      `TODO` placeholders), so it is rebuilt to the real-frame shape.
    """
    applied: list[str] = []

    if _table_exists(conn, "events"):
        have = _table_columns(conn, "events")
        for name, sqltype in _EVENTS_NEW_COLUMNS.items():
            if name not in have:
                conn.execute(f"ALTER TABLE events ADD COLUMN {name} {sqltype}")
                applied.append(f"events.{name}")
        _backfill_lww_columns(conn)

    if _table_exists(conn, "packet_logs"):
        have = _table_columns(conn, "packet_logs")
        if "raw_frame_hex" not in have:
            conn.execute("DROP TABLE packet_logs")
            conn.execute(
                """
                CREATE TABLE packet_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    packet_seq INTEGER NOT NULL,
                    received_at TEXT NOT NULL,
                    src TEXT NOT NULL,
                    dst TEXT NOT NULL,
                    last_hop_node_id TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    ttl INTEGER NOT NULL,
                    security_check_status TEXT NOT NULL,
                    security_check_reason TEXT NOT NULL,
                    raw_frame_hex TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL
                )
                """
            )
            applied.append("packet_logs.rebuilt")

    conn.commit()
    return applied


def _backfill_lww_columns(conn: sqlite3.Connection) -> None:
    """Fill author_subject / author HLC on existing rows when recoverable.

    Envelope-origin rows: parse verified author_key + created HLC from
    raw_envelope_hex. Compact/LoRa and gateway-sync rows: compact subject
    `a8:{anon8}` (no author key exists on that wire). HLC is left NULL when
    it cannot be recovered — never invented from receipt time.
    """
    have = _table_columns(conn, "events")
    if "author_subject" not in have:
        return
    rows = conn.execute(
        "SELECT event_id, anon8, origin, raw_envelope_hex, created_ms, "
        "created_counter, author_subject FROM events "
        "WHERE author_subject IS NULL OR created_ms IS NULL"
    ).fetchall()
    for r in rows:
        subj = r["author_subject"]
        cms = r["created_ms"]
        cctr = r["created_counter"]
        raw = r["raw_envelope_hex"]
        if raw and (subj is None or cms is None):
            try:
                env = ev.EventEnvelopeV2.decode(bytes.fromhex(raw))
                if subj is None:
                    subj = envelope_author_subject(env.author_key)
                if cms is None:
                    cms = env.created_at_hlc.ms
                    cctr = env.created_at_hlc.counter
            except (ValueError, ev.ProtoDecodeError, TypeError, AttributeError):
                pass
        if subj is None:
            subj = compact_author_subject(r["anon8"])
        conn.execute(
            "UPDATE events SET author_subject = ?, created_ms = ?, "
            "created_counter = ? WHERE event_id = ?",
            (subj, cms, cctr, r["event_id"]),
        )


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── ingest ───────────────────────────────────────────────────────────────────
@dataclass
class IngestResult:
    action: str                      # store | dedupe | ack | drop
    security_check_status: str       # ok | mac_fail | crc_fail | expired | replayed | malformed | no_field
    security_check_reason: str       # §8.1 drop_reason, or "accepted"
    event_id: str
    event_type: Optional[int] = None


def _hdr_view(frame: bytes) -> tuple[int, int]:
    """Best-effort (packet_seq, ttl) for logging a frame even when it failed
    verification (so packet_logs stays useful). Zeros if the frame is too short."""
    if len(frame) >= wire.HDR_BYTES:
        return wire._rd_u16le(frame, 8), frame[10]
    return 0, 0


def _verify(frame: bytes, fields: dict[bytes, LoraField],
            local_est_ms: Optional[int]
            ) -> tuple[Optional[str], Any, Optional[LoraField]]:
    """Run §8 against the frame's hosted field key. Returns
    (reason, parsed, matched_field).

    `matched_field` is the hosted `LoraField` whose `lora_mac_key` authenticated
    the frame — non-None whenever verification succeeds (`reason is None`), so the
    caller can scope the canonical row to that field's public `field_id_hex`
    (E5-follow-up §必修1). It is pure additive metadata: it is read *after* the
    verdict and never influences the CRC/MAC/ttl/hlc decision or its reason.

    If the frame's field_tag is not hosted, key-independent structural/CRC checks
    still classify it; reaching the MAC step (which we cannot authenticate)
    yields `unknown-field-tag` → status `no_field`.
    """
    tag = frame[2:6] if len(frame) >= 6 else b""
    lf = fields.get(tag)
    if lf is not None:
        # Gateway dedupe is canonical (events PK), so no in-frame replay ring
        # here — honest multi-hop duplicates must reach the dedupe path.
        res = wire.verify_lora_frame(
            frame, lora_mac_key=lf.lora_mac_key, local_est_ms=local_est_ms,
            seen_event_ids=None,
        )
        return res.reason, res.parsed, lf
    res = wire.verify_lora_frame(
        frame, lora_mac_key=b"\x00" * 32, local_est_ms=local_est_ms,
        seen_event_ids=None,
    )
    if res.reason in (None, "mac-mismatch"):
        return "unknown-field-tag", None, None
    return res.reason, None, None


def _frame_field_tag(frame_hex: str) -> Optional[bytes]:
    """LORA header field_tag (bytes 2..5) from a stored raw frame hex, or None if
    the hex is malformed or too short. Never raises — used to read historical
    provenance out of packet_logs where a row could have been corrupted."""
    try:
        frame = bytes.fromhex(frame_hex or "")
    except ValueError:
        return None
    return frame[2:6] if len(frame) >= 6 else None


def _canonical_ok_field_tag(conn: sqlite3.Connection, event_id: str
                            ) -> tuple[Optional[bytes], Optional[str]]:
    """The field_tag that the canonical event's OWN history proves it belongs to.

    Reads every prior `security_check_status='ok'` `raw_frame_hex` for `event_id`
    and returns `(tag, None)` only when at least one exists, all parse, and all
    carry the SAME field_tag. Otherwise `(None, reason)` where reason is one of
    `no-ok-provenance` / `unparseable-frame` / `historical-tag-conflict`.

    Called BEFORE this frame's own packet_log is written, so it reflects the
    event's provenance to date — not the incoming duplicate. This is what stops a
    frame that merely re-uses an event_id under a different field key from
    laundering another field's canonical payload into its scope (§必修1)."""
    rows = conn.execute(
        "SELECT raw_frame_hex FROM packet_logs "
        "WHERE event_id = ? AND security_check_status = 'ok'",
        (event_id,),
    ).fetchall()
    if not rows:
        return None, "no-ok-provenance"
    tags: set[bytes] = set()
    for r in rows:
        tag = _frame_field_tag(r["raw_frame_hex"])
        if tag is None:
            return None, "unparseable-frame"
        tags.add(tag)
    if len(tags) != 1:
        return None, "historical-tag-conflict"
    return next(iter(tags)), None


def ingest_frame(conn: sqlite3.Connection, fields: dict[bytes, LoraField],
                 record: dict[str, Any]) -> IngestResult:
    seen_at = now_iso()
    last_hop = str(record.get("last_hop_node_id", "unknown"))
    local_est = record.get("local_est_ms")
    frame_hex = str(record.get("frame_hex", ""))

    try:
        frame = bytes.fromhex(frame_hex)
    except ValueError:
        return _log_only(conn, seen_at, last_hop, "", 0, "-", 0,
                         "malformed", "invalid-hex", frame_hex)

    packet_seq, ttl = _hdr_view(frame)
    reason, parsed, matched = _verify(frame, fields, local_est)
    status = wire.security_status(reason)

    # Verification failed → packet_logs only; NEVER touches `events`.
    if reason is not None or parsed is None:
        return _log_only(conn, seen_at, last_hop, "", packet_seq, "-", ttl,
                         status, reason or "rejected", frame_hex)

    # A verified ACK is real but is not a canonical event.
    if parsed.ptype == wire.PTYPE_ACK:
        return _log_only(conn, seen_at, last_hop, "", parsed.packet_seq, "-",
                         parsed.ttl, status, "accepted", frame_hex,
                         action="ack")

    # Verified EVENT → canonical upsert (store) or dedupe.
    event_id = parsed.event_id.hex()
    type_label = wire.event_type_label(parsed.event_type)
    prio_label = wire.priority_label(parsed.priority)
    compact = wire.decode_compact(parsed.event_type, parsed.payload)
    payload_json = json.dumps(compact.decoded, sort_keys=True)

    # The public field this frame provably belongs to. Verification succeeded
    # (reason is None), so `matched` is the hosted field whose lora_mac_key
    # authenticated the mac8 — the exact hosting field, not an inference.
    matched_fid = matched.field_id.hex() if matched is not None else None
    exists = conn.execute(
        "SELECT field_id_hex FROM events WHERE event_id = ?", (event_id,)
    ).fetchone()

    if exists:
        action, route_reason = "dedupe", "event-id-seen"
        conn.execute(
            "UPDATE events SET last_seen_at = ?, last_hop_node_id = ? "
            "WHERE event_id = ?",
            (seen_at, last_hop, event_id),
        )
        # A real verified duplicate lets us fill the scope of a legacy row that
        # predates the B4 field_id_hex write — but the incoming frame's matched
        # field is NOT sufficient evidence of the CANONICAL event's field. A frame
        # that re-uses an event_id under a different field key verifies fine for
        # THAT key, yet the stored canonical payload still belongs to the original
        # field; trusting `matched_fid` here would launder one field's SOS into
        # another field's cloud scope (§必修1, E5-follow-up-3). So repair NULL only
        # when the event's OWN prior `ok` provenance proves the same field_tag as
        # this frame's matched field; any mismatch/ambiguity leaves it NULL + logs.
        # A collision against an existing non-NULL scope keeps the first canonical
        # scope and logs it — a canonical event is never silently re-fielded.
        if matched_fid is not None:
            existing_scope = exists["field_id_hex"]
            if existing_scope is None:
                hist_tag, skip_reason = _canonical_ok_field_tag(conn, event_id)
                if skip_reason is None and hist_tag == matched.field_tag:
                    conn.execute(
                        "UPDATE events SET field_id_hex = ? WHERE event_id = ? "
                        "AND field_id_hex IS NULL", (matched_fid, event_id))
                else:
                    _LOG.warning(json.dumps({
                        "action": "b4_scope_repair_skip", "event_id": event_id,
                        "reason": skip_reason or "matched-tag-mismatch",
                        "matched_field_id_hex": matched_fid}, sort_keys=True))
            elif existing_scope != matched_fid:
                _LOG.warning(json.dumps({
                    "action": "b4_scope_collision", "event_id": event_id,
                    "existing_field_id_hex": existing_scope,
                    "matched_field_id_hex": matched_fid}, sort_keys=True))
    else:
        action, route_reason = "store", "canonical-event"
        # E5-follow-up §必修1: scope the canonical row to the field above. This is
        # additive metadata: LAN reads pass field_id_hex=None and never filter on
        # it (apistore._field_clause), so the C1 read shape is unchanged.
        field_id_hex = matched_fid
        conn.execute(
            """
            INSERT INTO events (
                event_id, event_type, priority, first_seen_at, last_seen_at,
                source_node_id, last_hop_node_id, expires_at_ms, replay_epoch,
                payload_json, anon8, safety_state, lat_1e7, lng_1e7, acc_m,
                field_id_hex, created_ms, created_counter, author_subject
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id, type_label, prio_label, seen_at, seen_at,
                f"node-{parsed.src_node}", last_hop, None, None,
                payload_json, compact.anon8, compact.safety_state,
                compact.lat_1e7, compact.lng_1e7, compact.acc_m,
                field_id_hex, parsed.hlc_ms, parsed.hlc_counter,
                compact_author_subject(compact.anon8),
            ),
        )

    conn.execute(
        """
        INSERT INTO event_routes (
            event_id, seen_at, src, dst, hop_node_id, packet_seq, action, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (event_id, seen_at, last_hop, "Gateway", last_hop, parsed.packet_seq,
         action, route_reason),
    )
    _write_packet_log(conn, event_id, parsed.packet_seq, seen_at, last_hop,
                      prio_label, parsed.ttl, status, "accepted", frame_hex,
                      action, route_reason)
    conn.commit()
    return IngestResult(action, status, "accepted", event_id, parsed.event_type)


def _log_only(conn: sqlite3.Connection, seen_at: str, last_hop: str,
              event_id: str, packet_seq: int, priority: str, ttl: int,
              status: str, reason: str, frame_hex: str,
              action: str = "drop") -> IngestResult:
    _write_packet_log(conn, event_id, packet_seq, seen_at, last_hop, priority,
                      ttl, status, reason, frame_hex, action, reason)
    conn.commit()
    return IngestResult(action, status, reason, event_id)


def _write_packet_log(conn: sqlite3.Connection, event_id: str, packet_seq: int,
                      received_at: str, last_hop: str, priority: str, ttl: int,
                      status: str, reason: str, frame_hex: str, action: str,
                      route_reason: str) -> None:
    conn.execute(
        """
        INSERT INTO packet_logs (
            event_id, packet_seq, received_at, src, dst, last_hop_node_id,
            priority, ttl, security_check_status, security_check_reason,
            raw_frame_hex, action, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (event_id, packet_seq, received_at, last_hop, "Gateway", last_hop,
         priority, ttl, status, reason, frame_hex, action, route_reason),
    )


def ingest_frames_jsonl(conn: sqlite3.Connection,
                        fields: dict[bytes, LoraField],
                        path: Path) -> list[IngestResult]:
    results: list[IngestResult] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        results.append(ingest_frame(conn, fields, json.loads(line)))
    return results


# ── read / export ────────────────────────────────────────────────────────────
def list_events(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        f"SELECT {', '.join(_EVENT_COLUMNS)} FROM events "
        f"ORDER BY first_seen_at, event_id"
    ).fetchall()
    return [dict(row) for row in rows]


def export_events(conn: sqlite3.Connection, json_path: Path,
                  csv_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    events = list_events(conn)
    json_path.write_text(json.dumps(events, indent=2, sort_keys=True),
                         encoding="utf-8")
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=_EVENT_COLUMNS)
        writer.writeheader()
        writer.writerows(events)
