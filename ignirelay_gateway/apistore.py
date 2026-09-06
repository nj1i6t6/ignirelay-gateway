"""Read/aggregation layer for the LAN HTTP API (C2).

Pure data access over the B4 SQLite store + the C2-additive `sos_acks` table.
No FastAPI imports here so the derivations (events mapping, SOS-active LWW,
presence/node aggregation, exports) are unit-testable without HTTP.

Contract: `docs/API_V1.md` rev `gateway-api-v1-1` (frozen, C1). This module only
*reads* `events` / `event_routes` / `packet_logs` (never mutates them) and passes
through the `security_check_status` / `security_check_reason` B4 already wrote
(API_V1.md §1 / §7.5 — the API never recomputes B4 verification).

Time rule (API_V1.md §3.1): B4 stores ISO-8601 UTC text; every timestamp the API
emits is epoch ms, converted here at read time. No stored column is changed.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional

from . import db, wire

# App SafetyState enum (event_envelope_v2.dart) — derived `safety_label`.
SAFETY_LABELS = {0: "unspecified", 1: "safe", 2: "unsafe", 3: "injured",
                 4: "trapped"}
_ACTIVE_SAFETY = (3, 4)  # injured / trapped (API_V1.md §7.4 / §8.4)

# Columns pulled for an event object (subset of db._EVENT_COLUMNS we expose).
_EVENT_COLS = (
    "event_id, event_type, priority, first_seen_at, last_seen_at, "
    "source_node_id, last_hop_node_id, payload_json, anon8, safety_state, "
    "lat_1e7, lng_1e7, acc_m, field_id_hex, created_ms, created_counter, "
    "author_subject"
)

# CSV export header (API_V1.md §8.8 — fixed order, epoch-ms times).
CSV_COLUMNS = [
    "event_id", "event_type", "priority", "first_seen_ms", "last_seen_ms",
    "source_node", "last_hop", "anon8", "safety_state", "safety_label",
    "lat_1e7", "lng_1e7", "acc_m", "payload_json",
]


# ── time / payload helpers ───────────────────────────────────────────────────
def iso_to_ms(value: str) -> int:
    """ISO-8601 UTC text (db.now_iso) → epoch ms (API_V1.md §3.1)."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return round(dt.timestamp() * 1000)


def ms_to_iso(ms: int) -> str:
    """Epoch ms → ISO-8601 UTC text (inverse of iso_to_ms). Used when a store
    receives an already-epoch-ms record (E5 gateway-sync) and must persist it in
    the same ISO column the B4 LoRa path writes. Round-trips with iso_to_ms."""
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()


def _payload(payload_json: str) -> dict:
    try:
        out = json.loads(payload_json)
        return out if isinstance(out, dict) else {"value": out}
    except (TypeError, json.JSONDecodeError):
        return {"payload_hex": ""}


def event_object(row: sqlite3.Row) -> dict[str, Any]:
    """Map an `events` row to the API_V1.md §8.2 event object."""
    ss = row["safety_state"]
    return {
        "event_id": row["event_id"],
        "event_type": row["event_type"],
        "priority": row["priority"],
        "first_seen_ms": iso_to_ms(row["first_seen_at"]),
        "last_seen_ms": iso_to_ms(row["last_seen_at"]),
        "source_node": row["source_node_id"],
        "last_hop": row["last_hop_node_id"],
        "anon8": row["anon8"],
        "safety_state": ss,
        "safety_label": SAFETY_LABELS.get(ss) if ss is not None else None,
        "lat_1e7": row["lat_1e7"],
        "lng_1e7": row["lng_1e7"],
        "acc_m": row["acc_m"],
        "payload": _payload(row["payload_json"]),
        "created_ms": _row_opt(row, "created_ms"),
        "created_counter": _row_opt(row, "created_counter"),
        "author_subject": _row_opt(row, "author_subject"),
    }


def _row_opt(row: sqlite3.Row, name: str) -> Any:
    try:
        return row[name]
    except (IndexError, KeyError):
        return None


def _hlc_known(o: dict[str, Any]) -> bool:
    v = o.get("_created_ms")
    if v is None:
        v = o.get("created_ms")
    return v is not None


def _eid_less(a: dict[str, Any], b: dict[str, Any]) -> bool:
    try:
        ea = bytes.fromhex(str(a.get("event_id") or ""))
        eb = bytes.fromhex(str(b.get("event_id") or ""))
    except ValueError:
        return str(a.get("event_id") or "") < str(b.get("event_id") or "")
    return ea < eb


def _is_active_sos(o: dict[str, Any]) -> bool:
    return o.get("safety_state") in _ACTIVE_SAFETY


def _w0_beats(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """W0 among two dated events: created_ms, counter, envelope_id unsigned ASC."""
    ams = int(a.get("_created_ms") or a.get("created_ms") or 0)
    bms = int(b.get("_created_ms") or b.get("created_ms") or 0)
    if ams != bms:
        return ams > bms
    actr = int(a.get("_created_counter") or a.get("created_counter") or 0)
    bctr = int(b.get("_created_counter") or b.get("created_counter") or 0)
    if actr != bctr:
        return actr > bctr
    return _eid_less(a, b)


def _better_unknown_sos(a: dict[str, Any], b: dict[str, Any]) -> bool:
    sa = int(a.get("safety_state") or 0)
    sb = int(b.get("safety_state") or 0)
    if sa != sb:
        return sa > sb
    return _eid_less(a, b)


# ── filter validation (API_V1.md §6 / §7.2 / §7.3) ───────────────────────────
_VALID_TYPES = set(wire.EVENT_TYPE_LABELS.values())
_VALID_PRIORITIES = set(wire.PRIORITY_LABELS.values())
_TYPE_FALLBACK = re.compile(r"TYPE_\d+")
_PRIO_FALLBACK = re.compile(r"PRIO_\d+")


def is_valid_type(value: str) -> bool:
    return value in _VALID_TYPES or bool(_TYPE_FALLBACK.fullmatch(value))


def is_valid_priority(value: str) -> bool:
    return value in _VALID_PRIORITIES or bool(_PRIO_FALLBACK.fullmatch(value))


# ── field scoping (E3 cloud twins — additive; None = LAN, no scoping) ─────────
def _field_clause(field_id_hex: Optional[str]) -> tuple[str, list]:
    """Extra WHERE fragment scoping a query to one field. Empty for LAN (None),
    so every LAN query is byte-identical to C1."""
    if field_id_hex is None:
        return "", []
    return "field_id_hex = ?", [field_id_hex]


# ── events ───────────────────────────────────────────────────────────────────
def filtered_events(conn: sqlite3.Connection, *, type_: Optional[str] = None,
                    priority: Optional[str] = None,
                    since_ms: Optional[int] = None,
                    order: str = "desc",
                    field_id_hex: Optional[str] = None) -> list[dict[str, Any]]:
    """All events matching type/priority/since_ms, ordered by first_seen.

    `order="desc"` (newest first, /api/events default) or `"asc"` (export,
    chronological). `since_ms` is applied in Python (last_seen_ms > since_ms)
    because B4 stores time as ISO text, not a comparable ms integer (§3.1/§10.1).
    `field_id_hex` scopes to one field (E3 cloud twin); None = LAN, no scoping.
    """
    where, params = [], []
    if type_ is not None:
        where.append("event_type = ?")
        params.append(type_)
    if priority is not None:
        where.append("priority = ?")
        params.append(priority)
    fclause, fparams = _field_clause(field_id_hex)
    if fclause:
        where.append(fclause)
        params.extend(fparams)
    order_sql = "ASC" if order == "asc" else "DESC"
    sql = f"SELECT {_EVENT_COLS} FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += f" ORDER BY first_seen_at {order_sql}, event_id ASC"
    objs = [event_object(r) for r in conn.execute(sql, params)]
    if since_ms is not None:
        objs = [o for o in objs if o["last_seen_ms"] > since_ms]
    return objs


def event_detail(conn: sqlite3.Connection, event_id: str,
                 field_id_hex: Optional[str] = None) -> Optional[dict[str, Any]]:
    """Event + routes[] + packets[] (API_V1.md §8.3), or None if unknown.
    `field_id_hex` scopes to one field (E3 cloud twin); None = LAN."""
    fclause, fparams = _field_clause(field_id_hex)
    sql = f"SELECT {_EVENT_COLS} FROM events WHERE event_id = ?"
    if fclause:
        sql += f" AND {fclause}"
    row = conn.execute(sql, (event_id, *fparams)).fetchone()
    if row is None:
        return None
    routes = [
        {
            "seen_ms": iso_to_ms(r["seen_at"]),
            "src": r["src"],
            "dst": r["dst"],
            "hop_node_id": r["hop_node_id"],
            "packet_seq": r["packet_seq"],
            "action": r["action"],
            "reason": r["reason"],
        }
        for r in conn.execute(
            "SELECT * FROM event_routes WHERE event_id = ? "
            "ORDER BY seen_at ASC, id ASC", (event_id,))
    ]
    packets = [
        {
            "received_ms": iso_to_ms(r["received_at"]),
            "src": r["src"],
            "dst": r["dst"],
            "last_hop_node_id": r["last_hop_node_id"],
            "priority": r["priority"],
            "ttl": r["ttl"],
            "packet_seq": r["packet_seq"],
            "security_check_status": r["security_check_status"],
            "security_check_reason": r["security_check_reason"],
            "action": r["action"],
            "reason": r["reason"],
            "raw_frame_hex": r["raw_frame_hex"],
        }
        for r in conn.execute(
            "SELECT * FROM packet_logs WHERE event_id = ? "
            "ORDER BY received_at ASC, id ASC", (event_id,))
    ]
    return {"event": event_object(row), "routes": routes, "packets": packets}


# ── SOS active (author HLC current-state — API_V1.md §8.4 / W0) ───────────────
#
# Each subject keeps TWO accumulators:
#   • known: W0 winner among events that have author HLC
#   • unknown_sos: an SOS whose chronology is still missing
# A dated SOS/SAFE must not evict an undated SOS; a later dated SAFE can
# only resolve the dated winner. The undated SOS stays active until its
# HLC is backfilled and W0 can be re-run.
def sos_active(conn: sqlite3.Connection, now_ms: int,
               field_id_hex: Optional[str] = None) -> list[dict[str, Any]]:
    fclause, fparams = _field_clause(field_id_hex)
    extra = f" AND {fclause}" if fclause else ""
    rows = conn.execute(
        f"SELECT {_EVENT_COLS} FROM events "
        f"WHERE event_type = 'SOS' AND anon8 IS NOT NULL{extra} "
        "ORDER BY event_id ASC", fparams
    )
    slots: dict[str, dict[str, Any]] = {}
    for r in rows:
        o = event_object(r)
        o["_created_ms"] = _row_opt(r, "created_ms")
        o["_created_counter"] = _row_opt(r, "created_counter")
        o["_field_id_hex"] = _row_opt(r, "field_id_hex")
        o["_author_subject"] = _row_opt(r, "author_subject")
        subject = db.trusted_author_subject(
            conn, o.get("_field_id_hex"), o.get("_author_subject"), o.get("anon8"))
        if not subject:
            continue
        key = f"{o.get('_field_id_hex') or ''}|{subject}"
        slot = slots.setdefault(key, {"known": None, "unknown_sos": None})
        if _hlc_known(o):
            prev = slot["known"]
            if prev is None or _w0_beats(o, prev):
                slot["known"] = o
        elif _is_active_sos(o):
            prev_u = slot["unknown_sos"]
            if prev_u is None or _better_unknown_sos(o, prev_u):
                slot["unknown_sos"] = o
    active = []
    for slot in slots.values():
        known = slot["known"]
        unknown_sos = slot["unknown_sos"]
        if unknown_sos is not None:
            o = unknown_sos
            if known is not None and _is_active_sos(known):
                ks = int(known.get("safety_state") or 0)
                us = int(unknown_sos.get("safety_state") or 0)
                if ks > us:
                    o = known
        elif known is not None and _is_active_sos(known):
            o = known
        else:
            continue
        o.pop("_created_ms", None)
        o.pop("_created_counter", None)
        o.pop("_field_id_hex", None)
        o.pop("_author_subject", None)
        active.append({
            "event_id": o["event_id"],
            "anon8": o["anon8"],
            "safety_state": o["safety_state"],
            "safety_label": o["safety_label"],
            "lat_1e7": o["lat_1e7"],
            "lng_1e7": o["lng_1e7"],
            "acc_m": o["acc_m"],
            "first_seen_ms": o["first_seen_ms"],
            "last_seen_ms": o["last_seen_ms"],
            "source_node": o["source_node"],
            "last_hop": o["last_hop"],
            "elapsed_s": max(0, (now_ms - o["first_seen_ms"]) // 1000),
        })
    active.sort(key=lambda a: (-a["safety_state"], a["first_seen_ms"]))
    return active


# ── presence (API_V1.md §8.6) ────────────────────────────────────────────────
#
# "Latest" per person is decided by the (last_seen_ms, event_id) tuple, so equal
# timestamps break ties on event_id deterministically (API_V1.md §8.6 — "by
# last_seen_at, tie-break event_id"). The larger event_id wins, matching the
# stable hex ordering the rest of the API uses. The same tuple key resolves the
# battery (latest PRESENCE) and location (latest located event) sub-picks so the
# whole row is deterministic.
def presence(conn: sqlite3.Connection,
             field_id_hex: Optional[str] = None) -> list[dict[str, Any]]:
    fclause, fparams = _field_clause(field_id_hex)
    extra = f" AND {fclause}" if fclause else ""
    rows = conn.execute(
        "SELECT event_id, event_type, last_seen_at, source_node_id, anon8, "
        "lat_1e7, lng_1e7, acc_m, payload_json FROM events "
        f"WHERE anon8 IS NOT NULL{extra}", fparams
    )
    agg: dict[str, dict[str, Any]] = {}
    for r in rows:
        anon8 = r["anon8"]
        ms = iso_to_ms(r["last_seen_at"])
        key = (ms, r["event_id"])
        a = agg.setdefault(anon8, {
            "anon8": anon8, "last_seen_ms": -1, "last_node": None,
            "battery": None, "lat_1e7": None, "lng_1e7": None, "acc_m": None,
            "_seen_key": (-1, ""), "_battery_key": (-1, ""),
            "_loc_key": (-1, ""),
        })
        if key > a["_seen_key"]:
            a["_seen_key"] = key
            a["last_seen_ms"] = ms  # == max(ms): event_id is only the tie-break
            a["last_node"] = r["source_node_id"]
        if r["event_type"] == "PRESENCE" and key > a["_battery_key"]:
            a["_battery_key"] = key
            a["battery"] = _payload(r["payload_json"]).get("battery")
        if r["lat_1e7"] is not None and key > a["_loc_key"]:
            a["_loc_key"] = key
            a["lat_1e7"] = r["lat_1e7"]
            a["lng_1e7"] = r["lng_1e7"]
            a["acc_m"] = r["acc_m"]
    out = [{k: v for k, v in a.items() if not k.startswith("_")}
           for a in agg.values()]
    out.sort(key=lambda p: (-p["last_seen_ms"], p["anon8"]))
    return out


# ── nodes (API_V1.md §8.7) ───────────────────────────────────────────────────
def nodes(conn: sqlite3.Connection, now_ms: int, *,
          heartbeat_interval_ms: int, stale_factor: int,
          field_id_hex: Optional[str] = None) -> list[dict[str, Any]]:
    fclause, fparams = _field_clause(field_id_hex)
    extra = f" AND {fclause}" if fclause else ""
    rows = conn.execute(
        "SELECT event_id, source_node_id, last_seen_at, payload_json FROM events "
        f"WHERE event_type = 'HEARTBEAT'{extra}", fparams
    )
    # latest HEARTBEAT per node by (last_seen_ms, event_id): equal timestamps
    # break ties on event_id deterministically (API_V1.md §8.7), larger wins.
    latest: dict[str, tuple[tuple[int, str], str]] = {}
    for r in rows:
        ms = iso_to_ms(r["last_seen_at"])
        nid = r["source_node_id"]
        key = (ms, r["event_id"])
        cur = latest.get(nid)
        if cur is None or key > cur[0]:
            latest[nid] = (key, r["payload_json"])
    threshold = stale_factor * heartbeat_interval_ms
    out = []
    for nid, ((ms, _evid), payload_json) in latest.items():
        p = _payload(payload_json)
        out.append({
            "node_id": nid,
            "last_heartbeat_ms": ms,
            "battery": p.get("battery"),
            "solar": p.get("solar"),
            "uptime_h": p.get("uptime_h"),
            "queue_depth": p.get("queue"),
            "storage_pct": p.get("storage_pct"),
            "fw": p.get("fw"),
            "stale": (now_ms - ms) > threshold,
        })
    out.sort(key=lambda n: (not n["stale"], n["node_id"]))  # stale first
    return out


# ── export (API_V1.md §8.8 / §8.9) ───────────────────────────────────────────
def export_csv_text(events: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for o in events:
        writer.writerow([
            o["event_id"], o["event_type"], o["priority"],
            o["first_seen_ms"], o["last_seen_ms"], o["source_node"],
            o["last_hop"],
            "" if o["anon8"] is None else o["anon8"],
            "" if o["safety_state"] is None else o["safety_state"],
            "" if o["safety_label"] is None else o["safety_label"],
            "" if o["lat_1e7"] is None else o["lat_1e7"],
            "" if o["lng_1e7"] is None else o["lng_1e7"],
            "" if o["acc_m"] is None else o["acc_m"],
            json.dumps(o["payload"], sort_keys=True),
        ])
    return buf.getvalue()


# ── sos_acks (C2-additive audit table — API_V1.md §7.6) ──────────────────────
def ensure_sos_acks(conn: sqlite3.Connection) -> None:
    """Create the additive audit table if absent. Idempotent; touches no B4 table."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sos_acks (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id  TEXT NOT NULL,
            acked_at  TEXT NOT NULL,
            note      TEXT
        )
        """
    )
    conn.commit()


def sos_event_exists(conn: sqlite3.Connection, event_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM events WHERE event_id = ? AND event_type = 'SOS'",
        (event_id,),
    ).fetchone() is not None


def insert_sos_ack(conn: sqlite3.Connection, event_id: str,
                   note: Optional[str]) -> tuple[int, str]:
    """Append one audit row; returns (ack_id, acked_at_iso). Never on wire."""
    acked_at = db.now_iso()
    cur = conn.execute(
        "INSERT INTO sos_acks (event_id, acked_at, note) VALUES (?, ?, ?)",
        (event_id, acked_at, note),
    )
    conn.commit()
    return int(cur.lastrowid), acked_at
