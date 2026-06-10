from __future__ import annotations

import csv
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_DB = Path("data/gateway.sqlite")


@dataclass
class FakePacket:
    event_id: str
    event_type: str
    priority: str
    source_node_id: str
    last_hop_node_id: str
    packet_seq: int
    src: str
    dst: str
    ttl: int
    payload_json: dict[str, Any]
    observed_at_ms: int | None = None
    expires_at_ms: int | None = None
    replay_epoch: str | None = None
    security_placeholder: str = "TODO_SECURITY_CONTRACT_PLACEHOLDER"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FakePacket":
        return cls(
            event_id=str(raw["event_id"]),
            event_type=str(raw["event_type"]),
            priority=str(raw["priority"]),
            source_node_id=str(raw["source_node_id"]),
            last_hop_node_id=str(raw["last_hop_node_id"]),
            packet_seq=int(raw.get("packet_seq", 0)),
            src=str(raw.get("src", "")),
            dst=str(raw.get("dst", "Gateway")),
            ttl=int(raw.get("ttl", 0)),
            payload_json=dict(raw.get("payload_json", {})),
            observed_at_ms=_optional_int(raw.get("observed_at_ms")),
            expires_at_ms=_optional_int(raw.get("expires_at_ms")),
            replay_epoch=_optional_str(raw.get("replay_epoch")),
            security_placeholder=str(
                raw.get("security_placeholder", "TODO_SECURITY_CONTRACT_PLACEHOLDER")
            ),
        )


def _optional_int(value: Any) -> int | None:
    return None if value is None else int(value)


def _optional_str(value: Any) -> str | None:
    return None if value is None else str(value)


def connect(path: Path = DEFAULT_DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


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
            payload_json TEXT NOT NULL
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
            expires_at_ms INTEGER,
            replay_epoch TEXT,
            security_check_status TEXT NOT NULL,
            security_check_reason TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL
        );
        """
    )
    conn.commit()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def classify_packet(conn: sqlite3.Connection, packet: FakePacket) -> tuple[str, str]:
    if packet.ttl <= 0:
        return "drop_expired", "ttl_expired_placeholder"

    existing = conn.execute(
        "SELECT event_id FROM events WHERE event_id = ?",
        (packet.event_id,),
    ).fetchone()
    if existing:
        if packet.replay_epoch:
            return "dedupe", "replayed_valid_packet_placeholder"
        return "dedupe", "event_id_seen"
    return "store", "canonical_event"


def ingest_packet(conn: sqlite3.Connection, packet: FakePacket) -> str:
    seen_at = now_iso()
    raw_json = json.dumps(packet.__dict__, sort_keys=True)
    payload_json = json.dumps(packet.payload_json, sort_keys=True)
    action, reason = classify_packet(conn, packet)

    if action == "store":
        conn.execute(
            """
            INSERT INTO events (
                event_id, event_type, priority, first_seen_at,
                last_seen_at, source_node_id, last_hop_node_id,
                expires_at_ms, replay_epoch, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                packet.event_id,
                packet.event_type,
                packet.priority,
                seen_at,
                seen_at,
                packet.source_node_id,
                packet.last_hop_node_id,
                packet.expires_at_ms,
                packet.replay_epoch,
                payload_json,
            ),
        )
    elif action == "dedupe":
        conn.execute(
            """
            UPDATE events
            SET last_seen_at = ?, last_hop_node_id = ?
            WHERE event_id = ?
            """,
            (seen_at, packet.last_hop_node_id, packet.event_id),
        )

    if action in {"store", "dedupe"}:
        conn.execute(
            """
            INSERT INTO event_routes (
                event_id, seen_at, src, dst, hop_node_id, packet_seq,
                action, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                packet.event_id,
                seen_at,
                packet.src,
                packet.dst,
                packet.last_hop_node_id,
                packet.packet_seq,
                action,
                reason,
            ),
        )

    conn.execute(
        """
        INSERT INTO packet_logs (
            event_id, packet_seq, received_at, src, dst,
            last_hop_node_id, priority, ttl, expires_at_ms, replay_epoch,
            security_check_status, security_check_reason, raw_json, action, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            packet.event_id,
            packet.packet_seq,
            seen_at,
            packet.src,
            packet.dst,
            packet.last_hop_node_id,
            packet.priority,
            packet.ttl,
            packet.expires_at_ms,
            packet.replay_epoch,
            "placeholder",
            packet.security_placeholder,
            raw_json,
            action,
            reason,
        ),
    )
    conn.commit()
    return action


def ingest_jsonl(conn: sqlite3.Connection, path: Path) -> list[str]:
    actions = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        actions.append(ingest_packet(conn, FakePacket.from_dict(json.loads(line))))
    return actions


def list_events(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT event_id, event_type, priority, first_seen_at,
               last_seen_at, source_node_id, last_hop_node_id,
               expires_at_ms, replay_epoch, payload_json
        FROM events
        ORDER BY first_seen_at, event_id
        """
    ).fetchall()
    return [dict(row) for row in rows]


def export_events(conn: sqlite3.Connection, json_path: Path, csv_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    events = list_events(conn)
    json_path.write_text(json.dumps(events, indent=2, sort_keys=True), encoding="utf-8")

    fieldnames = [
        "event_id",
        "event_type",
        "priority",
        "first_seen_at",
        "last_seen_at",
        "source_node_id",
        "last_hop_node_id",
        "expires_at_ms",
        "replay_epoch",
        "payload_json",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)
