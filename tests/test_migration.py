"""B4 schema migration: an existing (pre-B4) DB upgrades in place.

A pre-B4 `events` table lacks the compact columns and a pre-B4 `packet_logs`
carries the placeholder `raw_json` column. `migrate()` must add the new `events`
columns (preserving existing rows) and rebuild `packet_logs` to the real-frame
shape, idempotently — and ingest must work afterwards.
"""

from __future__ import annotations

import sqlite3
import unittest

import _corpus
from ignirelay_gateway.db import (
    _table_columns,
    ingest_frame,
    init_db,
    migrate,
)

_PRE_B4_SCHEMA = """
CREATE TABLE events (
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
CREATE TABLE event_routes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    hop_node_id TEXT NOT NULL,
    packet_seq INTEGER NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL
);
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
    expires_at_ms INTEGER,
    replay_epoch TEXT,
    security_check_status TEXT NOT NULL,
    security_check_reason TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL
);
"""

_NEW_COLUMNS = {"anon8", "safety_state", "lat_1e7", "lng_1e7", "acc_m"}


def _pre_b4_conn(tc: unittest.TestCase) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    tc.addCleanup(conn.close)   # close the in-memory conn (no ResourceWarning)
    conn.executescript(_PRE_B4_SCHEMA)
    conn.execute(
        "INSERT INTO events (event_id, event_type, priority, first_seen_at, "
        "last_seen_at, source_node_id, last_hop_node_id, payload_json) "
        "VALUES ('legacy-1','SOS','P0','t0','t0','NodeA','NodeB','{\"x\":1}')"
    )
    conn.commit()
    return conn


class MigrationTests(unittest.TestCase):
    def test_old_events_table_gains_new_columns_preserving_rows(self) -> None:
        conn = _pre_b4_conn(self)
        self.assertFalse(_NEW_COLUMNS & _table_columns(conn, "events"))

        applied = migrate(conn)
        self.assertTrue(_NEW_COLUMNS <= _table_columns(conn, "events"))
        self.assertTrue(any("events." in a for a in applied))

        row = conn.execute(
            "SELECT * FROM events WHERE event_id='legacy-1'").fetchone()
        self.assertEqual(row["event_type"], "SOS")      # preserved
        self.assertIsNone(row["anon8"])                 # new column NULL

    def test_packet_logs_rebuilt_to_real_frame_shape(self) -> None:
        conn = _pre_b4_conn(self)
        self.assertIn("raw_json", _table_columns(conn, "packet_logs"))
        migrate(conn)
        cols = _table_columns(conn, "packet_logs")
        self.assertIn("raw_frame_hex", cols)
        self.assertNotIn("raw_json", cols)

    def test_migrate_is_idempotent(self) -> None:
        conn = _pre_b4_conn(self)
        migrate(conn)
        self.assertEqual(migrate(conn), [])  # second pass is a no-op

    def test_ingest_works_after_migration(self) -> None:
        conn = _pre_b4_conn(self)
        init_db(conn)  # creates missing pieces + migrate
        frame = _corpus.frame_by_name("presence_flags00_ttl1")["frame_hex"]
        r = ingest_frame(conn, _corpus.test_fields_by_tag(),
                         {"frame_hex": frame, "last_hop_node_id": "NodeB"})
        self.assertEqual(r.action, "store")
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)  # legacy + new


if __name__ == "__main__":
    unittest.main()
