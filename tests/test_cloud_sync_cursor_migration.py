"""E5 additive migration — the persistent `cloud_sync_cursor` table.

Master plan E5 forbids an in-memory cursor (restart ⇒ full re-send) and requires
any new sequence/outbox table to be an ADDITIVE migration with a migration test.
This proves `ensure_sync_schema` adds the table to a pre-E5 (B4-only) database
without disturbing existing data, is idempotent, and is isolated per (cloud
target, field)."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloudsync, db


class CursorMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.conn = db.connect(Path(self._tmp.name) / "gw.sqlite")
        db.init_db(self.conn)   # a pre-E5 B4 schema: events/routes/packets only

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def _has_table(self, name: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (name,)).fetchone() is not None

    def test_table_absent_before_and_added_by_ensure(self) -> None:
        self.assertFalse(self._has_table("cloud_sync_cursor"))
        cloudsync.ensure_sync_schema(self.conn)
        self.assertTrue(self._has_table("cloud_sync_cursor"))

    def test_additive_preserves_existing_b4_data(self) -> None:
        self.conn.execute(
            """INSERT INTO events (event_id, event_type, priority, first_seen_at,
               last_seen_at, source_node_id, last_hop_node_id, payload_json)
               VALUES (?, 'SOS', 'SOS_RED', ?, ?, 'node-1', 'NodeB', '{}')""",
            ("f" * 32, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"))
        self.conn.commit()
        cloudsync.ensure_sync_schema(self.conn)
        # the B4 row is untouched by the additive migration.
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events")
                         .fetchone()[0], 1)

    def test_idempotent(self) -> None:
        cloudsync.ensure_sync_schema(self.conn)
        cloudsync.ensure_sync_schema(self.conn)   # no error on re-run
        self.assertTrue(self._has_table("cloud_sync_cursor"))

    def test_default_cursor_is_zero_then_persists(self) -> None:
        cloudsync.ensure_sync_schema(self.conn)
        self.assertEqual(cloudsync.read_cursor(self.conn, "https://c", "ab"), 0)
        cloudsync.write_cursor(self.conn, "https://c", "ab", 42, 111)
        self.assertEqual(cloudsync.read_cursor(self.conn, "https://c", "ab"), 42)

    def test_cursor_isolated_per_target_and_field(self) -> None:
        cloudsync.ensure_sync_schema(self.conn)
        cloudsync.write_cursor(self.conn, "https://c1", "field-a", 5, 1)
        cloudsync.write_cursor(self.conn, "https://c1", "field-b", 9, 1)
        cloudsync.write_cursor(self.conn, "https://c2", "field-a", 7, 1)
        self.assertEqual(cloudsync.read_cursor(self.conn, "https://c1", "field-a"), 5)
        self.assertEqual(cloudsync.read_cursor(self.conn, "https://c1", "field-b"), 9)
        self.assertEqual(cloudsync.read_cursor(self.conn, "https://c2", "field-a"), 7)


if __name__ == "__main__":
    unittest.main()
