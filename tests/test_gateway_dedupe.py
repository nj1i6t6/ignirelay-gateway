"""B4 dedupe / export on REAL LoRa frames.

Upgraded from the pre-B4 placeholder `FakePacket` API (which carried a
`security_placeholder` string) to the frozen B1 LORA-WIRE contract. The behaviours
asserted are the same intent as before — one canonical row per event_id with many
route/log records, and failed frames logged without a canonical event — but now
on real verified frames, so the assertions are strictly stronger (G3a: the old
tested API was a contract placeholder now replaced by the frozen contract; new
assertions are spec-pinned via the App vectors).
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import _corpus
from ignirelay_gateway.db import (
    export_events,
    ingest_frame,
    ingest_frames_jsonl,
    init_db,
)


def _conn(tc: unittest.TestCase) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)
    tc.addCleanup(conn.close)   # close the in-memory conn (no ResourceWarning)
    return conn


class GatewayDedupeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fields = _corpus.test_fields_by_tag()

    def test_same_event_id_keeps_one_canonical_event_and_two_logs(self) -> None:
        conn = _conn(self)
        frame = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")["frame_hex"]
        self.assertEqual(
            ingest_frame(conn, self.fields,
                         {"frame_hex": frame, "last_hop_node_id": "NodeB"}).action,
            "store")
        self.assertEqual(
            ingest_frame(conn, self.fields,
                         {"frame_hex": frame, "last_hop_node_id": "NodeC"}).action,
            "dedupe")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM event_routes").fetchone()[0], 2)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0], 2)

    def test_failed_frame_logs_without_canonical_event(self) -> None:
        conn = _conn(self)
        ttl0 = _corpus.negative_by_name("ttl_zero")["frame_hex"]
        r = ingest_frame(conn, self.fields,
                         {"frame_hex": ttl0, "last_hop_node_id": "NodeB"})
        self.assertEqual(r.action, "drop")
        self.assertEqual(r.security_check_status, "expired")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0], 1)

    def test_jsonl_ingest_to_sqlite_then_export(self) -> None:
        conn = _conn(self)
        results = ingest_frames_jsonl(
            conn, self.fields, Path("fake_packets/lab_integration.jsonl"))
        self.assertEqual([r.action for r in results], ["store", "dedupe", "drop"])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM event_routes").fetchone()[0], 2)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0], 3)

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "events.json"
            csv_path = Path(tmp) / "events.csv"
            export_events(conn, json_path, csv_path)
            exported = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(exported), 1)
            self.assertEqual(exported[0]["event_type"], "SOS")
            # new compact columns are present in the export surface (C-stage).
            for col in ("anon8", "safety_state", "lat_1e7", "lng_1e7", "acc_m"):
                self.assertIn(col, exported[0])
            self.assertIn("anon8", csv_path.read_text(encoding="utf-8"))

    def test_negative_fixture_yields_no_canonical_events(self) -> None:
        conn = _conn(self)
        results = ingest_frames_jsonl(
            conn, self.fields, Path("fake_packets/negative_frames.jsonl"))
        self.assertTrue(all(r.action == "drop" for r in results))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        statuses = {r.security_check_status for r in results}
        # the four required negative classes are all exercised by the fixture
        self.assertEqual(statuses, {"mac_fail", "crc_fail", "expired", "replayed"})


if __name__ == "__main__":
    unittest.main()
