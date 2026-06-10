import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway.db import (
    FakePacket,
    export_events,
    ingest_jsonl,
    ingest_packet,
    init_db,
)


class GatewayDedupeTests(unittest.TestCase):
    def test_same_event_id_keeps_one_canonical_event_and_two_logs(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        init_db(conn)
        packet = FakePacket(
            event_id="evt-1",
            event_type="SOS",
            priority="P0",
            source_node_id="NodeA",
            last_hop_node_id="NodeB",
            packet_seq=1,
            src="NodeB",
            dst="Gateway",
            ttl=5,
            payload_json={"contract": "TODO"},
        )
        duplicate = FakePacket(
            **{**packet.__dict__, "packet_seq": 2, "last_hop_node_id": "NodeC", "src": "NodeC"}
        )

        self.assertEqual(ingest_packet(conn, packet), "store")
        self.assertEqual(ingest_packet(conn, duplicate), "dedupe")
        event_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        route_count = conn.execute("SELECT COUNT(*) FROM event_routes").fetchone()[0]
        log_count = conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0]

        self.assertEqual(event_count, 1)
        self.assertEqual(route_count, 2)
        self.assertEqual(log_count, 2)

    def test_expired_packet_logs_without_canonical_event(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        init_db(conn)
        packet = FakePacket(
            event_id="expired-1",
            event_type="PRESENCE",
            priority="P3",
            source_node_id="NodeA",
            last_hop_node_id="NodeB",
            packet_seq=1,
            src="NodeB",
            dst="Gateway",
            ttl=0,
            expires_at_ms=50,
            payload_json={"contract": "TODO"},
        )

        self.assertEqual(ingest_packet(conn, packet), "drop_expired")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0], 1)

    def test_jsonl_ingest_to_sqlite_then_export(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        init_db(conn)
        actions = ingest_jsonl(conn, Path("fake_packets/lab_integration.jsonl"))

        self.assertEqual(actions, ["store", "dedupe", "drop_expired"])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM event_routes").fetchone()[0], 2)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM packet_logs").fetchone()[0], 3)

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "events.json"
            csv_path = Path(tmp) / "events.csv"
            export_events(conn, json_path, csv_path)
            exported = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual([row["event_id"] for row in exported], ["lab-sos-1"])
            self.assertIn("lab-sos-1", csv_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
