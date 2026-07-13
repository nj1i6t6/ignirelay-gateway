"""B4 ingest: real LORA-WIRE frames -> SQLite, with real verification.

Proves the §6 B4 红线: a frame that fails verification (mac/crc/ttl/replay/
unknown-field/garbage) is logged in `packet_logs` with the real
`security_check_status` and is NEVER upserted into `events`. Only fully verified
EVENT frames become canonical rows, with the §5 compact columns decoded.
"""

from __future__ import annotations

import sqlite3
import unittest

import _corpus
from ignirelay_gateway import wire
from ignirelay_gateway.db import ingest_frame, init_db


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def _count(conn, table) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def _rec(frame_hex: str, **kw) -> dict:
    return {"frame_hex": frame_hex, "last_hop_node_id": kw.get("hop", "NodeB"),
            **{k: v for k, v in kw.items() if k != "hop"}}


class IngestVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = _conn()
        self.fields = _corpus.test_fields_by_tag()

    def tearDown(self) -> None:
        self.conn.close()   # in-memory conn: close so no ResourceWarning leaks

    # -- accepted EVENT -> canonical with decoded columns ----------------------
    def test_verified_sos_stored_with_decoded_columns(self) -> None:
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        frame = bytes.fromhex(v["frame_hex"])
        parsed = wire.verify_lora_frame(
            frame, lora_mac_key=_corpus.test_field().lora_mac_key).parsed
        expect = wire.decode_sos(parsed.payload)

        r = ingest_frame(self.conn, self.fields, _rec(v["frame_hex"]))
        self.assertEqual(r.action, "store")
        self.assertEqual(r.security_check_status, "ok")

        row = self.conn.execute("SELECT * FROM events").fetchone()
        self.assertEqual(_count(self.conn, "events"), 1)
        self.assertEqual(row["event_type"], "SOS")
        self.assertEqual(row["priority"], "SOS_RED")
        self.assertEqual(row["anon8"], expect["anon8_hex"])
        self.assertEqual(row["safety_state"], expect["safety"])
        self.assertEqual(row["lat_1e7"], expect["lat_e7"])
        self.assertEqual(row["lng_1e7"], expect["lng_e7"])
        self.assertEqual(row["acc_m"], expect["acc_m"])

    def test_verified_event_scoped_to_public_field_id(self) -> None:
        # E5-follow-up §必修1: a verified canonical row records the public
        # field_id_hex of the hosting field it provably belongs to (additive
        # scope metadata; the verdict/columns above are unchanged). The value is
        # exactly derive_field_id(secret) — the same id the cloud form uses.
        from ignirelay_gateway import keys
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, self.fields, _rec(v["frame_hex"]))
        row = self.conn.execute("SELECT field_id_hex FROM events").fetchone()
        self.assertEqual(row["field_id_hex"],
                         keys.derive_field_id(_corpus.test_field_secret()).hex())

    def test_presence_stored_with_anon8_only(self) -> None:
        v = _corpus.frame_by_name("presence_flags00_ttl1")
        r = ingest_frame(self.conn, self.fields, _rec(v["frame_hex"]))
        self.assertEqual(r.action, "store")
        row = self.conn.execute("SELECT * FROM events").fetchone()
        self.assertIsNotNone(row["anon8"])
        self.assertIsNone(row["safety_state"])
        self.assertIsNone(row["lat_1e7"])

    # -- honest duplicate -> one canonical, many routes ------------------------
    def test_duplicate_frame_one_canonical_two_routes(self) -> None:
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        r1 = ingest_frame(self.conn, self.fields, _rec(v["frame_hex"], hop="NodeB"))
        r2 = ingest_frame(self.conn, self.fields, _rec(v["frame_hex"], hop="NodeC"))
        self.assertEqual(r1.action, "store")
        self.assertEqual(r2.action, "dedupe")
        self.assertEqual(r2.security_check_status, "ok")  # dedupe is NOT a failure
        self.assertEqual(_count(self.conn, "events"), 1)
        self.assertEqual(_count(self.conn, "event_routes"), 2)
        self.assertEqual(_count(self.conn, "packet_logs"), 2)

    # -- verification failures NEVER upsert events -----------------------------
    def _assert_rejected(self, frame_hex, status, *, local_est_ms=None,
                         fields=None) -> None:
        rec = _rec(frame_hex)
        if local_est_ms is not None:
            rec["local_est_ms"] = local_est_ms
        r = ingest_frame(self.conn, fields if fields is not None else self.fields,
                         rec)
        self.assertEqual(r.action, "drop")
        self.assertEqual(r.security_check_status, status)
        self.assertEqual(_count(self.conn, "events"), 0)
        self.assertEqual(_count(self.conn, "event_routes"), 0)
        self.assertEqual(_count(self.conn, "packet_logs"), 1)
        log = self.conn.execute("SELECT * FROM packet_logs").fetchone()
        self.assertEqual(log["security_check_status"], status)

    def test_mac_fail_not_upserted(self) -> None:
        self._assert_rejected(_corpus.negative_by_name("bad_mac")["frame_hex"],
                              "mac_fail")

    def test_crc_fail_not_upserted(self) -> None:
        self._assert_rejected(_corpus.negative_by_name("bad_crc")["frame_hex"],
                              "crc_fail")

    def test_ttl_expired_not_upserted(self) -> None:
        self._assert_rejected(_corpus.negative_by_name("ttl_zero")["frame_hex"],
                              "expired")

    def test_replay_window_not_upserted(self) -> None:
        n = _corpus.negative_by_name("hlc_window_out")
        self._assert_rejected(n["frame_hex"], "replayed",
                              local_est_ms=n["local_est_ms"])

    def test_unknown_field_not_upserted(self) -> None:
        # A structurally-valid frame for a field this gateway does not host.
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        self._assert_rejected(v["frame_hex"], "no_field", fields={})

    def test_invalid_hex_not_upserted(self) -> None:
        self._assert_rejected("zzzz", "malformed")

    def test_truncated_frame_not_upserted(self) -> None:
        self._assert_rejected("1100", "malformed")

    # -- red line: failed frames are absent from events even when mixed in -----
    def test_mixed_stream_only_verified_events_canonical(self) -> None:
        good = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")["frame_hex"]
        bad_mac = _corpus.negative_by_name("bad_mac")["frame_hex"]
        bad_crc = _corpus.negative_by_name("bad_crc")["frame_hex"]
        for hx in (bad_mac, good, bad_crc, good):
            ingest_frame(self.conn, self.fields, _rec(hx))
        # one canonical event, the two failures never made it in
        self.assertEqual(_count(self.conn, "events"), 1)
        self.assertEqual(_count(self.conn, "packet_logs"), 4)
        statuses = {row["security_check_status"] for row in
                    self.conn.execute("SELECT security_check_status FROM packet_logs")}
        self.assertEqual(statuses, {"ok", "mac_fail", "crc_fail"})


if __name__ == "__main__":
    unittest.main()
