"""B4 ingest: real LORA-WIRE frames -> SQLite, with real verification.

Proves the §6 B4 红线: a frame that fails verification (mac/crc/ttl/replay/
unknown-field/garbage) is logged in `packet_logs` with the real
`security_check_status` and is NEVER upserted into `events`. Only fully verified
EVENT frames become canonical rows, with the §5 compact columns decoded.
"""

from __future__ import annotations

import secrets
import sqlite3
import unittest

import _corpus
from ignirelay_gateway import keys, wire
from ignirelay_gateway.db import ingest_frame, init_db


def _reseal_for(secret: bytes, base_frame_hex: str, *,
                event_id: bytes | None = None) -> str:
    """Re-seal a decoded frame's params for a DIFFERENT field `secret` (verifies
    `ok` against that field only), optionally overriding event_id. Used to model
    a second field re-using an event_id (scope-collision) or a distinct legacy
    row for another field."""
    p = wire.verify_lora_frame(
        bytes.fromhex(base_frame_hex),
        lora_mac_key=_corpus.test_field().lora_mac_key).parsed
    lf = wire.LoraField.from_secret(secret)
    return wire.encode_event_frame(
        lora_mac_key=lf.lora_mac_key, flags=p.flags, field_tag=lf.field_tag,
        src_node=p.src_node, packet_seq=p.packet_seq, ttl=p.ttl,
        event_id=p.event_id if event_id is None else event_id,
        event_type=p.event_type, priority=p.priority, hlc_ms=p.hlc_ms,
        hlc_counter=p.hlc_counter, payload=p.payload).hex()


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

    def test_legacy_null_scope_backfilled_on_verified_duplicate(self) -> None:
        # §必修2: a legacy row (NULL scope) that is re-seen by a REAL verified
        # duplicate gets its scope filled from THIS frame's matched field.
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, self.fields, _rec(v["frame_hex"]))       # store
        self.conn.execute("UPDATE events SET field_id_hex = NULL")       # legacy
        self.conn.commit()
        r = ingest_frame(self.conn, self.fields, _rec(v["frame_hex"], hop="NodeC"))
        self.assertEqual(r.action, "dedupe")                            # verdict same
        self.assertEqual(
            self.conn.execute("SELECT field_id_hex FROM events").fetchone()[0],
            keys.derive_field_id(_corpus.test_field_secret()).hex())

    def test_scope_collision_keeps_first_canonical_and_logs(self) -> None:
        # §必修2: a same-event_id frame that verifies for a DIFFERENT field must
        # NOT move the canonical event between fields; keep the first, log it.
        A = _corpus.test_field()
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, self.fields, _rec(v["frame_hex"]))       # scope A
        secretB = secrets.token_bytes(32)
        B = wire.LoraField.from_secret(secretB)
        b_frame = _reseal_for(secretB, v["frame_hex"])                   # same event_id
        with self.assertLogs("ignirelay.gateway.db", level="WARNING") as cm:
            r = ingest_frame(self.conn, {A.field_tag: A, B.field_tag: B},
                             _rec(b_frame))
        self.assertEqual(r.action, "dedupe")
        self.assertEqual(                                               # A kept, not B
            self.conn.execute("SELECT field_id_hex FROM events").fetchone()[0],
            A.field_id.hex())
        self.assertTrue(any("b4_scope_collision" in line for line in cm.output))

    def test_cross_field_duplicate_never_repairs_null_scope(self) -> None:
        # §必修1 (E5-follow-up-3): a frame re-using a canonical event_id under a
        # DIFFERENT field key verifies fine for THAT key, but the stored canonical
        # payload still belongs to the ORIGINAL field. Repairing a legacy NULL
        # scope from this frame's matched field would launder field A's SOS into
        # field B's cloud scope. The event's OWN prior `ok` provenance (tag A)
        # disagrees with the incoming matched field (B) → scope stays NULL, the
        # canonical payload is untouched, skip logged with matched-tag-mismatch.
        A = _corpus.test_field()
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, {A.field_tag: A}, _rec(v["frame_hex"]))   # store A
        self.conn.execute("UPDATE events SET field_id_hex = NULL")        # legacy
        self.conn.commit()
        before = self.conn.execute("SELECT payload_json FROM events").fetchone()[0]

        secretB = secrets.token_bytes(32)
        B = wire.LoraField.from_secret(secretB)                           # now-hosted
        b_frame = _reseal_for(secretB, v["frame_hex"])                    # same event_id
        with self.assertLogs("ignirelay.gateway.db", level="WARNING") as cm:
            r = ingest_frame(self.conn, {B.field_tag: B}, _rec(b_frame))
        self.assertEqual(r.action, "dedupe")
        row = self.conn.execute(
            "SELECT field_id_hex, payload_json FROM events").fetchone()
        self.assertIsNone(row["field_id_hex"])                           # NOT laundered
        self.assertEqual(row["payload_json"], before)                   # payload intact
        self.assertTrue(any("b4_scope_repair_skip" in ln
                            and "matched-tag-mismatch" in ln for ln in cm.output))

    def test_duplicate_wont_repair_scope_from_unparseable_history(self) -> None:
        # §必修1: if the canonical event's stored `ok` provenance is unreadable
        # (blank/garbled raw frame), its true field cannot be proven — a verified
        # duplicate must NOT repair the NULL scope by trusting this frame.
        A = _corpus.test_field()
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, {A.field_tag: A}, _rec(v["frame_hex"]))   # store A
        self.conn.execute("UPDATE events SET field_id_hex = NULL")
        self.conn.execute("UPDATE packet_logs SET raw_frame_hex = '' "
                          "WHERE security_check_status = 'ok'")           # corrupt
        self.conn.commit()
        with self.assertLogs("ignirelay.gateway.db", level="WARNING") as cm:
            r = ingest_frame(self.conn, {A.field_tag: A},
                             _rec(v["frame_hex"], hop="NodeC"))
        self.assertEqual(r.action, "dedupe")
        self.assertIsNone(
            self.conn.execute("SELECT field_id_hex FROM events").fetchone()[0])
        self.assertTrue(any("b4_scope_repair_skip" in ln
                            and "unparseable-frame" in ln for ln in cm.output))

    def test_duplicate_wont_repair_scope_from_conflicting_history(self) -> None:
        # §必修1: if the canonical event carries `ok` provenance for TWO different
        # field_tags, its field is ambiguous — a verified duplicate leaves NULL.
        A = _corpus.test_field()
        v = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")
        ingest_frame(self.conn, {A.field_tag: A}, _rec(v["frame_hex"]))   # ok tag A
        secretB = secrets.token_bytes(32)
        b_frame = _reseal_for(secretB, v["frame_hex"])                    # same id, tag B
        event_id = self.conn.execute("SELECT event_id FROM events").fetchone()[0]
        self.conn.execute(                       # fabricate a 2nd ok sighting (tag B)
            "INSERT INTO packet_logs (event_id, packet_seq, received_at, src, dst, "
            "last_hop_node_id, priority, ttl, security_check_status, "
            "security_check_reason, raw_frame_hex, action, reason) "
            "VALUES (?,0,?,?,?,?,?,0,'ok','accepted',?,'dedupe','event-id-seen')",
            (event_id, "2026-07-13T00:00:00+00:00", "NodeB", "Gateway", "NodeB",
             "SOS_RED", b_frame))
        self.conn.execute("UPDATE events SET field_id_hex = NULL")
        self.conn.commit()
        with self.assertLogs("ignirelay.gateway.db", level="WARNING") as cm:
            r = ingest_frame(self.conn, {A.field_tag: A},
                             _rec(v["frame_hex"], hop="NodeC"))
        self.assertEqual(r.action, "dedupe")
        self.assertIsNone(
            self.conn.execute("SELECT field_id_hex FROM events").fetchone()[0])
        self.assertTrue(any("b4_scope_repair_skip" in ln
                            and "historical-tag-conflict" in ln for ln in cm.output))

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
