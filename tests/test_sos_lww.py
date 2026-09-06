"""W3 F11: sos_active uses author HLC, not first_seen_at."""
from __future__ import annotations

import itertools
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ignirelay_gateway import apistore, db


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()


class SosLwwTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.conn = db.connect(self.tmp / "gw.sqlite")
        db.init_db(self.conn)

    def tearDown(self) -> None:
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _insert(self, event_id: str, safety: int, created_ms: int | None,
                first_seen_ms: int, *, counter: int | None = 0,
                field: str = "aa" * 16, anon: str = "bb" * 8,
                author_subject: str | None = None,
                last_seen_ms: int | None = None) -> None:
        if author_subject is None:
            author_subject = "ak:" + "ab" * 32
        last_iso = _iso(last_seen_ms if last_seen_ms is not None else first_seen_ms)
        self.conn.execute(
            """
            INSERT INTO events (
                event_id, event_type, priority, first_seen_at, last_seen_at,
                source_node_id, last_hop_node_id, expires_at_ms, replay_epoch,
                payload_json, anon8, safety_state, lat_1e7, lng_1e7, acc_m,
                field_id_hex, created_ms, created_counter, author_subject
            ) VALUES (?, 'SOS', 'SOS_RED', ?, ?, 'n', 'n', NULL, NULL,
                      '{}', ?, ?, NULL, NULL, NULL, ?, ?, ?, ?)
            """,
            (event_id, _iso(first_seen_ms), last_iso,
             anon, safety, field, created_ms, counter, author_subject),
        )
        self.conn.commit()

    def _prove(self, field: str, pub: str, anon: str, now: int) -> None:
        from ignirelay_gateway import cloudstore
        cloudstore.init_cloud_schema(self.conn)
        self.conn.execute(
            "INSERT INTO roster (field_id_hex, author_pubkey_hex, anon8, role, "
            "joined_ms, member_token_sha256, proof_version) "
            "VALUES (?, ?, ?, 'member', ?, 't', 1)",
            (field, pub, anon, now),
        )
        self.conn.commit()

    def test_older_safe_arriving_later_does_not_clear_newer_sos(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 4, created_ms=now, first_seen_ms=now)
        self._insert("22" * 16, 1, created_ms=now - 60_000,
                     first_seen_ms=now + 60_000)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_newer_safe_clears_older_sos(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(active, [])

    def test_same_author_new_anon8_safe_clears_prior_sos(self) -> None:
        now = 1_780_000_000_000
        author = "ak:" + "cd" * 32
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon="aa" * 8, author_subject=author)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon="ff" * 8, author_subject=author)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(active, [])

    def test_lan_event_object_round_trips_hlc_to_cloud_store(self) -> None:
        from ignirelay_gateway import cloudstore

        now = 1_780_000_000_000
        field = "aa" * 16
        self._insert("11" * 16, 4, created_ms=now, first_seen_ms=now,
                     counter=3)
        self._insert("22" * 16, 1, created_ms=now - 60_000,
                     first_seen_ms=now + 60_000, counter=1)
        lan_active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(len(lan_active), 1)
        self.assertEqual(lan_active[0]["safety_state"], 4)

        events = apistore.filtered_events(self.conn, type_="SOS",
                                          field_id_hex=field)
        self.assertTrue(all(e["created_ms"] is not None for e in events))
        self.assertTrue(all(e["author_subject"] for e in events))

        cloud_tmp = Path(tempfile.mkdtemp())
        try:
            cloud_conn = db.connect(cloud_tmp / "cloud.sqlite")
            db.init_db(cloud_conn)
            for obj in events:
                err = cloudstore.validate_gateway_event(obj)
                self.assertIsNone(err, err)
                cloudstore.store_gateway_event(cloud_conn, field, obj,
                                               _iso(now))
            cloud_active = apistore.sos_active(cloud_conn, now, field)
            self.assertEqual(
                [(a["event_id"], a["safety_state"]) for a in lan_active],
                [(a["event_id"], a["safety_state"]) for a in cloud_active],
            )
            stored = cloud_conn.execute(
                "SELECT created_ms, created_counter, author_subject "
                "FROM events ORDER BY event_id"
            ).fetchall()
            self.assertTrue(all(r["created_ms"] is not None for r in stored))
            cloud_conn.close()
        finally:
            shutil.rmtree(cloud_tmp, ignore_errors=True)

    def test_compact_then_envelope_safe_same_joined_member(self) -> None:
        now = 1_780_000_000_000
        field = "aa" * 16
        pub = "ab" * 32
        anon = "cd" * 8
        self._prove(field, pub, anon, now)
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon=anon, author_subject="a8:" + anon)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon=anon, author_subject="ak:" + pub)
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(active, [])

    def test_envelope_then_compact_safe_same_joined_member(self) -> None:
        now = 1_780_000_000_000
        field = "aa" * 16
        pub = "ab" * 32
        anon = "cd" * 8
        self._prove(field, pub, anon, now)
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon=anon, author_subject="ak:" + pub)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon=anon, author_subject="a8:" + anon)
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(active, [])

    def test_proof_v0_roster_does_not_correlate(self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        field = "aa" * 16
        pub = "ab" * 32
        anon = "cd" * 8
        self.conn.execute(
            "INSERT INTO roster (field_id_hex, author_pubkey_hex, anon8, role, "
            "joined_ms, member_token_sha256, proof_version) "
            "VALUES (?, ?, ?, 'member', ?, 't', 0)",
            (field, pub, anon, now),
        )
        self.conn.commit()
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon=anon, author_subject="a8:" + anon)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon=anon, author_subject="ak:" + pub)
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_presence_stolen_anon_does_not_bind_or_resolve(self) -> None:
        now = 1_780_000_000_000
        field = "aa" * 16
        attacker = "aa" * 32
        victim_anon = "11" * 8
        attacker_anon = "22" * 8
        self._prove(field, attacker, attacker_anon, now)
        self.conn.execute(
            """
            INSERT INTO events (
                event_id, event_type, priority, first_seen_at, last_seen_at,
                source_node_id, last_hop_node_id, expires_at_ms, replay_epoch,
                payload_json, anon8, safety_state, lat_1e7, lng_1e7, acc_m,
                field_id_hex, created_ms, created_counter, author_subject
            ) VALUES (?, 'PRESENCE', 'NORMAL', ?, ?, 'n', 'n', NULL, NULL,
                      '{}', ?, NULL, NULL, NULL, NULL, ?, ?, 0, ?)
            """,
            ("33" * 16, _iso(now), _iso(now), victim_anon, field, now,
             "ak:" + attacker),
        )
        self.conn.commit()
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon=victim_anon, author_subject="a8:" + victim_anon)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon=attacker_anon, author_subject="ak:" + attacker)
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["anon8"], victim_anon)

    def test_unknown_field_does_not_correlate(self) -> None:
        now = 1_780_000_000_000
        field = "aa" * 16
        pub = "ab" * 32
        anon = "cd" * 8
        self._prove(field, pub, anon, now)
        subj = db.trusted_author_subject(self.conn, None, "a8:" + anon, anon)
        self.assertEqual(subj, "a8:" + anon)

    def test_conflicting_proof_v1_rows_do_not_pick_limit_1(self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        field = "aa" * 16
        anon = "cd" * 8
        self.conn.execute("DROP INDEX IF EXISTS roster_proof_v1_anon8")
        for pub in ("aa" * 32, "bb" * 32):
            self.conn.execute(
                "INSERT INTO roster (field_id_hex, author_pubkey_hex, anon8, "
                "role, joined_ms, member_token_sha256, proof_version) "
                "VALUES (?, ?, ?, 'member', ?, 't', 1)",
                (field, pub, anon, now),
            )
        self.conn.commit()
        self._insert("11" * 16, 4, created_ms=now - 60_000, first_seen_ms=now,
                     anon=anon, author_subject="a8:" + anon)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1,
                     anon=anon, author_subject="ak:" + "aa" * 32)
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_duplicate_gateway_sync_backfills_hlc(self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        field = "aa" * 16
        eid = "33" * 16
        base = {
            "event_id": eid,
            "event_type": "SOS",
            "priority": "SOS_RED",
            "first_seen_ms": now,
            "last_seen_ms": now,
            "source_node": "n",
            "last_hop": "n",
            "anon8": "ee" * 8,
            "safety_state": 1,
            "safety_label": "safe",
            "lat_1e7": None,
            "lng_1e7": None,
            "acc_m": None,
            "payload": {},
        }
        err = cloudstore.validate_gateway_event(base)
        self.assertIsNone(err, err)
        st, _ = cloudstore.store_gateway_event(
            self.conn, field, base, _iso(now))
        self.assertEqual(st, "accepted")
        row = self.conn.execute(
            "SELECT created_ms FROM events WHERE event_id = ?", (eid,)
        ).fetchone()
        self.assertIsNone(row["created_ms"])

        upgraded = dict(base)
        upgraded["created_ms"] = now
        upgraded["created_counter"] = 2
        upgraded["author_subject"] = "ak:" + "ab" * 32
        upgraded["last_seen_ms"] = now + 10
        st, _ = cloudstore.store_gateway_event(
            self.conn, field, upgraded, _iso(now + 10))
        self.assertEqual(st, "duplicate")
        row = self.conn.execute(
            "SELECT created_ms, created_counter, author_subject "
            "FROM events WHERE event_id = ?", (eid,)
        ).fetchone()
        self.assertEqual(row["created_ms"], now)
        self.assertEqual(row["created_counter"], 2)
        self.assertEqual(row["author_subject"], upgraded["author_subject"])

        self._insert("44" * 16, 4, created_ms=now + 1, first_seen_ms=now + 1,
                     anon="ee" * 8, author_subject=upgraded["author_subject"])
        active = apistore.sos_active(self.conn, now + 1, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_null_hlc_safe_does_not_resolve_known_sos(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 1, created_ms=None, first_seen_ms=now,
                     counter=None)
        self._insert("22" * 16, 4, created_ms=now, first_seen_ms=now + 1)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_unknown_sos_known_safe_does_not_resolve(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now,
                     counter=None)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_known_safe_then_unknown_sos_stays_active(self) -> None:
        now = 1_780_000_000_000
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now)
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now + 1,
                     counter=None)
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_unknown_sos_known_safe_sighting_update_does_not_resolve(self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        field = "aa" * 16
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now,
                     counter=None)
        safe = {
            "event_id": "22" * 16,
            "event_type": "SOS",
            "priority": "STATUS",
            "first_seen_ms": now + 1,
            "last_seen_ms": now + 1,
            "source_node": "n",
            "last_hop": "n",
            "anon8": "bb" * 8,
            "safety_state": 1,
            "safety_label": "safe",
            "lat_1e7": None,
            "lng_1e7": None,
            "acc_m": None,
            "payload": {},
            "created_ms": now + 1,
            "created_counter": 0,
            "author_subject": "ak:" + "ab" * 32,
        }
        cloudstore.store_gateway_event(self.conn, field, safe, _iso(now + 1))
        upgraded = dict(safe)
        upgraded["last_seen_ms"] = now + 10_000
        cloudstore.store_gateway_event(
            self.conn, field, upgraded, _iso(now + 10_000))
        active = apistore.sos_active(self.conn, now + 10_000, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_unknown_sos_resolves_only_after_older_hlc_backfill(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now,
                     counter=None)
        self._insert("22" * 16, 1, created_ms=now, first_seen_ms=now + 1)
        self.assertEqual(len(apistore.sos_active(self.conn, now, "aa" * 16)), 1)
        self.conn.execute(
            "UPDATE events SET created_ms = ?, created_counter = 0 "
            "WHERE event_id = ?", (now - 60_000, "11" * 16))
        self.conn.commit()
        self.assertEqual(apistore.sos_active(self.conn, now, "aa" * 16), [])
        self.conn.execute(
            "UPDATE events SET created_ms = ? WHERE event_id = ?",
            (now + 2, "11" * 16))
        self.conn.commit()
        active = apistore.sos_active(self.conn, now, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_both_unknown_hlc_later_safe_does_not_resolve(self) -> None:
        now = 1_780_000_000_000
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now,
                     counter=None)
        self._insert("22" * 16, 1, created_ms=None,
                     first_seen_ms=now + 60_000, counter=None,
                     last_seen_ms=now + 60_000)
        active = apistore.sos_active(self.conn, now + 60_000, "aa" * 16)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_sighting_update_without_hlc_does_not_resolve(self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        field = "aa" * 16
        self._insert("11" * 16, 4, created_ms=None, first_seen_ms=now,
                     counter=None)
        safe = {
            "event_id": "22" * 16,
            "event_type": "SOS",
            "priority": "STATUS",
            "first_seen_ms": now + 1,
            "last_seen_ms": now + 1,
            "source_node": "n",
            "last_hop": "n",
            "anon8": "bb" * 8,
            "safety_state": 1,
            "safety_label": "safe",
            "lat_1e7": None,
            "lng_1e7": None,
            "acc_m": None,
            "payload": {},
        }
        cloudstore.store_gateway_event(self.conn, field, safe, _iso(now + 1))
        upgraded = dict(safe)
        upgraded["last_seen_ms"] = now + 10_000
        cloudstore.store_gateway_event(
            self.conn, field, upgraded, _iso(now + 10_000))
        active = apistore.sos_active(self.conn, now + 10_000, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["safety_state"], 4)

    def test_dated_pair_cannot_evict_unknown_sos_all_id_orders(self) -> None:
        now = 1_780_000_000_000
        t1, t2 = now - 60_000, now
        ids = ["11" * 16, "22" * 16, "33" * 16]
        for u_id, k_id, s_id in itertools.permutations(ids):
            self.conn.execute("DELETE FROM events")
            self.conn.commit()
            self._insert(u_id, 4, created_ms=None, first_seen_ms=now,
                         counter=None)
            self._insert(k_id, 4, created_ms=t1, first_seen_ms=now + 1)
            self._insert(s_id, 1, created_ms=t2, first_seen_ms=now + 2)
            active = apistore.sos_active(self.conn, now, "aa" * 16)
            self.assertEqual(
                len(active), 1,
                f"U={u_id[:4]} K={k_id[:4]} S={s_id[:4]} cleared unknown SOS",
            )
            self.assertEqual(active[0]["safety_state"], 4)

    def test_dated_pair_cannot_evict_unknown_sos_all_insert_orders(self) -> None:
        now = 1_780_000_000_000
        t1, t2 = now - 60_000, now
        u_id, k_id, s_id = "11" * 16, "22" * 16, "33" * 16

        def add_u() -> None:
            self._insert(u_id, 4, created_ms=None, first_seen_ms=now,
                         counter=None)

        def add_k() -> None:
            self._insert(k_id, 4, created_ms=t1, first_seen_ms=now + 1)

        def add_s() -> None:
            self._insert(s_id, 1, created_ms=t2, first_seen_ms=now + 2)

        for order in itertools.permutations((add_u, add_k, add_s)):
            self.conn.execute("DELETE FROM events")
            self.conn.commit()
            for add in order:
                add()
            active = apistore.sos_active(self.conn, now, "aa" * 16)
            self.assertEqual(len(active), 1)
            self.assertEqual(active[0]["safety_state"], 4)

    def test_unknown_sos_survives_safe_sighting_until_own_hlc_backfill(
            self) -> None:
        from ignirelay_gateway import cloudstore

        cloudstore.init_cloud_schema(self.conn)
        now = 1_780_000_000_000
        t1, t2 = now - 60_000, now
        field = "aa" * 16
        u_id, k_id, s_id = "11" * 16, "22" * 16, "33" * 16
        self._insert(u_id, 4, created_ms=None, first_seen_ms=now, counter=None)
        self._insert(k_id, 4, created_ms=t1, first_seen_ms=now + 1)
        safe = {
            "event_id": s_id,
            "event_type": "SOS",
            "priority": "STATUS",
            "first_seen_ms": now + 2,
            "last_seen_ms": now + 2,
            "source_node": "n",
            "last_hop": "n",
            "anon8": "bb" * 8,
            "safety_state": 1,
            "safety_label": "safe",
            "lat_1e7": None,
            "lng_1e7": None,
            "acc_m": None,
            "payload": {},
            "created_ms": t2,
            "created_counter": 0,
            "author_subject": "ak:" + "ab" * 32,
        }
        cloudstore.store_gateway_event(self.conn, field, safe, _iso(now + 2))
        self.assertEqual(len(apistore.sos_active(self.conn, now, field)), 1)

        sighted = dict(safe)
        sighted["last_seen_ms"] = now + 10_000
        cloudstore.store_gateway_event(
            self.conn, field, sighted, _iso(now + 10_000))
        self.assertEqual(len(apistore.sos_active(self.conn, now, field)), 1)

        newer = dict(safe)
        newer["created_ms"] = t2
        newer["last_seen_ms"] = now + 20_000
        cloudstore.store_gateway_event(
            self.conn, field, newer, _iso(now + 20_000))
        self.assertEqual(len(apistore.sos_active(self.conn, now, field)), 1)

        self.conn.execute(
            "UPDATE events SET created_ms = ?, created_counter = 0 "
            "WHERE event_id = ?", (t2 + 1, u_id))
        self.conn.commit()
        active = apistore.sos_active(self.conn, now, field)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["event_id"], u_id)

        self.conn.execute(
            "UPDATE events SET created_ms = ? WHERE event_id = ?",
            (t1 - 1, u_id))
        self.conn.commit()
        self.assertEqual(apistore.sos_active(self.conn, now, field), [])


if __name__ == "__main__":
    unittest.main()
