"""E5 gateway → cloud sync CLIENT (cloudsync.py, cloud_api_v1.md §8.2).

Covers the E1 sign-off hard DoD (only B4-verified `ok` records sync; unverified
records never leave the box) plus the client reliability contract: persistent
resumable cursor, same-timestamp safety, idempotence, contiguous-prefix advance,
bounded backoff on every failure class (transport/401/429/5xx/partial/short),
metrics logging without the token, and a real HTTP boundary against a fake cloud
(FastAPI TestClient)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from ignirelay_gateway import apistore, cloudsync, db

import _cloudhelp as H


# ── local B4 store fixtures (what db.ingest_frame would have written) ─────────
def insert_event(conn, event_id: str, *, first_seen_ms: int,
                 last_seen_ms: int | None = None, status: str = "ok",
                 with_packet_log: bool = True, event_type: str = "SOS",
                 priority: str = "SOS_RED", anon8: str | None = "a3f29c01b2c3d4e5",
                 safety_state: int | None = 4) -> None:
    """Insert one canonical `events` row plus its B4 provenance packet-log.

    `status="ok"` + `with_packet_log=True` = a genuine B4-verified event (eligible
    to sync). `status="mac_fail"` or `with_packet_log=False` = a canonical row that
    was NOT verified (hand-poisoned) — the defensive filter must skip it."""
    first_iso = apistore.ms_to_iso(first_seen_ms)
    last_iso = apistore.ms_to_iso(last_seen_ms if last_seen_ms is not None
                                  else first_seen_ms)
    conn.execute(
        """INSERT INTO events (event_id, event_type, priority, first_seen_at,
           last_seen_at, source_node_id, last_hop_node_id, expires_at_ms,
           replay_epoch, payload_json, anon8, safety_state, lat_1e7, lng_1e7,
           acc_m) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (event_id, event_type, priority, first_iso, last_iso, "node-1", "NodeB",
         None, None, json.dumps({"safety": safety_state}), anon8, safety_state,
         241583721, 1206849316, 35))
    if with_packet_log:
        conn.execute(
            """INSERT INTO packet_logs (event_id, packet_seq, received_at, src,
               dst, last_hop_node_id, priority, ttl, security_check_status,
               security_check_reason, raw_frame_hex, action, reason)
               VALUES (?,0,?,?,'Gateway',?,?,0,?,?,'','store','canonical-event')""",
            (event_id, first_iso, "NodeB", "NodeB", priority, status,
             "accepted" if status == "ok" else status))
    conn.commit()


def eid(n: int) -> str:
    return f"{n:032x}"


class _Resp:
    def __init__(self, status_code: int, body=None):
        self.status_code = status_code
        self._body = {} if body is None else body

    def json(self):
        return self._body


class _StatusTransport:
    """Always answers a fixed HTTP status/body (records call count)."""

    def __init__(self, status_code: int, body=None):
        self._resp = _Resp(status_code, body)
        self.calls = 0

    def post(self, url, json=None, headers=None):  # noqa: A002
        self.calls += 1
        return self._resp


class _RaisingTransport:
    """Simulates a timeout / dropped connection."""

    def __init__(self, exc: Exception | None = None):
        self._exc = exc or ConnectionError("connection reset")
        self.calls = 0

    def post(self, url, json=None, headers=None):  # noqa: A002
        self.calls += 1
        raise self._exc


BASE_URL = "https://cloud.test"


def make_client(conn, transport, fid, token, *, batch_size=100, rng_zero=True,
                sleeper=None, logger=None):
    backoff = cloudsync.Backoff(rng=(lambda: 0.0) if rng_zero else None)
    return cloudsync.CloudSyncClient(
        conn, base_url=BASE_URL, field_id_hex=fid, token=token,
        transport=transport, batch_size=batch_size, backoff=backoff,
        sleeper=sleeper, logger=logger)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.lan = db.connect(Path(self._tmp.name) / "lan.sqlite")
        db.init_db(self.lan)

    def tearDown(self) -> None:
        self.lan.close()
        self._tmp.cleanup()

    def cloud(self, sub="cloud", active=True):
        client, cfg, fid, _secret = H.build(Path(self._tmp.name) / sub,
                                             provision_active=active)
        token = H.set_gateway_sync_token(cfg, fid)
        self.addCleanup(client.close)
        return client, cfg, fid, token

    def cursor(self, fid) -> int:
        return cloudsync.read_cursor(self.lan, BASE_URL, fid)


# ── 7 & 8: only B4-`ok` records sync; unverified records never leave ─────────
class SelectionTests(_Base):
    def test_only_ok_records_sync_real_b4_stream(self) -> None:
        # Drive the REAL B4 path: a mixed LoRa stream (bad-mac, good, bad-crc).
        import _corpus
        fields = _corpus.test_fields_by_tag()
        good = _corpus.frame_by_name("sos_trapped_fix_flags00_ttl1")["frame_hex"]
        bad_mac = _corpus.negative_by_name("bad_mac")["frame_hex"]
        bad_crc = _corpus.negative_by_name("bad_crc")["frame_hex"]
        for hx in (bad_mac, good, bad_crc):
            db.ingest_frame(self.lan, fields, {"frame_hex": hx,
                                               "last_hop_node_id": "NodeB"})
        # exactly one canonical (ok) event exists; the two failures never did.
        self.assertEqual(self.lan.execute("SELECT COUNT(*) FROM events")
                         .fetchone()[0], 1)

        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        results = client.run_once()
        self.assertEqual(sum(r.accepted for r in results), 1)
        self.assertEqual(sum(r.rejected for r in results), 0)

    def test_poisoned_non_ok_row_never_uploaded(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)                    # ok
        insert_event(self.lan, eid(2), first_seen_ms=2000, status="mac_fail")  # poison
        insert_event(self.lan, eid(3), first_seen_ms=3000, with_packet_log=False)  # no provenance
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        results = client.run_once()
        # only the single ok row went up; the poisoned/unverified rows are skipped.
        self.assertEqual(sum(r.accepted for r in results), 1)
        H.add_owner(cfg, "o", fid)
        sid = H.login(cloud, "o")
        evs = cloud.get(f"/api/v1/fields/{fid}/events", cookies=H.sess(sid)).json()
        self.assertEqual([e["event_id"] for e in evs["events"]], [eid(1)])

    def test_batch_size_clamped_to_100(self) -> None:
        for i in range(150):
            insert_event(self.lan, eid(i), first_seen_ms=1000 + i)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token, batch_size=500)
        self.assertEqual(client._batch_size, 100)          # §8.2 [1,100]
        res = client.sync_once()
        self.assertEqual(res.batch_size, 100)              # one request ≤ 100


# ── 10, 11, 15: cursor persistence / resume / same-timestamp / advance ───────
class CursorTests(_Base):
    def test_accepted_and_duplicate_advance_cursor(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        r1 = client.sync_once()
        self.assertEqual((r1.accepted, r1.outcome), (2, "ok"))
        self.assertEqual(self.cursor(fid), 2)              # advanced to last rowid
        # nothing new → idle, cursor stays
        self.assertEqual(client.sync_once().outcome, "idle")
        self.assertEqual(self.cursor(fid), 2)

    def test_resend_accepted_copy_is_duplicate_and_advances(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        cloud, cfg, fid, token = self.cloud()
        make_client(self.lan, cloud, fid, token).run_once()
        # rewind the cursor (as if a crash lost the advance) and re-run: the
        # already-stored event comes back `duplicate` and the cursor advances.
        cloudsync.write_cursor(self.lan, BASE_URL, fid, 0, 0)
        res = make_client(self.lan, cloud, fid, token).sync_once()
        self.assertEqual((res.duplicate, res.outcome), (1, "ok"))
        self.assertEqual(self.cursor(fid), 1)

    def test_cursor_persists_across_restart_no_full_resend(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        cloud, cfg, fid, token = self.cloud()
        make_client(self.lan, cloud, fid, token).sync_once()   # cursor → 2
        self.assertEqual(self.cursor(fid), 2)
        # a late event arrives; a FRESH client (process restart) resumes from the
        # persisted cursor and only sends the new one.
        insert_event(self.lan, eid(3), first_seen_ms=3000)
        res = make_client(self.lan, cloud, fid, token).sync_once()
        self.assertEqual((res.batch_size, res.accepted), (1, 1))
        self.assertEqual(self.cursor(fid), 3)

    def test_same_timestamp_events_not_skipped(self) -> None:
        # two events sharing an identical first_seen_ms (distinct event_ids).
        insert_event(self.lan, eid(1), first_seen_ms=5000)
        insert_event(self.lan, eid(2), first_seen_ms=5000)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        self.assertEqual(client.sync_once().accepted, 2)       # both, none skipped
        self.assertEqual(self.cursor(fid), 2)
        # a LATE event with the SAME timestamp still gets picked up (rowid > cursor).
        insert_event(self.lan, eid(3), first_seen_ms=5000)
        res = client.sync_once()
        self.assertEqual((res.accepted, res.batch_size), (1, 1))
        self.assertEqual(self.cursor(fid), 3)


# ── 12, 13, 14: failures never advance the cursor; bounded backoff ───────────
class BackoffTests(_Base):
    def _one_ok_event(self):
        insert_event(self.lan, eid(1), first_seen_ms=1000)

    def test_transport_error_no_advance_and_backoff(self) -> None:
        self._one_ok_event()
        client = make_client(self.lan, _RaisingTransport(), "ab" * 16, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "transport_error")
        self.assertEqual(res.cursor_after, 0)              # not advanced
        self.assertGreater(res.backoff_s, 0)

    def test_429_and_5xx_no_advance_and_backoff(self) -> None:
        self._one_ok_event()
        for status, outcome in ((429, "http_rate_limited"), (500, "http_server_error")):
            client = make_client(self.lan, _StatusTransport(status), "ab" * 16, "t")
            res = client.sync_once()
            self.assertEqual(res.outcome, outcome)
            self.assertEqual(self.cursor("ab" * 16), 0)
            self.assertGreater(res.backoff_s, 0)

    def test_401_backs_off_without_deathloop(self) -> None:
        self._one_ok_event()
        cloud, cfg, fid, _token = self.cloud()
        client = make_client(self.lan, cloud, fid, "WRONG-TOKEN")  # → cloud 401
        delays = [client.sync_once().backoff_s for _ in range(3)]
        self.assertEqual(delays, [1.0, 2.0, 4.0])          # bounded, increasing
        self.assertEqual(self.cursor(fid), 0)              # never advanced

    def test_follow_loop_sleeps_backoff_and_is_abortable(self) -> None:
        self._one_ok_event()
        cloud, cfg, fid, _token = self.cloud()
        recorded: list[float] = []
        stop = threading.Event()

        def fake_sleep(delay, _stop):
            recorded.append(delay)

        client = make_client(self.lan, cloud, fid, "WRONG-TOKEN",
                             sleeper=fake_sleep)
        n = client.run_follow(stop, max_iterations=3)
        self.assertEqual(n, 3)
        self.assertEqual(recorded, [1.0, 2.0, 4.0])        # backed off, not a spin
        stop.set()
        self.assertEqual(client.run_follow(stop), 0)       # honours stop immediately

    def test_short_response_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        # 200 but fewer results than events sent → cannot trust mapping.
        transport = _StatusTransport(200, {"results": [{"status": "accepted"}]})
        client = make_client(self.lan, transport, "ab" * 16, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "malformed_response")
        self.assertEqual(res.cursor_after, 0)

    def test_unknown_status_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        transport = _StatusTransport(200, {"results": [{"status": "weird"}]})
        client = make_client(self.lan, transport, "ab" * 16, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.cursor_after), ("partial", 0))

    def test_partial_advances_only_confirmed_prefix(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        insert_event(self.lan, eid(3), first_seen_ms=3000)
        # accepted, accepted, <unknown> → advance over the first two only.
        transport = _StatusTransport(200, {"results": [
            {"status": "accepted"}, {"status": "accepted"}, {"status": "huh"}]})
        client = make_client(self.lan, transport, "ab" * 16, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.advanced), ("partial", 2))
        self.assertEqual(self.cursor("ab" * 16), 2)        # rowid of the 2nd event
        self.assertGreater(res.backoff_s, 0)

    def test_field_not_active_recovers_after_activation(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        cloud, cfg, fid, token = self.cloud(active=False)   # created, not active
        client = make_client(self.lan, cloud, fid, token)
        res = client.sync_once()
        self.assertEqual((res.rejected, res.outcome), (1, "partial"))
        self.assertEqual(self.cursor(fid), 0)               # retained, not dropped
        # owner activates the field; the retained event now syncs.
        cconn = db.connect(Path(cfg.db_path))
        H.cloudstore.set_field_status(cconn, fid, "active", H.now_ms())
        cconn.close()
        res2 = client.sync_once()
        self.assertEqual((res2.accepted, res2.outcome), (1, "ok"))
        self.assertEqual(self.cursor(fid), 1)


# ── 16: structured metrics log (batch_size + latency_ms; never the token) ────
class LogTests(_Base):
    def test_metrics_logged_without_token(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        with self.assertLogs(cloudsync.LOGGER_NAME, level="INFO") as cm:
            client.sync_once()
        line = cm.output[0]
        payload = json.loads(line.split(":", 2)[-1])        # strip "INFO:logger:"
        self.assertEqual(payload["action"], "cloud_sync_batch")
        self.assertIn("batch_size", payload)
        self.assertIn("latency_ms", payload)
        self.assertEqual(payload["field_id_hex"], fid)      # public routing data
        # the secret token appears nowhere in the log line.
        self.assertNotIn(token, line)


# ── 17: real HTTP boundary — client ⇄ TestClient fake cloud ──────────────────
class IntegrationTests(_Base):
    def test_end_to_end_real_http_then_idempotent(self) -> None:
        for i in range(3):
            insert_event(self.lan, eid(i), first_seen_ms=1000 + i)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        results = client.run_once()
        self.assertEqual(sum(r.accepted for r in results), 3)
        self.assertEqual(self.cursor(fid), 3)

        # the cloud really persisted them (owner read twin sees all three).
        H.add_owner(cfg, "o", fid)
        sid = H.login(cloud, "o")
        got = cloud.get(f"/api/v1/fields/{fid}/events", cookies=H.sess(sid)).json()
        self.assertEqual(got["total"], 3)

        # idempotent re-send (cursor rewound) → all duplicate, cursor re-advances.
        cloudsync.write_cursor(self.lan, BASE_URL, fid, 0, 0)
        again = make_client(self.lan, cloud, fid, token).run_once()
        self.assertEqual(sum(r.duplicate for r in again), 3)
        self.assertEqual(sum(r.accepted for r in again), 0)
        self.assertEqual(self.cursor(fid), 3)


if __name__ == "__main__":
    unittest.main()
