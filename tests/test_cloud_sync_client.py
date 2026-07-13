"""E5 gateway → cloud sync CLIENT (cloudsync.py, cloud_api_v1.md §8.2).

Covers the E1 sign-off hard DoD (only B4-verified `ok` records sync; unverified
records never leave the box) plus the client reliability contract: persistent
resumable cursor, same-timestamp safety, idempotence, bounded backoff on every
failure class, metrics logging without the token, and a real HTTP boundary
against a fake cloud (FastAPI TestClient).

E5-follow-up adds:
- §必修1 per-field source isolation: selection is scoped to the target field's
  public `field_id_hex`; a row belonging to another field (or a legacy NULL row
  that cannot be attributed) is never shipped to the configured cloud field.
- §必修2 mixed provenance: one `ok` sighting is the trust anchor; a later
  bad-MAC/bad-CRC copy of the same event_id does not revoke it.
- §必修3 response trust gate: the cursor advances only when the whole batch's
  response is trustworthy (exact count, known statuses, per-item event_id echo)
  and nothing was rejected; any anomaly/reject retains the cursor and backs off.
"""

from __future__ import annotations

import json
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

from ignirelay_gateway import apistore, cloudsync, db, keys, wire

import _corpus
import _cloudhelp as H

# The single corpus field id used throughout: the value B4 now writes as scope
# and the value `self.cloud()` provisions — one consistent public field_id_hex.
SCOPE_FID = keys.derive_field_id(_corpus.test_field_secret()).hex()
_GOOD_SOS = "sos_trapped_fix_flags00_ttl1"


def frame_for(secret: bytes, *, event_id: bytes | None = None) -> str:
    """Re-seal the corpus good SOS frame's decoded params for `secret`'s field
    (optionally overriding the event_id). The returned frame_hex verifies `ok`
    against that field's LoRa MAC key only, so its stored raw frame carries that
    field's real field_tag — the evidence the legacy backfill reads."""
    good = bytes.fromhex(_corpus.frame_by_name(_GOOD_SOS)["frame_hex"])
    p = wire.verify_lora_frame(
        good, lora_mac_key=_corpus.test_field().lora_mac_key).parsed
    lf = wire.LoraField.from_secret(secret)
    return wire.encode_event_frame(
        lora_mac_key=lf.lora_mac_key, flags=p.flags, field_tag=lf.field_tag,
        src_node=p.src_node, packet_seq=p.packet_seq, ttl=p.ttl,
        event_id=p.event_id if event_id is None else event_id,
        event_type=p.event_type, priority=p.priority, hlc_ms=p.hlc_ms,
        hlc_counter=p.hlc_counter, payload=p.payload).hex()


# ── local B4 store fixtures (what db.ingest_frame would have written) ─────────
def insert_event(conn, event_id: str, *, first_seen_ms: int,
                 last_seen_ms: int | None = None, status: str = "ok",
                 with_packet_log: bool = True, event_type: str = "SOS",
                 priority: str = "SOS_RED", anon8: str | None = "a3f29c01b2c3d4e5",
                 safety_state: int | None = 4,
                 field_id_hex: str | None = SCOPE_FID) -> None:
    """Insert one canonical `events` row plus its B4 provenance packet-log.

    `status="ok"` + `with_packet_log=True` = a genuine B4-verified event (eligible
    to sync). `status="mac_fail"` or `with_packet_log=False` = a canonical row that
    was NOT verified (hand-poisoned) — the defensive filter must skip it.
    `field_id_hex=None` = a legacy pre-follow-up row (unscoped)."""
    first_iso = apistore.ms_to_iso(first_seen_ms)
    last_iso = apistore.ms_to_iso(last_seen_ms if last_seen_ms is not None
                                  else first_seen_ms)
    conn.execute(
        """INSERT INTO events (event_id, event_type, priority, first_seen_at,
           last_seen_at, source_node_id, last_hop_node_id, expires_at_ms,
           replay_epoch, payload_json, anon8, safety_state, lat_1e7, lng_1e7,
           acc_m, field_id_hex) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (event_id, event_type, priority, first_iso, last_iso, "node-1", "NodeB",
         None, None, json.dumps({"safety": safety_state}), anon8, safety_state,
         241583721, 1206849316, 35, field_id_hex))
    if with_packet_log:
        add_sighting(conn, event_id, status, received_ms=first_seen_ms)
    conn.commit()


def add_sighting(conn, event_id: str, status: str, *, received_ms: int = 0) -> None:
    """Append one packet-log provenance sighting for `event_id` (used to model a
    later bad-MAC/bad-CRC copy of an already-`ok` canonical event, §必修2)."""
    conn.execute(
        """INSERT INTO packet_logs (event_id, packet_seq, received_at, src, dst,
           last_hop_node_id, priority, ttl, security_check_status,
           security_check_reason, raw_frame_hex, action, reason)
           VALUES (?,0,?,?,'Gateway',?,'SOS_RED',0,?,?,'','drop',?)""",
        (event_id, apistore.ms_to_iso(received_ms), "NodeB", "NodeB", status,
         "accepted" if status == "ok" else status, status))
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


class _EchoTransport:
    """200 whose results[] is scripted per index from the outbound events, so a
    test can echo (or deliberately corrupt) the per-item event_id. `mk(i,
    outbound_event_id) -> result dict`; `count` overrides the results length to
    model a short/extra response."""

    def __init__(self, mk, *, count=None):
        self._mk = mk
        self._count = count
        self.calls = 0

    def post(self, url, json=None, headers=None):  # noqa: A002
        self.calls += 1
        outbound = [e["event_id"] for e in (json or {}).get("events", [])]
        n = self._count if self._count is not None else len(outbound)
        results = [self._mk(i, outbound[i] if i < len(outbound) else None)
                   for i in range(n)]
        return _Resp(200, {"results": results})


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
        assert fid == SCOPE_FID          # corpus field == the id B4 scopes rows to
        token = H.set_gateway_sync_token(cfg, fid)
        self.addCleanup(client.close)
        return client, cfg, fid, token

    def cursor(self, fid) -> int:
        return cloudsync.read_cursor(self.lan, BASE_URL, fid)


# ── 7 & 8: only B4-`ok` records sync; unverified records never leave ─────────
class SelectionTests(_Base):
    def test_only_ok_records_sync_real_b4_stream(self) -> None:
        # Drive the REAL B4 path: a mixed LoRa stream (bad-mac, good, bad-crc).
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
        # all three are scoped to the SAME field, so ONLY the provenance filter
        # (not the field scope) is what excludes the poison rows.
        insert_event(self.lan, eid(1), first_seen_ms=1000)                     # ok
        insert_event(self.lan, eid(2), first_seen_ms=2000, status="mac_fail")  # poison
        insert_event(self.lan, eid(3), first_seen_ms=3000, with_packet_log=False)  # none
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token)
        results = client.run_once()
        # only the single ok row went up; the poisoned/unverified rows are skipped.
        self.assertEqual(sum(r.accepted for r in results), 1)
        H.add_owner(cfg, "o", fid)
        sid = H.login(cloud, "o")
        evs = cloud.get(f"/api/v1/fields/{fid}/events", cookies=H.sess(sid)).json()
        self.assertEqual([e["event_id"] for e in evs["events"]], [eid(1)])

    def test_mixed_provenance_ok_survives_later_bad_copy(self) -> None:
        # §必修2: eid(1) verified `ok`, then a LATER bad-MAC copy of the same
        # event arrives. The earlier success must NOT be revoked — the old
        # `NOT EXISTS(non-ok)` filter would have dropped eid(1) forever and let
        # the cursor skip past it. eid(2) is a newer clean event.
        insert_event(self.lan, eid(1), first_seen_ms=1000)     # ok
        add_sighting(self.lan, eid(1), "mac_fail", received_ms=1500)
        insert_event(self.lan, eid(2), first_seen_ms=2000)     # ok
        cloud, cfg, fid, token = self.cloud()
        results = make_client(self.lan, cloud, fid, token).run_once()
        self.assertEqual(sum(r.accepted for r in results), 2)  # BOTH sync
        self.assertEqual(self.cursor(fid), 2)                  # first (rowid 1) not skipped
        H.add_owner(cfg, "o", fid)
        sid = H.login(cloud, "o")
        evs = cloud.get(f"/api/v1/fields/{fid}/events", cookies=H.sess(sid)).json()
        self.assertEqual({e["event_id"] for e in evs["events"]}, {eid(1), eid(2)})

    def test_batch_size_clamped_to_100(self) -> None:
        for i in range(150):
            insert_event(self.lan, eid(i), first_seen_ms=1000 + i)
        cloud, cfg, fid, token = self.cloud()
        client = make_client(self.lan, cloud, fid, token, batch_size=500)
        self.assertEqual(client._batch_size, 100)          # §8.2 [1,100]
        res = client.sync_once()
        self.assertEqual(res.batch_size, 100)              # one request ≤ 100


# ── §必修1(-2): per-field isolation + EVIDENCE-based legacy backfill ──────────
def _corpus_event_id() -> str:
    A = _corpus.test_field()
    return wire.verify_lora_frame(
        bytes.fromhex(_corpus.frame_by_name(_GOOD_SOS)["frame_hex"]),
        lora_mac_key=A.lora_mac_key).parsed.event_id.hex()


class FieldIsolationTests(_Base):
    def _scope(self, event_id: str):
        return self.lan.execute("SELECT field_id_hex FROM events WHERE event_id=?",
                                (event_id,)).fetchone()["field_id_hex"]

    def _ingest_legacy(self, *frames_and_fields) -> None:
        """Ingest real ok frames through B4, then strip the scope B4 writes —
        leaving canonical rows exactly as a pre-follow-up DB held them (NULL
        field_id_hex + a real ok packet carrying the raw frame)."""
        for frame_hex, fields in frames_and_fields:
            db.ingest_frame(self.lan, fields,
                            {"frame_hex": frame_hex, "last_hop_node_id": "NodeB"})
        self.lan.execute("UPDATE events SET field_id_hex = NULL")
        self.lan.commit()

    def _two_field_cloud(self):
        cloud, cfg, fidA, tokA = self.cloud()                  # corpus field = A
        fidB, _secretB = H.provision_field(cfg, name="Field B")
        tokB = H.set_gateway_sync_token(cfg, fidB)
        return cloud, cfg, fidA, tokA, fidB, tokB

    # scoped selection (independent of backfill): each client only its own field.
    def test_two_fields_each_client_uploads_only_its_own(self) -> None:
        cloud, cfg, fidA, tokA, fidB, tokB = self._two_field_cloud()
        insert_event(self.lan, eid(1), first_seen_ms=1000, field_id_hex=fidA)
        insert_event(self.lan, eid(2), first_seen_ms=2000, field_id_hex=fidB)

        rA = make_client(self.lan, cloud, fidA, tokA).run_once()
        rB = make_client(self.lan, cloud, fidB, tokB).run_once()
        self.assertEqual(sum(r.accepted for r in rA), 1)       # A uploads 1
        self.assertEqual(sum(r.accepted for r in rB), 1)       # B uploads 1

        # each cloud field holds ONLY its own event — no cross-field bleed.
        H.add_owner(cfg, "o", fidA)
        H.add_owner(cfg, "o", fidB)
        sid = H.login(cloud, "o")
        a = cloud.get(f"/api/v1/fields/{fidA}/events", cookies=H.sess(sid)).json()
        b = cloud.get(f"/api/v1/fields/{fidB}/events", cookies=H.sess(sid)).json()
        self.assertEqual([e["event_id"] for e in a["events"]], [eid(1)])
        self.assertEqual([e["event_id"] for e in b["events"]], [eid(2)])

    # backfill 1: a legacy row is attributed to the field its OWN frame proves.
    def test_legacy_backfilled_to_field_its_frame_proves(self) -> None:
        A = _corpus.test_field()
        self._ingest_legacy((frame_for(_corpus.test_field_secret()),
                             {A.field_tag: A}))
        cid = _corpus_event_id()
        self.assertIsNone(self._scope(cid))                     # legacy NULL
        self.assertEqual(
            cloudsync.backfill_legacy_field_scope(self.lan, {A.field_tag: A}), 1)
        self.assertEqual(self._scope(cid), SCOPE_FID)           # → its own field
        cloud, cfg, fid, token = self.cloud()
        self.assertEqual(sum(r.accepted for r in
                             make_client(self.lan, cloud, fid, token).run_once()), 1)

    # backfill 2 (the core -2 fix): a row whose frame belongs to a field this
    # gateway no longer hosts is NEVER re-attributed to the current field.
    def test_legacy_frame_of_unhosted_field_stays_null_and_unsynced(self) -> None:
        A = _corpus.test_field()                                # the row's TRUE field
        self._ingest_legacy((frame_for(_corpus.test_field_secret()),
                             {A.field_tag: A}))
        secretB = secrets.token_bytes(32)
        B = wire.LoraField.from_secret(secretB)                 # now-hosted field
        # backfill sees A's field_tag, which B's mapping does not host → refuses.
        self.assertEqual(
            cloudsync.backfill_legacy_field_scope(self.lan, {B.field_tag: B}), 0)
        self.assertIsNone(self._scope(_corpus_event_id()))      # stays NULL
        # a client for B never even sends the unattributable row (nothing scoped).
        t = _StatusTransport(200, {"results": []})
        res = make_client(self.lan, t, B.field_id.hex(), "tok").run_once()
        self.assertEqual(t.calls, 0)
        self.assertEqual(res[-1].outcome, "idle")

    # backfill 3: two fields' legacy rows are split by field_tag, never crossed.
    def test_two_fields_legacy_backfilled_per_field_tag(self) -> None:
        A = _corpus.test_field()
        secretB = secrets.token_bytes(32)
        B = wire.LoraField.from_secret(secretB)
        fields = {A.field_tag: A, B.field_tag: B}
        b_eid = "bb" * 16
        self._ingest_legacy(
            (frame_for(_corpus.test_field_secret()), fields),               # A
            (frame_for(secretB, event_id=bytes.fromhex(b_eid)), fields))    # B
        self.assertEqual(
            cloudsync.backfill_legacy_field_scope(self.lan, fields), 2)
        self.assertEqual(self._scope(_corpus_event_id()), A.field_id.hex())
        self.assertEqual(self._scope(b_eid), B.field_id.hex())

    # backfill 4: unparseable evidence (empty raw frame) keeps the row NULL.
    def test_unresolvable_evidence_kept_null(self) -> None:
        insert_event(self.lan, eid(7), first_seen_ms=1000, field_id_hex=None)
        A = _corpus.test_field()
        self.assertEqual(
            cloudsync.backfill_legacy_field_scope(self.lan, {A.field_tag: A}), 0)
        self.assertIsNone(self._scope(eid(7)))

    def test_backfill_skips_poison_null_row(self) -> None:
        # a NULL row with NO ok provenance must NOT be laundered into scope.
        insert_event(self.lan, eid(1), first_seen_ms=1000, field_id_hex=None,
                     status="mac_fail")
        A = _corpus.test_field()
        self.assertEqual(
            cloudsync.backfill_legacy_field_scope(self.lan, {A.field_tag: A}), 0)
        self.assertIsNone(self._scope(eid(1)))

    # the -3 fix, end to end: a cross-field verified duplicate (B re-using A's
    # event_id while the row is legacy-NULL) must never fill the scope with B, so
    # A's canonical SOS can never become eligible for B's cloud upload.
    def test_cross_field_dedupe_repair_never_makes_event_eligible(self) -> None:
        A = _corpus.test_field()
        self._ingest_legacy((frame_for(_corpus.test_field_secret()),
                             {A.field_tag: A}))                 # A's SOS, then NULL
        cid = _corpus_event_id()
        secretB = secrets.token_bytes(32)
        B = wire.LoraField.from_secret(secretB)                # gateway now hosts B
        b_frame = frame_for(secretB, event_id=bytes.fromhex(cid))   # reuse A's id
        r = db.ingest_frame(self.lan, {B.field_tag: B},
                            {"frame_hex": b_frame, "last_hop_node_id": "NodeB"})
        self.assertEqual(r.action, "dedupe")
        self.assertIsNone(self._scope(cid))                    # NOT repaired to B
        self.assertEqual(                                      # never selectable for B
            cloudsync.eligible_events(self.lan, B.field_id.hex(), 0, 100), [])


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
        client = make_client(self.lan, _RaisingTransport(), SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "transport_error")
        self.assertEqual(res.cursor_after, 0)              # not advanced
        self.assertGreater(res.backoff_s, 0)

    def test_429_and_5xx_no_advance_and_backoff(self) -> None:
        self._one_ok_event()
        for status, outcome in ((429, "http_rate_limited"), (500, "http_server_error")):
            client = make_client(self.lan, _StatusTransport(status), SCOPE_FID, "t")
            res = client.sync_once()
            self.assertEqual(res.outcome, outcome)
            self.assertEqual(self.cursor(SCOPE_FID), 0)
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
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "malformed_response")
        self.assertEqual(res.cursor_after, 0)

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


# ── §必修3: response trust gate — any anomaly/reject retains the cursor ───────
class ResponseTrustTests(_Base):
    def test_unknown_status_is_anomaly_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        transport = _StatusTransport(200, {"results": [{"status": "weird"}]})
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.cursor_after), ("malformed_response", 0))

    def test_unknown_in_batch_never_advances_cursor(self) -> None:
        # (was test_partial_advances_only_confirmed_prefix; §必修3 removed the
        # confirmed-prefix advance — an untrustworthy batch advances NOTHING.)
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        insert_event(self.lan, eid(3), first_seen_ms=3000)
        # accepted, accepted, <unknown status> → whole batch anomaly, no advance.
        transport = _EchoTransport(
            lambda i, oid: {"status": "accepted", "event_id": oid} if i < 2
            else {"status": "huh"})
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "malformed_response")
        self.assertEqual(res.cursor_before, res.cursor_after)   # 0 == 0
        self.assertEqual((res.advanced, self.cursor(SCOPE_FID)), (0, 0))
        self.assertGreater(res.backoff_s, 0)

    def test_wrong_event_id_is_anomaly_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        # accepted, but the echoed event_id is NOT the one we sent → untrusted.
        transport = _EchoTransport(
            lambda i, oid: {"status": "accepted", "event_id": eid(999)})
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.cursor_after), ("malformed_response", 0))
        self.assertGreater(res.backoff_s, 0)

    def test_missing_event_id_is_anomaly_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        transport = _EchoTransport(lambda i, oid: {"status": "accepted"})
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.cursor_after), ("malformed_response", 0))

    def test_extra_results_is_anomaly_no_advance(self) -> None:
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        # 200 with MORE results than events sent → count mismatch.
        transport = _EchoTransport(
            lambda i, oid: {"status": "accepted", "event_id": oid or eid(0)},
            count=2)
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual((res.outcome, res.cursor_after), ("malformed_response", 0))

    def test_accepted_then_rejected_advances_nothing(self) -> None:
        # a valid response where item 0 is accepted but item 1 is rejected: the
        # accepted item MUST NOT advance the cursor past it (§必修3 — any reject
        # blocks the whole batch; the accepted item resends as `duplicate`).
        insert_event(self.lan, eid(1), first_seen_ms=1000)
        insert_event(self.lan, eid(2), first_seen_ms=2000)
        transport = _EchoTransport(
            lambda i, oid: {"status": "accepted", "event_id": oid} if i == 0
            else {"status": "rejected", "reason": "field-not-active"})
        client = make_client(self.lan, transport, SCOPE_FID, "t")
        res = client.sync_once()
        self.assertEqual(res.outcome, "partial")
        self.assertEqual((res.accepted, res.rejected), (1, 1))
        self.assertEqual((res.advanced, self.cursor(SCOPE_FID)), (0, 0))
        self.assertGreater(res.backoff_s, 0)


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
