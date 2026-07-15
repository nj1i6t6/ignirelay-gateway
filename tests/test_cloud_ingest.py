"""E3 cloud ingest — POST /api/v1/ingest (cloud_api_v1.md §8.1).

Exercises the normative per-envelope pipeline with FRESH signed envelopes (so
they pass the ±48h HLC window), plus the shared-code-path proof: the cloud reason
strings are exactly the vendored `envelope`/`keys` module's outputs, never a
second implementation (§8.1 / §12.5 / MASTER §E3 point 3)."""

from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloud_ingest, envelope, keys

import _cloudhelp as H


class CloudIngestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _ingest(self, *raws: bytes):
        return self.client.post(
            "/api/v1/ingest", json={"envelopes": [H.b64(r) for r in raws]})

    # ── happy paths ──────────────────────────────────────────────────────────
    def test_accepted_sos(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        r = self._ingest(raw)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["accepted"], 1)
        self.assertEqual(body["results"][0]["status"], "accepted")
        self.assertEqual(len(body["results"][0]["event_id"]), 32)

    def test_duplicate_is_not_re_accepted(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        self._ingest(raw)
        body = self._ingest(raw).json()
        self.assertEqual(body["duplicates"], 1)
        self.assertEqual(body["results"][0]["status"], "duplicate")

    def test_ingest_needs_no_credential(self) -> None:
        raw = H.make_envelope(self.secret, event_type=3, priority=6,
                              payload=H.presence_payload())
        # No cookie / no bearer — self-certifying (§7.2).
        self.assertEqual(self._ingest(raw).status_code, 200)

    def test_presence_populates_anon8(self) -> None:
        anon = bytes(range(16))
        raw = H.make_envelope(self.secret, event_type=3, priority=6,
                              payload=H.presence_payload(anon))
        self.assertEqual(self._ingest(raw).json()["accepted"], 1)
        # owner reads the field; the presence row carries anon8[:8].
        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        rows = self.client.get(f"/api/v1/fields/{self.fid}/presence",
                               cookies=H.sess(sid)).json()["presence"]
        self.assertEqual(rows[0]["anon8"], anon[:8].hex())

    # ── roster anon8 backfill → SOS reaches /sos/active (E3-follow-up) ────────
    def test_joined_member_sos_reaches_sos_active(self) -> None:
        # a member joins (declares anon8, proves anon8↔pubkey via join_mac), then
        # uploads a direct SOS EventEnvelope v3 signed by the SAME key.
        priv, _pub, anon8_hex, _mt = H.join_member(self.client, self.fid,
                                                   self.secret)
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(safety_state=4), priv=priv)
        self.assertEqual(self._ingest(raw).json()["accepted"], 1)
        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        active = self.client.get(f"/api/v1/fields/{self.fid}/sos/active",
                                 cookies=H.sess(sid)).json()["active"]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["anon8"], anon8_hex)   # roster-declared, NOT
        self.assertEqual(active[0]["safety_state"], 4)    # author-key-derived

    def test_unjoined_author_sos_stored_null_and_not_active(self) -> None:
        # author never joined → no roster anon8 → stored with anon8 NULL (kept for
        # audit, compat) and absent from the SOS board (documented choice).
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(safety_state=4))
        self.assertEqual(self._ingest(raw).json()["accepted"], 1)
        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        active = self.client.get(f"/api/v1/fields/{self.fid}/sos/active",
                                 cookies=H.sess(sid)).json()["active"]
        self.assertEqual(active, [])
        evs = self.client.get(f"/api/v1/fields/{self.fid}/events?type=SOS",
                              cookies=H.sess(sid)).json()["events"]
        self.assertEqual(len(evs), 1)
        self.assertIsNone(evs[0]["anon8"])

    # ── rejections (reason == vendored module vocabulary) ────────────────────
    def test_bad_signature(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), break_sig=True)
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "signature-invalid")

    def test_bad_field_mac(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), break_mac=True)
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "field-mac-invalid")

    def test_unknown_field(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(),
                              field_id=b"\x11" * 16)
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "field-scope-mismatch")

    def test_unknown_protocol_version(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), protocol_version=2)
        reason = self._ingest(raw).json()["results"][0]["reason"]
        self.assertEqual(reason, "unknown-protocol-version")
        # shared code path: the same string the vendored module produces.
        self.assertEqual(reason, envelope.check_protocol_version(2))

    def test_unknown_sig_algo(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), sig_algo=9)
        reason = self._ingest(raw).json()["results"][0]["reason"]
        self.assertEqual(reason, "unknown-sig-algo")
        self.assertEqual(reason, envelope.check_sig_algo(9))

    def test_control_event_rejected(self) -> None:
        raw = H.make_envelope(self.secret, event_type=102, priority=4,
                              payload=b"")
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "control-event")

    def test_expired(self) -> None:
        now = H.now_ms()
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(),
                              created_ms=now - 7_200_000,
                              expires_ms=now - 3_600_000)
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "envelope-expired")

    def test_replay_window(self) -> None:
        now = H.now_ms()
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(),
                              created_ms=now - 3 * 86_400_000,
                              expires_ms=now + 3_600_000)
        self.assertEqual(self._ingest(raw).json()["results"][0]["reason"],
                         "replay-window")

    def test_field_not_active(self) -> None:
        client, cfg, fid, secret = H.build(Path(self._tmp.name) / "b",
                                           provision_active=False)
        raw = H.make_envelope(secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        r = client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        self.assertEqual(r.json()["results"][0]["reason"], "field-not-active")
        client.close()

    def test_malformed_base64(self) -> None:
        r = self.client.post("/api/v1/ingest",
                             json={"envelopes": ["!!!not base64!!!"]})
        self.assertEqual(r.json()["results"][0]["reason"], "malformed-base64")

    def test_envelope_too_large(self) -> None:
        big = base64.b64encode(b"\x00" * 5000).decode()
        r = self.client.post("/api/v1/ingest", json={"envelopes": [big]})
        self.assertEqual(r.json()["results"][0]["reason"], "envelope-too-large")

    # ── batch shape ──────────────────────────────────────────────────────────
    def test_over_100_is_413(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        r = self.client.post("/api/v1/ingest",
                             json={"envelopes": [H.b64(raw)] * 101})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json()["error"], "payload_too_large")

    def test_empty_batch_is_400(self) -> None:
        self.assertEqual(self.client.post("/api/v1/ingest",
                         json={"envelopes": []}).status_code, 400)
        self.assertEqual(self.client.post("/api/v1/ingest",
                         json={"nope": 1}).status_code, 400)

    # ── batch body cap: a legal 100-item batch must NOT hit the control 64 KiB
    #    JSON cap; only a body beyond the ingest-derived bound → streaming 413 ──
    def test_large_legal_batch_reaches_per_item(self) -> None:
        # 100 items × 2048 decoded bytes ≈ 274 KB body — far over the 64 KiB
        # CONTROL cap but a contract-legal batch (E3 §8.1). It must reach per-item
        # verification (HTTP 200 + 100 verdicts), NOT be refused by the JSON reader.
        items = [H.b64(b"\x00" * 2048) for _ in range(100)]
        r = self.client.post("/api/v1/ingest", json={"envelopes": items})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()["results"]), 100)
        self.assertEqual(r.json()["rejected"], 100)        # each a per-item verdict

    def test_batch_near_envelope_limit_reaches_per_item(self) -> None:
        # Each item at the 4096-byte envelope ceiling (§8.1) — still per-item, and
        # the ~550 KB body is under the batch bound, so never a reader 413.
        items = [H.b64(b"\x00" * 4096) for _ in range(100)]
        r = self.client.post("/api/v1/ingest", json={"envelopes": items})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()["results"]), 100)

    def test_body_over_batch_cap_is_reader_413(self) -> None:
        # Only a body beyond the ingest-derived bound is refused, and by the
        # STREAMING reader (before buffering / JSON parse), not the item count.
        from ignirelay_gateway import cloud
        over = cloud._BATCH_MAX_BODY_BYTES + 1
        r = self.client.post("/api/v1/ingest", content=b"\x00" * over,
                             headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json()["error"], "payload_too_large")

    def test_mixed_batch_counters(self) -> None:
        good = H.make_envelope(self.secret, event_type=1, priority=1,
                               payload=H.sos_payload())
        bad = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), break_mac=True)
        body = self._ingest(good, bad, good).json()
        # good, bad-mac, duplicate-of-good
        self.assertEqual([x["status"] for x in body["results"]],
                         ["accepted", "rejected", "duplicate"])
        self.assertEqual((body["accepted"], body["rejected"], body["duplicates"]),
                         (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
