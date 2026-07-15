"""E5 cloud receive endpoint — POST /api/v1/fields/{fid}/gateway-sync
(cloud_api_v1.md §8.2). Proves the trusted on-site-gateway uplink: per-field
`gateway_sync_token` auth (no cross-field oracle), the C1 §8.2 record shape,
first-accepted-wins idempotence, ordered results, and the batch-shape errors."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import _cloudhelp as H


def event_obj(event_id: str, *, event_type: str = "SOS",
              priority: str = "SOS_RED", first_seen_ms: int = 1_782_000_000_000,
              last_seen_ms: int | None = None, source_node: str = "node-1",
              last_hop: str = "NodeB", anon8: str | None = "a3f29c01b2c3d4e5",
              safety_state: int | None = 4, lat: int | None = 241583721,
              lng: int | None = 1206849316, acc: int | None = 35,
              payload: dict | None = None) -> dict:
    """A C1 §8.2 event object, the exact shape the gateway's own /api/events emits."""
    return {
        "event_id": event_id, "event_type": event_type, "priority": priority,
        "first_seen_ms": first_seen_ms,
        "last_seen_ms": first_seen_ms if last_seen_ms is None else last_seen_ms,
        "source_node": source_node, "last_hop": last_hop, "anon8": anon8,
        "safety_state": safety_state, "safety_label": "trapped",
        "lat_1e7": lat, "lng_1e7": lng, "acc_m": acc,
        "payload": payload if payload is not None else {"safety": safety_state},
    }


class GatewaySyncEndpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        self.token = H.set_gateway_sync_token(self.cfg, self.fid)

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _sync(self, events, token=None):
        hdr = {"Authorization": f"Bearer {self.token if token is None else token}"}
        return self.client.post(f"/api/v1/fields/{self.fid}/gateway-sync",
                                json={"events": events}, headers=hdr)

    def _eid(self, n: int) -> str:
        return f"{n:032x}"

    # ── 1. accepted ──────────────────────────────────────────────────────────
    def test_accepted(self) -> None:
        r = self._sync([event_obj(self._eid(1))])
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["accepted"], 1)
        self.assertEqual(body["results"][0],
                         {"status": "accepted", "event_id": self._eid(1)})

    def test_origin_marked_gateway_not_envelope(self) -> None:
        self._sync([event_obj(self._eid(1))])
        conn = H.db.connect(Path(self.cfg.db_path))
        row = conn.execute("SELECT origin, raw_envelope_hex FROM events WHERE "
                           "event_id = ?", (self._eid(1),)).fetchone()
        conn.close()
        self.assertEqual(row["origin"], "gateway")     # provenance, §8.2
        self.assertIsNone(row["raw_envelope_hex"])     # never faked envelope bytes

    # ── 2. duplicate: canonical is NOT overwritten (first-accepted-wins) ──────
    def test_duplicate_keeps_canonical_advances_last_seen(self) -> None:
        self._sync([event_obj(self._eid(1), first_seen_ms=1000, last_seen_ms=1000,
                              payload={"v": "first"})])
        body = self._sync([event_obj(self._eid(1), first_seen_ms=9000,
                                     last_seen_ms=5000, payload={"v": "second"})]
                          ).json()
        self.assertEqual(body["duplicates"], 1)
        self.assertEqual(body["results"][0]["status"], "duplicate")

        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        ev = self.client.get(f"/api/v1/fields/{self.fid}/events/{self._eid(1)}",
                             cookies=H.sess(sid)).json()["event"]
        self.assertEqual(ev["first_seen_ms"], 1000)          # kept
        self.assertEqual(ev["payload"], {"v": "first"})       # kept
        self.assertEqual(ev["last_seen_ms"], 5000)            # advanced (newer)

    def test_duplicate_does_not_regress_last_seen(self) -> None:
        self._sync([event_obj(self._eid(1), first_seen_ms=1000, last_seen_ms=8000)])
        self._sync([event_obj(self._eid(1), first_seen_ms=1000, last_seen_ms=2000)])
        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        ev = self.client.get(f"/api/v1/fields/{self.fid}/events/{self._eid(1)}",
                             cookies=H.sess(sid)).json()["event"]
        self.assertEqual(ev["last_seen_ms"], 8000)            # never regresses

    # ── 3. auth: missing / wrong / cross-field → 401 ─────────────────────────
    def test_missing_token_401(self) -> None:
        r = self.client.post(f"/api/v1/fields/{self.fid}/gateway-sync",
                             json={"events": [event_obj(self._eid(1))]})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "unauthorized")

    def test_wrong_token_401(self) -> None:
        self.assertEqual(self._sync([event_obj(self._eid(1))],
                                    token="not-the-token").status_code, 401)

    def test_cross_field_token_401(self) -> None:
        fid2, _secret2 = H.provision_field(self.cfg, name="Field 2")
        token2 = H.set_gateway_sync_token(self.cfg, fid2)
        # field-2's valid token presented to field-1's endpoint → 401 (per-field).
        r = self.client.post(f"/api/v1/fields/{self.fid}/gateway-sync",
                             json={"events": [event_obj(self._eid(1))]},
                             headers={"Authorization": f"Bearer {token2}"})
        self.assertEqual(r.status_code, 401)

    def test_unknown_fid_no_existence_oracle_401(self) -> None:
        # A real token, but an unknown fid path → 401 (not 404): no cross-field
        # existence oracle (§8.2 auth).
        r = self.client.post(f"/api/v1/fields/{'ab' * 16}/gateway-sync",
                             json={"events": [event_obj(self._eid(1))]},
                             headers={"Authorization": f"Bearer {self.token}"})
        self.assertEqual(r.status_code, 401)

    # ── 4. inactive field → per-item field-not-active ────────────────────────
    def test_inactive_field_per_item_field_not_active(self) -> None:
        c2, cfg2, fid2, _s2 = H.build(Path(self._tmp.name) / "b",
                                      provision_active=False)
        tok2 = H.set_gateway_sync_token(cfg2, fid2)
        r = c2.post(f"/api/v1/fields/{fid2}/gateway-sync",
                    json={"events": [event_obj(self._eid(1))]},
                    headers={"Authorization": f"Bearer {tok2}"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["results"][0],
                         {"status": "rejected", "reason": "field-not-active"})
        c2.close()

    # ── 5. malformed records → malformed-record ──────────────────────────────
    def test_malformed_records(self) -> None:
        bad = [
            {"event_id": "short"},                              # bad event_id
            event_obj(self._eid(1), event_type="NOPE"),         # unknown type
            event_obj(self._eid(2), first_seen_ms="x"),         # non-int ms
            event_obj(self._eid(3), first_seen_ms=True),        # bool is not int
            {"nope": 1},                                        # missing keys
            "not-an-object",                                    # not a dict
        ]
        results = self._sync(bad).json()["results"]
        self.assertTrue(all(r == {"status": "rejected", "reason": "malformed-record"}
                            for r in results), results)

    # ── 6. > 100 → 413 ───────────────────────────────────────────────────────
    def test_over_100_is_413(self) -> None:
        r = self._sync([event_obj(self._eid(i)) for i in range(101)])
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json()["error"], "payload_too_large")

    # ── 9. batch ≤ 100 (boundary) ────────────────────────────────────────────
    def test_exactly_100_all_accepted(self) -> None:
        body = self._sync([event_obj(self._eid(i)) for i in range(100)]).json()
        self.assertEqual(body["accepted"], 100)
        self.assertEqual(len(body["results"]), 100)

    def test_empty_batch_is_400(self) -> None:
        r = self.client.post(f"/api/v1/fields/{self.fid}/gateway-sync",
                             json={"events": []},
                             headers={"Authorization": f"Bearer {self.token}"})
        self.assertEqual(r.status_code, 400)

    # ── batch body cap: 100 max-size C1 §8.2 records reach per-item (not the
    #    control 64 KiB cap); only a body beyond the batch bound → reader 413 ──
    def test_100_large_records_reach_per_item(self) -> None:
        # 100 records each carrying a ~4 KiB payload (a realistic maximum, bounded
        # by the envelope) → ~430 KB body, far over the 64 KiB CONTROL cap but a
        # legal §8.2 batch. Must reach per-item validation (200 + 100 accepted).
        big = {"blob": "x" * 4000}
        batch = [event_obj(self._eid(i), payload=big) for i in range(100)]
        r = self._sync(batch)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["accepted"], 100)

    def test_body_over_batch_cap_is_reader_413(self) -> None:
        # Auth passes first (valid token), THEN the streaming reader refuses a body
        # beyond the batch bound — before buffering / JSON parse.
        from ignirelay_gateway import cloud
        over = cloud._BATCH_MAX_BODY_BYTES + 1
        r = self.client.post(f"/api/v1/fields/{self.fid}/gateway-sync",
                             content=b"\x00" * over,
                             headers={"Authorization": f"Bearer {self.token}",
                                      "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json()["error"], "payload_too_large")

    # ── results[i] ↔ events[i], ordered ──────────────────────────────────────
    def test_results_correspond_to_request_order(self) -> None:
        self._sync([event_obj(self._eid(1))])                  # pre-store #1
        batch = [event_obj(self._eid(1)),                      # duplicate
                 {"event_id": "bad"},                          # malformed
                 event_obj(self._eid(2))]                      # accepted
        results = self._sync(batch).json()["results"]
        self.assertEqual([r["status"] for r in results],
                         ["duplicate", "rejected", "accepted"])


if __name__ == "__main__":
    unittest.main()
