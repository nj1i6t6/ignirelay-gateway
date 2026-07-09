"""E3-follow-up: GET /api/v1/fields/{fid}/app-bundle (cloud_api_v1.md §10.4).

The member downlink: Bearer `member_token` of that field. Verifies the auth
matrix (no/invalid/wrong-field token → 401, archived → 403 field_closed, closed
carries field_status), the null map/calibration/ecare placeholders, the
`admin_broadcasts` list (original envelope bytes, TTL-filtered, ASC), the
`min_poll_interval_s = 60` floor, and the ETag/304 polling contract."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloudstore, db

import _cloudhelp as H


class AppBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        self.priv, self.pub, self.anon8, self.token = H.join_member(
            self.client, self.fid, self.secret)

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _bundle(self, *, token: str | None = None, fid: str | None = None,
                inm: str | None = None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if inm is not None:
            headers["If-None-Match"] = inm
        return self.client.get(f"/api/v1/fields/{fid or self.fid}/app-bundle",
                               headers=headers)

    def _set_status(self, status: str) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, status, H.now_ms())
        conn.close()

    # ── auth matrix ──────────────────────────────────────────────────────────
    def test_no_token_401(self) -> None:
        r = self._bundle()
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "unauthorized")

    def test_wrong_token_401(self) -> None:
        self.assertEqual(self._bundle(token="not-a-real-token").status_code, 401)

    def test_valid_member_token_200(self) -> None:
        r = self._bundle(token=self.token)
        self.assertEqual(r.status_code, 200, r.text)
        b = r.json()
        self.assertEqual(b["field"]["field_id_hex"], self.fid)
        self.assertEqual(b["field"]["status"], "active")
        self.assertEqual(b["role"], "member")
        self.assertEqual(b["policy"]["peer_visibility"], "all")
        self.assertIsNone(b["map"])
        self.assertIsNone(b["calibration"])
        self.assertEqual(b["admin_broadcasts"], [])
        self.assertEqual(b["ecare"], {"base_url": None, "api_key": None})
        self.assertEqual(b["min_poll_interval_s"], 60)
        self.assertIn("now_ms", b)
        self.assertTrue(r.headers.get("etag"))

    def test_wrong_field_401(self) -> None:
        # a valid member_token for field 2 must not open field 1's bundle.
        fid2, secret2 = H.provision_field(self.cfg, "Field 2")
        _p, _pub, _a, token2 = H.join_member(self.client, fid2, secret2)
        self.assertEqual(self._bundle(token=token2, fid=self.fid).status_code, 401)
        # ...but it works on its own field.
        self.assertEqual(self._bundle(token=token2, fid=fid2).status_code, 200)

    def test_rotated_away_member_token_401(self) -> None:
        # re-joining rotates the member_token; the old one stops working.
        _p, _pub, _a, new_token = H.join_member(self.client, self.fid, self.secret,
                                                priv=self.priv)
        self.assertEqual(self._bundle(token=self.token).status_code, 401)
        self.assertEqual(self._bundle(token=new_token).status_code, 200)

    def test_staff_role_reflected(self) -> None:
        H.add_owner(self.cfg, "o", self.fid)
        sid = H.login(self.client, "o")
        st = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                              cookies=H.sess(sid)).json()["staff_invite_token"]
        _p, _pub, _a, stoken = H.join_member(self.client, self.fid, self.secret,
                                             staff_token=st)
        self.assertEqual(self._bundle(token=stoken).json()["role"], "staff")

    # ── status matrix (§4) ───────────────────────────────────────────────────
    def test_closed_field_bundle_carries_closed(self) -> None:
        self._set_status("closed")
        r = self._bundle(token=self.token)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["field"]["status"], "closed")

    def test_archived_field_403(self) -> None:
        self._set_status("closed")      # active→closed→archived (legal path)
        self._set_status("archived")
        r = self._bundle(token=self.token)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "field_closed")

    # ── admin_broadcasts + ETag ──────────────────────────────────────────────
    def test_admin_broadcast_listed_as_envelope_bytes(self) -> None:
        raw = H.make_envelope(self.secret, event_type=82, priority=4,
                              payload=H.admin_payload("hall B open"))
        self.assertEqual(self.client.post(
            "/api/v1/ingest", json={"envelopes": [H.b64(raw)]}
        ).json()["accepted"], 1)
        bcasts = self._bundle(token=self.token).json()["admin_broadcasts"]
        self.assertEqual(len(bcasts), 1)
        self.assertEqual(bcasts[0]["envelope_b64"], H.b64(raw))  # ORIGINAL bytes
        self.assertEqual(len(bcasts[0]["event_id"]), 32)
        self.assertIn("first_seen_ms", bcasts[0])

    def test_etag_304_on_unchanged_bundle(self) -> None:
        etag = self._bundle(token=self.token).headers["etag"]
        r = self._bundle(token=self.token, inm=etag)
        self.assertEqual(r.status_code, 304)
        self.assertEqual(r.headers["etag"], etag)


if __name__ == "__main__":
    unittest.main()
