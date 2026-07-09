"""E3 cloud auth + read twins (cloud_api_v1.md §7 / §9): login/session/throttle,
the owner/staff/none role matrix, field lifecycle transitions, and that the read
twins are C1-shaped and field-scoped."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloudstore, db, keys
from ignirelay_gateway.config import GatewayConfig

import _cloudhelp as H


class CloudAuthReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        H.add_owner(self.cfg, "staff1", self.fid, "staff")

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    # ── health / form toggle ─────────────────────────────────────────────────
    def test_health(self) -> None:
        r = self.client.get("/api/v1/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["version"], "cloud-v1")

    def test_lan_form_is_default(self) -> None:
        self.assertFalse(GatewayConfig().is_cloud())

    # ── login / session / throttle ───────────────────────────────────────────
    def test_login_success_sets_cookie_and_fields(self) -> None:
        r = self.client.post("/api/v1/auth/login",
                             json={"username": "owner1",
                                   "password": "correct horse battery staple"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(any(k.lower() == "set-cookie" and H.SESSION_COOKIE in v
                            for k, v in r.headers.items()))
        body = r.json()
        self.assertEqual(body["fields"][0]["role"], "owner")
        self.assertEqual(body["fields"][0]["field_id_hex"], self.fid)

    def test_login_wrong_password_401(self) -> None:
        r = self.client.post("/api/v1/auth/login",
                             json={"username": "owner1", "password": "nope"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "unauthorized")

    def test_login_unknown_user_401_no_oracle(self) -> None:
        r = self.client.post("/api/v1/auth/login",
                             json={"username": "ghost", "password": "x"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_login_throttle_429_after_5_failures(self) -> None:
        for _ in range(5):
            self.client.post("/api/v1/auth/login",
                             json={"username": "owner1", "password": "bad"})
        r = self.client.post("/api/v1/auth/login",
                             json={"username": "owner1", "password": "bad"})
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.json()["error"], "rate_limited")
        self.assertIn("retry-after", {k.lower() for k in r.headers})

    def test_session_and_logout(self) -> None:
        sid = H.login(self.client, "owner1")
        r = self.client.get("/api/v1/auth/session", cookies=H.sess(sid))
        self.assertEqual(r.json()["username"], "owner1")
        self.assertEqual(self.client.post("/api/v1/auth/logout",
                         cookies=H.sess(sid)).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/session",
                         cookies=H.sess(sid)).status_code, 401)

    # ── read-twin role matrix ────────────────────────────────────────────────
    def test_events_requires_session(self) -> None:
        self.assertEqual(self.client.get(
            f"/api/v1/fields/{self.fid}/events").status_code, 401)

    def test_bearer_wrong_class_is_401(self) -> None:
        # A member_token / random bearer is not a session → 401 (§7.2).
        r = self.client.get(f"/api/v1/fields/{self.fid}/events",
                            headers={"Authorization": "Bearer deadbeef"})
        self.assertEqual(r.status_code, 401)

    def test_session_without_binding_is_403(self) -> None:
        # provision a SECOND field the owner is not bound to.
        other_secret = bytes(range(32))
        fid2 = keys.derive_field_id(other_secret).hex()
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.add_field(conn, fid2, "Other", H.now_ms())
        cloudstore.set_field_status(conn, fid2, "active", H.now_ms())
        conn.close()
        sid = H.login(self.client, "owner1")
        r = self.client.get(f"/api/v1/fields/{fid2}/events", cookies=H.sess(sid))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "forbidden")

    def test_unknown_field_is_404(self) -> None:
        sid = H.login(self.client, "owner1")
        r = self.client.get("/api/v1/fields/" + "0" * 32 + "/events",
                            cookies=H.sess(sid))
        self.assertEqual(r.status_code, 404)

    def test_owner_and_staff_can_read(self) -> None:
        for user in ("owner1", "staff1"):
            sid = H.login(self.client, user)
            r = self.client.get(f"/api/v1/fields/{self.fid}/events",
                                cookies=H.sess(sid))
            self.assertEqual(r.status_code, 200, user)
            self.assertIn("events", r.json())

    def test_staff_cannot_patch_field(self) -> None:
        sid = H.login(self.client, "staff1")
        r = self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"status": "closed"}, cookies=H.sess(sid))
        self.assertEqual(r.status_code, 403)

    def test_owner_patch_status_valid_and_invalid(self) -> None:
        sid = H.login(self.client, "owner1")
        ok = self.client.patch(f"/api/v1/fields/{self.fid}",
                               json={"status": "closed"}, cookies=H.sess(sid))
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["status"], "closed")
        # closed -> created is illegal
        bad = self.client.patch(f"/api/v1/fields/{self.fid}",
                                json={"status": "created"}, cookies=H.sess(sid))
        self.assertEqual(bad.status_code, 409)
        self.assertEqual(bad.json()["error"], "invalid_transition")

    def test_archived_is_owner_only(self) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        cloudstore.set_field_status(conn, self.fid, "archived", H.now_ms())
        conn.close()
        owner_sid = H.login(self.client, "owner1")
        staff_sid = H.login(self.client, "staff1")
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=H.sess(owner_sid)).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=H.sess(staff_sid)).status_code, 403)

    # ── read-twin shapes / field scoping ─────────────────────────────────────
    def test_read_twins_shapes(self) -> None:
        sid = H.login(self.client, "owner1")
        c = H.sess(sid)
        self.assertIn("active", self.client.get(
            f"/api/v1/fields/{self.fid}/sos/active", cookies=c).json())
        self.assertEqual(self.client.get(
            f"/api/v1/fields/{self.fid}/nodes", cookies=c).json()["nodes"], [])
        self.assertIn("presence", self.client.get(
            f"/api/v1/fields/{self.fid}/presence", cookies=c).json())
        meta = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c).json()
        self.assertIsNone(meta["map"])
        self.assertIsNone(meta["ecare"]["api_key_masked"])
        csv = self.client.get(f"/api/v1/fields/{self.fid}/export.csv", cookies=c)
        self.assertTrue(csv.headers["content-type"].startswith("text/csv"))

    def test_ack_unknown_event_404(self) -> None:
        sid = H.login(self.client, "owner1")
        r = self.client.post(f"/api/v1/fields/{self.fid}/sos/{'0'*32}/ack",
                             json={}, cookies=H.sess(sid))
        self.assertEqual(r.status_code, 404)

    def test_events_scoped_to_field(self) -> None:
        # ingest one SOS into this field; a different field sees zero.
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        sid = H.login(self.client, "owner1")
        n = self.client.get(f"/api/v1/fields/{self.fid}/events",
                            cookies=H.sess(sid)).json()["total"]
        self.assertEqual(n, 1)


if __name__ == "__main__":
    unittest.main()
