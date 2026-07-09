"""E3 cloud join + staff tokens (cloud_api_v1.md §6): member/staff join with the
join_mac proof, member_token issuance/rotation, and staff-token rotation
invalidating old staff QRs."""

from __future__ import annotations

import secrets
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloud

import _cloudhelp as H


class CloudJoinTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _join_body(self, *, staff_token=None, ts_ms=None, mac=None):
        anon8 = secrets.token_bytes(8)
        pub = secrets.token_bytes(32)
        ts = H.now_ms() if ts_ms is None else ts_ms
        real_mac = cloud.join_mac(self.secret, self.fid, anon8, pub, ts)
        body = {"anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
                "join_mac": (mac if mac is not None else real_mac).hex()}
        if staff_token is not None:
            body["staff_invite_token"] = staff_token
        return body

    def test_member_join_ok(self) -> None:
        r = self.client.post(f"/api/v1/fields/{self.fid}/join",
                             json=self._join_body())
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["role"], "member")
        self.assertTrue(body["member_token"])
        self.assertEqual(body["field"]["field_id_hex"], self.fid)
        self.assertEqual(body["policy"]["peer_visibility"], "all")

    def test_bad_join_mac_401(self) -> None:
        r = self.client.post(f"/api/v1/fields/{self.fid}/join",
                             json=self._join_body(mac=b"\x00" * 32))
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_rejected")

    def test_replay_window_401(self) -> None:
        old = H.now_ms() - 3 * 86_400_000
        r = self.client.post(f"/api/v1/fields/{self.fid}/join",
                             json=self._join_body(ts_ms=old))
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_rejected")

    def test_unknown_field_404(self) -> None:
        r = self.client.post("/api/v1/fields/" + "0" * 32 + "/join",
                             json=self._join_body())
        self.assertEqual(r.status_code, 404)

    def test_closed_field_403(self) -> None:
        from ignirelay_gateway import cloudstore, db
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        conn.close()
        r = self.client.post(f"/api/v1/fields/{self.fid}/join",
                             json=self._join_body())
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "field_closed")

    def test_staff_join_needs_valid_token(self) -> None:
        # provision an owner + rotate a staff token via the API, then redeem it.
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        sid = H.login(self.client, "owner1")
        rot = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=H.sess(sid)).json()
        token = rot["staff_invite_token"]

        good = self.client.post(f"/api/v1/fields/{self.fid}/join",
                                json=self._join_body(staff_token=token))
        self.assertEqual(good.status_code, 200)
        self.assertEqual(good.json()["role"], "staff")

        bad = self.client.post(f"/api/v1/fields/{self.fid}/join",
                               json=self._join_body(staff_token="wrong-token"))
        self.assertEqual(bad.status_code, 403)
        self.assertEqual(bad.json()["error"], "staff_token_invalid")

    def test_staff_token_rotation_invalidates_old(self) -> None:
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        sid = H.login(self.client, "owner1")
        old = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=H.sess(sid)).json()["staff_invite_token"]
        # rotate again → old token must stop granting roster-staff.
        self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                         cookies=H.sess(sid))
        r = self.client.post(f"/api/v1/fields/{self.fid}/join",
                             json=self._join_body(staff_token=old))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "staff_token_invalid")

    def test_rejoin_rotates_member_token(self) -> None:
        b = self._join_body()
        t1 = self.client.post(f"/api/v1/fields/{self.fid}/join", json=b).json()
        # same anon8/pubkey/ts but re-mint — actually re-join with a fresh ts.
        b2 = dict(b)
        b2["ts_ms"] = H.now_ms()
        import ignirelay_gateway.cloud as C
        b2["join_mac"] = C.join_mac(self.secret, self.fid,
                                    bytes.fromhex(b["anon8"]),
                                    bytes.fromhex(b["author_pubkey"]),
                                    b2["ts_ms"]).hex()
        t2 = self.client.post(f"/api/v1/fields/{self.fid}/join", json=b2).json()
        self.assertNotEqual(t1["member_token"], t2["member_token"])


if __name__ == "__main__":
    unittest.main()
