"""W1 F10: join-challenge + possession proof, J1/J2, legacy tokens, F10 reject."""
from __future__ import annotations

import secrets
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ignirelay_gateway import cloud, cloud_join, cloudstore, db

import _cloudhelp as H


class JoinProofTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        self.fid_b = bytes.fromhex(self.fid)

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _priv(self):
        return Ed25519PrivateKey.generate()

    def _chal_body(self, priv, *, anon8=None, ts=None, action="join",
                   request_id=None, pub=None):
        pub = pub if pub is not None else priv.public_key().public_bytes_raw()
        anon8 = anon8 or secrets.token_bytes(8)
        ts = H.now_ms() if ts is None else ts
        request_id = request_id or secrets.token_bytes(16)
        mac = cloud.join_mac(self.secret, self.fid, anon8, pub, ts)
        msg = cloud_join.challenge_request_input(
            self.fid_b, anon8, pub, ts, action, request_id)
        return {
            "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
            "action": action, "join_mac": mac.hex(),
            "request_sig": priv.sign(msg).hex(),
            "request_id": request_id.hex(),
        }, anon8, pub, request_id

    def _join_from_chal(self, priv, chal_body, ch, *, staff_token=None):
        anon8 = bytes.fromhex(chal_body["anon8"])
        pub = bytes.fromhex(chal_body["author_pubkey"])
        proof = cloud_join.proof_input(
            self.fid_b, anon8, pub, bytes.fromhex(ch["nonce"]),
            ch["ts_ms"], ch["action"])
        body = {
            "anon8": chal_body["anon8"], "author_pubkey": chal_body["author_pubkey"],
            "ts_ms": ch["ts_ms"], "action": ch["action"],
            "join_mac": chal_body["join_mac"],
            "challenge_id": ch["challenge_id"],
            "possession_sig": priv.sign(proof).hex(),
        }
        if staff_token is not None:
            body["staff_invite_token"] = staff_token
        return body

    def test_hmac_only_join_rejected(self) -> None:
        anon8 = secrets.token_bytes(8)
        pub = secrets.token_bytes(32)
        ts = H.now_ms()
        mac = cloud.join_mac(self.secret, self.fid, anon8, pub, ts)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json={
            "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
            "join_mac": mac.hex(),
        })
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_proof_required")

    def test_f10_staff_pubkey_without_privkey_rejected(self) -> None:
        staff_plain, digest = __import__(
            "ignirelay_gateway.cloudauth", fromlist=["new_token"]).new_token()
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_staff_token(conn, self.fid, digest, H.now_ms())
        conn.close()
        staff_priv, staff_pub, _, _ = H.join_member(
            self.client, self.fid, self.secret, staff_token=staff_plain)
        attacker = self._priv()
        attacker_anon = bytes.fromhex("fe" * 8)
        ts = H.now_ms()
        mac = cloud.join_mac(self.secret, self.fid, attacker_anon, staff_pub, ts)
        rid = secrets.token_bytes(16)
        # attacker signs with THEIR key but puts staff pubkey in the body
        msg = cloud_join.challenge_request_input(
            self.fid_b, attacker_anon, staff_pub, ts, "join", rid)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json={
            "anon8": attacker_anon.hex(), "author_pubkey": staff_pub.hex(),
            "ts_ms": ts, "action": "join", "join_mac": mac.hex(),
            "request_sig": attacker.sign(msg).hex(), "request_id": rid.hex(),
        })
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_proof_required")

    def test_member_join_with_proof(self) -> None:
        priv, pub, anon, token = H.join_member(self.client, self.fid, self.secret)
        self.assertTrue(token)
        conn = db.connect(Path(self.cfg.db_path))
        row = cloudstore.roster_row(conn, self.fid, pub.hex())
        conn.close()
        self.assertEqual(row["proof_version"], 1)
        self.assertEqual(row["role"], "member")

    def test_same_request_id_replay_keeps_nonce(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        a = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        b = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(a.status_code, 200, a.text)
        self.assertEqual(b.status_code, 200, b.text)
        self.assertEqual(a.json()["challenge_id"], b.json()["challenge_id"])
        self.assertEqual(a.json()["nonce"], b.json()["nonce"])
        self.assertEqual(a.json()["expires_ms"], b.json()["expires_ms"])

    def test_same_request_id_different_key_is_mismatch(self) -> None:
        priv1 = self._priv()
        body1, _, _, rid = self._chal_body(priv1)
        a = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body1)
        self.assertEqual(a.status_code, 200, a.text)
        priv2 = self._priv()
        body2, _, _, _ = self._chal_body(priv2, request_id=rid)
        b = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body2)
        self.assertEqual(b.status_code, 401)
        self.assertEqual(b.json()["error"], "challenge_mismatch")
        self.assertNotEqual(b.json().get("nonce"), a.json()["nonce"])

    def test_expired_unused_challenge_replay_rejected(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        a = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(a.status_code, 200, a.text)
        cid = a.json()["challenge_id"]
        conn = db.connect(Path(self.cfg.db_path))
        conn.execute(
            "UPDATE join_challenges SET expires_ms = 1 WHERE challenge_id_hex=?",
            (cid,))
        conn.commit()
        conn.close()
        b = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(b.status_code, 401)
        self.assertEqual(b.json()["error"], "challenge_replay")

    def test_new_request_id_replaces_unused_without_mutating_old_id(self) -> None:
        priv = self._priv()
        b1, _, pub, _ = self._chal_body(priv)
        r1 = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=b1)
        old_id = r1.json()["challenge_id"]
        old_nonce = r1.json()["nonce"]
        b2, _, _, _ = self._chal_body(
            priv, anon8=bytes.fromhex(b1["anon8"]), pub=pub, ts=b1["ts_ms"])
        r2 = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=b2)
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertNotEqual(r2.json()["challenge_id"], old_id)
        self.assertNotEqual(r2.json()["nonce"], old_nonce)
        delayed = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=b1)
        self.assertEqual(delayed.status_code, 401)
        self.assertEqual(delayed.json()["error"], "challenge_replay")
        conn = db.connect(Path(self.cfg.db_path))
        old = conn.execute(
            "SELECT status, nonce_hex FROM join_challenges WHERE challenge_id_hex=?",
            (old_id,)).fetchone()
        conn.close()
        self.assertEqual(old["status"], "replaced")
        self.assertEqual(old["nonce_hex"], old_nonce)

    def test_cas_does_not_consume_replaced_nonce(self) -> None:
        priv = self._priv()
        b1, _, pub, _ = self._chal_body(priv)
        ch1 = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=b1).json()
        join1 = self._join_from_chal(priv, b1, ch1)
        b2, _, _, _ = self._chal_body(
            priv, anon8=bytes.fromhex(b1["anon8"]), pub=pub, ts=b1["ts_ms"])
        self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=b2)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join1)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "challenge_replay")

    def test_bad_possession_does_not_consume(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        flipped = bytearray(bytes.fromhex(join["possession_sig"]))
        flipped[-1] ^= 1
        join["possession_sig"] = bytes(flipped).hex()
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 401)
        good = self._join_from_chal(priv, body, ch)
        ok = self.client.post(f"/api/v1/fields/{self.fid}/join", json=good)
        self.assertEqual(ok.status_code, 200, ok.text)

    def test_ts_ms_rejects_bool_and_string(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        body["ts_ms"] = True
        r = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(r.status_code, 400)
        body, _, _, _ = self._chal_body(priv)
        body["ts_ms"] = "1782000000000"
        r = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(r.status_code, 400)

    def test_wrong_staff_token_403(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv, action="staff-join")
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch, staff_token="wrong-token")
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "staff_token_invalid")

    def test_uppercase_hex_rejected(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        body["anon8"] = body["anon8"].upper()
        r = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(r.status_code, 400)

    def test_legacy_token_invalidated(self) -> None:
        priv, pub, anon, token = H.join_member(self.client, self.fid, self.secret)
        conn = db.connect(Path(self.cfg.db_path))
        conn.execute(
            "UPDATE roster SET proof_version = 0, member_token_sha256 = ? "
            "WHERE field_id_hex = ?",
            (__import__("ignirelay_gateway.cloudauth", fromlist=["x"]).token_digest(token),
             self.fid),
        )
        conn.execute("DELETE FROM join_proof_meta")
        conn.commit()
        cloudstore.init_cloud_schema(conn)
        row = cloudstore.roster_by_member_token(conn, self.fid, token)
        conn.close()
        self.assertIsNone(row)

    def test_staff_relogin_without_invite(self) -> None:
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        sid = H.login(self.client, "owner1")
        tok = self.client.post(
            f"/api/v1/fields/{self.fid}/staff-token/rotate",
            cookies=H.sess(sid)).json()["staff_invite_token"]
        priv, pub, anon, _ = H.join_member(
            self.client, self.fid, self.secret, staff_token=tok)
        priv2, pub2, _, token2 = H.join_member(
            self.client, self.fid, self.secret, priv=priv,
            anon16=bytes.fromhex(anon + "00" * 8))
        self.assertEqual(pub, pub2)
        conn = db.connect(Path(self.cfg.db_path))
        row = cloudstore.roster_row(conn, self.fid, pub.hex())
        conn.close()
        self.assertEqual(row["role"], "staff")
        self.assertEqual(row["proof_version"], 1)
        self.assertTrue(token2)

    def test_anonymous_sos_ingest_still_works_without_join(self) -> None:
        env = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(4))
        r = self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(env)]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["accepted"], 1)

    def test_missing_request_sig_is_join_proof_required(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        del body["request_sig"]
        r = self.client.post(f"/api/v1/fields/{self.fid}/join-challenge", json=body)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_proof_required")
        conn = db.connect(Path(self.cfg.db_path))
        n = conn.execute("SELECT COUNT(*) AS c FROM join_challenges").fetchone()["c"]
        conn.close()
        self.assertEqual(n, 0)

    def test_request_sig_field_tampers_rejected(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ts = body["ts_ms"]
        other_pub = self._priv().public_key().public_bytes_raw()
        cases = {
            "anon8": {**body, "anon8": "aa" * 8},
            "author_pubkey": {**body, "author_pubkey": other_pub.hex()},
            "action": {**body, "action": "rejoin"},
            "request_id": {**body, "request_id": "cc" * 16},
        }
        for which, tampered in cases.items():
            a = bytes.fromhex(tampered["anon8"])
            p = bytes.fromhex(tampered["author_pubkey"])
            tampered["join_mac"] = cloud.join_mac(
                self.secret, self.fid, a, p, ts).hex()
            r = self.client.post(
                f"/api/v1/fields/{self.fid}/join-challenge", json=tampered)
            self.assertEqual(r.status_code, 401, which)
            self.assertEqual(r.json()["error"], "join_proof_required", which)

    def test_ts_ms_rejects_float_negative_and_overflow(self) -> None:
        priv = self._priv()
        for bad in (1782000000000.0, -1, 1 << 63):
            body, _, _, _ = self._chal_body(priv)
            body["ts_ms"] = bad
            r = self.client.post(
                f"/api/v1/fields/{self.fid}/join-challenge", json=body)
            self.assertEqual(r.status_code, 400, bad)

    def test_proof_path_bad_mac_is_join_rejected(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        join["join_mac"] = "00" * 32
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "join_rejected")

    def test_join_nonce_in_body_is_ignored(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        join["nonce"] = "ff" * 16
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 200, r.text)

    def test_consumed_challenge_retry_is_replay(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        first = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(first.status_code, 200, first.text)
        second = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(second.status_code, 401)
        self.assertEqual(second.json()["error"], "challenge_replay")

    def test_challenge_expired(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        conn = db.connect(Path(self.cfg.db_path))
        field = cloudstore.get_field(conn, self.fid)
        with self.assertRaises(cloud.ApiError) as ctx:
            cloud_join.complete_join(
                conn, fid=self.fid, field_id=self.fid_b, secret=self.secret,
                field_row=field, body=join, now_ms=ch["expires_ms"] + 1)
        conn.close()
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.code, "challenge_expired")

    def test_field_close_rolls_back_unconsumed(self) -> None:
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        conn.close()
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "field_closed")
        conn = db.connect(Path(self.cfg.db_path))
        row = conn.execute(
            "SELECT status FROM join_challenges WHERE challenge_id_hex=?",
            (ch["challenge_id"],)).fetchone()
        conn.close()
        self.assertEqual(row["status"], "unused")

    def test_legacy_anon_yields_to_proved_owner(self) -> None:
        priv1, pub1, anon, _ = H.join_member(self.client, self.fid, self.secret)
        conn = db.connect(Path(self.cfg.db_path))
        conn.execute(
            "UPDATE roster SET proof_version = 0, member_token_sha256 = ? "
            "WHERE field_id_hex = ? AND author_pubkey_hex = ?",
            (cloudstore.LEGACY_TOKEN_SENTINEL, self.fid, pub1.hex()),
        )
        conn.commit()
        conn.close()
        priv2 = self._priv()
        body, _, _, _ = self._chal_body(
            priv2, anon8=bytes.fromhex(anon))
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv2, body, ch)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 200, r.text)
        conn = db.connect(Path(self.cfg.db_path))
        old = cloudstore.roster_row(conn, self.fid, pub1.hex())
        new = cloudstore.roster_row(
            conn, self.fid, priv2.public_key().public_bytes_raw().hex())
        conn.close()
        self.assertIsNone(old["anon8"])
        self.assertEqual(new["anon8"], anon)
        self.assertEqual(new["proof_version"], 1)

    def test_binding_conflict_rolls_back_consume(self) -> None:
        priv1, pub1, anon, _ = H.join_member(self.client, self.fid, self.secret)
        priv2 = self._priv()
        body, _, _, _ = self._chal_body(
            priv2, anon8=bytes.fromhex(anon))
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv2, body, ch)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json=join)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"], "binding_conflict")
        conn = db.connect(Path(self.cfg.db_path))
        row = conn.execute(
            "SELECT status FROM join_challenges WHERE challenge_id_hex=?",
            (ch["challenge_id"],)).fetchone()
        other = cloudstore.roster_row(
            conn, self.fid, priv2.public_key().public_bytes_raw().hex())
        owner = cloudstore.roster_row(conn, self.fid, pub1.hex())
        conn.close()
        self.assertEqual(row["status"], "unused")
        self.assertIsNone(other)
        self.assertEqual(owner["anon8"], anon)

    def _insert_legacy(self, pub_hex: str, anon8_hex: str) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        conn.execute(
            "INSERT INTO roster (field_id_hex, author_pubkey_hex, anon8, role, "
            "joined_ms, note, member_token_sha256, proof_version) "
            "VALUES (?, ?, ?, 'member', ?, NULL, ?, 0)",
            (self.fid, pub_hex, anon8_hex, H.now_ms(),
             cloudstore.LEGACY_TOKEN_SENTINEL),
        )
        conn.commit()
        conn.close()

    def test_multiple_legacy_anon_yields_once_then_conflict(self) -> None:
        anon = secrets.token_bytes(8).hex()
        self._insert_legacy("11" * 32, anon)
        self._insert_legacy("22" * 32, anon)
        priv_a = self._priv()
        body_a, _, _, _ = self._chal_body(priv_a, anon8=bytes.fromhex(anon))
        ch_a = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body_a).json()
        r_a = self.client.post(
            f"/api/v1/fields/{self.fid}/join",
            json=self._join_from_chal(priv_a, body_a, ch_a))
        self.assertEqual(r_a.status_code, 200, r_a.text)
        priv_b = self._priv()
        body_b, _, _, _ = self._chal_body(priv_b, anon8=bytes.fromhex(anon))
        ch_b = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body_b).json()
        r_b = self.client.post(
            f"/api/v1/fields/{self.fid}/join",
            json=self._join_from_chal(priv_b, body_b, ch_b))
        self.assertEqual(r_b.status_code, 409)
        self.assertEqual(r_b.json()["error"], "binding_conflict")
        conn = db.connect(Path(self.cfg.db_path))
        proved = conn.execute(
            "SELECT author_pubkey_hex FROM roster WHERE field_id_hex=? "
            "AND anon8=? AND proof_version >= 1",
            (self.fid, anon)).fetchall()
        conn.close()
        self.assertEqual(len(proved), 1)
        self.assertEqual(proved[0]["author_pubkey_hex"],
                         priv_a.public_key().public_bytes_raw().hex())

    def test_multiple_legacy_plus_proved_occupier_conflicts(self) -> None:
        priv1, pub1, anon, _ = H.join_member(self.client, self.fid, self.secret)
        self._insert_legacy("aa" * 32, anon)
        self._insert_legacy("bb" * 32, anon)
        priv2 = self._priv()
        body, _, _, _ = self._chal_body(priv2, anon8=bytes.fromhex(anon))
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        r = self.client.post(
            f"/api/v1/fields/{self.fid}/join",
            json=self._join_from_chal(priv2, body, ch))
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["error"], "binding_conflict")
        conn = db.connect(Path(self.cfg.db_path))
        owner = cloudstore.roster_row(conn, self.fid, pub1.hex())
        other = cloudstore.roster_row(
            conn, self.fid, priv2.public_key().public_bytes_raw().hex())
        legacy_still = conn.execute(
            "SELECT COUNT(*) AS c FROM roster WHERE field_id_hex=? AND anon8=?",
            (self.fid, anon)).fetchone()["c"]
        conn.close()
        self.assertEqual(owner["anon8"], anon)
        self.assertEqual(owner["proof_version"], 1)
        self.assertIsNone(other)
        self.assertGreaterEqual(legacy_still, 1)

    def test_join_expiry_reread_after_write_lock(self) -> None:
        import threading
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        holder_released = threading.Event()
        pre_lock = threading.Event()
        samples: list[bool] = []
        err: list[BaseException] = []
        ok: list[dict] = []

        def clock() -> int:
            samples.append(holder_released.is_set())
            if len(samples) == 1:
                pre_lock.set()
                return ch["expires_ms"]
            return ch["expires_ms"] + 1

        def worker() -> None:
            conn = db.connect(Path(self.cfg.db_path))
            try:
                field = cloudstore.get_field(conn, self.fid)
                out = cloud_join.complete_join(
                    conn, fid=self.fid, field_id=self.fid_b, secret=self.secret,
                    field_row=field, body=join, clock=clock)
                ok.append(out)
            except BaseException as exc:
                err.append(exc)
            finally:
                conn.close()

        holder = db.connect(Path(self.cfg.db_path))
        holder.isolation_level = None
        holder.execute("BEGIN IMMEDIATE")
        t = threading.Thread(target=worker)
        t.start()
        self.assertTrue(pre_lock.wait(2))
        holder_released.set()
        holder.commit()
        t.join(10)
        holder.close()
        self.assertEqual(ok, [])
        self.assertEqual(len(err), 1, err)
        self.assertIsInstance(err[0], cloud.ApiError)
        self.assertEqual(err[0].code, "challenge_expired")
        self.assertGreaterEqual(len(samples), 2)
        self.assertTrue(samples[-1], "expiry must be sampled after the write lock")

    def test_proof_v1_token_survives_remigration(self) -> None:
        _p, _pub, _a, token = H.join_member(self.client, self.fid, self.secret)
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.init_cloud_schema(conn)
        row = cloudstore.roster_by_member_token(conn, self.fid, token)
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["proof_version"], 1)

    def test_empty_db_migration_marks_schema(self) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        meta = conn.execute(
            "SELECT v FROM join_proof_meta WHERE k = 'schema'").fetchone()
        conn.close()
        self.assertEqual(meta["v"], "1")

    def test_parallel_consume_one_wins(self) -> None:
        import threading
        priv = self._priv()
        body, _, _, _ = self._chal_body(priv)
        ch = self.client.post(
            f"/api/v1/fields/{self.fid}/join-challenge", json=body).json()
        join = self._join_from_chal(priv, body, ch)
        ok: list[dict] = []
        err: list[BaseException] = []

        def worker() -> None:
            conn = db.connect(Path(self.cfg.db_path))
            try:
                field = cloudstore.get_field(conn, self.fid)
                out = cloud_join.complete_join(
                    conn, fid=self.fid, field_id=self.fid_b, secret=self.secret,
                    field_row=field, body=join, now_ms=H.now_ms())
                ok.append(out)
            except BaseException as exc:
                err.append(exc)
            finally:
                conn.close()

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(len(ok), 1, (ok, err))
        self.assertEqual(len(err), 1, err)
        self.assertIsInstance(err[0], cloud.ApiError)
        self.assertEqual(err[0].status, 401)
        self.assertEqual(err[0].code, "challenge_replay")
        conn = db.connect(Path(self.cfg.db_path))
        n = conn.execute(
            "SELECT COUNT(*) AS c FROM roster WHERE field_id_hex=?",
            (self.fid,)).fetchone()["c"]
        conn.close()
        self.assertEqual(n, 1)


class FieldTagCollisionTests(unittest.TestCase):
    def test_collision_fail_fast_no_secret_in_message(self) -> None:
        import hashlib
        import base64
        from ignirelay_gateway.config import FieldTagCollisionError, GatewayConfig
        seen = {}
        pair = None
        for i in range(1_000_000):
            secret = hashlib.sha256(b"audit-only-field-" + str(i).encode()).digest()
            tag = hashlib.sha256(secret).digest()[:4]
            if tag in seen:
                pair = [seen[tag], secret]
                break
            seen[tag] = secret
        self.assertIsNotNone(pair)
        cfg = GatewayConfig(field_secrets_b64=[
            base64.b64encode(s).decode() for s in pair])
        with self.assertRaises(FieldTagCollisionError) as ctx:
            cfg.fields_by_tag()
        msg = str(ctx.exception)
        self.assertNotIn(pair[0].hex(), msg)
        for s in pair:
            self.assertNotIn(base64.b64encode(s).decode(), msg)

    def test_duplicate_same_field_dedupes(self) -> None:
        import base64
        import _corpus
        from ignirelay_gateway.config import GatewayConfig
        secret = _corpus.test_field_secret()
        b64 = base64.b64encode(secret).decode()
        cfg = GatewayConfig(field_secrets_b64=[b64, b64])
        tags = cfg.fields_by_tag()
        self.assertEqual(len(tags), 1)

    def _colliding_cfg(self):
        import hashlib
        import base64
        from ignirelay_gateway.config import GatewayConfig
        seen = {}
        pair = None
        for i in range(1_000_000):
            secret = hashlib.sha256(b"audit-only-field-" + str(i).encode()).digest()
            tag = hashlib.sha256(secret).digest()[:4]
            if tag in seen:
                pair = [seen[tag], secret]
                break
            seen[tag] = secret
        self.assertIsNotNone(pair)
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cfg = GatewayConfig(
            field_secrets_b64=[base64.b64encode(s).decode() for s in pair],
            db_path=str(Path(tmp.name) / "gw.sqlite"),
        )
        return cfg, pair, tmp

    def test_load_collision_fail_fast(self) -> None:
        from ignirelay_gateway.config import FieldTagCollisionError, GatewayConfig
        cfg, pair, tmp = self._colliding_cfg()
        path = Path(tmp.name) / "gateway_config.json"
        cfg.write(path)
        with self.assertRaises(FieldTagCollisionError) as ctx:
            GatewayConfig.load(path)
        msg = str(ctx.exception)
        self.assertNotIn(pair[0].hex(), msg)
        tmp.cleanup()

    def test_lan_create_app_collision_fail_fast(self) -> None:
        from ignirelay_gateway.api import create_app
        from ignirelay_gateway.config import FieldTagCollisionError
        cfg, pair, tmp = self._colliding_cfg()
        with self.assertRaises(FieldTagCollisionError) as ctx:
            create_app(config=cfg)
        msg = str(ctx.exception)
        self.assertNotIn(pair[0].hex(), msg)
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
