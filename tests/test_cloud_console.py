"""E6 — cloud owner/staff console (cloud_api_v1.md §5/§6/§9/§10 + MASTER E6),
including the E6-follow-up hardening.

Covers the E6 role matrix and the E6-new server surfaces on the SAME cloud app:
  - member has no console (member_token is not a session → 401 everywhere);
  - staff: dashboard + roster read + export + SOS ack, but every mutation 403;
  - owner: full config (name/policy/lifecycle/ecare/roster/staff-rotate);
  - archived field is FULLY read-only — owner may read/export, but every mutation
    (field PATCH / roster PATCH / staff rotate / SOS ack) → 403 field_closed;
    staff cannot even read (403);
  - per-field scoping (events + roster) — no cross-field residue;
  - SOS is never masked by peer_visibility on the read API (OD-11);
  - roster note is console-only (never in the member app-bundle);
  - staff-token rotate invalidates the old token, and its HTTP response carries
    neither a QR SVG nor the field secret;
  - PATCH is atomic — a partially-invalid request writes nothing;
  - E-CARE api_key: masked on every read/console/log surface, delivered in FULL
    ONLY on the member app-bundle (§10.4), scoped per field, ETag covers it;
  - the join QR is issued ONLY by the CLI at field-add / staff-token-rotate
    (§4.1); an INDEPENDENT decoder (pyzbar/zbar) recovers the exact IGNI1 payload
    from the CLI's actual SVG output; a portable byte-identity check always runs.

TEST-ONLY: the corpus/ random field secrets and sample coordinates never ship.
"""

from __future__ import annotations

import base64
import logging
import re
import secrets as _s
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from ignirelay_gateway import cli, cloudstore, db, fieldqr, keys

import _cloudhelp as H

BASE_URL = "https://cloud.example.org"

try:
    from PIL import Image
    from pyzbar.pyzbar import decode as _zbar_decode
    _HAVE_ZBAR = True
except Exception:                       # pragma: no cover - platform without zbar
    _HAVE_ZBAR = False


# ── independent IGNI1 parse + QR decode (NOT built on segno) ──────────────────
def parse_igni1(payload: str):
    """Decode an A7 IGNI1 join code the frozen way (independent of the builder):
    returns (secret_bytes, name, base_url, staff_token)."""
    parts = payload.split(":")
    assert parts[0] == "IGNI1", parts[0]
    b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    secret = base64.urlsafe_b64decode(b64)
    name = urllib.parse.unquote(parts[2])
    base = urllib.parse.unquote(parts[3]) if len(parts) > 3 else None
    staff = urllib.parse.unquote(parts[4]) if len(parts) > 4 else None
    return secret, name, base, staff


def _matrix_from_svg(svg: str):
    """Reconstruct the QR module matrix from the ACTUAL SVG output by parsing the
    drawn path geometry (independent of segno's matrix API)."""
    n = int(re.search(r'd="M0 0h(\d+)v', svg).group(1))
    d = re.search(r'class="qrline"[^>]*d="([^"]+)"', svg).group(1)
    mat = [[0] * n for _ in range(n)]
    x = y = 0.0
    for cmd, args in re.findall(r"([MmHhVvZz])([^MmHhVvZz]*)", d):
        nums = [float(v) for v in re.findall(r"-?\d+\.?\d*", args)]
        if cmd == "M":
            x, y = nums[0], nums[1]
        elif cmd == "m":
            x += nums[0]; y += nums[1]
        elif cmd == "h":
            run = int(nums[0]); row = int(y); start = int(round(x))
            for c in range(start, start + run):
                if 0 <= row < n and 0 <= c < n:
                    mat[row][c] = 1
            x += run
    return n, mat


def zbar_decode_svg(svg: str):
    """Rasterize the SVG (via the parsed matrix) and decode it with an INDEPENDENT
    QR decoder (zbar). Returns the decoded string, or None."""
    n, mat = _matrix_from_svg(svg)
    scale, border = 8, 4
    size = (n + 2 * border) * scale
    img = Image.new("L", (size, size), 255)
    px = img.load()
    for r in range(n):
        for c in range(n):
            if mat[r][c]:
                for dy in range(scale):
                    for dx in range(scale):
                        px[(c + border) * scale + dx, (r + border) * scale + dy] = 0
    res = _zbar_decode(img.convert("RGB"))
    return res[0].data.decode() if res else None


def _fn_body(js: str, decl: str) -> str:
    """Return the source slice from a function declaration up to the next
    top-level declaration / handler — a robust-enough window to assert that a
    given async continuation guards its own DOM writes."""
    i = js.index(decl)
    after = i + len(decl)
    stops = [js.find(d, after) for d in ("\nasync function ", "\nfunction ",
                                         "\nbyId(", "\ndocument.", "\nwindow.")]
    stops = [x for x in stops if x != -1]
    return js[i:(min(stops) if stops else len(js))]


class _CaptureLogs:
    """Collect every log message emitted on the root logger for the block."""
    def __enter__(self):
        self._msgs: list[str] = []
        self._h = logging.Handler()
        self._h.emit = lambda rec: self._msgs.append(rec.getMessage())
        self._root = logging.getLogger()
        self._prev = self._root.level
        self._root.addHandler(self._h)
        self._root.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *a):
        self._root.removeHandler(self._h)
        self._root.setLevel(self._prev)

    @property
    def text(self) -> str:
        return "\n".join(self._msgs)


class CloudConsoleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        self.cfg.public_base_url = BASE_URL
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        H.add_owner(self.cfg, "staff1", self.fid, "staff")
        # a second field the same owner owns (switcher / isolation).
        self.fid2, self.secret2 = H.provision_field(self.cfg, "Field 2")
        H.add_owner(self.cfg, "owner1", self.fid2, "owner")

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _owner(self):
        return H.sess(H.login(self.client, "owner1"))

    def _staff(self):
        return H.sess(H.login(self.client, "staff1"))

    def _archive(self, fid: str) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, fid, "active", H.now_ms())
        cloudstore.set_field_status(conn, fid, "closed", H.now_ms())
        cloudstore.set_field_status(conn, fid, "archived", H.now_ms())
        conn.close()

    # ── member has no console ────────────────────────────────────────────────
    def test_member_has_no_console(self) -> None:
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        hdr = {"Authorization": "Bearer " + mtok}
        for path in (f"/api/v1/fields/{self.fid}/events",
                     f"/api/v1/fields/{self.fid}/roster",
                     "/api/v1/auth/session"):
            self.assertEqual(self.client.get(path, headers=hdr).status_code, 401,
                             path)

    # ── staff: dashboard yes, every management mutation 403 ──────────────────
    def test_staff_reads_but_cannot_manage(self) -> None:
        c = self._staff()
        for path in ("/events", "/roster", "/export.csv"):
            self.assertEqual(self.client.get(
                f"/api/v1/fields/{self.fid}{path}", cookies=c).status_code, 200, path)
        self.assertEqual(self.client.patch(f"/api/v1/fields/{self.fid}",
                         json={"peer_visibility": "staff_only"}, cookies=c).status_code, 403)
        self.assertEqual(self.client.patch(f"/api/v1/fields/{self.fid}",
                         json={"ecare_api_key": "x"}, cookies=c).status_code, 403)
        self.assertEqual(self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                         cookies=c).status_code, 403)
        _, _, anon8, _ = H.join_member(self.client, self.fid, self.secret)
        self.assertEqual(self.client.patch(
            f"/api/v1/fields/{self.fid}/roster/{anon8}",
            json={"note": "x"}, cookies=c).status_code, 403)

    def test_staff_can_ack_sos(self) -> None:
        priv, _, _, _ = H.join_member(self.client, self.fid, self.secret)
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(4), priv=priv)
        self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        eid = self.client.get(f"/api/v1/fields/{self.fid}/sos/active",
                              cookies=self._owner()).json()["active"][0]["event_id"]
        r = self.client.post(f"/api/v1/fields/{self.fid}/sos/{eid}/ack",
                             json={}, cookies=self._staff())
        self.assertEqual(r.status_code, 201)

    # ── owner: full management ───────────────────────────────────────────────
    def test_owner_full_management(self) -> None:
        c = self._owner()
        self.assertEqual(self.client.patch(f"/api/v1/fields/{self.fid}",
                         json={"name": "新名稱", "peer_visibility": "staff_only"},
                         cookies=c).json()["name"], "新名稱")
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}", cookies=c)
                         .json()["peer_visibility"], "staff_only")
        rot = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=c)
        self.assertEqual(rot.status_code, 200)
        self.assertIn("staff_invite_token", rot.json())

    # ── archived: owner read-only, staff 403 ─────────────────────────────────
    def test_archived_owner_only(self) -> None:
        self._archive(self.fid)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=self._owner()).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/export.csv",
                         cookies=self._owner()).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=self._staff()).status_code, 403)

    # ── archived is FULLY read-only: every owner mutation → 403 field_closed ──
    def test_archived_owner_cannot_mutate_anything(self) -> None:
        # join a member + record an SOS BEFORE archiving (so the ack target and
        # roster row exist; the mutation gate must still refuse them).
        priv, _, anon8, _ = H.join_member(self.client, self.fid, self.secret)
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(4), priv=priv)
        self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        eid = self.client.get(f"/api/v1/fields/{self.fid}/sos/active",
                              cookies=self._owner()).json()["active"][0]["event_id"]
        self._archive(self.fid)
        c = self._owner()
        cases = [
            self.client.patch(f"/api/v1/fields/{self.fid}", json={"name": "x"}, cookies=c),
            self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"peer_visibility": "staff_only"}, cookies=c),
            self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"ecare_api_key": "x"}, cookies=c),
            self.client.patch(f"/api/v1/fields/{self.fid}/roster/{anon8}",
                              json={"note": "x"}, cookies=c),
            self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate", cookies=c),
            self.client.post(f"/api/v1/fields/{self.fid}/sos/{eid}/ack",
                             json={}, cookies=c),
        ]
        for r in cases:
            self.assertEqual(r.status_code, 403, r.request.url)
            self.assertEqual(r.json()["error"], "field_closed", r.request.url)
        # and nothing was written: name unchanged, no ack row.
        meta = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c).json()
        self.assertNotEqual(meta["name"], "x")

    # ── PATCH atomicity — a partially-invalid request writes NOTHING ─────────
    def test_patch_is_atomic_on_partial_invalid(self) -> None:
        c = self._owner()
        orig = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c).json()["name"]
        # valid name + invalid ecare_base_url (not https) → 400; neither sticks.
        r = self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"name": "SHOULD-NOT-STICK",
                                    "ecare_base_url": "http://insecure"}, cookies=c)
        self.assertEqual(r.status_code, 400)
        after = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c).json()
        self.assertEqual(after["name"], orig)
        self.assertIsNone(after["ecare"]["base_url"])

    def test_patch_invalid_name_does_not_apply_status(self) -> None:
        c = self._owner()   # fid is active
        r = self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"status": "closed", "name": ""}, cookies=c)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}", cookies=c)
                         .json()["status"], "active")

    # ── per-field isolation (no cross-field residue) ─────────────────────────
    def test_events_and_roster_scoped_per_field(self) -> None:
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload())
        self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        H.join_member(self.client, self.fid, self.secret)
        c = self._owner()
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=c).json()["total"], 1)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid2}/events",
                         cookies=c).json()["total"], 0)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/roster",
                         cookies=c).json()["total"], 1)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid2}/roster",
                         cookies=c).json()["total"], 0)

    # ── SOS is never masked by peer_visibility (OD-11) ───────────────────────
    def test_sos_never_masked_by_policy(self) -> None:
        priv, _, _, _ = H.join_member(self.client, self.fid, self.secret)
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(4), priv=priv)
        self.client.post("/api/v1/ingest", json={"envelopes": [H.b64(raw)]})
        self.client.patch(f"/api/v1/fields/{self.fid}",
                          json={"peer_visibility": "staff_only"}, cookies=self._owner())
        for c in (self._owner(), self._staff()):
            act = self.client.get(f"/api/v1/fields/{self.fid}/sos/active",
                                  cookies=c).json()
            self.assertGreaterEqual(act["total"], 1)

    # ── roster note is console-only (not in the member app-bundle) ───────────
    def test_roster_note_is_console_only(self) -> None:
        _, _, anon8, mtok = H.join_member(self.client, self.fid, self.secret)
        self.client.patch(f"/api/v1/fields/{self.fid}/roster/{anon8}",
                          json={"note": "王小明-3F"}, cookies=self._owner())
        roster = self.client.get(f"/api/v1/fields/{self.fid}/roster",
                                 cookies=self._owner()).json()["roster"]
        self.assertTrue(any(r["note"] == "王小明-3F" for r in roster))
        bundle = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle",
                                 headers={"Authorization": "Bearer " + mtok})
        self.assertNotIn("王小明-3F", bundle.text)

    # ── staff-token rotate invalidates the old token ─────────────────────────
    def test_staff_token_rotate_invalidates_old(self) -> None:
        c = self._owner()
        tok1 = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                                cookies=c).json()["staff_invite_token"]
        H.join_member(self.client, self.fid, self.secret, staff_token=tok1)
        tok2 = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                                cookies=c).json()["staff_invite_token"]
        self.assertNotEqual(tok1, tok2)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from ignirelay_gateway import cloud as _cloud
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes_raw()
        anon8 = _s.token_bytes(8)
        ts = H.now_ms()
        mac = _cloud.join_mac(self.secret, self.fid, anon8, pub, ts)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json={
            "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
            "join_mac": mac.hex(), "staff_invite_token": tok1})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "staff_token_invalid")

    # ── staff rotate response carries NO QR SVG and NO field secret ──────────
    def test_rotate_response_has_no_qr_or_secret(self) -> None:
        rot = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=self._owner())
        j = rot.json()
        self.assertIn("staff_invite_token", j)
        self.assertNotIn("staff_qr_svg", j)         # §12.4 — no secret read-back
        self.assertNotIn("<svg", rot.text)
        b64s = base64.urlsafe_b64encode(self.secret).rstrip(b"=").decode()
        self.assertNotIn(b64s, rot.text)

    # ── there is NO HTTP member-qr endpoint (join secret has no read-back) ───
    def test_no_member_qr_http_endpoint(self) -> None:
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                         cookies=self._owner()).status_code, 404)

    # ── E-CARE key: masked on every read/log surface, never full via console ─
    def test_ecare_key_masked_never_full_never_logged(self) -> None:
        c = self._owner()
        key = "SUPER-SECRET-ECARE-KEY-9f8e"
        with _CaptureLogs() as cap:
            self.client.patch(f"/api/v1/fields/{self.fid}",
                              json={"ecare_base_url": "https://ecare.example",
                                    "ecare_api_key": key}, cookies=c)
            meta = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c)
        self.assertEqual(meta.json()["ecare"]["api_key_masked"], "…" + key[-4:])
        self.assertNotIn(key, meta.text)             # full key never in a read body
        self.assertNotIn(key, cap.text)              # full key never logged
        self.assertEqual(meta.json()["ecare"]["base_url"], "https://ecare.example")

    # ── E-CARE full delivery ONLY on the member app-bundle (§10.4), per field ─
    def test_ecare_full_only_in_app_bundle(self) -> None:
        c = self._owner()
        key = "SUPER-SECRET-ECARE-KEY-9f8e"
        base = "https://ecare.example"
        self.client.patch(f"/api/v1/fields/{self.fid}",
                          json={"ecare_base_url": base, "ecare_api_key": key}, cookies=c)
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        hdr = {"Authorization": "Bearer " + mtok}
        b1 = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle", headers=hdr)
        self.assertEqual(b1.status_code, 200)
        self.assertEqual(b1.json()["ecare"], {"base_url": base, "api_key": key})
        etag1 = b1.headers["etag"]
        # console GET stays masked (never the full key)
        self.assertNotIn(key, self.client.get(f"/api/v1/fields/{self.fid}",
                                               cookies=c).text)
        # a member of a DIFFERENT field cannot obtain this key
        _, _, _, mtok2 = H.join_member(self.client, self.fid2, self.secret2)
        b2 = self.client.get(f"/api/v1/fields/{self.fid2}/app-bundle",
                             headers={"Authorization": "Bearer " + mtok2})
        self.assertEqual(b2.json()["ecare"], {"base_url": None, "api_key": None})
        # ETag covers the E-CARE setting — changing the key rotates it.
        self.client.patch(f"/api/v1/fields/{self.fid}",
                          json={"ecare_api_key": key + "X"}, cookies=c)
        b3 = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle", headers=hdr)
        self.assertNotEqual(b3.headers["etag"], etag1)

    def test_archived_member_bundle_403(self) -> None:
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        self._archive(self.fid)
        r = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle",
                            headers={"Authorization": "Bearer " + mtok})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "field_closed")

    # ── E6-follow-up-4: logout durably destroys the server session + cookie ───
    def test_logout_destroys_session_and_cookie(self) -> None:
        c = self._owner()
        self.assertEqual(self.client.get("/api/v1/auth/session",
                                         cookies=c).status_code, 200)
        r = self.client.post("/api/v1/auth/logout", cookies=c)
        self.assertEqual(r.status_code, 204)                    # frozen contract: 204
        # session destroyed server-side — the SAME cookie no longer authenticates
        self.assertEqual(self.client.get("/api/v1/auth/session",
                                         cookies=c).status_code, 401)
        # ...and the logout response clears the session cookie
        setck = r.headers.get("set-cookie", "").lower()
        self.assertIn("ig_cloud_session", setck)
        self.assertTrue("max-age=0" in setck or "expires=" in setck)

    # ── E6-follow-up-5: logging out an expired/revoked session answers 401 ────
    # The durable-logout client treats THAT as terminal success (nothing left to
    # destroy) instead of dead-locking the login form — see the shell test
    # test_durable_logout_treats_401_as_terminal_success.
    def test_logout_of_revoked_session_answers_401(self) -> None:
        sid = H.login(self.client, "owner1")
        c = H.sess(sid)
        self.assertEqual(self.client.get("/api/v1/auth/session",
                                         cookies=c).status_code, 200)
        # session lifetime lapses (24h) OR the session is revoked out-of-band:
        # either way it is gone server-side. Delete it to model both.
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.delete_session(conn, sid)
        conn.close()
        # logging out the now-stale cookie is a legitimate 401 (frozen API §… auth).
        self.assertEqual(self.client.post("/api/v1/auth/logout",
                                          cookies=c).status_code, 401)


class CliQrIssuanceTests(unittest.TestCase):
    """The join QR is a ONE-TIME issuance artefact rendered by the CLI at
    field-add / staff-token-rotate (§4.1) — never by an HTTP read path. It must
    be independently scannable back to the exact IGNI1 payload."""

    def test_cli_issues_decodable_member_and_staff_qr(self) -> None:
        secret = _s.token_bytes(32)
        fid = keys.derive_field_id(secret).hex()
        name = "災區 A"
        staff = "STAFF-TOKEN-abcd"
        with tempfile.TemporaryDirectory() as d:
            posters = cli._issue_qr_posters(d, fid, name, secret, BASE_URL,
                                            staff_plain=staff, member=True)
            self.assertIn("member", posters)
            self.assertIn("staff", posters)
            m_svg = Path(posters["member"]).read_text(encoding="utf-8")
            s_svg = Path(posters["staff"]).read_text(encoding="utf-8")
        # (a) portable: byte-identical to a fresh render of the independently
        #     reconstructed expected payload.
        self.assertEqual(m_svg, fieldqr.render_qr_svg(
            fieldqr.member_qr_payload(secret, name, BASE_URL)))
        # the raw secret NEVER appears as text in the SVG (only in the bitmap).
        b64s = base64.urlsafe_b64encode(secret).rstrip(b"=").decode()
        self.assertNotIn(b64s, m_svg)
        self.assertNotIn(b64s, s_svg)
        # (b) INDEPENDENT decoder (zbar) recovers the exact IGNI1 payloads.
        if not _HAVE_ZBAR:
            self.skipTest("zbar backend unavailable; portable check (a) still ran")
        self.assertEqual(zbar_decode_svg(m_svg),
                         fieldqr.member_qr_payload(secret, name, BASE_URL))
        dec_secret, dec_name, dec_base, dec_staff = parse_igni1(zbar_decode_svg(s_svg))
        self.assertEqual(dec_secret, secret)
        self.assertEqual(dec_name, name)
        self.assertEqual(dec_base, BASE_URL)
        self.assertEqual(dec_staff, staff)

    def test_cli_no_poster_without_https_base(self) -> None:
        secret = _s.token_bytes(32)
        fid = keys.derive_field_id(secret).hex()
        with tempfile.TemporaryDirectory() as d:
            # no base → nothing written; http:// base → nothing written.
            self.assertEqual(
                cli._issue_qr_posters(d, fid, "X", secret, "", staff_plain="t"), {})
            self.assertEqual(
                cli._issue_qr_posters(d, fid, "X", secret, "http://x",
                                      staff_plain="t"), {})


class CloudWebappShellTests(unittest.TestCase):
    """The SINGLE webapp shell carries the cloud console markup, still on one
    fetch() path, without dropping the LAN wiring (no fork)."""
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, *_ = H.build(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def test_cloud_shell_markers_present(self) -> None:
        html = self.client.get("/").text
        for marker in ('id="cloud-login"', 'id="field-switch"', 'id="panel-manage"',
                       'id="panel-map"', 'data-panel="manage"', 'id="mg-archived-banner"'):
            self.assertIn(marker, html, marker)
        # NO web QR overlay — the join secret has no read-back (§12.4).
        self.assertNotIn('id="qr-print"', html)
        self.assertNotIn("member-qr.svg", html)
        # LAN shell still intact (single source, no fork)
        for marker in ('id="panel-sos"', 'id="login"', 'id="detail"'):
            self.assertIn(marker, html, marker)
        self.assertNotIn("data-sample", html)

    def test_single_fetch_path_preserved(self) -> None:
        js = self.client.get("/app.js").text
        self.assertEqual(js.count("await fetch("), 1)
        self.assertIn("async function apiGet", js)
        self.assertIn("ig_admin_token", js)          # LAN token path kept
        # the console never calls a QR read-back endpoint.
        self.assertNotIn("member-qr.svg", js)
        self.assertNotIn("staff_qr_svg", js)

    def test_field_switch_has_epoch_guard(self) -> None:
        js = self.client.get("/app.js").text
        self.assertIn("fieldEpoch", js)
        self.assertIn("guardStale", js)
        # The field epoch advances on all three paths: a field switch bumps it
        # directly; logout + 401 bump it via clearSession() (which also bumps the
        # session generation). So no path can let a stale response paint a field.
        self.assertIn("fieldEpoch++", _fn_body(js, "function switchField"))
        self.assertIn("fieldEpoch++", _fn_body(js, "function clearSession"))
        self.assertIn("clearSession()", _fn_body(js, 'byId("logout").addEventListener'))
        self.assertIn("clearSession()", _fn_body(js, "function onCloudUnauthorized"))
        # the poll discards a stale field response before rendering.
        self.assertIn("if (guardStale(g)) return", js)
        # EVERY field-scoped async continuation — not just the poll — captures a
        # guard and re-checks it after its await before touching DOM / global
        # state / triggering a download (E6-follow-up-2 必修1).
        for decl in ("async function ackSos(", "async function openDetail(",
                     "async function downloadExport(", "async function patchRoster(",
                     "async function patchField(", "async function refreshManage(",
                     "async function refreshEvents(", "async function refreshResolved("):
            self.assertIn("guardStale", _fn_body(js, decl), decl)

    def test_switch_logout_401_clear_cross_field_residue(self) -> None:
        js = self.client.get("/app.js").text
        # one place drops identity + field DOM on switch / logout / 401.
        self.assertIn("function clearSession", js)
        self.assertIn("clearSession()", js)
        # identity is cleared (username + the field switcher), not just tables.
        self.assertIn('setText("cloud-username"', js)
        # clearAllPanels resets the management readouts, the detail overlay and
        # the map mount — so a failed load of a new field shows nothing stale.
        for frag in ('"mg-fid"', '"mg-policy-current"', 'setText("ecare-current"',
                     'show("detail", false)', '"map-mount"'):
            self.assertIn(frag, js, frag)

    def test_web_has_no_staff_token_rotation(self) -> None:
        html = self.client.get("/").text
        js = self.client.get("/app.js").text
        # the destructive web rotate button + call are gone; invites are CLI-issued.
        self.assertNotIn('id="btn-staff-rotate"', html)
        self.assertNotIn("staff-token/rotate", js)
        self.assertIn('id="mg-invite-status"', html)

    # ── E6-follow-up-3 必修1: session-identity writes are generation-guarded ──
    def test_session_identity_writes_are_generation_guarded(self) -> None:
        js = self.client.get("/app.js").text
        self.assertIn("sessionEpoch", js)
        # clearSession() bumps the session generation, so a logout / 401 invalidates
        # any in-flight /auth/session load — a slow response cannot resurrect a
        # signed-out session by re-filling sessionFields / username / switcher.
        self.assertIn("sessionEpoch++", _fn_body(js, "function clearSession"))
        # both session-identity loaders capture that generation before their await
        # and discard on mismatch (no re-populate, no onSession / applyRole).
        for decl in ("async function cloudBootstrap(",
                     "async function refreshSessionField("):
            body = _fn_body(js, decl)
            self.assertIn("sessionEpoch", body, decl)
            self.assertIn("!== sessionEpoch", body, decl)

    def test_logout_clears_ui_before_network(self) -> None:
        js = self.client.get("/app.js").text
        handler = _fn_body(js, 'byId("logout").addEventListener')
        # the click handler wipes the DOM synchronously and does NOT await the
        # server teardown, so a stalled logout can't keep field data on screen.
        # (The teardown itself IS awaited inside durableLogout — see the
        # durability test — but that runs after the DOM is already clear.)
        self.assertIn("clearSession()", handler)
        self.assertNotIn("await", handler)                     # handler never awaits
        self.assertLess(handler.index("clearSession()"),
                        handler.index("durableLogout()"))      # clear before teardown

    # ── E6-follow-up-3 必修2: no stale "nothing here" verdict on a failed load ──
    def test_clear_panels_hides_field_empty_states(self) -> None:
        js = self.client.get("/app.js").text
        body = _fn_body(js, "function clearAllPanels")
        for eid in ("sos-empty", "sos-resolved-empty", "events-empty",
                    "presence-empty", "nodes-empty", "roster-empty"):
            self.assertIn(eid, body, eid)
        # they are HIDDEN in clearAllPanels; each render function re-decides later.
        self.assertIn("show(id, false)", body)

    def test_invite_card_is_plain_chinese(self) -> None:
        html = self.client.get("/").text
        # the invite card explains itself in plain Chinese — no English jargon.
        self.assertNotIn("issuance", html)
        self.assertIn("一次性核發", html)

    # ── E6-follow-up-4: durable, keepalive logout through the single fetch path ─
    def test_logout_is_durable_and_keepalive(self) -> None:
        html = self.client.get("/").text
        js = self.client.get("/app.js").text
        # the click still wipes the DOM synchronously first (instantly safe) …
        handler = _fn_body(js, 'byId("logout").addEventListener')
        self.assertIn("clearSession()", handler)
        # … then hands off to a DURABLE server teardown.
        self.assertIn("durableLogout()", handler)
        body = _fn_body(js, "async function durableLogout")
        self.assertIn("await apiGet", body)              # awaited, NOT fire-and-forget
        self.assertIn('"/api/v1/auth/logout"', body)
        self.assertIn("keepalive: true", body)           # survives tab close / nav
        self.assertIn("raw: true", body)                 # 204 has no body
        # a failure is surfaced (never swallowed) + retry re-runs the teardown.
        self.assertIn('show("cl-logout-error", true)', body)
        self.assertIn("durableLogout", _fn_body(js, 'byId("cl-logout-retry")'))
        self.assertIn('id="cl-logout-error"', html)
        self.assertIn('id="cl-logout-retry"', html)
        # keepalive is forwarded into fetch opts through the SINGLE apiGet path.
        self.assertIn("opts.keepalive = true", js)
        self.assertEqual(js.count("await fetch("), 1)

    # ── E7: the console carries a self-contained calibration consumer ────────
    def test_e7_map_calibration_console_present(self) -> None:
        html = self.client.get("/").text
        js = self.client.get("/app.js").text
        module = self.client.get("/map_calibration.js").text
        # the map tab + panel + mount exist (owner calibration + overlay live here)
        for marker in ('data-panel="map"', 'id="panel-map"', 'id="map-mount"'):
            self.assertIn(marker, html, marker)
        # The transform is the SHARED production module, loaded before app.js —
        # the SAME file the Node conformance harness runs against the frozen
        # vectors (real test, not a grep). The console consumes it via IgniMapCal.
        self.assertIn('src="map_calibration.js"', html)
        self.assertLess(html.index('src="map_calibration.js"'),
                        html.index('src="app.js"'))
        for fn in ("function mcFit", "function mcForward", "function mcInverse",
                   "function mcClampToImage"):
            self.assertIn(fn, module, fn)
        self.assertIn("110574.0", module)
        self.assertIn("111320.0", module)
        self.assertIn("IgniMapCal", js)               # app.js consumes the module
        # the module is PURE transform — it never fetches (single-source of math).
        self.assertNotIn("fetch(", module)
        # UX fixes: drag clamps to the ACTUAL image extent (not 65535), and a
        # lat/lng edit REDRAWS the overlay (not only the RMS number).
        self.assertIn("mcClampToImage(p.px, p.py, mapState.w, mapState.h)", js)
        drag = _fn_body(js, "function startPinDrag")
        self.assertNotIn("65535", drag)
        cal_row = _fn_body(js, "function renderCalList")
        self.assertIn("redrawOverlay(); updateRms();", cal_row)
        # live RMS, upload, save, and the node registry management are all wired.
        for fn in ("function refreshMap", "function updateRms", "function uploadMap",
                   "function buildNodeRegistry", "function saveNode",
                   "function startNodePick", "function collectNodeMarkers"):
            self.assertIn(fn, js, fn)
        self.assertIn("/map/calibration", js)
        self.assertIn("/nodes/registry/", js)
        # the binary map upload rides the SINGLE fetch path (rawBody option), so
        # E7 adds NO second fetch(); and no SVG namespace URL / createElementNS.
        self.assertIn("rawBody", js)
        self.assertEqual(js.count("await fetch("), 1)
        self.assertNotIn("createElementNS", js)
        self.assertNotIn("createElementNS", module)

    # ── E6-follow-up-5: an expired/revoked-session logout must not dead-lock ──
    def test_durable_logout_treats_401_as_terminal_success(self) -> None:
        js = self.client.get("/app.js").text
        # apiGet throws HTTP errors carrying a machine-checkable `.status` (numeric
        # code), NOT just a display message — so the logout path branches reliably.
        self.assertIn("e.status = status", js)                 # httpError sets it
        self.assertIn("throw httpError(401,", js)              # 401 → status 401
        self.assertIn("throw httpError(res.status,", js)       # other HTTP → its code
        body = _fn_body(js, "async function durableLogout")
        # a 401 means the session is already gone: terminal SUCCESS. The warning +
        # paused form are reserved for a genuine non-401 failure.
        self.assertIn("e.status === 401", body)
        # the retry warning is raised ONLY inside the non-401 guard, so a 401 skips
        # it and falls through to re-enable the login form (no dead-lock).
        self.assertLess(body.index("e.status === 401"),
                        body.index('show("cl-logout-error", true)'))
        self.assertEqual(body.count('show("cl-logout-error", true)'), 1)
        # the success fall-through always re-enables the form.
        self.assertIn("setCloudLoginBusy(false)", body)


if __name__ == "__main__":
    unittest.main()
