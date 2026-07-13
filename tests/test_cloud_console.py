"""E6 — cloud owner/staff console (cloud_api_v1.md §5/§6/§9/§10 + MASTER E6).

Covers the E6 role matrix and the E6-new server surfaces on the SAME cloud app:
  - member has no console (member_token is not a session → 401 everywhere);
  - staff: dashboard + roster read + export + SOS ack, but every mutation 403;
  - owner: full config (name/policy/lifecycle/ecare/roster/staff-rotate/QR);
  - archived field is owner read-only (staff 403);
  - per-field scoping (events + roster) — no cross-field residue;
  - SOS is never masked by peer_visibility on the read API (OD-11);
  - roster note is console-only (never in the member app-bundle);
  - staff-token rotate invalidates the old token;
  - E-CARE api_key: masked readback only, never full via a read path, never logged;
  - member-qr.svg: owner-only, no-store, secret only in the QR bitmap, and an
    INDEPENDENT decoder (pyzbar/zbar) recovers the exact IGNI1 payload from the
    server's actual SVG output; a portable byte-identity check always runs.

TEST-ONLY: the corpus/ random field secrets and sample coordinates never ship.
"""

from __future__ import annotations

import base64
import logging
import re
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from ignirelay_gateway import cloudstore, db, fieldqr, keys
from ignirelay_gateway.config import GatewayConfig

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
    """Reconstruct the QR module matrix from the SERVER's actual SVG output by
    parsing the drawn path geometry (independent of segno's matrix API)."""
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
    """Rasterize the server SVG (via the parsed matrix) and decode it with an
    INDEPENDENT QR decoder (zbar). Returns the decoded string, or None."""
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

    # ── member has no console ────────────────────────────────────────────────
    def test_member_has_no_console(self) -> None:
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        hdr = {"Authorization": "Bearer " + mtok}
        for path in (f"/api/v1/fields/{self.fid}/events",
                     f"/api/v1/fields/{self.fid}/roster",
                     f"/api/v1/fields/{self.fid}/member-qr.svg",
                     "/api/v1/auth/session"):
            self.assertEqual(self.client.get(path, headers=hdr).status_code, 401,
                             path)

    # ── staff: dashboard yes, every management mutation 403 ──────────────────
    def test_staff_reads_but_cannot_manage(self) -> None:
        c = self._staff()
        # allowed reads
        for path in ("/events", "/roster", "/export.csv"):
            self.assertEqual(self.client.get(
                f"/api/v1/fields/{self.fid}{path}", cookies=c).status_code, 200, path)
        # every mutation denied
        self.assertEqual(self.client.patch(f"/api/v1/fields/{self.fid}",
                         json={"peer_visibility": "staff_only"}, cookies=c).status_code, 403)
        self.assertEqual(self.client.patch(f"/api/v1/fields/{self.fid}",
                         json={"ecare_api_key": "x"}, cookies=c).status_code, 403)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                         cookies=c).status_code, 403)
        self.assertEqual(self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                         cookies=c).status_code, 403)
        # roster patch owner-only
        _, _, anon8, _ = H.join_member(self.client, self.fid, self.secret)
        self.assertEqual(self.client.patch(
            f"/api/v1/fields/{self.fid}/roster/{anon8}",
            json={"note": "x"}, cookies=c).status_code, 403)

    def test_staff_can_ack_sos(self) -> None:
        # staff may ack (a real SOS from a joined member so it exists in /sos).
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
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "active", H.now_ms())
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        cloudstore.set_field_status(conn, self.fid, "archived", H.now_ms())
        conn.close()
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=self._owner()).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/events",
                         cookies=self._staff()).status_code, 403)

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
        # staff_only visibility must NOT change the server read API.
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
        # visible in the console roster
        roster = self.client.get(f"/api/v1/fields/{self.fid}/roster",
                                 cookies=self._owner()).json()["roster"]
        self.assertTrue(any(r["note"] == "王小明-3F" for r in roster))
        # NOT in the member app-bundle (no roster / no note on the downlink)
        bundle = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle",
                                 headers={"Authorization": "Bearer " + mtok})
        self.assertNotIn("王小明-3F", bundle.text)

    # ── staff-token rotate invalidates the old token ─────────────────────────
    def test_staff_token_rotate_invalidates_old(self) -> None:
        c = self._owner()
        tok1 = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                                cookies=c).json()["staff_invite_token"]
        # old token grants roster-staff
        _, _, _, _ = H.join_member(self.client, self.fid, self.secret,
                                   staff_token=tok1)
        tok2 = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                                cookies=c).json()["staff_invite_token"]
        self.assertNotEqual(tok1, tok2)
        # a fresh member presenting the OLD token → 403 staff_token_invalid
        priv = None
        import secrets as _s
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes_raw()
        anon8 = _s.token_bytes(8)
        ts = H.now_ms()
        from ignirelay_gateway import cloud as _cloud
        mac = _cloud.join_mac(self.secret, self.fid, anon8, pub, ts)
        r = self.client.post(f"/api/v1/fields/{self.fid}/join", json={
            "anon8": anon8.hex(), "author_pubkey": pub.hex(), "ts_ms": ts,
            "join_mac": mac.hex(), "staff_invite_token": tok1})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "staff_token_invalid")

    # ── E-CARE key: masked readback only, never full, never logged ───────────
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
        # base_url is not a secret and is returned as-is
        self.assertEqual(meta.json()["ecare"]["base_url"], "https://ecare.example")

    # ── member-qr.svg: owner-only, no-store, independent decode ──────────────
    def test_member_qr_owner_only_and_no_store(self) -> None:
        r = self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                            cookies=self._owner())
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("image/svg+xml"))
        self.assertEqual(r.headers.get("cache-control"), "no-store")
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                         cookies=self._staff()).status_code, 403)

    def test_member_qr_requires_public_base_url(self) -> None:
        self.cfg.public_base_url = ""
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                         cookies=self._owner()).status_code, 409)

    def test_member_qr_encodes_exact_payload_and_hides_secret(self) -> None:
        svg = self.client.get(f"/api/v1/fields/{self.fid}/member-qr.svg",
                              cookies=self._owner()).text
        field = self.client.get(f"/api/v1/fields/{self.fid}",
                                cookies=self._owner()).json()
        expected = fieldqr.member_qr_payload(self.secret, field["name"], BASE_URL)
        # (a) portable: the SVG is byte-identical to a fresh render of the
        #     independently-reconstructed expected payload.
        self.assertEqual(svg, fieldqr.render_qr_svg(expected))
        # the raw secret NEVER appears as text in the SVG (only in the bitmap).
        b64s = base64.urlsafe_b64encode(self.secret).rstrip(b"=").decode()
        self.assertNotIn(b64s, svg)
        # (b) independent decoder (zbar) recovers the exact IGNI1 payload from the
        #     server's actual SVG output, and it parses back to this field.
        if not _HAVE_ZBAR:
            self.skipTest("zbar backend unavailable; portable check (a) still ran")
        decoded = zbar_decode_svg(svg)
        self.assertEqual(decoded, expected)
        secret, name, base, staff = parse_igni1(decoded)
        self.assertEqual(secret, self.secret)
        self.assertEqual(base, BASE_URL)
        self.assertIsNone(staff)

    def test_staff_qr_additive_on_rotate_and_decodes(self) -> None:
        rot = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=self._owner()).json()
        self.assertIn("staff_qr_svg", rot)           # additive key when base set
        field = self.client.get(f"/api/v1/fields/{self.fid}",
                                cookies=self._owner()).json()
        expected = fieldqr.staff_qr_payload(self.secret, field["name"], BASE_URL,
                                            rot["staff_invite_token"])
        self.assertEqual(rot["staff_qr_svg"], fieldqr.render_qr_svg(expected))
        if not _HAVE_ZBAR:
            self.skipTest("zbar backend unavailable; portable check still ran")
        decoded = zbar_decode_svg(rot["staff_qr_svg"])
        self.assertEqual(decoded, expected)
        _, _, _, staff = parse_igni1(decoded)
        self.assertEqual(staff, rot["staff_invite_token"])

    def test_staff_qr_omitted_without_public_base_url(self) -> None:
        self.cfg.public_base_url = ""
        rot = self.client.post(f"/api/v1/fields/{self.fid}/staff-token/rotate",
                               cookies=self._owner()).json()
        self.assertIn("staff_invite_token", rot)     # rotate still succeeds
        self.assertNotIn("staff_qr_svg", rot)        # QR omitted (seg4 needs seg3)


class CloudWebappShellTests(unittest.TestCase):
    """The SINGLE webapp shell now carries the cloud console markup, still on
    one fetch() path, without dropping the LAN wiring (no fork)."""
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, *_ = H.build(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def test_cloud_shell_markers_present(self) -> None:
        html = self.client.get("/").text
        for marker in ('id="cloud-login"', 'id="field-switch"', 'id="panel-manage"',
                       'id="panel-map"', 'id="qr-print"', 'data-panel="manage"'):
            self.assertIn(marker, html, marker)
        # LAN shell still intact (single source, no fork)
        for marker in ('id="panel-sos"', 'id="login"', 'id="detail"'):
            self.assertIn(marker, html, marker)
        self.assertNotIn("data-sample", html)

    def test_single_fetch_path_preserved(self) -> None:
        js = self.client.get("/app.js").text
        self.assertEqual(js.count("await fetch("), 1)
        self.assertIn("async function apiGet", js)
        self.assertIn("ig_admin_token", js)          # LAN token path kept


if __name__ == "__main__":
    unittest.main()
