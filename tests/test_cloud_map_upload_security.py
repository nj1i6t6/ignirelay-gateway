"""E7-follow-up map upload hardening (cloud_api_v1.md §10.1).

Codex red lines for `PUT /map`: authenticate BEFORE reading the body; stream the
body with a HARD 8 MiB cap that holds even with no Content-Length / a chunked
body (never buffer the whole thing); validate the actual decoded image format
against the declared MIME; reject decompression bombs. These tests exercise each.
"""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

import _cloudhelp as H


def _png(w: int, h: int, mode: str = "RGB") -> bytes:
    from PIL import Image

    im = Image.new(mode, (w, h), 0 if mode == "L" else (90, 150, 210))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def _jpeg(w: int, h: int) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (w, h), (10, 20, 30)).save(buf, format="JPEG")
    return buf.getvalue()


def _stream(total: int, chunk: int = 256 * 1024):
    """A generator body → httpx sends it chunked (no Content-Length), so the
    server must enforce the cap from the stream, not a header."""
    sent = 0
    while sent < total:
        n = min(chunk, total - sent)
        yield b"\x00" * n
        sent += n


class CloudMapUploadSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        H.add_owner(self.cfg, "staff1", self.fid, "staff")

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _owner(self):
        return H.sess(H.login(self.client, "owner1"))

    def _put(self, cookies, content, ctype="image/png"):
        return self.client.put(f"/api/v1/fields/{self.fid}/map", content=content,
                               headers={"Content-Type": ctype}, cookies=cookies)

    # ── authentication happens BEFORE the body is read ───────────────────────
    def test_unauthorized_large_upload_is_rejected_by_auth_not_size(self) -> None:
        # A non-owner sending a big chunked body must be refused by AUTH (403),
        # not by the size path (413) — proving auth ran before any body read.
        staff = H.sess(H.login(self.client, "staff1"))
        r = self._put(staff, _stream(20 * 1024 * 1024))
        self.assertEqual(r.status_code, 403, r.text)
        # anonymous likewise → 401 before any read.
        r2 = self.client.put(f"/api/v1/fields/{self.fid}/map",
                             content=_stream(20 * 1024 * 1024),
                             headers={"Content-Type": "image/png"})
        self.assertEqual(r2.status_code, 401)

    # ── streaming bounded read: cap holds without Content-Length / chunked ────
    def test_chunked_body_over_cap_is_413(self) -> None:
        r = self._put(self._owner(), _stream(9 * 1024 * 1024))
        self.assertEqual(r.status_code, 413, r.text)
        self.assertEqual(r.json()["error"], "payload_too_large")

    def test_content_length_over_cap_is_413(self) -> None:
        r = self._put(self._owner(), b"\x00" * (8 * 1024 * 1024 + 1))
        self.assertEqual(r.status_code, 413)

    def test_single_oversized_chunk_is_413_without_buffering(self) -> None:
        # A SINGLE frame larger than the whole cap must be refused BEFORE it is
        # copied into our buffer (the check runs before the append). One 9 MiB
        # chunk (not many small ones) → 413.
        r = self._put(self._owner(), _stream(9 * 1024 * 1024, chunk=9 * 1024 * 1024))
        self.assertEqual(r.status_code, 413, r.text)
        self.assertEqual(r.json()["error"], "payload_too_large")

    # ── control JSON bodies are bounded too (calibration / node registry) ─────
    def _big_json(self, total: int = 128 * 1024):
        return _stream(total)                          # junk bytes ≫ the 64 KiB cap

    def test_unauth_large_json_body_is_auth_error_not_read(self) -> None:
        # An unauthenticated caller streaming a huge JSON body to a control
        # endpoint is refused by AUTH (401), never by the size path — proving auth
        # runs before the body is read/parsed.
        r = self.client.put(f"/api/v1/fields/{self.fid}/map/calibration",
                            content=self._big_json(),
                            headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 401, r.text)
        r2 = self.client.put(f"/api/v1/fields/{self.fid}/nodes/registry/7",
                             content=self._big_json(),
                             headers={"Content-Type": "application/json"})
        self.assertEqual(r2.status_code, 401)

    def test_authed_oversized_json_body_is_413(self) -> None:
        # An authenticated owner whose control body exceeds the 64 KiB cap is
        # refused with 413 by the bounded reader before any JSON parse.
        r = self.client.put(f"/api/v1/fields/{self.fid}/nodes/registry/7",
                            content=self._big_json(),
                            headers={"Content-Type": "application/json"},
                            cookies=self._owner())
        self.assertEqual(r.status_code, 413, r.text)
        self.assertEqual(r.json()["error"], "payload_too_large")

    # ── declared MIME must match the actual decoded format ───────────────────
    def test_forged_format_is_415(self) -> None:
        c = self._owner()
        # real JPEG bytes declared image/png
        self.assertEqual(self._put(c, _jpeg(40, 30), "image/png").status_code, 415)
        # real PNG bytes declared image/jpeg
        self.assertEqual(self._put(c, _png(40, 30), "image/jpeg").status_code, 415)

    # ── decompression bomb (small file, huge pixel count) → 413 ──────────────
    def test_decompression_bomb_is_rejected(self) -> None:
        # 8200×8200 grayscale PNG: a tiny solid-color file that decodes to 67.2
        # Mpx (> the 64 Mpx ceiling). It passes the byte cap but must be refused
        # on decode, not expanded into memory.
        bomb = _png(8200, 8200, mode="L")
        self.assertLess(len(bomb), 8 * 1024 * 1024)   # byte size is under the cap
        r = self._put(self._owner(), bomb, "image/png")
        self.assertEqual(r.status_code, 413, r.text)

    # ── a legitimate upload still works end-to-end ───────────────────────────
    def test_legit_upload_ok(self) -> None:
        r = self._put(self._owner(), _png(120, 90))
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["width"], r.json()["height"]), (120, 90))


if __name__ == "__main__":
    unittest.main()
