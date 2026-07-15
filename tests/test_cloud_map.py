"""E7 cloud map & calibration endpoints (cloud_api_v1.md §10.1–10.3).

Covers the owner upload / re-encode path, the dual-auth download, the
control-point single-source calibration store + validation, the pixel-frame
change rule, and save→reload→refit idempotency (DoD D3). The numeric transform
itself is pinned separately by test_map_calibration_vectors.py — here we prove
the SERVER wiring (roles, storage, rejection→HTTP mapping).
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloudstore, db, map_calibration as mc

import _cloudhelp as H


def _img(w: int, h: int, fmt: str = "PNG", exif: object = None) -> bytes:
    from PIL import Image

    im = Image.new("RGB", (w, h), (90, 150, 210))
    buf = io.BytesIO()
    if exif is not None:
        im.save(buf, format=fmt, exif=exif)
    else:
        im.save(buf, format=fmt)
    return buf.getvalue()


# A known-good pair (2 pts ⇒ exact fit, no mirror check) and a 3-pt north-up set
# plus its pixel-mirrored copy (⇒ mirror-detected). Values are TEST-ONLY.
VALID_2 = [{"px": 100, "py": 100, "lat": 24.15, "lng": 120.65},
           {"px": 500, "py": 100, "lat": 24.15, "lng": 120.66}]
VALID_3 = [{"px": 100, "py": 1000, "lat": 24.0, "lng": 120.0},
           {"px": 500, "py": 1000, "lat": 24.0, "lng": 120.01},
           {"px": 100, "py": 600, "lat": 24.01, "lng": 120.0}]
MIRROR_3 = [{"px": 2000 - p["px"], "py": p["py"], "lat": p["lat"], "lng": p["lng"]}
            for p in VALID_3]


class CloudMapTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))
        H.add_owner(self.cfg, "owner1", self.fid, "owner")
        H.add_owner(self.cfg, "staff1", self.fid, "staff")

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    # helpers ────────────────────────────────────────────────────────────────
    def _owner(self):
        return H.sess(H.login(self.client, "owner1"))

    def _staff(self):
        return H.sess(H.login(self.client, "staff1"))

    def _put_map(self, cookies, data, ctype="image/png"):
        return self.client.put(f"/api/v1/fields/{self.fid}/map", content=data,
                               headers={"Content-Type": ctype}, cookies=cookies)

    def _put_cal(self, cookies, points):
        return self.client.put(f"/api/v1/fields/{self.fid}/map/calibration",
                               json={"control_points": points}, cookies=cookies)

    def _archive(self) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        cloudstore.set_field_status(conn, self.fid, "archived", H.now_ms())
        conn.close()

    # ── upload + re-encode + download ────────────────────────────────────────
    def test_owner_uploads_and_reads_back_with_etag(self) -> None:
        r = self._put_map(self._owner(), _img(100, 80))
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual((body["width"], body["height"]), (100, 80))
        self.assertEqual(body["content_type"], "image/png")
        self.assertEqual(len(body["sha256"]), 64)
        sha = body["sha256"]

        # GET (owner session) returns the image + ETag = sha256.
        g = self.client.get(f"/api/v1/fields/{self.fid}/map", cookies=self._owner())
        self.assertEqual(g.status_code, 200)
        self.assertEqual(g.headers["etag"], f'"{sha}"')
        self.assertIn("private", g.headers.get("cache-control", ""))
        self.assertEqual(g.headers["content-type"], "image/png")
        # If-None-Match on the same sha → 304 (App caches to disk, §10.2).
        g304 = self.client.get(f"/api/v1/fields/{self.fid}/map",
                               headers={"If-None-Match": f'"{sha}"'},
                               cookies=self._owner())
        self.assertEqual(g304.status_code, 304)

    def test_member_token_can_download_map(self) -> None:
        self._put_map(self._owner(), _img(64, 64))
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        g = self.client.get(f"/api/v1/fields/{self.fid}/map",
                            headers={"Authorization": "Bearer " + mtok})
        self.assertEqual(g.status_code, 200)
        # a member of a DIFFERENT field cannot read this one (401, no oracle).
        fid2, secret2 = H.provision_field(self.cfg, "F2")
        _, _, _, mtok2 = H.join_member(self.client, fid2, secret2)
        g2 = self.client.get(f"/api/v1/fields/{self.fid}/map",
                             headers={"Authorization": "Bearer " + mtok2})
        self.assertEqual(g2.status_code, 401)

    def test_downscale_caps_longest_edge_to_4096(self) -> None:
        r = self._put_map(self._owner(), _img(5000, 1000))
        self.assertEqual(r.status_code, 200, r.text)
        b = r.json()
        self.assertEqual(b["width"], 4096)               # longest edge capped
        self.assertEqual(b["height"], round(1000 * 4096 / 5000))  # aspect kept

    def test_reencode_strips_exif(self) -> None:
        from PIL import Image

        exif = Image.Exif()
        exif[0x9286] = "GPS-BEARING-SECRET"              # UserComment
        exif[0x010F] = "PhotographerName"                # Make
        r = self._put_map(self._owner(), _img(50, 40, "JPEG", exif=exif),
                          ctype="image/jpeg")
        self.assertEqual(r.status_code, 200, r.text)
        g = self.client.get(f"/api/v1/fields/{self.fid}/map", cookies=self._owner())
        out = Image.open(io.BytesIO(g.content))
        self.assertEqual(dict(out.getexif()), {})        # metadata gone

    # ── role matrix + bad input ──────────────────────────────────────────────
    def test_map_upload_is_owner_only(self) -> None:
        self.assertEqual(self._put_map(self._staff(), _img(10, 10)).status_code, 403)
        # no session (member/anon) → 401.
        self.assertEqual(self.client.put(
            f"/api/v1/fields/{self.fid}/map", content=_img(10, 10),
            headers={"Content-Type": "image/png"}).status_code, 401)

    def test_map_rejects_bad_media_and_oversize(self) -> None:
        c = self._owner()
        self.assertEqual(self._put_map(c, b"hello", "text/plain").status_code, 415)
        self.assertEqual(self._put_map(c, b"not-an-image", "image/png").status_code,
                         415)
        self.assertEqual(self._put_map(c, b"", "image/png").status_code, 400)
        big = b"\x00" * (8 * 1024 * 1024 + 1)
        self.assertEqual(self._put_map(c, big, "image/png").status_code, 413)

    def test_get_map_404_when_unset(self) -> None:
        self.assertEqual(self.client.get(f"/api/v1/fields/{self.fid}/map",
                                         cookies=self._owner()).status_code, 404)

    # ── calibration store + single-source ────────────────────────────────────
    def test_calibration_requires_map_then_stores_points_only(self) -> None:
        # no map yet → 409 no_map.
        r409 = self._put_cal(self._owner(), VALID_2)
        self.assertEqual(r409.status_code, 409)
        self.assertEqual(r409.json()["error"], "no_map")

        self._put_map(self._owner(), _img(100, 80))
        r = self._put_cal(self._owner(), VALID_2)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(len(body["control_points"]), 2)
        # the DISPLAY fit summary is present (recomputed, never an input).
        for k in ("rms_px", "rms_m", "scale_px_per_m", "updated_ms"):
            self.assertIn(k, body)

        # GET calibration returns the same object.
        g = self.client.get(f"/api/v1/fields/{self.fid}/map/calibration",
                            cookies=self._owner())
        self.assertEqual(g.status_code, 200)
        self.assertEqual(g.json()["control_points"], body["control_points"])

        # field GET carries map + calibration (control POINTS only — no rms).
        meta = self.client.get(f"/api/v1/fields/{self.fid}",
                               cookies=self._owner()).json()
        self.assertIsNotNone(meta["map"])
        self.assertEqual(list(meta["calibration"].keys()), ["control_points"])

    def test_single_source_storage_has_no_coefficient_columns(self) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        cols = {r[1] for r in conn.execute("PRAGMA table_info(field_calibrations)")}
        conn.close()
        self.assertEqual(cols, {"field_id_hex", "control_points_json", "updated_ms"})
        for forbidden in ("a", "b", "tx", "ty", "scale", "scale_px_per_m",
                          "theta", "rotation", "rotation_deg", "coeff"):
            self.assertNotIn(forbidden, cols)

    def test_calibration_validation_maps_reasons(self) -> None:
        self._put_map(self._owner(), _img(100, 80))
        c = self._owner()
        cases = {
            "too-few-points": [VALID_2[0]],
            "too-many-points": [{"px": i, "py": i, "lat": 24.0 + i * 1e-4,
                                 "lng": 120.0 + i * 1e-4} for i in range(11)],
            "coincident-points": [VALID_2[0], VALID_2[0]],
            "mirror-detected": MIRROR_3,
            "invalid-coordinate": [{"px": 1, "py": 1, "lat": 86.0, "lng": 1.0},
                                   {"px": 2, "py": 2, "lat": 3.0, "lng": 4.0}],
        }
        for reason, points in cases.items():
            r = self._put_cal(c, points)
            self.assertEqual(r.status_code, 400, f"{reason}: {r.text}")
            self.assertEqual(r.json()["detail"], reason, reason)
        # a malformed body (missing key / non-numeric) is a bad_request, not a fit.
        for bad in ({"control_points": [{"px": 1, "py": 2, "lat": 3}]},
                    {"control_points": "nope"},
                    {}):
            rb = self.client.put(f"/api/v1/fields/{self.fid}/map/calibration",
                                 json=bad, cookies=c)
            self.assertEqual(rb.status_code, 400, bad)

    def test_calibration_is_owner_only(self) -> None:
        self._put_map(self._owner(), _img(100, 80))
        self.assertEqual(self._put_cal(self._staff(), VALID_2).status_code, 403)
        self.assertEqual(self.client.put(
            f"/api/v1/fields/{self.fid}/map/calibration",
            json={"control_points": VALID_2}).status_code, 401)

    # ── pixel-frame change rule (§10.1) ──────────────────────────────────────
    def test_map_replace_same_dims_keeps_calibration_diff_dims_clears(self) -> None:
        c = self._owner()
        self._put_map(c, _img(100, 80))
        self.assertEqual(self._put_cal(c, VALID_2).status_code, 200)
        # same dimensions → calibration retained.
        self._put_map(c, _img(100, 80))
        self.assertEqual(self.client.get(
            f"/api/v1/fields/{self.fid}/map/calibration", cookies=c).status_code, 200)
        # different dimensions → old pins meaningless → cleared.
        self._put_map(c, _img(120, 80))
        self.assertEqual(self.client.get(
            f"/api/v1/fields/{self.fid}/map/calibration", cookies=c).status_code, 404)
        meta = self.client.get(f"/api/v1/fields/{self.fid}", cookies=c).json()
        self.assertIsNone(meta["calibration"])

    # ── save → reload → refit idempotency (DoD D3) ───────────────────────────
    def test_calibration_save_reload_refit_is_idempotent(self) -> None:
        c = self._owner()
        self._put_map(c, _img(600, 600))
        put = self._put_cal(c, VALID_3).json()
        got = self.client.get(f"/api/v1/fields/{self.fid}/map/calibration",
                              cookies=c).json()
        # stored points round-trip byte-exact; server-recomputed fit is stable.
        self.assertEqual(got["control_points"], put["control_points"])
        self.assertAlmostEqual(got["scale_px_per_m"], put["scale_px_per_m"], places=9)
        self.assertAlmostEqual(got["rms_px"], put["rms_px"], places=9)
        # an independent local refit from the reloaded points reproduces it.
        pts = mc.parse_control_points(got["control_points"])
        fit = mc.fit_calibration(pts)
        self.assertTrue(fit.ok)
        self.assertAlmostEqual(fit.transform.scale_px_per_m, put["scale_px_per_m"],
                               places=9)
        # PUT the same points again → identical stored result (no drift).
        again = self._put_cal(c, got["control_points"]).json()
        self.assertEqual(again["control_points"], put["control_points"])
        self.assertAlmostEqual(again["rms_px"], put["rms_px"], places=9)

    def test_member_app_bundle_carries_map_and_calibration(self) -> None:
        self._put_map(self._owner(), _img(100, 80))
        self._put_cal(self._owner(), VALID_2)
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        bundle = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle",
                                 headers={"Authorization": "Bearer " + mtok}).json()
        self.assertIsNotNone(bundle["map"])
        self.assertEqual(bundle["map"]["width"], 100)
        self.assertEqual(len(bundle["calibration"]["control_points"]), 2)

    # ── archived is terminal read-only for map + calibration (§4) ────────────
    def test_archived_field_refuses_map_and_calibration_writes(self) -> None:
        self._put_map(self._owner(), _img(100, 80))
        self._put_cal(self._owner(), VALID_2)
        self._archive()
        rm = self._put_map(self._owner(), _img(100, 80))
        self.assertEqual(rm.status_code, 403)
        self.assertEqual(rm.json()["error"], "field_closed")
        rc = self._put_cal(self._owner(), VALID_2)
        self.assertEqual(rc.status_code, 403)
        self.assertEqual(rc.json()["error"], "field_closed")


if __name__ == "__main__":
    unittest.main()
