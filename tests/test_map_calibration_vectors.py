"""Map-calibration v1 vectors consumer test — cloud Python side (E7 D2).

The soul of E7 is cross-end agreement: the App Dart overlay, this cloud Python
validator, and the console JS all implement ``map_calibration_v1.md``
INDEPENDENTLY and must all pass the SAME
``map_calibration_v1_vectors.json``. This test pins the Python transform in
``ignirelay_gateway/map_calibration.py`` against that one committed file — read
in place from the sibling App repo, NEVER copied here (spec §10; master plan
E7 #4 forbids a second copy).

Vectors location (frozen, spec "File locations"): App repo
``IgniRelay/docs/specs/map_calibration_v1_vectors.json``. Resolution order:
  1. ``IGNIRELAY_MAP_CAL_VECTORS`` env var (absolute path override), else
  2. the sibling-repo default computed from this file's location.
If neither resolves (App repo not checked out beside the gateway) the test
skips with a pointer to the env var, so the gateway suite still runs stand-alone
— but wherever both repos are present (CI / dev) it executes and must be green.
"""

from __future__ import annotations

import json
import math
import os
import unittest
from pathlib import Path

from ignirelay_gateway import map_calibration as mc


def _vectors_path() -> Path:
    override = os.environ.get("IGNIRELAY_MAP_CAL_VECTORS")
    if override:
        return Path(override)
    # tests/ -> ignirelay-gateway/ -> IDE/ ; the App repo is a sibling.
    ide_root = Path(__file__).resolve().parents[2]
    return ide_root / "IgniRelay" / "docs" / "specs" / "map_calibration_v1_vectors.json"


def _points(raw) -> list:
    return [mc.ControlPoint(float(p["px"]), float(p["py"]),
                            float(p["lat"]), float(p["lng"])) for p in raw]


class MapCalibrationVectorsTests(unittest.TestCase):
    """Every positive sample refits to the committed transform within the §10
    tolerances; every negative sample rejects with its declared reason."""

    @classmethod
    def setUpClass(cls) -> None:
        path = _vectors_path()
        if not path.exists():
            raise unittest.SkipTest(
                "map-calibration vectors not found at "
                f"{path}; set IGNIRELAY_MAP_CAL_VECTORS to the App repo copy "
                "(never copy the file into this repo — spec §10 single source)")
        cls.vectors = json.loads(path.read_text(encoding="utf-8"))
        cls.tol = cls.vectors["meta"]["tolerances"]

    # ── metadata: shared spec + FROZEN projection constants ──────────────────
    def test_metadata_and_frozen_projection_constants(self) -> None:
        meta = self.vectors["meta"]
        self.assertEqual(meta["spec_rev"], mc.SPEC_REV)
        proj = meta["projection"]
        # The Python consumer's constants ARE the vectors' constants (which are
        # in turn the A10b radar constants — spec §3). Pin them to each other.
        self.assertEqual(proj["metres_per_deg_lat"], mc.METRES_PER_DEG_LAT)
        self.assertEqual(proj["metres_per_deg_lng_equator"],
                         mc.METRES_PER_DEG_LNG_EQUATOR)
        self.assertGreaterEqual(len(self.vectors["positive"]), 12)
        self.assertGreaterEqual(len(self.vectors["negative"]), 4)
        self.assertEqual(self.tol["probe_px"], 0.01)

    # ── class coverage the vectors must carry (mirrors the Dart consumer) ────
    def test_class_coverage(self) -> None:
        counts = set()
        rot0 = rot90 = rot_arb = sign_cross = wrap_cross = False
        perturbed = 0
        for s in self.vectors["positive"]:
            pts = _points(s["control_points"])
            counts.add(len(pts))
            rot = float(s["expect"]["rotation_deg"])
            if rot < 1e-6 or rot > 360.0 - 1e-6:
                rot0 = True
            if abs(rot - 90.0) < 1e-6:
                rot90 = True
            if min(abs(rot - ax) for ax in (0.0, 90.0, 180.0, 270.0, 360.0)) > 1.0:
                rot_arb = True
            lngs = [p.lng for p in pts]
            if min(lngs) < 0 < max(lngs) and (max(lngs) - min(lngs)) < 180.0:
                sign_cross = True
            if max(lngs) - min(lngs) > 180.0:
                wrap_cross = True
            if float(s["expect"]["rms_px"]) > 0.05:
                perturbed += 1
        self.assertTrue({2, 3, 5, 10} <= counts, f"missing point counts: {counts}")
        self.assertTrue(rot0 and rot90 and rot_arb, "rotation coverage incomplete")
        self.assertTrue(sign_cross, "no longitude sign-crossing sample")
        self.assertTrue(wrap_cross, "no antimeridian-wrap sample")
        self.assertGreaterEqual(perturbed, 3, "need >=3 non-zero-residual samples")

    # ── positive: refit reproduces the committed transform + probes agree ────
    def test_positive_samples_refit_and_probe(self) -> None:
        tp = float(self.tol["probe_px"])
        tf = float(self.tol["fit_params"])
        tr = float(self.tol["rms"])
        ti = float(self.tol["inverse_deg"])
        for s in self.vectors["positive"]:
            name = s["name"]
            exp = s["expect"]
            res = mc.fit_calibration(_points(s["control_points"]))
            self.assertTrue(res.ok, f'positive "{name}": {res.reason}')
            t = res.transform
            self.assertLessEqual(abs(t.a - float(exp["a"])), tf, f'{name}: a')
            self.assertLessEqual(abs(t.b - float(exp["b"])), tf, f'{name}: b')
            self.assertLessEqual(abs(t.tx - float(exp["tx"])), tf, f'{name}: tx')
            self.assertLessEqual(abs(t.ty - float(exp["ty"])), tf, f'{name}: ty')
            self.assertLessEqual(
                abs(t.scale_px_per_m - float(exp["scale_px_per_m"])), tf,
                f'{name}: scale')
            self.assertLessEqual(
                abs(t.rotation_deg - float(exp["rotation_deg"])), tf,
                f'{name}: rotation')
            self.assertLessEqual(abs(res.rms_px - float(exp["rms_px"])), tr,
                                 f'{name}: rms_px')
            self.assertLessEqual(abs(res.rms_m - float(exp["rms_m"])), tr,
                                 f'{name}: rms_m')

            # forward probes — the headline |Δpx| ≤ 0.01 contract assertion.
            for probe in s["probes"]:
                px, py = t.forward(float(probe["lat"]), float(probe["lng"]))
                self.assertLessEqual(abs(px - float(probe["px"])), tp,
                                     f'{name}: probe px')
                self.assertLessEqual(abs(py - float(probe["py"])), tp,
                                     f'{name}: probe py')

            # inverse probes (|Δdeg| ≤ 1e-7) + forward∘inverse round-trip.
            for probe in s["inverse_probes"]:
                px, py = float(probe["px"]), float(probe["py"])
                lat, lng = t.inverse(px, py)
                self.assertLessEqual(abs(lat - float(probe["lat"])), ti,
                                     f'{name}: inverse lat')
                self.assertLessEqual(abs(lng - float(probe["lng"])), ti,
                                     f'{name}: inverse lng')
                ax, ay = t.forward(lat, lng)
                self.assertLessEqual(abs(ax - px), tp, f'{name}: round-trip px')
                self.assertLessEqual(abs(ay - py), tp, f'{name}: round-trip py')

            # uncertainty-circle conversion (spec §5): radius_px = u_m × scale.
            self.assertAlmostEqual(t.radius_px_for(25.0),
                                   25.0 * t.scale_px_per_m, places=9)

    # ── negative: every sample rejects with its declared reason ──────────────
    def test_negative_samples_reject_with_reason(self) -> None:
        seen = set()
        for s in self.vectors["negative"]:
            res = mc.fit_calibration(_points(s["control_points"]))
            self.assertEqual(res.reason, s["expect_reason"],
                             f'negative "{s["name"]}"')
            self.assertIsNone(res.transform)
            seen.add(s["expect_reason"])
        self.assertTrue(
            {"too-few-points", "too-many-points", "coincident-points",
             "mirror-detected"} <= seen,
            f"mandated negative classes missing: {seen}")

    # ── the no-mirror rule is LIVE: reflecting an accepted layout is rejected ─
    def test_reflection_trips_mirror_check(self) -> None:
        exemplar = next(s for s in self.vectors["positive"]
                        if len(s["control_points"]) >= 3)
        pts = _points(exemplar["control_points"])
        mirrored = [mc.ControlPoint(2000.0 - p.px, p.py, p.lat, p.lng) for p in pts]
        self.assertEqual(mc.fit_calibration(mirrored).reason, "mirror-detected")

    # ── parse_control_points guards malformed bodies before the numeric fit ──
    def test_parse_rejects_malformed_shapes(self) -> None:
        for bad in ([{"px": 1, "py": 2, "lat": 3}],           # missing lng
                    [{"px": 1, "py": 2, "lat": 3, "lng": "x"}],   # non-numeric
                    [{"px": True, "py": 2, "lat": 3, "lng": 4}],  # bool
                    "not-a-list"):
            with self.assertRaises(ValueError):
                mc.parse_control_points(bad)
        # a well-shaped body parses to ControlPoints (RANGE checks are the fit's).
        pts = mc.parse_control_points(
            [{"px": 1, "py": 2, "lat": 3, "lng": 4},
             {"px": 5, "py": 6, "lat": 7, "lng": 8}])
        self.assertEqual(len(pts), 2)
        self.assertIsInstance(pts[0], mc.ControlPoint)


if __name__ == "__main__":
    unittest.main()
