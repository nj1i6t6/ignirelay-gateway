"""Map-calibration v1 vectors — console (JS) consumer test (E7-follow-up D-JS).

Codex red line: a conformance test that only greps app.js for function names /
strings does NOT prove the console transform agrees with the App Dart + cloud
Python ends. This test EXECUTES the production JS calibration module
(``webapp/map_calibration.js``) via Node against the SAME frozen
``map_calibration_v1_vectors.json`` — read in place from the sibling App repo,
NEVER copied (spec §10) — and asserts every positive vector refits + projects +
inverts within the §10 tolerances and every negative vector rejects with its
declared reason. So all three consumers (Dart / Python / JS) pass ONE corpus.

The heavy lifting lives in ``tests/js/map_calibration_conformance.js`` (it does
the real assertions and exits non-zero on any mismatch). This wrapper resolves
Node + the vectors, runs the harness, and asserts a clean exit AND a plausible
summary (so a harness that silently ran nothing would fail here too).

Skips only when Node or the vectors are absent (stand-alone gateway checkout);
wherever both are present (CI / dev) it MUST be green.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_HARNESS = _REPO_ROOT / "tests" / "js" / "map_calibration_conformance.js"


def _vectors_path() -> Path:
    override = os.environ.get("IGNIRELAY_MAP_CAL_VECTORS")
    if override:
        return Path(override)
    ide_root = _REPO_ROOT.parent
    return ide_root / "IgniRelay" / "docs" / "specs" / "map_calibration_v1_vectors.json"


class MapCalibrationJsVectorsTests(unittest.TestCase):
    def test_js_consumer_passes_the_frozen_vectors(self) -> None:
        node = shutil.which("node")
        if node is None:
            raise unittest.SkipTest(
                "node not on PATH — the JS conformance harness needs Node to "
                "execute the production webapp/map_calibration.js")
        vectors = _vectors_path()
        if not vectors.exists():
            raise unittest.SkipTest(
                f"map-calibration vectors not found at {vectors}; set "
                "IGNIRELAY_MAP_CAL_VECTORS (never copy the file — spec §10)")
        self.assertTrue(_HARNESS.exists(), f"missing harness {_HARNESS}")

        proc = subprocess.run(
            [node, str(_HARNESS), str(vectors)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(
            proc.returncode, 0,
            f"JS conformance failed (exit {proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}")

        # The harness prints a summary of what it actually exercised; assert it so
        # a harness that ran zero vectors could not pass silently.
        summary = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(summary["ok"])
        self.assertGreaterEqual(summary["positive"], 12)
        self.assertGreaterEqual(summary["negative"], 4)
        self.assertGreater(summary["probes"], 0)
        self.assertGreater(summary["inverse"], 0)


if __name__ == "__main__":
    unittest.main()
