"""C3 — webapp wiring smoke tests (served through the C2 static routes).

Proves the gateway serves the wired admin shell (not the throwing template):
every static asset is 200, the shell structure + token-login overlay are
present, the deliberate `apiGet()` throw is gone, the sample markup is removed,
and there is exactly one fetch() call site (the single data path rule).

Pure static-serving assertions — no API contract is exercised or changed here.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from ignirelay_gateway import db
from ignirelay_gateway.api import create_app
from ignirelay_gateway.config import GatewayConfig

TOKEN = "test-admin-token-do-not-ship"  # TEST-ONLY


class WebappSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        db_path = self.tmp / "gw.sqlite"
        conn = db.connect(db_path)
        db.init_db(conn)
        conn.close()
        cfg = GatewayConfig(field_secrets_b64=[], admin_token=TOKEN,
                            db_path=str(db_path))
        self.client = TestClient(create_app(config=cfg),
                                 raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.client.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_static_assets_served_200(self):
        for path in ("/", "/index.html", "/app.js", "/app.css", "/tokens.css"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_index_shell_present_and_no_sample(self):
        html = self.client.get("/").text
        self.assertIn("場域管理台", html)
        for marker in ('id="panel-sos"', 'id="panel-events"',
                       'id="panel-presence"', 'id="panel-nodes"',
                       'id="panel-export"'):
            self.assertIn(marker, html, marker)
        self.assertIn('id="login"', html)          # token-login overlay wired
        self.assertIn('id="detail"', html)          # event-detail overlay wired
        self.assertNotIn("data-sample", html)        # C3 gate: samples removed

    def test_appjs_is_wired_not_throwing(self):
        js = self.client.get("/app.js").text
        self.assertIn("async function apiGet", js)
        self.assertIn("Authorization", js)            # Bearer token attached
        self.assertIn("ig_admin_token", js)           # localStorage token
        self.assertNotIn("API not wired yet", js)      # template throw removed

    def test_appjs_single_fetch_path(self):
        # The single data path rule: exactly one fetch() call site (in apiGet).
        js = self.client.get("/app.js").text
        self.assertEqual(js.count("await fetch("), 1)


if __name__ == "__main__":
    unittest.main()
