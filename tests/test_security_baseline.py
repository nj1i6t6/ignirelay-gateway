"""C7 — security baseline regression tests.

Locks the security controls documented in docs/SECURITY_BASELINE_C7.md against
regression:

- token required on every `/api/*` except `/api/health`;
- no token / malformed header / wrong scheme / wrong token all 401 — regardless
  of whether the endpoint exists or the method is correct (pre-routing gate);
- fail-closed when no admin_token is configured;
- static web + `/api/health` remain reachable without a token;
- no secret (admin_token / field secret) ever appears in a response body or a
  log record.

These complement (not replace) the auth cases in test_api.py; here the matrix is
enumerated explicitly so the C7 checklist can cite named evidence.
"""

from __future__ import annotations

import io
import logging
import unittest

from test_api import AUTH, PROTECTED_GET, TOKEN, _Base  # reuse seed + fixtures

from fastapi.testclient import TestClient

from ignirelay_gateway.api import create_app
from ignirelay_gateway.config import GatewayConfig

# Header shapes that must all be rejected as unauthenticated.
BAD_AUTH_HEADERS = [
    None,                               # no Authorization header at all
    {"Authorization": ""},              # empty
    {"Authorization": "Bearer "},       # Bearer, empty token
    {"Authorization": "Bearer wrong-token"},   # wrong token
    {"Authorization": f"Bearer {TOKEN}x"},     # near-miss (extra char)
    {"Authorization": f"Basic {TOKEN}"},       # wrong scheme
    {"Authorization": f"bearer {TOKEN}"},      # wrong case (scheme is exact)
    {"Authorization": f"Bearer{TOKEN}"},       # missing separator space
]


class AuthMatrixTests(_Base):
    def test_every_protected_get_rejects_bad_auth(self):
        for path in PROTECTED_GET:
            for hdr in BAD_AUTH_HEADERS:
                r = self.client.get(path, headers=hdr)
                self.assertEqual(r.status_code, 401, f"{path} {hdr}")
                self.assertEqual(r.json(), {"error": "unauthorized"},
                                 f"{path} {hdr}")

    def test_valid_token_lets_protected_get_through(self):
        for path in PROTECTED_GET:
            self.assertEqual(self.client.get(path, headers=AUTH).status_code,
                             200, path)

    def test_ack_write_requires_token(self):
        eid = "a" * 31 + "2"  # seeded SOS event
        self.assertEqual(
            self.client.post(f"/api/sos/{eid}/ack").status_code, 401)
        self.assertEqual(
            self.client.post(f"/api/sos/{eid}/ack",
                             headers={"Authorization": "Bearer nope"}
                             ).status_code, 401)

    # — the pre-routing gate: unknown path / wrong method still 401 w/o token —
    def test_unknown_api_path_gated_before_404(self):
        self.assertEqual(self.client.get("/api/does-not-exist").status_code, 401)
        # a valid token gets the real 404
        self.assertEqual(
            self.client.get("/api/does-not-exist", headers=AUTH).status_code,
            404)

    def test_bare_api_gated(self):
        self.assertEqual(self.client.get("/api").status_code, 401)

    def test_wrong_method_gated_before_405(self):
        self.assertEqual(self.client.post("/api/events").status_code, 401)
        r = self.client.post("/api/events", headers=AUTH)
        self.assertEqual(r.status_code, 405)
        self.assertIn("allow", {k.lower() for k in r.headers})

    # — public surfaces stay open —
    def test_health_open_without_token(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

    def test_static_open_without_token(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    # — no secret leaks into any response body —
    def test_no_token_in_response_bodies(self):
        for path in PROTECTED_GET + ["/api/health"]:
            hdr = None if path == "/api/health" else AUTH
            r = self.client.get(path, headers=hdr)
            self.assertNotIn(TOKEN, r.text, path)


class FailClosedTests(unittest.TestCase):
    """No admin_token configured ⇒ every protected endpoint is 401, even with a
    Bearer header (fail-closed; a blank token can never authenticate)."""

    def setUp(self) -> None:
        cfg = GatewayConfig(field_secrets_b64=[], admin_token="",
                            db_path=":memory:")
        self.client = TestClient(create_app(config=cfg),
                                 raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.client.close()

    def test_empty_config_token_rejects_all(self):
        for path in PROTECTED_GET:
            self.assertEqual(self.client.get(path).status_code, 401, path)
            self.assertEqual(
                self.client.get(path, headers={"Authorization": "Bearer "}
                                ).status_code, 401, path)
            self.assertEqual(
                self.client.get(path, headers={"Authorization": "Bearer x"}
                                ).status_code, 401, path)

    def test_health_still_open_when_no_token(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)


class NoSecretInLogsTests(_Base):
    """Exercising auth (success + failure) must not emit the token to any log."""

    def test_token_never_logged(self):
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        handler.setLevel(logging.DEBUG)
        root = logging.getLogger()
        prev_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        try:
            self.client.get("/api/events", headers=AUTH)                 # ok
            self.client.get("/api/events",
                            headers={"Authorization": f"Bearer {TOKEN}x"})  # fail
            self.client.get("/api/sos/active")                           # no token
        finally:
            root.removeHandler(handler)
            root.setLevel(prev_level)
        handler.flush()
        self.assertNotIn(TOKEN, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
