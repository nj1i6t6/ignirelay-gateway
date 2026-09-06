"""C2 — LAN HTTP API server tests (FastAPI TestClient).

Covers docs/API_V1.md rev gateway-api-v1-1: auth, every endpoint's happy path,
error cases (401/400/404/405), pagination/filtering, the SOS-active LWW
derivation, presence/node aggregation, exports, static serving, and a real-frame
end-to-end (B4 ingest -> API) so the API is proven to read real verified rows.

Seeded tests insert B4-shaped `events` rows directly (deterministic control over
anon8 / safety_state / receive-time) — that exercises the *read* layer, while the
real-frame class proves the path from B4's own ingest output through the API.
The API never recomputes B4 verification (it only reads); these tests do not
weaken any B4 gate.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import _corpus
from fastapi.testclient import TestClient

from ignirelay_gateway import apistore, db
from ignirelay_gateway.api import create_app
from ignirelay_gateway.config import GatewayConfig

TOKEN = "test-admin-token-do-not-ship"
AUTH = {"Authorization": f"Bearer {TOKEN}"}

PROTECTED_GET = [
    "/api/events", "/api/sos/active", "/api/presence", "/api/nodes",
    "/api/export.csv", "/api/export.json",
]


def _iso_ago(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


def _insert_event(conn, *, event_id, event_type, priority, source_node,
                  age_s=None, iso=None, last_hop="NodeB", anon8=None,
                  safety_state=None, lat=None, lng=None, acc=None, payload=None):
    # `iso` pins an exact timestamp (for same-timestamp tie-break tests);
    # otherwise `age_s` derives one relative to now.
    if iso is None:
        iso = _iso_ago(age_s)
    conn.execute(
        "INSERT INTO events (event_id, event_type, priority, first_seen_at, "
        "last_seen_at, source_node_id, last_hop_node_id, expires_at_ms, "
        "replay_epoch, payload_json, anon8, safety_state, lat_1e7, lng_1e7, "
        "acc_m) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (event_id, event_type, priority, iso, iso, source_node, last_hop,
         None, None, json.dumps(payload or {}, sort_keys=True), anon8,
         safety_state, lat, lng, acc),
    )
    conn.commit()


def _seed(conn) -> None:
    # Person A: PRESENCE then unresolved TRAPPED SOS -> active(trapped).
    _insert_event(conn, event_id="a" * 32, event_type="PRESENCE",
                  priority="NORMAL", age_s=300, source_node="node-1",
                  anon8="aa" * 8, payload={"anon8_hex": "aa" * 8, "battery": 80,
                                           "evid_src": 1})
    _insert_event(conn, event_id="a" * 31 + "2", event_type="SOS",
                  priority="SOS_RED", age_s=120, source_node="node-1",
                  anon8="aa" * 8, safety_state=4, lat=241583721, lng=1206849316,
                  acc=35, payload={"anon8_hex": "aa" * 8, "safety": 4})
    # Person B: INJURED then SAFE -> resolved (not active).
    _insert_event(conn, event_id="b" * 32, event_type="SOS",
                  priority="SOS_YELLOW", age_s=600, source_node="node-2",
                  anon8="bb" * 8, safety_state=3, lat=240000000, lng=1200000000,
                  acc=20, payload={"anon8_hex": "bb" * 8, "safety": 3})
    _insert_event(conn, event_id="b" * 31 + "2", event_type="SOS",
                  priority="STATUS", age_s=60, source_node="node-2",
                  anon8="bb" * 8, safety_state=1,
                  payload={"anon8_hex": "bb" * 8, "safety": 1})
    # Person C: PRESENCE only.
    _insert_event(conn, event_id="c" * 32, event_type="PRESENCE",
                  priority="NORMAL", age_s=200, source_node="node-2",
                  anon8="cc" * 8, payload={"anon8_hex": "cc" * 8, "battery": 50,
                                           "evid_src": 1})
    # Person D: unresolved INJURED -> active(injured).
    _insert_event(conn, event_id="d" * 32, event_type="SOS",
                  priority="SOS_YELLOW", age_s=90, source_node="node-3",
                  anon8="dd" * 8, safety_state=3, lat=239000000, lng=1210000000,
                  acc=40, payload={"anon8_hex": "dd" * 8, "safety": 3})
    # Nodes: one fresh heartbeat, one stale.
    _insert_event(conn, event_id="e" * 32, event_type="HEARTBEAT",
                  priority="STATUS", age_s=10, source_node="node-1",
                  payload={"battery": 70, "solar": 5, "uptime_h": 12,
                           "queue": 0, "storage_pct": 4, "fw": 10003})
    _insert_event(conn, event_id="f" * 32, event_type="HEARTBEAT",
                  priority="STATUS", age_s=3600, source_node="node-9",
                  payload={"battery": 20, "solar": 0, "uptime_h": 99,
                           "queue": 3, "storage_pct": 90, "fw": 10003})


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "gw.sqlite"
        conn = db.connect(self.db_path)
        db.init_db(conn)
        self._seed(conn)
        conn.close()
        cfg = GatewayConfig(field_secrets_b64=[], admin_token=TOKEN,
                            db_path=str(self.db_path))
        self.app = create_app(config=cfg)
        self.client = TestClient(self.app, raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.client.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seed(self, conn):  # overridden per class
        _seed(conn)


# ── auth (API_V1.md §4) ──────────────────────────────────────────────────────
class AuthTests(_Base):
    def test_health_needs_no_token(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["version"], "v1")
        self.assertIsInstance(body["now_ms"], int)

    def test_protected_endpoints_401_without_token(self):
        for path in PROTECTED_GET + ["/api/events/" + "a" * 32]:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 401, path)
            self.assertEqual(r.json(), {"error": "unauthorized"}, path)

    def test_ack_401_without_token(self):
        r = self.client.post("/api/sos/" + "a" * 31 + "2/ack", json={})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_wrong_token_401(self):
        r = self.client.get("/api/events",
                            headers={"Authorization": "Bearer nope"})
        self.assertEqual(r.status_code, 401)

    def test_malformed_auth_header_401(self):
        r = self.client.get("/api/events",
                            headers={"Authorization": TOKEN})  # no "Bearer "
        self.assertEqual(r.status_code, 401)


# ── events (API_V1.md §8.2) ──────────────────────────────────────────────────
class EventsTests(_Base):
    def test_events_returns_all_with_total(self):
        r = self.client.get("/api/events", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["total"], 8)
        self.assertEqual(len(body["events"]), 8)
        # default order: newest first_seen first -> the 10s-old heartbeat.
        self.assertEqual(body["events"][0]["event_id"], "e" * 32)
        # epoch-ms times + decoded payload present.
        ev = body["events"][0]
        self.assertIsInstance(ev["first_seen_ms"], int)
        self.assertIsInstance(ev["last_seen_ms"], int)
        self.assertIn("payload", ev)

    def test_filter_by_type(self):
        r = self.client.get("/api/events?type=PRESENCE", headers=AUTH)
        body = r.json()
        self.assertEqual(body["total"], 2)
        self.assertTrue(all(e["event_type"] == "PRESENCE" for e in body["events"]))

    def test_filter_by_priority(self):
        r = self.client.get("/api/events?priority=SOS_RED", headers=AUTH)
        body = r.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["events"][0]["priority"], "SOS_RED")

    def test_since_ms_incremental(self):
        full = self.client.get("/api/events", headers=AUTH).json()["events"]
        # pick a watermark strictly between events.
        watermark = sorted(e["last_seen_ms"] for e in full)[3]
        r = self.client.get(f"/api/events?since_ms={watermark}", headers=AUTH)
        body = r.json()
        self.assertTrue(all(e["last_seen_ms"] > watermark for e in body["events"]))
        expected = sum(1 for e in full if e["last_seen_ms"] > watermark)
        self.assertEqual(body["total"], expected)

    def test_limit_and_offset(self):
        p1 = self.client.get("/api/events?limit=3&offset=0", headers=AUTH).json()
        p2 = self.client.get("/api/events?limit=3&offset=3", headers=AUTH).json()
        self.assertEqual(p1["total"], 8)
        self.assertEqual(len(p1["events"]), 3)
        self.assertEqual(len(p2["events"]), 3)
        ids1 = {e["event_id"] for e in p1["events"]}
        ids2 = {e["event_id"] for e in p2["events"]}
        self.assertEqual(ids1 & ids2, set())  # no overlap

    def test_limit_over_max_is_400(self):
        r = self.client.get("/api/events?limit=501", headers=AUTH)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.json()["error"], "bad_request")

    def test_limit_zero_is_400(self):
        self.assertEqual(
            self.client.get("/api/events?limit=0", headers=AUTH).status_code, 400)

    def test_negative_offset_is_400(self):
        self.assertEqual(
            self.client.get("/api/events?offset=-1", headers=AUTH).status_code,
            400)

    def test_bad_since_ms_is_400(self):
        self.assertEqual(
            self.client.get("/api/events?since_ms=abc", headers=AUTH).status_code,
            400)

    def test_unknown_type_is_400(self):
        self.assertEqual(
            self.client.get("/api/events?type=NOPE", headers=AUTH).status_code,
            400)


# ── event detail (API_V1.md §8.3) ────────────────────────────────────────────
class EventDetailTests(_Base):
    def test_unknown_event_404(self):
        r = self.client.get("/api/events/" + "0" * 32, headers=AUTH)
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json(), {"error": "not_found"})

    def test_detail_shape(self):
        r = self.client.get("/api/events/" + "a" * 31 + "2", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(set(body.keys()), {"event", "routes", "packets"})
        self.assertEqual(body["event"]["event_id"], "a" * 31 + "2")
        self.assertIsInstance(body["routes"], list)
        self.assertIsInstance(body["packets"], list)


# ── SOS active + ack (API_V1.md §8.4 / §8.5) ─────────────────────────────────
class SosTests(_Base):
    def test_active_lww_trapped_and_injured_only(self):
        r = self.client.get("/api/sos/active", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["total"], 3)
        anons = [a["anon8"] for a in body["active"]]
        self.assertIn("aa" * 8, anons)   # trapped, unresolved
        self.assertIn("dd" * 8, anons)   # injured, unresolved
        # bb has INJURED + later SAFE but neither row has author HLC —
        # receipt order must not resolve the incident (W0 / F11).
        self.assertIn("bb" * 8, anons)
        # ordering: trapped (4) before injured (3)
        self.assertEqual(body["active"][0]["safety_state"], 4)
        self.assertTrue(all(a["safety_state"] in (3, 4) for a in body["active"]))
        self.assertIsInstance(body["now_ms"], int)
        self.assertGreaterEqual(body["active"][0]["elapsed_s"], 0)

    def test_ack_writes_row_201(self):
        sos_id = "a" * 31 + "2"
        r = self.client.post(f"/api/sos/{sos_id}/ack", headers=AUTH,
                             json={"note": "巡守隊已派出"})
        self.assertEqual(r.status_code, 201)
        body = r.json()
        self.assertEqual(body["event_id"], sos_id)
        self.assertEqual(body["note"], "巡守隊已派出")
        self.assertIsInstance(body["ack_id"], int)
        self.assertIsInstance(body["acked_at_ms"], int)
        # persisted in sos_acks (additive audit table).
        conn = db.connect(self.db_path)
        try:
            n = conn.execute("SELECT COUNT(*) FROM sos_acks WHERE event_id=?",
                             (sos_id,)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(n, 1)

    def test_ack_empty_body_ok(self):
        r = self.client.post("/api/sos/" + "a" * 31 + "2/ack", headers=AUTH)
        self.assertEqual(r.status_code, 201)
        self.assertIsNone(r.json()["note"])

    def test_ack_unknown_event_404(self):
        r = self.client.post("/api/sos/" + "0" * 32 + "/ack", headers=AUTH,
                             json={})
        self.assertEqual(r.status_code, 404)

    def test_ack_non_sos_event_404(self):
        # "a"*32 is a PRESENCE event, not SOS.
        r = self.client.post("/api/sos/" + "a" * 32 + "/ack", headers=AUTH,
                             json={})
        self.assertEqual(r.status_code, 404)

    def test_ack_malformed_body_400(self):
        sos_id = "a" * 31 + "2"
        bad = self.client.post(f"/api/sos/{sos_id}/ack", headers=AUTH,
                               content="not json")
        self.assertEqual(bad.status_code, 400)
        nonstr = self.client.post(f"/api/sos/{sos_id}/ack", headers=AUTH,
                                  json={"note": 123})
        self.assertEqual(nonstr.status_code, 400)


# ── presence + nodes (API_V1.md §8.6 / §8.7) ─────────────────────────────────
class PresenceNodeTests(_Base):
    def test_presence_derivation(self):
        r = self.client.get("/api/presence", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["total"], 4)  # A,B,C,D
        by_anon = {p["anon8"]: p for p in body["presence"]}
        a = by_anon["aa" * 8]
        self.assertEqual(a["battery"], 80)       # from A's PRESENCE
        self.assertEqual(a["last_node"], "node-1")
        self.assertEqual(a["lat_1e7"], 241583721)  # from A's SOS (located)

    def test_nodes_heartbeat_and_stale(self):
        r = self.client.get("/api/nodes", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["total"], 2)
        by_node = {n["node_id"]: n for n in body["nodes"]}
        self.assertFalse(by_node["node-1"]["stale"])   # 10s old
        self.assertTrue(by_node["node-9"]["stale"])    # 1h old > 15min
        self.assertEqual(by_node["node-1"]["queue_depth"], 0)
        self.assertEqual(by_node["node-9"]["queue_depth"], 3)
        self.assertEqual(body["nodes"][0]["node_id"], "node-9")  # stale first


# ── exports (API_V1.md §8.8 / §8.9) ──────────────────────────────────────────
class ExportTests(_Base):
    def test_export_csv(self):
        r = self.client.get("/api/export.csv", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"], "text/csv; charset=utf-8")
        self.assertIn('attachment; filename="ignirelay-events.csv"',
                      r.headers["content-disposition"])
        lines = r.text.splitlines()
        self.assertEqual(lines[0], ",".join(apistore.CSV_COLUMNS))
        self.assertEqual(len(lines), 1 + 8)  # header + 8 events

    def test_export_json(self):
        r = self.client.get("/api/export.json", headers=AUTH)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"],
                         "application/json; charset=utf-8")
        self.assertIn('attachment; filename="ignirelay-events.json"',
                      r.headers["content-disposition"])
        body = r.json()
        self.assertEqual(body["total"], 8)
        self.assertEqual(len(body["events"]), 8)
        self.assertIsInstance(body["exported_ms"], int)

    def test_export_respects_type_filter(self):
        r = self.client.get("/api/export.json?type=SOS", headers=AUTH)
        body = r.json()
        self.assertTrue(all(e["event_type"] == "SOS" for e in body["events"]))


# ── C6 export regression matrix (API_V1.md §8.8 / §8.9 / §6) ──────────────────
# The C1 export contract (since_ms/type/priority filters, ignored limit/offset,
# fixed CSV header, ASC ordering, 400/401/405) was implemented in C2; these lock
# it against regression. node_id/field_id are intentionally NOT export filters in
# v1 (field_id is reserved for Stage E, §9) — see test_unknown_filter_ignored.
_FROZEN_CSV_HEADER = (
    "event_id,event_type,priority,first_seen_ms,last_seen_ms,source_node,"
    "last_hop,anon8,safety_state,safety_label,lat_1e7,lng_1e7,acc_m,payload_json"
)
# Exact key set the §8.2 event object exposes — an allowlist, so no secret
# (admin_token / field secret) can ever ride an export.
_EVENT_KEYS = {
    "event_id", "event_type", "priority", "first_seen_ms", "last_seen_ms",
    "source_node", "last_hop", "anon8", "safety_state", "safety_label",
    "lat_1e7", "lng_1e7", "acc_m", "payload",
    "created_ms", "created_counter", "author_subject",
}


class ExportFilterMatrixTests(_Base):
    def _csv_rows(self, url):
        r = self.client.get(url, headers=AUTH)
        self.assertEqual(r.status_code, 200)
        lines = r.text.splitlines()
        self.assertEqual(lines[0], _FROZEN_CSV_HEADER)  # header stable
        return lines[1:]

    def _json_events(self, url):
        r = self.client.get(url, headers=AUTH)
        self.assertEqual(r.status_code, 200)
        return r.json()

    # — auth required (both formats) —
    def test_export_requires_token(self):
        for path in ("/api/export.csv", "/api/export.json"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 401, path)
            self.assertEqual(r.json(), {"error": "unauthorized"}, path)

    # — CSV header is exactly the frozen §8.8 string —
    def test_csv_header_is_frozen(self):
        self.assertEqual(",".join(apistore.CSV_COLUMNS), _FROZEN_CSV_HEADER)
        rows = self._csv_rows("/api/export.csv")
        self.assertEqual(len(rows), 8)

    # — same filter yields the SAME set in CSV and JSON (parity) —
    def test_csv_json_parity_per_filter(self):
        for q in ("", "?type=SOS", "?priority=SOS_YELLOW",
                  "?type=SOS&priority=SOS_YELLOW"):
            csv_rows = self._csv_rows("/api/export.csv" + q)
            body = self._json_events("/api/export.json" + q)
            self.assertEqual(len(csv_rows), body["total"], q)
            self.assertEqual(len(csv_rows), len(body["events"]), q)
            csv_ids = {row.split(",", 1)[0] for row in csv_rows}
            json_ids = {e["event_id"] for e in body["events"]}
            self.assertEqual(csv_ids, json_ids, q)

    # — filters actually narrow the set consistently —
    def test_filter_counts(self):
        self.assertEqual(self._json_events("/api/export.json")["total"], 8)
        self.assertEqual(
            self._json_events("/api/export.json?type=SOS")["total"], 4)
        self.assertEqual(
            self._json_events(
                "/api/export.json?priority=SOS_YELLOW")["total"], 2)
        self.assertEqual(
            self._json_events(
                "/api/export.json?type=SOS&priority=SOS_RED")["total"], 1)

    # — empty result is deterministic in both formats —
    def test_empty_result_deterministic(self):
        # SOS is never NORMAL priority → empty filtered set.
        q = "?type=SOS&priority=NORMAL"
        self.assertEqual(self._csv_rows("/api/export.csv" + q), [])  # header only
        body = self._json_events("/api/export.json" + q)
        self.assertEqual(body["total"], 0)
        self.assertEqual(body["events"], [])
        self.assertIsInstance(body["exported_ms"], int)

    # — limit/offset are ignored by export (§8.8/§8.9) —
    def test_limit_offset_ignored(self):
        body = self._json_events("/api/export.json?limit=1&offset=5")
        self.assertEqual(body["total"], 8)
        self.assertEqual(len(body["events"]), 8)
        # a malformed limit/offset must NOT 400 on export (they are ignored)
        self.assertEqual(
            self.client.get("/api/export.json?limit=abc&offset=-9",
                            headers=AUTH).status_code, 200)

    # — ordering is chronological ASC (§8.8/§8.9) —
    def test_ordering_ascending(self):
        seen = [e["first_seen_ms"]
                for e in self._json_events("/api/export.json")["events"]]
        self.assertEqual(seen, sorted(seen))

    # — since_ms filters both formats identically —
    def test_since_ms_filters(self):
        now = self.client.get("/api/health").json()["now_ms"]
        # everything is in the past → future watermark yields empty
        self.assertEqual(
            self._json_events(f"/api/export.json?since_ms={now + 10_000}")
            ["total"], 0)
        self.assertEqual(self._csv_rows(f"/api/export.csv?since_ms={now+10_000}"),
                         [])
        # since_ms=0 keeps the whole set
        self.assertEqual(
            self._json_events("/api/export.json?since_ms=0")["total"], 8)

    # — malformed params return 400 bad_request on BOTH endpoints —
    def test_malformed_params_400(self):
        bad = ["?type=BOGUS", "?priority=NOPE", "?since_ms=abc",
               "?since_ms=-1"]
        for base in ("/api/export.csv", "/api/export.json"):
            for q in bad:
                r = self.client.get(base + q, headers=AUTH)
                self.assertEqual(r.status_code, 400, base + q)
                body = r.json()
                # §5 envelope: error code fixed, detail names the bad param
                self.assertEqual(body["error"], "bad_request", base + q)
                self.assertIn("detail", body, base + q)

    # — no secret / unexpected fields ever leave via export —
    def test_no_secret_fields_exported(self):
        r = self.client.get("/api/export.json", headers=AUTH)
        self.assertNotIn(TOKEN, r.text)
        self.assertNotIn("secret", r.text.lower())
        for e in r.json()["events"]:
            self.assertEqual(set(e.keys()), _EVENT_KEYS)
        # CSV column set is a fixed C1 allowlist. Author HLC / LWW subject are
        # JSON event-object additives (W3 F11) and do not ride the CSV export.
        self.assertEqual(set(apistore.CSV_COLUMNS),
                         (_EVENT_KEYS - {"payload", "created_ms",
                                         "created_counter", "author_subject"})
                         | {"payload_json"})

    # — an unknown filter param (e.g. Stage-E field_id) is silently ignored,
    #   NOT treated as a filter and NOT an error (§9 forward-compat) —
    def test_unknown_filter_ignored(self):
        base = self._json_events("/api/export.json?type=SOS")["total"]
        for q in ("&field_id=deadbeef", "&node_id=node-1", "&foo=bar"):
            self.assertEqual(
                self._json_events("/api/export.json?type=SOS" + q)["total"],
                base, q)


# ── routing + static (API_V1.md §2 / §3.7 / §5) ──────────────────────────────
class RoutingStaticTests(_Base):
    def test_unknown_api_path_404(self):
        r = self.client.get("/api/does-not-exist", headers=AUTH)
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json(), {"error": "not_found"})

    def test_wrong_method_405(self):
        r = self.client.post("/api/events", headers=AUTH)
        self.assertEqual(r.status_code, 405)
        self.assertEqual(r.json(), {"error": "method_not_allowed"})

    def test_static_index_and_assets(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        for asset in ("/app.js", "/app.css", "/tokens.css", "/index.html"):
            self.assertEqual(self.client.get(asset).status_code, 200, asset)

    def test_json_content_type_charset(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.headers["content-type"],
                         "application/json; charset=utf-8")


# ── /api/* auth edge cases (C2-fix — API_V1.md §4) ───────────────────────────
# The whole /api/* namespace is token-gated BEFORE routing: an unknown path or a
# wrong method must still answer 401 when the token is missing/wrong, and only a
# valid token may proceed to the real 404 / 405.
class ApiAuthEdgeTests(_Base):
    UNKNOWN = "/api/does-not-exist"

    def test_unknown_api_path_no_token_401(self):
        r = self.client.get(self.UNKNOWN)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_unknown_api_path_wrong_token_401(self):
        r = self.client.get(self.UNKNOWN,
                            headers={"Authorization": "Bearer nope"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_unknown_api_path_malformed_bearer_401(self):
        r = self.client.get(self.UNKNOWN, headers={"Authorization": TOKEN})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_unknown_api_path_valid_token_404(self):
        r = self.client.get(self.UNKNOWN, headers=AUTH)
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json(), {"error": "not_found"})

    def test_bare_api_no_token_401_then_404_with_token(self):
        self.assertEqual(self.client.get("/api").status_code, 401)
        self.assertEqual(self.client.get("/api", headers=AUTH).status_code, 404)

    def test_wrong_method_no_token_401(self):
        # token wins over method: POST to a GET endpoint with no token -> 401.
        r = self.client.post("/api/events")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "unauthorized"})

    def test_wrong_method_valid_token_405_with_allow(self):
        r = self.client.post("/api/events", headers=AUTH)
        self.assertEqual(r.status_code, 405)
        self.assertEqual(r.json(), {"error": "method_not_allowed"})
        self.assertIn("GET", r.headers.get("allow", ""))

    def test_known_protected_endpoint_not_regressed(self):
        # valid token still reaches the real handler; health + static stay free.
        self.assertEqual(
            self.client.get("/api/events", headers=AUTH).json()["total"], 8)
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 200)


# ── deterministic tie-break (C2-fix — API_V1.md §8.6 / §8.7) ─────────────────
# Same last_seen_at, differ only in event_id -> the larger event_id is the
# deterministic "latest", regardless of insertion order.
class TieBreakTests(_Base):
    _ISO = "2026-06-01T00:00:00+00:00"

    def _seed(self, conn):
        # presence: one person, two PRESENCE at the same instant.
        _insert_event(conn, event_id="1" * 32, event_type="PRESENCE",
                      priority="NORMAL", iso=self._ISO, source_node="node-lo",
                      anon8="ee" * 8, payload={"battery": 11})
        _insert_event(conn, event_id="2" * 32, event_type="PRESENCE",
                      priority="NORMAL", iso=self._ISO, source_node="node-hi",
                      anon8="ee" * 8, payload={"battery": 22})
        # nodes: one node, two HEARTBEAT at the same instant.
        _insert_event(conn, event_id="3" * 32, event_type="HEARTBEAT",
                      priority="STATUS", iso=self._ISO, source_node="node-tb",
                      payload={"battery": 33})
        _insert_event(conn, event_id="4" * 32, event_type="HEARTBEAT",
                      priority="STATUS", iso=self._ISO, source_node="node-tb",
                      payload={"battery": 44})

    def test_presence_same_timestamp_tiebreak_event_id(self):
        body = self.client.get("/api/presence", headers=AUTH).json()
        self.assertEqual(body["total"], 1)
        row = body["presence"][0]
        self.assertEqual(row["anon8"], "ee" * 8)
        self.assertEqual(row["last_node"], "node-hi")  # event_id "2..." > "1..."
        self.assertEqual(row["battery"], 22)

    def test_nodes_same_timestamp_tiebreak_event_id(self):
        body = self.client.get("/api/nodes", headers=AUTH).json()
        self.assertEqual(body["total"], 1)
        node = body["nodes"][0]
        self.assertEqual(node["node_id"], "node-tb")
        self.assertEqual(node["battery"], 44)  # event_id "4..." > "3..."

    def test_tiebreak_independent_of_insertion_order(self):
        # reinsert reversed; the larger event_id must still win.
        conn = db.connect(self.db_path)
        try:
            conn.execute("DELETE FROM events")
            conn.commit()
            _insert_event(conn, event_id="2" * 32, event_type="PRESENCE",
                          priority="NORMAL", iso=self._ISO, source_node="node-hi",
                          anon8="ee" * 8, payload={"battery": 22})
            _insert_event(conn, event_id="1" * 32, event_type="PRESENCE",
                          priority="NORMAL", iso=self._ISO, source_node="node-lo",
                          anon8="ee" * 8, payload={"battery": 11})
        finally:
            conn.close()
        row = self.client.get("/api/presence", headers=AUTH).json()["presence"][0]
        self.assertEqual(row["last_node"], "node-hi")
        self.assertEqual(row["battery"], 22)


# ── real-frame end-to-end (B4 ingest -> API) ─────────────────────────────────
class RealFrameTests(unittest.TestCase):
    """Prove the API reads real B4-verified rows, with non-empty route/packet."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "gw.sqlite"
        conn = db.connect(self.db_path)
        db.init_db(conn)
        fields = _corpus.test_fields_by_tag()
        for name in ("presence_flags00_ttl1", "sos_trapped_fix_flags00_ttl1",
                     "heartbeat_flags00_ttl1"):
            db.ingest_frame(conn, fields, {
                "frame_hex": _corpus.frame_by_name(name)["frame_hex"],
                "last_hop_node_id": "NodeB"})
        conn.close()
        cfg = GatewayConfig(field_secrets_b64=[], admin_token=TOKEN,
                            db_path=str(self.db_path))
        self.client = TestClient(create_app(config=cfg),
                                 raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.client.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_real_events_visible(self):
        body = self.client.get("/api/events", headers=AUTH).json()
        self.assertEqual(body["total"], 3)
        types = {e["event_type"] for e in body["events"]}
        self.assertEqual(types, {"PRESENCE", "SOS", "HEARTBEAT"})

    def test_real_sos_active(self):
        body = self.client.get("/api/sos/active", headers=AUTH).json()
        self.assertGreaterEqual(body["total"], 1)
        self.assertEqual(body["active"][0]["safety_label"], "trapped")

    def test_real_detail_has_route_and_packet(self):
        sos = [e for e in self.client.get("/api/events", headers=AUTH).json()
               ["events"] if e["event_type"] == "SOS"][0]
        d = self.client.get(f"/api/events/{sos['event_id']}", headers=AUTH).json()
        self.assertEqual(len(d["routes"]), 1)
        self.assertEqual(len(d["packets"]), 1)
        self.assertEqual(d["packets"][0]["security_check_status"], "ok")

    def test_real_ack_on_sos_201(self):
        sos = [e for e in self.client.get("/api/events", headers=AUTH).json()
               ["events"] if e["event_type"] == "SOS"][0]
        r = self.client.post(f"/api/sos/{sos['event_id']}/ack", headers=AUTH,
                             json={"note": "ack"})
        self.assertEqual(r.status_code, 201)


if __name__ == "__main__":
    unittest.main()
