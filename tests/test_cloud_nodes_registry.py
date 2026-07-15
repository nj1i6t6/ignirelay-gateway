"""E7-follow-up cloud node deployment registry (cloud_api_v1.md §15).

Proves the SERVICE-LAYER registry wiring: owner CRUD, the owner/staff read model
that MERGES registry install coordinates with §8.7 HEARTBEAT health, cross-field
isolation, invalid node_id / coordinate rejection, the registered-never-seen and
unregistered-heartbeat cases (§15.6/§15.7 — the map never fabricates a position),
and the additive app-bundle `nodes` key. Touches no wire/GATT/provisioning byte.
"""

from __future__ import annotations

import json
import secrets
import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import apistore, cloudstore, db

import _cloudhelp as H


class CloudNodeRegistryTests(unittest.TestCase):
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

    def _put_node(self, cookies, nid, body, fid=None):
        return self.client.put(
            f"/api/v1/fields/{fid or self.fid}/nodes/registry/{nid}",
            json=body, cookies=cookies)

    def _registry(self, cookies, fid=None):
        return self.client.get(
            f"/api/v1/fields/{fid or self.fid}/nodes/registry", cookies=cookies)

    def _seed_heartbeat(self, api_id, ms, payload, fid=None) -> None:
        conn = db.connect(Path(self.cfg.db_path))
        iso = apistore.ms_to_iso(ms)
        conn.execute(
            "INSERT INTO events (event_id, event_type, priority, first_seen_at, "
            "last_seen_at, source_node_id, last_hop_node_id, payload_json, "
            "field_id_hex) VALUES (?, 'HEARTBEAT', 'P3', ?, ?, ?, ?, ?, ?)",
            (secrets.token_hex(16), iso, iso, api_id, api_id,
             json.dumps(payload), fid or self.fid))
        conn.commit()
        conn.close()

    # ── CRUD + read model ────────────────────────────────────────────────────
    def test_owner_upsert_edit_and_read(self) -> None:
        c = self._owner()
        r = self._put_node(c, 7, {"display_name": "南口閘",
                                  "install_lat_e7": 250339805,
                                  "install_lng_e7": 1215654177,
                                  "install_accuracy_m": 8})
        self.assertEqual(r.status_code, 200, r.text)
        e = r.json()
        self.assertEqual((e["node_id"], e["api_id"]), (7, "node-7"))
        self.assertTrue(e["registered"] and e["mappable"] and e["never_seen"])
        self.assertIsNone(e["health"])

        # edit (same node_id upserts, not duplicates). §15.3 presence-aware: this
        # PUT omits install_accuracy_m, so the stored 8 is KEPT (not wiped to null).
        self._put_node(c, 7, {"display_name": "南口閘二", "install_lat_e7": 250000000,
                              "install_lng_e7": 1215000000})
        reg = self._registry(c).json()
        self.assertEqual(reg["total"], 1)
        self.assertEqual(reg["nodes"][0]["display_name"], "南口閘二")
        self.assertEqual(reg["nodes"][0]["install_accuracy_m"], 8)

    def test_registered_without_coordinate_is_not_mappable(self) -> None:
        c = self._owner()
        e = self._put_node(c, 3, {"display_name": "待定"}).json()
        self.assertTrue(e["registered"])
        self.assertFalse(e["mappable"])
        self.assertIsNone(e["install_lat_e7"])

    def test_lone_coordinate_rejected(self) -> None:
        c = self._owner()
        self.assertEqual(self._put_node(c, 3, {"install_lat_e7": 250000000}).status_code, 400)
        self.assertEqual(self._put_node(c, 3, {"install_lng_e7": 1215000000}).status_code, 400)
        # a lone coordinate is still rejected even when the other is explicit null.
        self.assertEqual(self._put_node(
            c, 3, {"install_lat_e7": 250000000, "install_lng_e7": None}).status_code, 400)

    # ── §15.3 presence-aware partial update (absent=keep, null=clear) ─────────
    def test_partial_update_keeps_unsent_fields(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "南口閘", "install_lat_e7": 250339805,
                              "install_lng_e7": 1215654177, "install_accuracy_m": 8})
        # display_name-only edit keeps the coordinate + accuracy.
        self._put_node(c, 7, {"display_name": "南口閘二"})
        n = self._registry(c).json()["nodes"][0]
        self.assertEqual(n["display_name"], "南口閘二")
        self.assertEqual((n["install_lat_e7"], n["install_lng_e7"]), (250339805, 1215654177))
        self.assertEqual(n["install_accuracy_m"], 8)
        # coordinate-only edit (the "從地圖選點" body) keeps the name + accuracy.
        self._put_node(c, 7, {"install_lat_e7": 251000000, "install_lng_e7": 1216000000})
        n = self._registry(c).json()["nodes"][0]
        self.assertEqual(n["display_name"], "南口閘二")            # name preserved
        self.assertEqual(n["install_accuracy_m"], 8)               # accuracy preserved
        self.assertEqual((n["install_lat_e7"], n["install_lng_e7"]), (251000000, 1216000000))

    def test_explicit_null_clears_field(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "南口閘", "install_lat_e7": 250339805,
                              "install_lng_e7": 1215654177, "install_accuracy_m": 8})
        # explicit null clears the name and (paired) coordinate; accuracy kept.
        self._put_node(c, 7, {"display_name": None,
                              "install_lat_e7": None, "install_lng_e7": None})
        n = self._registry(c).json()["nodes"][0]
        self.assertIsNone(n["display_name"])
        self.assertIsNone(n["install_lat_e7"])
        self.assertIsNone(n["install_lng_e7"])
        self.assertFalse(n["mappable"])
        self.assertEqual(n["install_accuracy_m"], 8)               # untouched (absent)

    def test_sequential_single_field_updates_do_not_lose(self) -> None:
        # Two back-to-back PUTs each carrying ONE distinct field must both persist
        # (the atomic partial upsert has no read-modify-write gap to lose one).
        c = self._owner()
        self._put_node(c, 7, {"display_name": "初始"})
        self._put_node(c, 7, {"install_accuracy_m": 12})
        self._put_node(c, 7, {"install_lat_e7": 250000000, "install_lng_e7": 1215000000})
        n = self._registry(c).json()["nodes"][0]
        self.assertEqual(n["display_name"], "初始")
        self.assertEqual(n["install_accuracy_m"], 12)
        self.assertTrue(n["mappable"])

    def test_invalid_node_id_and_coords(self) -> None:
        c = self._owner()
        # node_id range
        for bad in ("0", "65536", "-1", "abc"):
            self.assertEqual(self._put_node(c, bad, {}).status_code, 400, bad)
        # coordinate range / type
        self.assertEqual(self._put_node(c, 5, {"install_lat_e7": 900000001,
                                               "install_lng_e7": 0}).status_code, 400)
        self.assertEqual(self._put_node(c, 5, {"install_lat_e7": 0,
                                               "install_lng_e7": 1800000001}).status_code, 400)
        self.assertEqual(self._put_node(c, 5, {"install_lat_e7": True,
                                               "install_lng_e7": 0}).status_code, 400)
        self.assertEqual(self._put_node(c, 5, {"install_accuracy_m": -1}).status_code, 400)
        self.assertEqual(self._put_node(c, 5, {"display_name": "x" * 65}).status_code, 400)

    # ── roles + isolation ────────────────────────────────────────────────────
    def test_mutation_owner_only_read_owner_or_staff(self) -> None:
        self._put_node(self._owner(), 7, {"display_name": "n7"})
        # staff may READ
        self.assertEqual(self._registry(self._staff()).status_code, 200)
        # staff may NOT mutate
        self.assertEqual(self._put_node(self._staff(), 8, {}).status_code, 403)
        self.assertEqual(self.client.delete(
            f"/api/v1/fields/{self.fid}/nodes/registry/7",
            cookies=self._staff()).status_code, 403)
        # anon → 401
        self.assertEqual(self._registry({}).status_code, 401)
        self.assertEqual(self.client.put(
            f"/api/v1/fields/{self.fid}/nodes/registry/9", json={}).status_code, 401)

    def test_member_token_cannot_read_registry(self) -> None:
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        r = self.client.get(f"/api/v1/fields/{self.fid}/nodes/registry",
                            headers={"Authorization": "Bearer " + mtok})
        self.assertEqual(r.status_code, 401)

    def test_cross_field_isolation(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "F1-n7"})
        fid2, secret2 = H.provision_field(self.cfg, "F2")
        H.add_owner(self.cfg, "owner2", fid2, "owner")
        c2 = H.sess(H.login(self.client, "owner2"))
        # owner2 has no binding for F1 → 403 read; owner1 sees only F1's node.
        self.assertEqual(self._registry(c2, fid=self.fid).status_code, 403)
        self.assertEqual(self._registry(c, fid=fid2).status_code, 403)
        self.assertEqual(self._registry(c2, fid=fid2).json()["total"], 0)
        # same node_id in F2 is an independent row.
        self._put_node(c2, 7, {"display_name": "F2-n7"}, fid=fid2)
        self.assertEqual(self._registry(c).json()["nodes"][0]["display_name"], "F1-n7")
        self.assertEqual(self._registry(c2, fid=fid2).json()["nodes"][0]["display_name"], "F2-n7")

    # ── merge with heartbeat health (§15.5/§15.6/§15.7) ──────────────────────
    def test_registered_never_seen_then_heartbeat_merges(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "南口閘", "install_lat_e7": 250000000,
                              "install_lng_e7": 1215000000})
        # never-seen: appears, health null, still mappable from stored coord.
        n = self._registry(c).json()["nodes"][0]
        self.assertTrue(n["never_seen"] and n["mappable"])
        self.assertIsNone(n["health"])
        # a heartbeat for node-7 merges its health in.
        self._seed_heartbeat("node-7", H.now_ms(),
                             {"battery": 78, "solar": 12, "fw": 10003, "queue": 0})
        n2 = self._registry(c).json()["nodes"][0]
        self.assertFalse(n2["never_seen"])
        self.assertEqual(n2["health"]["battery"], 78)
        self.assertFalse(n2["health"]["stale"])

    def test_unregistered_heartbeat_is_health_only_not_mappable(self) -> None:
        c = self._owner()
        self._seed_heartbeat("node-42", H.now_ms(), {"battery": 50})
        nodes = self._registry(c).json()["nodes"]
        self.assertEqual(len(nodes), 1)
        u = nodes[0]
        self.assertFalse(u["registered"])
        self.assertFalse(u["mappable"])
        self.assertIsNone(u["install_lat_e7"])
        self.assertEqual(u["node_id"], 42)          # parsed from node-42
        self.assertEqual(u["health"]["battery"], 50)

    # ── app-bundle carries registered positioned nodes only (§10.4) ──────────
    def test_app_bundle_carries_positioned_nodes(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "南口閘", "install_lat_e7": 250339805,
                              "install_lng_e7": 1215654177, "install_accuracy_m": 8})
        self._put_node(c, 9, {"display_name": "未定位"})       # no coord → omitted
        _, _, _, mtok = H.join_member(self.client, self.fid, self.secret)
        bundle = self.client.get(f"/api/v1/fields/{self.fid}/app-bundle",
                                 headers={"Authorization": "Bearer " + mtok}).json()
        self.assertIn("nodes", bundle)
        self.assertEqual(len(bundle["nodes"]), 1)
        b = bundle["nodes"][0]
        self.assertEqual((b["node_id"], b["install_lat_e7"]), (7, 250339805))
        self.assertNotIn("health", b)               # health never rides the bundle

    # ── delete / retire ──────────────────────────────────────────────────────
    def test_delete_retires_node(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "n7"})
        d = self.client.delete(f"/api/v1/fields/{self.fid}/nodes/registry/7", cookies=c)
        self.assertEqual(d.status_code, 204)
        self.assertEqual(self._registry(c).json()["total"], 0)
        # deleting again → 404.
        self.assertEqual(self.client.delete(
            f"/api/v1/fields/{self.fid}/nodes/registry/7", cookies=c).status_code, 404)

    def test_delete_keeps_heartbeat_as_unregistered(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "n7", "install_lat_e7": 250000000,
                              "install_lng_e7": 1215000000})
        self._seed_heartbeat("node-7", H.now_ms(), {"battery": 60})
        self.client.delete(f"/api/v1/fields/{self.fid}/nodes/registry/7", cookies=c)
        nodes = self._registry(c).json()["nodes"]
        self.assertEqual(len(nodes), 1)
        self.assertFalse(nodes[0]["registered"])    # reverts to health-only
        self.assertFalse(nodes[0]["mappable"])

    # ── archived is terminal read-only (§4) ──────────────────────────────────
    def test_archived_refuses_registry_mutation(self) -> None:
        c = self._owner()
        self._put_node(c, 7, {"display_name": "n7"})
        conn = db.connect(Path(self.cfg.db_path))
        cloudstore.set_field_status(conn, self.fid, "closed", H.now_ms())
        cloudstore.set_field_status(conn, self.fid, "archived", H.now_ms())
        conn.close()
        self.assertEqual(self._put_node(c, 8, {}).json()["error"], "field_closed")
        self.assertEqual(self.client.delete(
            f"/api/v1/fields/{self.fid}/nodes/registry/7", cookies=c).json()["error"],
            "field_closed")
        # owner can still READ an archived field's registry.
        self.assertEqual(self._registry(c).status_code, 200)


if __name__ == "__main__":
    unittest.main()
