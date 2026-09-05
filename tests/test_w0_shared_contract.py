"""W0: Python interpretation of the App-repo shared contract JSON."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

from _corpus import app_dir

sys.path.insert(0, str(app_dir() / "tool"))
import w0_shared_contract as W  # noqa: E402


def _contract() -> dict:
    return W.load_contract(app_dir() / "docs" / "specs" / "w0_shared_contract_v1.json")


class W0SharedContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.c = _contract()

    def test_revision_and_gatt(self) -> None:
        self.assertEqual(self.c["contract_revision"], W.REVISION)
        gatt = self.c["gatt"]
        self.assertEqual(gatt["event_char_uuid"], W.EVENT_CHAR_UUID)
        self.assertEqual(gatt["hello_characteristic"], "event_char")

    def test_receipt_additive(self) -> None:
        r = self.c["node_receipt_status"]
        self.assertEqual(r["accepted_stored"], 0)
        self.assertFalse(W.receipt_is_accepted_stored(4))

    def test_lww(self) -> None:
        for case in self.c["lww_cases"]:
            self.assertEqual(W.lww_compare(case["a"], case["b"]), case["expected"], case["name"])

    def test_expiry(self) -> None:
        for case in self.c["expiry_cases"]:
            self.assertEqual(
                W.expiry_decide(
                    case["created_ms"], case["expires_ms"], case["clock_quality"],
                    case["now_epoch_ms"], case["now_uptime_ms"],
                ),
                case["expected"],
                case["name"],
            )

    def test_relay(self) -> None:
        for case in self.c["relay_cases"]:
            self.assertEqual(
                W.may_relay(
                    control=case["control"], experimental=case["experimental"],
                    expired=case["expired"], hops_exhausted=case["hops_exhausted"],
                    left_field=case["left_field"], unknown_field=case["unknown_field"],
                ),
                case["expected"],
                case["name"],
            )

    def test_capability(self) -> None:
        for case in self.c["capability_cases"]:
            ok, reason = W.negotiate_and_can_send(
                hello_valid=case["hello_valid"], local_max_rx=case["local_max_rx"],
                local_chunking=case["local_chunking"], peer_max_rx=case["peer_max_rx"],
                peer_chunking=case["peer_chunking"], mtu=case["mtu"],
                envelope_bytes=case["envelope_bytes"], is_control=case["is_control"],
            )
            self.assertEqual((ok, reason), (case["expected_ok"], case["expected_reason"]), case["name"])

    def test_checkpoint_ascii_only(self) -> None:
        for case in self.c["checkpoint_id_cases"]:
            self.assertEqual(W.parse_checkpoint_id(case["id"]), case["expected"], case["id"])

    def test_delivery_claims_not_rank(self) -> None:
        for case in self.c["delivery_claim_cases"]:
            for claim in case["may_claim"]:
                self.assertTrue(W.may_claim_stage(case["evidence"], claim), case["name"])
            for claim in case["must_not_claim"]:
                self.assertFalse(W.may_claim_stage(case["evidence"], claim), case["name"])

    def test_hop_ack(self) -> None:
        for case in self.c["hop_ack_cases"]:
            self.assertEqual(W.hop_ack_result(case), case["expected"], case["name"])

    def test_clock_policy(self) -> None:
        for case in self.c["clock_policy_cases"]:
            admit, tx, receipt = W.clock_policy(case)
            self.assertEqual((admit, tx, receipt),
                             (case["expected_admit"], case["expected_tx"], case["expected_receipt"]),
                             case["name"])

    def test_join_policy_and_legacy(self) -> None:
        for case in self.c["join_cases"]:
            expected, reason = W.join_decision(case)
            self.assertEqual((expected, reason), (case["expected"], case["reason"]), case["name"])
        for case in self.c["legacy_token_cases"]:
            self.assertEqual(W.token_auth_decision(case), case["expected"], case["name"])

    def test_ed25519_join_vectors(self) -> None:
        crypto = self.c["join_crypto"]
        by_name = {v["name"]: v for v in crypto["vectors"]}
        for v in crypto["vectors"]:
            pub = bytes.fromhex(v["author_pubkey_hex"])
            proof = W.join_proof_input(
                bytes.fromhex(v["field_id_hex"]), bytes.fromhex(v["anon8_hex"]),
                pub, bytes.fromhex(v["nonce_hex"]), v["ts_ms"], v["action"],
            )
            chal = W.join_challenge_input(
                bytes.fromhex(v["field_id_hex"]), bytes.fromhex(v["anon8_hex"]),
                pub, v["ts_ms"], v["action"], bytes.fromhex(v["request_id_hex"]),
            )
            self.assertEqual(proof.hex(), v["proof_input_hex"], v["name"])
            self.assertEqual(chal.hex(), v["challenge_input_hex"], v["name"])
            self.assertTrue(W.verify_ed25519(pub, proof, bytes.fromhex(v["possession_sig_hex"])))
            self.assertTrue(W.verify_ed25519(pub, chal, bytes.fromhex(v["request_sig_hex"])))
        for t in crypto["tamper"]:
            base = dict(by_name[t["use"]])
            for k in ("nonce_hex", "field_id_hex", "anon8_hex", "ts_ms", "action",
                      "request_id_hex"):
                if k in t:
                    base[k] = t[k]
            if t.get("which") == "request_sig":
                sig_hex = t.get("request_sig_hex", base["request_sig_hex"])
                if t.get("expect_parse") is False:
                    self.assertIsNone(W.parse_hex_exact(sig_hex, 64), t["name"])
                    continue
                sig = W.parse_hex_exact(sig_hex, 64)
                if sig is None:
                    self.assertFalse(t["expect_verify"], t["name"])
                    continue
                msg = W.join_challenge_input(
                    bytes.fromhex(base["field_id_hex"]),
                    bytes.fromhex(base["anon8_hex"]),
                    bytes.fromhex(base["author_pubkey_hex"]),
                    base["ts_ms"], base["action"],
                    bytes.fromhex(base["request_id_hex"]),
                )
                self.assertEqual(
                    W.verify_ed25519(
                        bytes.fromhex(base["author_pubkey_hex"]), msg, sig),
                    t["expect_verify"], t["name"])
                continue
            sig_hex = t.get("possession_sig_hex", base["possession_sig_hex"])
            if t.get("expect_parse") is False:
                self.assertIsNone(W.parse_hex_exact(sig_hex, 64), t["name"])
                continue
            sig = W.parse_hex_exact(sig_hex, 64)
            if sig is None:
                self.assertFalse(t["expect_verify"], t["name"])
                continue
            msg = W.join_proof_input(
                bytes.fromhex(base["field_id_hex"]), bytes.fromhex(base["anon8_hex"]),
                bytes.fromhex(base["author_pubkey_hex"]), bytes.fromhex(base["nonce_hex"]),
                base["ts_ms"], base["action"],
            )
            self.assertEqual(
                W.verify_ed25519(bytes.fromhex(base["author_pubkey_hex"]), msg, sig),
                t["expect_verify"],
                t["name"],
            )

    def test_existing_receipt_numbers_match_node_header_vocabulary(self) -> None:
        node_h = Path(__file__).resolve().parents[2] / "ignirelay-field-node" / "src" / "node" / "node.h"
        text = node_h.read_text(encoding="utf-8")
        self.assertIn("#define IR_NODE_RECEIPT_ACCEPTED 0", text)


if __name__ == "__main__":
    unittest.main()
