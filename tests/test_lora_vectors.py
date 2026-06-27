"""B4 conformance: the gateway's vendored `wire` codec vs the App's frozen LoRa
vectors (same口徑 as B2/B3).

Reads `IgniRelay/docs/specs/lora_wire_v1_vectors.json` (override the App repo
location with IGNIRELAY_APP_DIR) and checks, for EVERY vector (no sampling, no
skipping — MASTER §6 B4 / G4):
  - CRC-16/CCITT-FALSE standard check value "123456789" -> 0x29B1,
  - the stdlib HKDF reproduces the corpus TEST-ONLY lora_mac_key,
  - every POSITIVE frame verifies, committed mac8/crc16 match a live recompute,
    decode -> re-encode is bit-identical,
  - every NEGATIVE frame is rejected with exactly its declared §8.1 reason.

Total vector count (positive + negative) is printed and asserted >= 50.
"""

from __future__ import annotations

import unittest

import _corpus
from ignirelay_gateway import wire


class LoraVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = _corpus.load_vectors()
        cls.secret = _corpus.test_field_secret()
        cls.lora_mac_key = wire.derive_lora_mac_key(cls.secret)

    def test_vectors_path_exists(self) -> None:
        self.assertTrue(_corpus.vectors_path().exists())

    def test_crc16_ccitt_false_standard_check_value(self) -> None:
        self.assertEqual(wire.crc16_ccitt(b"123456789"), 0x29B1)
        self_test = self.vectors["meta"]["crc16_self_test"]
        self.assertEqual(self_test["expected_hex"], "29b1")
        self.assertEqual(self_test["actual_hex"], "29b1")

    def test_hkdf_reproduces_corpus_lora_mac_key(self) -> None:
        tf = self.vectors["test_field"]
        self.assertEqual(self.lora_mac_key.hex(), tf["lora_mac_key_hex"])
        # field_tag = first 4 bytes of field_id (SHA-256(secret)[0..3]).
        self.assertEqual(
            tf["field_tag_hex"], wire.derive_field_id(self.secret)[:4].hex()
        )

    def test_every_positive_frame_verifies_and_roundtrips(self) -> None:
        frames = self.vectors["frames"]
        events = acks = 0
        for s in frames:
            name = s["name"]
            frame = bytes.fromhex(s["frame_hex"])
            res = wire.verify_lora_frame(
                frame, lora_mac_key=self.lora_mac_key,
                local_est_ms=s.get("hlc_ms"), seen_event_ids=set(),
            )
            self.assertIsNone(res.reason, f"positive '{name}' rejected: {res.reason}")
            self.assertIsNotNone(res.parsed)

            mac_off = len(frame) - wire.MAC8_BYTES - wire.CRC16_BYTES
            self.assertEqual(s["mac8_hex"],
                             frame[mac_off:mac_off + wire.MAC8_BYTES].hex(),
                             f"{name}: mac8 trailer")
            self.assertEqual(s["crc16_hex"], frame[-wire.CRC16_BYTES:].hex(),
                             f"{name}: crc16 trailer")
            self.assertEqual(
                wire.reencode_frame(res.parsed, self.lora_mac_key), frame,
                f"{name}: re-encode drift")

            if s["ptype"] == wire.PTYPE_EVENT:
                events += 1
            else:
                acks += 1

        print(f"\n[B4] lora positive frames: {len(frames)} "
              f"(event={events}, ack={acks})")
        self.assertGreaterEqual(events, 40)
        self.assertGreaterEqual(acks, 3)

    def test_every_negative_frame_rejected_with_declared_reason(self) -> None:
        negatives = self.vectors["negative"]
        reasons = set()
        for n in negatives:
            name = n["name"]
            frame = bytes.fromhex(n["frame_hex"])
            seen = set()
            if n.get("precondition_seen_event_id_hex"):
                seen.add(n["precondition_seen_event_id_hex"].lower())
            res = wire.verify_lora_frame(
                frame, lora_mac_key=self.lora_mac_key,
                local_est_ms=n.get("local_est_ms"), seen_event_ids=seen,
            )
            self.assertEqual(res.reason, n["expect_reason"], f"negative '{name}'")
            reasons.add(n["expect_reason"])
        print(f"[B4] lora negative frames: {len(negatives)}")
        self.assertTrue(
            {"mac-mismatch", "crc-mismatch", "ttl-expired", "replay-duplicate",
             "replay-window", "truncated", "unknown-ptype", "unknown-version"}
            <= reasons,
            f"missing required negative classes: {reasons}",
        )

    def test_security_status_mapping_covers_required_statuses(self) -> None:
        # The B1/B3 gateway schema status terms map exactly from §8.1 reasons.
        self.assertEqual(wire.security_status(None), "ok")
        self.assertEqual(wire.security_status("mac-mismatch"), "mac_fail")
        self.assertEqual(wire.security_status("crc-mismatch"), "crc_fail")
        self.assertEqual(wire.security_status("ttl-expired"), "expired")
        self.assertEqual(wire.security_status("replay-window"), "replayed")
        self.assertEqual(wire.security_status("replay-duplicate"), "replayed")

    def test_total_vector_count_at_least_50(self) -> None:
        total = len(self.vectors["frames"]) + len(self.vectors["negative"])
        print(f"[B4] lora total vectors: {total}")
        self.assertGreaterEqual(total, 50)


if __name__ == "__main__":
    unittest.main()
