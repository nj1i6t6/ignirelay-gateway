"""E3 conformance: the gateway's VENDORED envelope/keys vs the frozen App corpus.

The gateway cloud form (`cloud.py` §8.1 ingest) verifies EventEnvelope v3 with
the vendored `ignirelay_gateway.envelope` + `ignirelay_gateway.keys` — copies of
the lab B2 reference. This test pins those copies byte-for-byte to the frozen
App single source `IgniRelay/docs/specs/wire_conformance_v1.json` (override the
App repo location with IGNIRELAY_APP_DIR), for EVERY envelope sample:

  - payload reconstruction (payload_hex or LCG) -> SHA-256 matches,
  - the 141-byte canonical signature input is byte-identical to the corpus,
  - field_mac = HMAC-SHA256(field_mac_key, canonical)[0..15] matches,
  - the Ed25519 signature verifies for every signed sample,
  - a full EventEnvelopeV2 proto encode->decode round-trip,
  - every negative_case is rejected with its spec drop_reason.

If this fails, the vendored gateway copy drifted from the App single source —
re-vendor from ignirelay_lab/wire/{envelope_v3,keys}.py. (Mirrors the lab's
tests/test_envelope_v3_conformance.py.)
"""

from __future__ import annotations

import unittest

from ignirelay_gateway import envelope as ev
from ignirelay_gateway import keys

from _corpus import load_envelope_corpus, envelope_corpus_path


def _payload_bytes(struct: dict) -> bytes:
    if "payload_hex" in struct:
        return bytes.fromhex(struct["payload_hex"])
    gen = struct["payload_generator"]
    assert gen["algorithm"] == "lcg_byte_pattern_v1", gen
    return ev.lcg_payload(gen["seed"], gen["size"])


def _build_canonical(struct: dict, payload: bytes) -> bytes:
    created = struct["created_at_hlc"]
    expires = struct["expires_at_hlc"]
    return ev.canonical_sig_input_v3(
        protocol_version=struct["protocol_version"],
        envelope_id=bytes.fromhex(struct["envelope_id_hex"]),
        field_id=bytes.fromhex(struct["field_id_hex"]),
        event_type=struct["event_type"],
        priority=struct["priority"],
        created_ms=created["ms_since_epoch"],
        created_counter=created["counter"],
        expires_ms=expires["ms_since_epoch"],
        expires_counter=expires["counter"],
        max_hops=struct["max_hops"],
        author_key=bytes.fromhex(struct["author_key_hex"]),
        sig_algo=struct["sig_algo"],
        payload_sha256=ev.payload_hash(payload),
    )


class VendoredEnvelopeConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = load_envelope_corpus()
        tf = cls.corpus["test_field"]
        cls.secret = bytes.fromhex(tf["field_join_secret_hex"])
        cls.field_mac_key = keys.derive_field_mac_key(cls.secret)
        # Sanity: the vendored derivations reproduce the corpus test_field exactly.
        assert keys.derive_field_id(cls.secret).hex() == tf["field_id_hex"]
        assert cls.field_mac_key.hex() == tf["field_mac_key_hex"]

    def test_corpus_path_exists(self) -> None:
        self.assertTrue(
            envelope_corpus_path().exists(),
            f"corpus not found at {envelope_corpus_path()} "
            f"(set IGNIRELAY_APP_DIR to the App repo root)",
        )

    def test_every_sample_canonical_signature_field_mac(self) -> None:
        samples = self.corpus["envelope_samples"]
        signed = control = 0
        for s in samples:
            name = s["name"]
            struct = s["envelope_struct"]
            payload = _payload_bytes(struct)

            self.assertEqual(
                ev.payload_hash(payload).hex(), s["payload_sha256_hex"],
                f"{name}: payload sha256 mismatch")

            sig_input = _build_canonical(struct, payload)
            self.assertEqual(len(sig_input), ev.CANONICAL_SIG_INPUT_BYTES)
            self.assertEqual(
                sig_input.hex(), s["expected_canonical_sig_input_hex"],
                f"{name}: canonical bytes mismatch")

            field_mac_hex = struct["field_mac_hex"]
            if field_mac_hex == "":
                self.assertEqual(struct["field_id_hex"], "00" * 16,
                                 f"{name}: empty field_mac requires zero field_id")
                control += 1
            else:
                self.assertEqual(
                    keys.compute_field_mac(self.field_mac_key, sig_input).hex(),
                    field_mac_hex, f"{name}: field_mac mismatch")

            if s.get("expected_signature_hex"):
                self.assertEqual(struct["author_key_hex"],
                                 s["derived_author_key_hex"],
                                 f"{name}: author key mismatch")
                self.assertTrue(
                    ev.ed25519_verify(
                        bytes.fromhex(struct["author_key_hex"]), sig_input,
                        bytes.fromhex(s["expected_signature_hex"])),
                    f"{name}: Ed25519 signature did not verify")
                signed += 1

        print(f"\n[E3] vendored envelope_samples verified: {len(samples)} "
              f"(signed={signed}, control={control})")
        self.assertGreaterEqual(len(samples), 104)

    def test_envelope_proto_roundtrip(self) -> None:
        signed = [s for s in self.corpus["envelope_samples"]
                  if s.get("expected_signature_hex")]
        self.assertGreater(len(signed), 0)
        for s in signed:
            struct = s["envelope_struct"]
            payload = _payload_bytes(struct)
            env = ev.EventEnvelopeV2(
                protocol_version=struct["protocol_version"],
                envelope_id=bytes.fromhex(struct["envelope_id_hex"]),
                event_type=struct["event_type"],
                priority=struct["priority"],
                created_at_hlc=ev.HlcTimestamp(
                    struct["created_at_hlc"]["ms_since_epoch"],
                    struct["created_at_hlc"]["counter"]),
                expires_at_hlc=ev.HlcTimestamp(
                    struct["expires_at_hlc"]["ms_since_epoch"],
                    struct["expires_at_hlc"]["counter"]),
                max_hops=struct["max_hops"],
                author_key=bytes.fromhex(struct["author_key_hex"]),
                sig_algo=struct["sig_algo"],
                signature=bytes.fromhex(s["expected_signature_hex"]),
                payload=payload,
                is_experimental=struct.get("is_experimental", False),
                field_id=bytes.fromhex(struct["field_id_hex"]),
                field_mac=bytes.fromhex(struct["field_mac_hex"])
                if struct["field_mac_hex"] else b"")
            decoded = ev.EventEnvelopeV2.decode(env.encode())
            self.assertEqual(decoded, env, f"{s['name']}: roundtrip drift")

    def test_every_negative_case_rejected_with_spec_reason(self) -> None:
        negatives = self.corpus["negative_cases"]
        for case in negatives:
            reason = ev.classify_corpus_negative(case)
            self.assertEqual(reason, case["expected_drop_reason"],
                             f"negative '{case['kind']}'")
        self.assertGreaterEqual(len(negatives), 10)


if __name__ == "__main__":
    unittest.main()
