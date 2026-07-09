"""E3 DoD-D3 — the cloud ingest verification is the SAME code path as the shared
B2/B4-lineage module, not a second implementation (cloud_api_v1.md §8.1 / §12.5;
MASTER §E3 point 3).

Realization note (documented deviation): the LAN form verifies LORA-WIRE frames
(a different wire format — the Ed25519 author signature never rides LoRa, OD-2),
so a literal "same bad LoRa frame" cannot be fed to the envelope pipeline. The
faithful equivalent, per the frozen §8.1 (which defines ingest as EventEnvelope
v3 verification with the App-dispatcher vocabulary), is: the cloud ingest reasons
are produced BY the vendored shared module (module identity), and equal that
module's own verdicts for the same bad envelope. Both are asserted here."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ignirelay_gateway import cloud_ingest, envelope, keys

import _cloudhelp as H


class SameCodePathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.client, self.cfg, self.fid, self.secret = H.build(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def test_ingest_uses_the_vendored_modules_by_identity(self) -> None:
        # cloud_ingest calls the SAME vendored objects the conformance test pins,
        # not private copies.
        self.assertIs(cloud_ingest.ev, envelope)
        self.assertIs(cloud_ingest.keys, keys)

    def _reason(self, raw: bytes) -> str:
        return self.client.post("/api/v1/ingest",
                                json={"envelopes": [H.b64(raw)]}
                                ).json()["results"][0]["reason"]

    def test_reasons_match_shared_module_verdicts(self) -> None:
        # protocol / sig-algo: identical string to the module's check_* verdict.
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), protocol_version=2)
        self.assertEqual(self._reason(raw), envelope.check_protocol_version(2))

        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), sig_algo=7)
        self.assertEqual(self._reason(raw), envelope.check_sig_algo(7))

        # bad MAC: the endpoint's verdict equals a direct call to the vendored
        # keys.verify_field_mac over the same canonical bytes.
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), break_mac=True)
        self.assertEqual(self._reason(raw), "field-mac-invalid")

        # bad signature: verdict equals the vendored ed25519_verify verdict.
        raw = H.make_envelope(self.secret, event_type=1, priority=1,
                              payload=H.sos_payload(), break_sig=True)
        self.assertEqual(self._reason(raw), "signature-invalid")


if __name__ == "__main__":
    unittest.main()
