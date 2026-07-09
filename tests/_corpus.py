"""Shared TEST-ONLY corpus loader for the gateway tests (B4).

Single source of truth for the test field = the App's frozen LoRa vectors
`docs/specs/lora_wire_v1_vectors.json#test_field` (override the App repo location
with the env var IGNIRELAY_APP_DIR). The gateway tests NEVER hard-code a secret:
they read the same TEST-ONLY `field_join_secret` the frozen vectors are built
with and derive the LoRa MAC material via the vendored `wire` module.

These are TEST-ONLY materials. They are NOT production keys.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from ignirelay_gateway.wire import LoraField


def app_dir() -> Path:
    override = os.environ.get("IGNIRELAY_APP_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "IgniRelay"


def vectors_path() -> Path:
    return app_dir() / "docs" / "specs" / "lora_wire_v1_vectors.json"


def load_vectors() -> dict:
    path = vectors_path()
    if not path.exists():
        raise FileNotFoundError(
            f"App LoRa vectors not found at {path}; set IGNIRELAY_APP_DIR to "
            f"the App repo root."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def envelope_corpus_path() -> Path:
    return app_dir() / "docs" / "specs" / "wire_conformance_v1.json"


def load_envelope_corpus() -> dict:
    """The frozen EventEnvelope v3 corpus (B2/B3) — pins the vendored gateway
    `envelope`/`keys` modules identical to the App single source (E3 §8.1)."""
    path = envelope_corpus_path()
    if not path.exists():
        raise FileNotFoundError(
            f"App envelope corpus not found at {path}; set IGNIRELAY_APP_DIR to "
            f"the App repo root."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def test_field_secret() -> bytes:
    """The TEST-ONLY corpus field_join_secret (bytes)."""
    return bytes.fromhex(load_vectors()["test_field"]["field_join_secret_hex"])


def test_field_secret_b64() -> str:
    return base64.b64encode(test_field_secret()).decode()


def test_field() -> LoraField:
    return LoraField.from_secret(test_field_secret())


def test_fields_by_tag() -> dict:
    lf = test_field()
    return {lf.field_tag: lf}


def frame_by_name(name: str) -> dict:
    for f in load_vectors()["frames"]:
        if f["name"] == name:
            return f
    raise KeyError(name)


def negative_by_name(name: str) -> dict:
    for n in load_vectors()["negative"]:
        if n["name"] == name:
            return n
    raise KeyError(name)
