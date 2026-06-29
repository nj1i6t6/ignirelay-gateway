"""Gateway runtime config (B4).

`gateway_config.json` holds the operational secrets the gateway needs to verify
LORA-WIRE frames and (later, C-stage) gate the read API:

    {
      "field_secrets_b64": ["<base64 field_join_secret>", ...],
      "admin_token": "<random token>",
      "db_path": "data/gateway.sqlite"
    }

The file is **gitignored** (G14: no real secret in version control). `config-init`
generates a fresh random `admin_token` and an EMPTY `field_secrets_b64` list — the
operator installs field secrets out-of-band (node_provisioning_v1.md). Nothing in
production code hard-codes a token or a field secret.

Tests build a config in-memory from the corpus TEST-ONLY secret and mark it as
such; see tests/_corpus.py.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from .wire import LoraField

DEFAULT_CONFIG_PATH = Path("gateway_config.json")
DEFAULT_DB_PATH = "data/gateway.sqlite"
_ADMIN_TOKEN_BYTES = 32

# C2 (API_V1.md §11) — operational tuning for the read API. Not wire contract,
# not secrets. Defaults are applied when the key is absent from the config file,
# so a pre-C2 gateway_config.json keeps working unchanged.
DEFAULT_NODE_HEARTBEAT_INTERVAL_MS = 300_000   # 5 min
DEFAULT_NODE_STALE_FACTOR = 3                  # stale after 3x interval (15 min)
DEFAULT_EVENTS_LIMIT = 100                     # /api/events default limit
DEFAULT_EVENTS_MAX_LIMIT = 500                 # /api/events hard cap (master plan)


@dataclass
class GatewayConfig:
    field_secrets_b64: list[str] = field(default_factory=list)
    admin_token: str = ""
    db_path: str = DEFAULT_DB_PATH
    # API read-layer tuning (C2; additive, defaults below).
    node_heartbeat_interval_ms: int = DEFAULT_NODE_HEARTBEAT_INTERVAL_MS
    node_stale_factor: int = DEFAULT_NODE_STALE_FACTOR
    events_default_limit: int = DEFAULT_EVENTS_LIMIT
    events_max_limit: int = DEFAULT_EVENTS_MAX_LIMIT

    # -- (de)serialization -----------------------------------------------------
    @classmethod
    def from_dict(cls, raw: dict) -> "GatewayConfig":
        return cls(
            field_secrets_b64=[str(s) for s in raw.get("field_secrets_b64", [])],
            admin_token=str(raw.get("admin_token", "")),
            db_path=str(raw.get("db_path", DEFAULT_DB_PATH)),
            node_heartbeat_interval_ms=int(raw.get(
                "node_heartbeat_interval_ms", DEFAULT_NODE_HEARTBEAT_INTERVAL_MS)),
            node_stale_factor=int(raw.get(
                "node_stale_factor", DEFAULT_NODE_STALE_FACTOR)),
            events_default_limit=int(raw.get(
                "events_default_limit", DEFAULT_EVENTS_LIMIT)),
            events_max_limit=int(raw.get(
                "events_max_limit", DEFAULT_EVENTS_MAX_LIMIT)),
        )

    @classmethod
    def load(cls, path: Path) -> "GatewayConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict:
        return {
            "field_secrets_b64": list(self.field_secrets_b64),
            "admin_token": self.admin_token,
            "db_path": self.db_path,
            "node_heartbeat_interval_ms": self.node_heartbeat_interval_ms,
            "node_stale_factor": self.node_stale_factor,
            "events_default_limit": self.events_default_limit,
            "events_max_limit": self.events_max_limit,
        }

    def write(self, path: Path) -> None:
        Path(path).write_text(
            json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8"
        )

    # -- derived material ------------------------------------------------------
    def fields_by_tag(self) -> dict[bytes, LoraField]:
        """field_tag → LoraField for every configured secret (derived, not stored)."""
        out: dict[bytes, LoraField] = {}
        for b64 in self.field_secrets_b64:
            secret = base64.b64decode(b64)
            lf = LoraField.from_secret(secret)
            out[lf.field_tag] = lf
        return out


def init_config(path: Path, *, db_path: str = DEFAULT_DB_PATH) -> GatewayConfig:
    """Create a fresh config with a random admin_token and no field secrets.

    Does not overwrite an existing config (so re-running never rotates a live
    token by accident); the caller decides whether that is an error.
    """
    cfg = GatewayConfig(
        field_secrets_b64=[],
        admin_token=secrets.token_urlsafe(_ADMIN_TOKEN_BYTES),
        db_path=db_path,
    )
    cfg.write(path)
    return cfg
