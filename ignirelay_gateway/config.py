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

# E3 (cloud form). `deployment_form` selects LAN (default, C1 /api/*) vs cloud
# (/api/v1/*, multi-field) from ONE codebase (cloud_api_v1.md §2). The rate-limit
# / auth tuning keys are the cloud_api_v1.md §11 + §7.1 defaults; additive, so a
# LAN gateway_config.json keeps working unchanged.
DEFAULT_DEPLOYMENT_FORM = "lan"                # "lan" | "cloud"
DEFAULT_PBKDF2_ITERATIONS = 600_000            # §7.1 (>= 600000)
_RL_DEFAULTS = {
    "ingest_ip_burst": 30, "ingest_ip_per_min": 10,
    "ingest_field_burst": 300, "ingest_field_per_min": 100,
    "join_ip_burst": 10, "join_ip_per_min": 3,
    "login_fail_window_s": 900, "login_fail_max": 5,
    "bundle_ip_per_min": 12, "session_lifetime_s": 86_400,
}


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
    # E3 cloud form (additive; LAN defaults preserve C2 behavior).
    deployment_form: str = DEFAULT_DEPLOYMENT_FORM
    pbkdf2_iterations: int = DEFAULT_PBKDF2_ITERATIONS
    rate_limits: dict = field(default_factory=lambda: dict(_RL_DEFAULTS))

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
            deployment_form=str(raw.get("deployment_form",
                                        DEFAULT_DEPLOYMENT_FORM)),
            pbkdf2_iterations=int(raw.get("pbkdf2_iterations",
                                          DEFAULT_PBKDF2_ITERATIONS)),
            rate_limits={**_RL_DEFAULTS,
                         **{k: int(raw[k]) for k in _RL_DEFAULTS if k in raw}},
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
            "deployment_form": self.deployment_form,
            "pbkdf2_iterations": self.pbkdf2_iterations,
            **self.rate_limits,
        }

    def is_cloud(self) -> bool:
        return self.deployment_form == "cloud"

    def field_verifiers(self) -> dict[str, bytes]:
        """field_id_hex → field_mac_key for every configured secret (cloud §8.1).

        Derived on demand from the config secrets; never stored. The DB `fields`
        table carries status/metadata keyed by the same field_id_hex.
        """
        from . import keys as _keys
        out: dict[str, bytes] = {}
        for b64 in self.field_secrets_b64:
            secret = base64.b64decode(b64)
            fid = _keys.derive_field_id(secret).hex()
            out[fid] = _keys.derive_field_mac_key(secret)
        return out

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
