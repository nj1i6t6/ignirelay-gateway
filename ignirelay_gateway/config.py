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
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from .wire import LoraField


class FieldTagCollisionError(ValueError):
    """Two distinct field_id values hashed to the same 4-byte LoRa tag."""

    def __init__(self, tag_hex: str, field_ids: list[str]):
        self.tag_hex = tag_hex
        self.field_ids = list(field_ids)
        ids = ",".join(sorted(self.field_ids))
        super().__init__(
            f"field_tag collision tag={tag_hex} field_ids={ids}"
        )

DEFAULT_CONFIG_PATH = Path("gateway_config.json")
DEFAULT_DB_PATH = "data/gateway.sqlite"
_ADMIN_TOKEN_BYTES = 32

# E5 (gateway → cloud sync client). The on-site gateway pushes its own
# B4-verified canonical events up to the cloud field service with the per-field
# `gateway_sync_token` (cloud_api_v1.md §8.2). All additive with safe defaults —
# an unset `cloud_base_url`/`cloud_field_id_hex`/`gateway_sync_token` means the
# `cloud-sync` command is simply not configured (it refuses to run). The token
# is a SECRET: it lives only in the gitignored, mode-600 config or the
# `IGNIRELAY_GATEWAY_SYNC_TOKEN` env var; the repo ships only redacted examples.
GATEWAY_SYNC_TOKEN_ENV = "IGNIRELAY_GATEWAY_SYNC_TOKEN"
DEFAULT_CLOUD_SYNC_BATCH_SIZE = 100            # cloud_api_v1.md §8.2 (1..100)
DEFAULT_CLOUD_SYNC_INTERVAL_S = 30.0           # follow-mode poll cadence
CLOUD_SYNC_BATCH_MIN, CLOUD_SYNC_BATCH_MAX = 1, 100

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
    # E5 cloud-sync client (additive; empty = command not configured).
    cloud_base_url: str = ""
    cloud_field_id_hex: str = ""
    gateway_sync_token: str = ""
    cloud_sync_batch_size: int = DEFAULT_CLOUD_SYNC_BATCH_SIZE
    cloud_sync_interval_s: float = DEFAULT_CLOUD_SYNC_INTERVAL_S
    # E6 cloud console. This server's OWN public https base URL, used only as the
    # default seg3 (`https://` cloud base the App POSTs its join to) when the CLI
    # `field-add` / `staff-token-rotate` issues a printable join-QR poster
    # (cloud_api_v1.md §4.1). Additive; empty = the operator passes `--base-url`
    # explicitly, else no QR poster is written. NOT a secret. Distinct from
    # `cloud_base_url` (that is the UPSTREAM cloud an on-site LAN gateway pushes
    # to via E5). There is no HTTP QR endpoint — the join secret has no read-back
    # (§12.4).
    public_base_url: str = ""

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
            cloud_base_url=str(raw.get("cloud_base_url", "")),
            cloud_field_id_hex=str(raw.get("cloud_field_id_hex", "")),
            gateway_sync_token=str(raw.get("gateway_sync_token", "")),
            cloud_sync_batch_size=int(raw.get(
                "cloud_sync_batch_size", DEFAULT_CLOUD_SYNC_BATCH_SIZE)),
            cloud_sync_interval_s=float(raw.get(
                "cloud_sync_interval_s", DEFAULT_CLOUD_SYNC_INTERVAL_S)),
            public_base_url=str(raw.get("public_base_url", "")),
        )

    @classmethod
    def load(cls, path: Path) -> "GatewayConfig":
        cfg = cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        cfg.fields_by_tag()  # fail-fast on tag collision at load/reload
        return cfg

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
            "cloud_base_url": self.cloud_base_url,
            "cloud_field_id_hex": self.cloud_field_id_hex,
            "gateway_sync_token": self.gateway_sync_token,
            "cloud_sync_batch_size": self.cloud_sync_batch_size,
            "cloud_sync_interval_s": self.cloud_sync_interval_s,
            "public_base_url": self.public_base_url,
        }

    def is_cloud(self) -> bool:
        return self.deployment_form == "cloud"

    # -- E5 cloud-sync client resolution ---------------------------------------
    def resolved_sync_token(self) -> str:
        """The gateway_sync_token, env var winning over the config file. Read
        ONLY from the mode-600 config or `IGNIRELAY_GATEWAY_SYNC_TOKEN` — never
        hard-coded, never logged, never persisted to SQLite (cloud_api_v1.md
        §12.3)."""
        return os.environ.get(GATEWAY_SYNC_TOKEN_ENV, "") or self.gateway_sync_token

    def clamped_sync_batch_size(self, override: int | None = None) -> int:
        """Batch size forced into the cloud_api_v1.md §8.2 [1, 100] range."""
        value = self.cloud_sync_batch_size if override is None else override
        return max(CLOUD_SYNC_BATCH_MIN, min(CLOUD_SYNC_BATCH_MAX, int(value)))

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
        """field_tag → LoraField. Distinct field_ids that share a tag fail-fast
        (W1 / F20). Identical field_id repeated in config is deduped. Errors
        list public field ids only — never the secret."""
        out: dict[bytes, LoraField] = {}
        for b64 in self.field_secrets_b64:
            secret = base64.b64decode(b64)
            lf = LoraField.from_secret(secret)
            prior = out.get(lf.field_tag)
            if prior is None:
                out[lf.field_tag] = lf
                continue
            if prior.field_id == lf.field_id:
                continue
            raise FieldTagCollisionError(
                lf.field_tag.hex(),
                [prior.field_id.hex(), lf.field_id.hex()],
            )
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
