# IgniRelay Gateway

Mode B gateway. As of **B4** it ingests **real LORA-WIRE v1 frames**, verifies
each one (CRC-16/CCITT-FALSE + HMAC-SHA256 mac8 + ttl + HLC replay window, the
fixed §8 pipeline of `IgniRelay/docs/specs/lora_wire_v1.md`), and only writes a
canonical `events` row for a frame that passed every check. Frames that fail
verification are recorded in `packet_logs` with the real `security_check_status`
and never reach `events`.

The LoRa codec is **vendored** (gateway-local copy, no cross-repo import) in
`ignirelay_gateway/wire.py`; it is pinned byte-for-byte to the frozen App vectors
by `tests/test_lora_vectors.py`. The gateway authenticates the field HMAC + the
source node only — the Ed25519 author signature never rides LoRa (OD-2), so the
gateway needs **no third-party crypto dependency** (stdlib `hashlib`/`hmac`).

## First run

```powershell
# 1. create gateway_config.json (random admin_token, EMPTY field_secrets).
python -m ignirelay_gateway.cli config-init
# 2. add the field's base64 field_join_secret to "field_secrets_b64" in
#    gateway_config.json (installed out-of-band per node_provisioning_v1.md).
# 3. verify + ingest a JSONL of real frames.
python -m ignirelay_gateway.cli ingest --input <frames.jsonl>
python -m ignirelay_gateway.cli export --json exports/events.json --csv exports/events.csv
```

`gateway_config.json` is **gitignored** — it holds the admin token and field
secrets and must never be committed (G14).

### Frame record format

One JSON object per line:

```json
{"frame_hex": "<hex>", "last_hop_node_id": "NodeB", "observed_at_ms": 100, "local_est_ms": 100}
```

`local_est_ms` is optional: supply it on a time-synced gateway so the §8 HLC
replay window is enforced; omit it for a bootstrap (un-synced) gateway.

## Run tests

```powershell
python -m unittest discover -s tests
```

The tests read the frozen App vectors at
`IgniRelay/docs/specs/lora_wire_v1_vectors.json` (override the App repo location
with the env var `IGNIRELAY_APP_DIR`).

## Schema

- `events` — one canonical row per `event_id`. B4 added `anon8`, `safety_state`,
  `lat_1e7`, `lng_1e7`, `acc_m`, decoded from the §5 compact payload so the
  C-stage API can query them directly. `init_db` runs an idempotent `migrate()`
  that brings a pre-B4 DB up to this schema.
- `event_routes` — every forwarding observation of a stored event.
- `packet_logs` — every received frame with its `security_check_status`
  (`ok` / `mac_fail` / `crc_fail` / `expired` / `replayed` / `malformed` /
  `no_field`) and `security_check_reason` (the §8.1 drop_reason).
