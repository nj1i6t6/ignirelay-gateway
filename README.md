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

## LAN HTTP API server (C2)

The gateway serves a token-gated, LAN-only read API plus the static `webapp/`
admin shell. The contract is frozen in [`docs/API_V1.md`](docs/API_V1.md)
(rev `gateway-api-v1-1`).

```powershell
# 1. install the API deps (fastapi / uvicorn / httpx — whitelist 附錄 F)
python -m pip install -r requirements.txt
# 2. ensure a config with an admin_token exists (config-init writes one)
python -m ignirelay_gateway.cli config-init
# 3. start the server: webapp at / , API at /api/*
uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088
```

- `GET /api/health` needs no token; every other `/api/*` needs
  `Authorization: Bearer <admin_token>` (token from `gateway_config.json`),
  else `401 {"error":"unauthorized"}`.
- The API only **reads** the B4 store (`events` / `event_routes` /
  `packet_logs`) and passes through the `security_check_status` B4 wrote — it
  never re-verifies frames. The one write is `POST /api/sos/{id}/ack`, which
  records to an additive local `sos_acks` audit table (never on wire).
- All timestamps are epoch ms; coordinates are `lat_1e7`/`lng_1e7` integers.

## Cloud form (E3)

The **same** codebase serves a multi-field cloud API (`/api/v1/*`) when
`"deployment_form": "cloud"` is set in the config (cloud_api_v1.md §2, rev
`cloud-api-v1-1`). Fields/owners are provisioned via CLI (commercial onboarding),
then the same uvicorn command runs it:

```powershell
python -m ignirelay_gateway.cli --config cloud_config.json field-add --name "Depot A"
python -m ignirelay_gateway.cli --config cloud_config.json owner-add --username alice --field <fid> --role owner
uvicorn ignirelay_gateway.api:app --host 127.0.0.1 --port 8088
```

- Ingest (`POST /api/v1/ingest`) verifies **EventEnvelope v3** with the VENDORED
  `envelope`/`keys` modules — the SAME verification the App dispatcher + B2
  reference use (pinned to the frozen corpus by `tests/test_envelope_conformance.py`);
  it is NOT a second implementation.
- Owner/staff use session-cookie login; members join with a `join_mac` proof and
  receive a `member_token`. Read twins are the C1 endpoints scoped per field.
- Members poll `GET /api/v1/fields/{fid}/app-bundle` (Bearer `member_token`) for
  their downlink — field status/role/policy, admin broadcasts, poll floor. A
  direct-envelope SOS gets its `anon8` from the roster (join-declared, `join_mac`
  proven — never author-key derived) so it surfaces on the owner SOS board.
- Contract: [`docs/specs/cloud_api_v1.md`](docs/specs/cloud_api_v1.md).
  Deployment (VPS/TLS/systemd): [`docs/DEPLOY_CLOUD.md`](docs/DEPLOY_CLOUD.md).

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
