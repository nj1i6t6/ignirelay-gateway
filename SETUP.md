# Setup

Requirements:

- Python 3.11 or newer.
- B4 CLI (ingest/verify/export) is pure stdlib — no third-party packages.
- C2 (LAN HTTP API server) needs `fastapi` / `uvicorn` / `httpx`
  (whitelist 附錄 F). Install them with:

```powershell
python -m pip install -r requirements.txt
```

Commands:

```powershell
python -m ignirelay_gateway.cli config-init          # writes gateway_config.json
# add the field's base64 field_join_secret to field_secrets_b64, then:
python -m ignirelay_gateway.cli ingest --input fake_packets/duplicate_event.jsonl
python -m ignirelay_gateway.cli export
python -m unittest discover -s tests

# C2 — run the LAN HTTP API server (serves the webapp at / and the API at /api/*)
uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088
```

The default database path is `data/gateway.sqlite`. `gateway_config.json` is
gitignored (holds the admin token + field secrets). The API contract is frozen
in `docs/API_V1.md` (rev `gateway-api-v1-1`).
