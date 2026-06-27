# Setup

Requirements:

- Python 3.11 or newer.
- No third-party packages.

Commands:

```powershell
python -m ignirelay_gateway.cli config-init          # writes gateway_config.json
# add the field's base64 field_join_secret to field_secrets_b64, then:
python -m ignirelay_gateway.cli ingest --input fake_packets/duplicate_event.jsonl
python -m ignirelay_gateway.cli export
python -m unittest discover -s tests
```

The default database path is `data/gateway.sqlite`. `gateway_config.json` is
gitignored (holds the admin token + field secrets).
