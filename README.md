# IgniRelay Gateway

Phase 0b-parallel Mode B gateway prototype. This is a fake receiver path with
SQLite persistence and CSV/JSON export. It does not connect to real LoRa
hardware.

Quick demo:

```powershell
python -m ignirelay_gateway.cli demo
python -m ignirelay_gateway.cli export
```

Import fake packets:

```powershell
python -m ignirelay_gateway.cli ingest --input fake_packets/duplicate_event.jsonl
python -m ignirelay_gateway.cli export --json exports/events.json --csv exports/events.csv
```

Run tests:

```powershell
python -m unittest discover -s tests
```

The gateway stores one canonical `events` row per `event_id`. Route and packet
logs preserve repeated forwarding observations. Packets with `ttl <= 0` are
logged as `drop_expired` and do not create canonical events.

Security, replay, MAC, checksum, and final packet encoding are still contract
placeholders. The current fields are checkpoints for future validation, not a
final security contract.
