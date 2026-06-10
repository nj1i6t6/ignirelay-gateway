# Setup

Requirements:

- Python 3.11 or newer.
- No third-party packages.

Commands:

```powershell
python -m ignirelay_gateway.cli init
python -m ignirelay_gateway.cli ingest --input fake_packets/duplicate_event.jsonl
python -m ignirelay_gateway.cli export
python -m unittest discover -s tests
```

The default database path is `data/gateway.sqlite`.
