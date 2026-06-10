from __future__ import annotations

import argparse
import json
from pathlib import Path

from .db import DEFAULT_DB, connect, export_events, ingest_jsonl, init_db, list_events


def main() -> int:
    parser = argparse.ArgumentParser(description="IgniRelay fake gateway prototype.")
    parser.add_argument("--db", default=str(DEFAULT_DB))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init")

    ingest = sub.add_parser("ingest")
    ingest.add_argument("--input", required=True)

    export = sub.add_parser("export")
    export.add_argument("--json", default="exports/events.json")
    export.add_argument("--csv", default="exports/events.csv")

    sub.add_parser("list")
    sub.add_parser("demo")

    args = parser.parse_args()
    conn = connect(Path(args.db))
    init_db(conn)

    if args.command == "init":
        print(f"initialized {args.db}")
        return 0
    if args.command == "ingest":
        actions = ingest_jsonl(conn, Path(args.input))
        print(json.dumps({"ingested": len(actions), "actions": actions}, indent=2))
        return 0
    if args.command == "export":
        export_events(conn, Path(args.json), Path(args.csv))
        print(json.dumps({"json": args.json, "csv": args.csv}, indent=2))
        return 0
    if args.command == "list":
        print(json.dumps(list_events(conn), indent=2, sort_keys=True))
        return 0
    if args.command == "demo":
        actions = ingest_jsonl(conn, Path("fake_packets/duplicate_event.jsonl"))
        export_events(conn, Path("exports/events.json"), Path("exports/events.csv"))
        print(json.dumps({
            "ingested": len(actions),
            "actions": actions,
            "canonical_events": len(list_events(conn)),
            "exports": ["exports/events.json", "exports/events.csv"],
        }, indent=2))
        return 0
    raise AssertionError(args.command)


if __name__ == "__main__":
    raise SystemExit(main())
