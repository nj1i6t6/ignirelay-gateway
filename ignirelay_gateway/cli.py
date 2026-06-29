"""IgniRelay gateway CLI (B4 — real LORA-WIRE frame ingest).

    config-init   write a fresh gateway_config.json (random admin_token, no
                  field secrets — install those out-of-band per provisioning)
    init          create / migrate the SQLite schema
    ingest        verify a JSONL of real LoRa frames; only verified frames
                  upsert canonical events, failures land in packet_logs
    export        write events.json / events.csv
    list          print canonical events
    demo          ingest the bundled real-frame fixture and export

Frame record (one JSON object per line):
    {"frame_hex": "<hex>", "last_hop_node_id": "NodeB", "observed_at_ms": 100,
     "local_est_ms": 100}
`local_est_ms` is optional — supply it when the gateway is time-synced so the §8
HLC replay window is enforced; omit it for a bootstrap (un-synced) gateway.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path

from .config import DEFAULT_CONFIG_PATH, GatewayConfig, init_config
from .db import (
    DEFAULT_DB,
    connect,
    export_events,
    ingest_frame,
    ingest_frames_jsonl,
    init_db,
    list_events,
)
from .wire import LoraField


def _load_config(path: Path) -> GatewayConfig:
    if not path.exists():
        raise SystemExit(
            f"config not found: {path}. Run `config-init` first, then add "
            f"field secrets (base64) to field_secrets_b64."
        )
    return GatewayConfig.load(path)


def _db_path(args, cfg: GatewayConfig | None) -> Path:
    if args.db is not None:
        return Path(args.db)
    if cfg is not None:
        return Path(cfg.db_path)
    return DEFAULT_DB


def _ingest_follow(conn, fields: dict[bytes, LoraField], path: Path,
                   idle_timeout: float | None = None,
                   poll_s: float = 0.2) -> int:
    """Tail a JSONL frame feed (serial-stream model): every appended line is
    ingested through the SAME B4 `ingest_frame` path the batch mode uses — real
    CRC/MAC/ttl/replay verification, canonical upsert / packet_logs. Never writes
    `events` directly.

    Default = run forever (a live gateway). `idle_timeout` makes the loop exit
    after that many seconds without a new line, so a test harness gets a clean,
    self-terminating process (it may also just terminate the subprocess).
    """
    pos = 0
    buf = ""
    counts: Counter = Counter()
    statuses: Counter = Counter()
    last_activity = time.monotonic()
    print(json.dumps({"follow": str(path), "idle_timeout": idle_timeout}),
          flush=True)
    while True:
        chunk = ""
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                handle.seek(pos)
                chunk = handle.read()
                pos = handle.tell()
        progressed = False
        if chunk:
            buf += chunk
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                res = ingest_frame(conn, fields, json.loads(line))
                counts[res.action] += 1
                statuses[res.security_check_status] += 1
                last_activity = time.monotonic()
                progressed = True
                print(json.dumps({"event_id": res.event_id, "action": res.action,
                                  "status": res.security_check_status}),
                      flush=True)
        if not progressed:
            if idle_timeout is not None and \
                    (time.monotonic() - last_activity) > idle_timeout:
                break
            time.sleep(poll_s)
    print(json.dumps({"follow_done": True, "by_action": dict(counts),
                      "by_security_check_status": dict(statuses),
                      "canonical_events": len(list_events(conn))},
                     sort_keys=True), flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="IgniRelay gateway (real frames).")
    parser.add_argument("--db", default=None, help="override config db_path")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    sub = parser.add_subparsers(dest="command", required=True)

    ci = sub.add_parser("config-init")
    ci.add_argument("--db-path", default=None)

    sub.add_parser("init")

    ingest = sub.add_parser("ingest")
    src = ingest.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", help="batch: ingest a fixed JSONL once")
    src.add_argument("--follow", help="live: tail a JSONL, ingest appended frames")
    ingest.add_argument("--idle-timeout", type=float, default=None,
                        help="follow mode: exit after N idle seconds (default: "
                             "run forever)")

    export = sub.add_parser("export")
    export.add_argument("--json", default="exports/events.json")
    export.add_argument("--csv", default="exports/events.csv")

    sub.add_parser("list")
    sub.add_parser("demo")

    args = parser.parse_args()
    config_path = Path(args.config)

    if args.command == "config-init":
        if config_path.exists():
            raise SystemExit(f"refusing to overwrite existing {config_path}")
        cfg = init_config(config_path,
                          db_path=args.db_path or str(DEFAULT_DB))
        print(json.dumps({
            "config": str(config_path),
            "db_path": cfg.db_path,
            "admin_token_len": len(cfg.admin_token),
            "field_secrets": len(cfg.field_secrets_b64),
            "note": "add base64 field_join_secret(s) to field_secrets_b64",
        }, indent=2))
        return 0

    if args.command == "init":
        conn = connect(_db_path(args, None))
        init_db(conn)
        print(f"initialized {_db_path(args, None)}")
        return 0

    if args.command == "export":
        conn = connect(_db_path(args, None))
        init_db(conn)
        export_events(conn, Path(args.json), Path(args.csv))
        print(json.dumps({"json": args.json, "csv": args.csv}, indent=2))
        return 0

    if args.command == "list":
        conn = connect(_db_path(args, None))
        init_db(conn)
        print(json.dumps(list_events(conn), indent=2, sort_keys=True))
        return 0

    # ingest / demo need the config (field secrets to verify frames).
    cfg = _load_config(config_path)
    fields = cfg.fields_by_tag()
    conn = connect(_db_path(args, cfg))
    init_db(conn)

    if args.command == "ingest" and args.follow:
        return _ingest_follow(conn, fields, Path(args.follow),
                              idle_timeout=args.idle_timeout)

    input_path = Path(args.input) if args.command == "ingest" \
        else Path("fake_packets/duplicate_event.jsonl")
    results = ingest_frames_jsonl(conn, fields, input_path)
    summary = {
        "ingested": len(results),
        "by_action": dict(Counter(r.action for r in results)),
        "by_security_check_status": dict(
            Counter(r.security_check_status for r in results)),
        "canonical_events": len(list_events(conn)),
    }
    if args.command == "demo":
        export_events(conn, Path("exports/events.json"),
                      Path("exports/events.csv"))
        summary["exports"] = ["exports/events.json", "exports/events.csv"]
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
