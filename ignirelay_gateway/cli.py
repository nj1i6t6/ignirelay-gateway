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
import base64
import getpass
import json
import logging
import os
import secrets
import signal
import threading
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from . import cloudauth, cloudstore, fieldqr, keys
from .config import (
    DEFAULT_CONFIG_PATH, FieldTagCollisionError, GatewayConfig, init_config,
)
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


def _now_ms() -> int:
    return round(time.time() * 1000)


def _cloud_command(args, config_path: Path) -> int:
    """field-add / owner-add / owner-remove / staff-token-rotate (E3).

    Secrets are generated on the box; plaintext tokens/QRs print to the terminal
    ONCE and are never written to a log; only digests reach the DB (§12.3).
    """
    from .db import connect
    cfg = _load_config(config_path)
    conn = connect(Path(cfg.db_path))
    try:
        cloudstore.init_cloud_schema(conn)
        return _cloud_dispatch(args, config_path, cfg, conn, _now_ms())
    finally:
        conn.close()


def _cfg_field_secret(cfg, fid: str):
    """The 32-byte field secret for `fid` from the config store, or None."""
    for b64 in cfg.field_secrets_b64:
        s = base64.b64decode(b64)
        if keys.derive_field_id(s).hex() == fid:
            return s
    return None


def _write_svg_600(path: Path, svg: str) -> None:
    path.write_text(svg, encoding="utf-8")
    try:
        os.chmod(path, 0o600)             # best-effort (no-op on some platforms)
    except OSError:
        pass


def _issue_qr_posters(qr_out, fid: str, name: str, secret, base_url: str, *,
                      staff_plain=None, member: bool = True) -> dict:
    """Write printable join-QR SVG posters ONCE, at field-add / staff-token
    rotation (§4.1). The secret rides only the QR bitmap; files are mode-600.
    This is the ONLY place a join QR is materialised — there is no later web/CLI
    read-back (§12.4). No-op (returns {}) when `qr_out` is unset or `base_url` is
    not an `https://` base (seg3 is required for a scannable code)."""
    if not qr_out or not base_url or not base_url.startswith("https://"):
        return {}
    out_dir = Path(qr_out)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict = {}
    if member:
        p = out_dir / f"member-invite-{fid}.svg"
        _write_svg_600(p, fieldqr.render_qr_svg(
            fieldqr.member_qr_payload(secret, name, base_url)))
        written["member"] = str(p)
    if staff_plain is not None:
        p = out_dir / f"staff-invite-{fid}.svg"
        _write_svg_600(p, fieldqr.render_qr_svg(
            fieldqr.staff_qr_payload(secret, name, base_url, staff_plain)))
        written["staff"] = str(p)
    return written


def _cloud_dispatch(args, config_path: Path, cfg, conn, now: int) -> int:
    if args.command == "field-add":
        secret = secrets.token_bytes(32)
        fid = keys.derive_field_id(secret).hex()
        if cloudstore.get_field(conn, fid) is not None:
            raise SystemExit(f"field {fid} already exists")
        cfg.field_secrets_b64.append(base64.b64encode(secret).decode())
        try:
            cfg.fields_by_tag()  # F20: provision must fail-fast on tag collision
        except FieldTagCollisionError as exc:
            cfg.field_secrets_b64.pop()
            raise SystemExit(str(exc)) from exc
        cfg.write(config_path)
        cloudstore.add_field(conn, fid, args.name, now)
        staff_plain, staff_digest = cloudauth.new_token()
        gw_plain, gw_digest = cloudauth.new_token()
        cloudstore.set_staff_token(conn, fid, staff_digest, now)
        cloudstore.set_gateway_sync_token(conn, fid, gw_digest)
        out = {
            "field_id_hex": fid, "name": args.name, "status": "created",
            "staff_invite_token": staff_plain, "gateway_sync_token": gw_plain,
            "note": "SHOWN ONCE — store securely; only digests are persisted. "
                    "The 32-byte field secret was appended to the config "
                    "(field_secrets_b64), permission 600, never committed.",
        }
        base_url = getattr(args, "base_url", None) or cfg.public_base_url
        if base_url:
            # Shared IGNI1 builder — byte-identical to fieldqr (the QR SVG below).
            out["member_qr"] = fieldqr.member_qr_payload(secret, args.name, base_url)
            out["staff_qr"] = fieldqr.staff_qr_payload(
                secret, args.name, base_url, staff_plain)
        posters = _issue_qr_posters(getattr(args, "qr_out", None), fid, args.name,
                                    secret, base_url, staff_plain=staff_plain,
                                    member=True)
        if posters:
            out["qr_posters"] = posters
            out["qr_posters_note"] = ("printable join-QR SVG(s) written (mode 600) "
                                      "— they embed the field join secret; print, "
                                      "post, then delete. No read-back exists after.")
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "owner-add":
        if cloudstore.get_field(conn, args.field) is None:
            raise SystemExit(f"unknown field {args.field}; run field-add first")
        pw = getpass.getpass("New password: ")
        pw2 = getpass.getpass("Repeat password: ")
        if pw != pw2 or not pw:
            raise SystemExit("passwords did not match / empty")
        cloudstore.upsert_account(conn, args.username,
                                  cloudauth.hash_password(
                                      pw, iterations=cfg.pbkdf2_iterations), now)
        cloudstore.add_binding(conn, args.username, args.field, args.role)
        print(json.dumps({"username": args.username, "field": args.field,
                          "role": args.role, "note": "account hashed with "
                          f"PBKDF2 (iterations={cfg.pbkdf2_iterations})"},
                         indent=2))
        return 0

    if args.command == "owner-remove":
        cloudstore.remove_binding(conn, args.username, args.field)
        print(json.dumps({"removed_binding": {"username": args.username,
                          "field": args.field}}, indent=2))
        return 0

    if args.command == "staff-token-rotate":
        field_row = cloudstore.get_field(conn, args.field)
        if field_row is None:
            raise SystemExit(f"unknown field {args.field}")
        if field_row["status"] == "archived":
            raise SystemExit(f"field {args.field} is archived (read-only); "
                             "cannot rotate the staff token")
        plain, digest = cloudauth.new_token()
        qr_out = getattr(args, "qr_out", None)
        base_url = getattr(args, "base_url", None) or cfg.public_base_url
        secret = _cfg_field_secret(cfg, args.field)
        posters: dict = {}
        if qr_out:
            # SAFE ROTATION (§4.1): the printable staff poster must exist on disk
            # BEFORE the new token digest is committed. Validate everything the
            # SVG needs up front and write it first; only a successful write
            # reaches the commit below — so a write failure leaves the OLD staff
            # token fully valid, never a dead rotation (Codex E6-fu2 #6).
            if secret is None:
                raise SystemExit(f"field {args.field} secret not in this config "
                                 "store; cannot issue the staff QR poster")
            if not base_url or not base_url.startswith("https://"):
                raise SystemExit("--qr-out needs an https public base URL "
                                 "(config public_base_url or --base-url)")
            posters = _issue_qr_posters(qr_out, args.field, field_row["name"],
                                        secret, base_url, staff_plain=plain,
                                        member=False)
            if not posters.get("staff"):
                raise SystemExit("staff QR poster was not written; "
                                 "the staff token was left unchanged")
        # The poster (if requested) is safely on disk — only NOW commit the new
        # digest, invalidating the old staff token.
        cloudstore.set_staff_token(conn, args.field, digest, now)
        out = {"field": args.field, "staff_invite_token": plain,
               "rotated_ms": now, "note": "SHOWN ONCE; old staff QRs stop "
               "granting roster-staff immediately."}
        if posters:
            out["qr_posters"] = posters
            out["qr_posters_note"] = ("printable staff join-QR SVG written "
                                      "(mode 600) — embeds the field secret; "
                                      "print, post, then delete.")
        print(json.dumps(out, indent=2))
        return 0

    raise SystemExit(f"unknown cloud command {args.command}")


def _is_loopback(base_url: str) -> bool:
    host = (urlparse(base_url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _cloud_sync_command(args, config_path: Path) -> int:
    """`cloud-sync --once | --follow` (E5): push this gateway's B4-verified
    events up to the cloud field service (cloud_api_v1.md §8.2). Upload-only.

    The `gateway_sync_token` is read from the mode-600 config or the
    IGNIRELAY_GATEWAY_SYNC_TOKEN env var — never a CLI argument, never printed.
    """
    from . import cloudsync
    cfg = _load_config(config_path)
    base_url = cfg.cloud_base_url.rstrip("/")
    fid = cfg.cloud_field_id_hex
    token = cfg.resolved_sync_token()
    missing = [name for name, val in (("cloud_base_url", base_url),
                                      ("cloud_field_id_hex", fid),
                                      ("gateway_sync_token", token)) if not val]
    if missing:
        raise SystemExit(
            "cloud-sync is not configured: missing " + ", ".join(missing) +
            ". Set them in the mode-600 config (see deploy/cloud_config.json."
            "example); the token may also come from IGNIRELAY_GATEWAY_SYNC_TOKEN.")
    if not (base_url.startswith("https://") or _is_loopback(base_url)):
        raise SystemExit(f"cloud_base_url must be https:// for a real cloud "
                         f"target (got scheme of {base_url!r}).")

    batch = cfg.clamped_sync_batch_size(args.batch_size)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    conn = connect(_db_path(args, cfg))
    init_db(conn)
    # E5-follow-up §必修1 / -2: legacy canonical rows stored before B4 wrote
    # field_id_hex are NULL-scoped. Backfill them from packet EVIDENCE — the
    # field_tag in each row's stored ok frame, mapped through the hosted
    # field_tag->LoraField table — never from "how many fields are configured".
    # A row whose evidence is missing/unhosted/inconsistent stays NULL.
    cloudsync.backfill_legacy_field_scope(conn, cfg.fields_by_tag())
    transport = cloudsync.build_http_transport(base_url)
    client = cloudsync.CloudSyncClient(
        conn, base_url=base_url, field_id_hex=fid, token=token,
        transport=transport, batch_size=batch,
        interval_s=cfg.cloud_sync_interval_s)

    try:
        if args.follow:
            stop = threading.Event()

            def _on_signal(_signum, _frame):  # noqa: ANN001
                stop.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    signal.signal(sig, _on_signal)
                except (ValueError, OSError):
                    pass  # not the main thread / signal unsupported here
            print(json.dumps({"cloud_sync": "follow", "field_id_hex": fid,
                              "base_url": base_url, "batch_size": batch}),
                  flush=True)
            try:
                client.run_follow(stop)
            except KeyboardInterrupt:
                stop.set()
            print(json.dumps({"cloud_sync": "stopped"}), flush=True)
            return 0

        results = client.run_once()
        last = results[-1] if results else None
        summary = {
            "cloud_sync": "once",
            "field_id_hex": fid,
            "batches": len(results),
            "accepted": sum(r.accepted for r in results),
            "duplicates": sum(r.duplicate for r in results),
            "rejected": sum(r.rejected for r in results),
            "cursor_after": last.cursor_after if last else
                            cloudsync.read_cursor(conn, base_url, fid),
            "outcome": last.outcome if last else "idle",
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        # Non-zero exit if we ended on anything other than a clean drain, so an
        # operator / cron wrapper notices (the cursor is safely retained anyway).
        return 0 if (last is None or last.outcome in ("ok", "idle")) else 1
    finally:
        conn.close()
        try:
            transport.close()
        except Exception:  # noqa: BLE001 — best-effort cleanup
            pass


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

    # E3 cloud provisioning (cloud_api_v1.md §4.1 / §7.4 / §6.3).
    fa = sub.add_parser("field-add")
    fa.add_argument("--name", required=True)
    fa.add_argument("--base-url", default=None,
                    help="https cloud base for the QR payloads "
                         "(defaults to config public_base_url)")
    fa.add_argument("--qr-out", default=None,
                    help="dir to write printable member+staff join-QR SVG "
                         "posters at issuance (mode 600; secret only in bitmap)")

    oa = sub.add_parser("owner-add")
    oa.add_argument("--username", required=True)
    oa.add_argument("--field", required=True, help="field_id_hex")
    oa.add_argument("--role", choices=["owner", "staff"], default="owner")

    orm = sub.add_parser("owner-remove")
    orm.add_argument("--username", required=True)
    orm.add_argument("--field", required=True)

    st = sub.add_parser("staff-token-rotate")
    st.add_argument("--field", required=True, help="field_id_hex")
    st.add_argument("--base-url", default=None,
                    help="https base for the staff QR poster "
                         "(defaults to config public_base_url)")
    st.add_argument("--qr-out", default=None,
                    help="dir to write the printable staff join-QR SVG poster "
                         "at rotation (mode 600; secret only in bitmap)")

    # E5 gateway → cloud sync (upload-only). Config supplies the cloud target +
    # gateway_sync_token; --batch-size overrides the config (still clamped 1..100).
    cs = sub.add_parser("cloud-sync")
    cs_mode = cs.add_mutually_exclusive_group(required=True)
    cs_mode.add_argument("--once", action="store_true",
                         help="drain currently-eligible events once, then exit")
    cs_mode.add_argument("--follow", action="store_true",
                         help="run continuously (abortable background loop)")
    cs.add_argument("--batch-size", type=int, default=None,
                    help="events per request (forced into 1..100)")

    args = parser.parse_args()
    config_path = Path(args.config)

    if args.command in ("field-add", "owner-add", "owner-remove",
                        "staff-token-rotate"):
        return _cloud_command(args, config_path)

    if args.command == "cloud-sync":
        return _cloud_sync_command(args, config_path)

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
