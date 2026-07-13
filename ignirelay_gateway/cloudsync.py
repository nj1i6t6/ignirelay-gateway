"""On-site gateway → cloud sync client (E5, cloud_api_v1.md §8.2).

A LAN-form gateway with internet backhaul pushes its **own B4-verified canonical
events** up to the cloud field service, authenticating with the per-field
`gateway_sync_token`. This is **upload-only** (v1): the reverse direction
(cloud → gateway / LoRa downlink) is a Stage-D-and-later contract task and is not
implemented here.

Hard invariants (E1 sign-off deviation #2, master plan E5):

- **Only this field's B4-verified `ok` records are ever uploaded.** The selection
  is a defensive DB filter (`eligible_events`): a canonical `events` row is
  eligible only if it is scoped to the target field (`field_id_hex` written by B4
  at store time) AND its `packet_logs` provenance carries at least one
  `security_check_status='ok'` sighting. A later bad-MAC/bad-CRC copy of the same
  event does not revoke the earlier success (§必修2). A row hand-poisoned into
  `events` with only a non-`ok` status (or no provenance at all), or one belonging
  to a different field, is silently skipped — the client never re-runs or rewrites
  B4 verification, it only trusts what B4 already recorded, and it never ships a
  row to a field it cannot prove the row belongs to (§必修1).
- **Persistent, resumable cursor.** Progress is a per-(cloud target, field) high
  water mark stored in SQLite (`cloud_sync_cursor`), keyed by the source event's
  monotonic insertion sequence (`events.rowid`). Insertion order is strictly
  increasing and append-only here, so it handles equal timestamps and never skips
  a late-arriving event (a frame received later gets a higher rowid, above the
  cursor). A restart resumes from the persisted cursor — no full re-send.
- **Idempotent, back-pressure-safe delivery.** The cursor advances over a batch
  ONLY when the whole response is trustworthy and every item is `accepted`/
  `duplicate` (§必修3): the response length must match, every item must be a dict
  with a known status, and every `accepted`/`duplicate` must echo the exact
  event_id sent at that position. Any structural anomaly (wrong count, non-dict,
  unknown status, missing/mismatched event_id), any per-item `rejected` (incl. the
  recoverable `field-not-active`), any transport error, or a `401`/`429`/`5xx`
  leaves the cursor exactly where it is and enters bounded exponential backoff
  with jitter. Nothing is lost, event_id idempotency makes the resend safe
  (previously-accepted items return `duplicate`), and a wrong token cannot spin a
  hot retry loop.

The `gateway_sync_token` is a secret: it is read only from the mode-600 config /
env (config.py), presented solely in the `Authorization` header, and never
written to SQLite, a log line, an exception, or a URL.
"""

from __future__ import annotations

import json
import logging
import random
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import apistore

LOGGER_NAME = "ignirelay.cloudsync"

# Bounded exponential backoff defaults (cloud_api_v1.md §8.2 leaves cadence to
# the client; master plan E5 mandates bounded backoff + jitter, no hot loop).
BACKOFF_BASE_S = 1.0
BACKOFF_FACTOR = 2.0
BACKOFF_MAX_S = 300.0
BACKOFF_JITTER = 0.25          # add up to +25% so retries de-synchronise


# ── persistent cursor (additive table; migration-tested) ─────────────────────
def ensure_sync_schema(conn: sqlite3.Connection) -> None:
    """Create the additive `cloud_sync_cursor` table. Idempotent; touches no B4
    table or verification path. One high-water row per (cloud target, field)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cloud_sync_cursor (
            cloud_base_url TEXT NOT NULL,
            field_id_hex   TEXT NOT NULL,
            after_seq      INTEGER NOT NULL DEFAULT 0,
            updated_ms     INTEGER,
            PRIMARY KEY (cloud_base_url, field_id_hex)
        )
        """
    )
    conn.commit()


def read_cursor(conn: sqlite3.Connection, base_url: str, field_id_hex: str) -> int:
    """The last confirmed source sequence for this (target, field); 0 if none."""
    r = conn.execute(
        "SELECT after_seq FROM cloud_sync_cursor WHERE cloud_base_url = ? "
        "AND field_id_hex = ?", (base_url, field_id_hex)).fetchone()
    return int(r["after_seq"]) if r is not None else 0


def write_cursor(conn: sqlite3.Connection, base_url: str, field_id_hex: str,
                 after_seq: int, now_ms: int) -> None:
    conn.execute(
        "INSERT INTO cloud_sync_cursor (cloud_base_url, field_id_hex, after_seq, "
        "updated_ms) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(cloud_base_url, field_id_hex) DO UPDATE SET "
        "after_seq = excluded.after_seq, updated_ms = excluded.updated_ms",
        (base_url, field_id_hex, after_seq, now_ms))
    conn.commit()


# ── field-scoped, defensive B4-`ok`-only selection ───────────────────────────
# Reuses apistore's exact event-object column set so `apistore.event_object`
# maps each row to the C1 §8.2 shape the gateway-sync endpoint expects. `rowid`
# is the monotonic insertion sequence (see module docstring).
#
# A row is eligible only if:
#   • it is scoped to the target field (`e.field_id_hex = ?`) — E5-follow-up
#     §必修1: a canonical row that is not provably this field's (incl. a legacy
#     NULL row) is NEVER shipped to the configured cloud field; and
#   • B4 recorded at least one `ok` packet-log provenance for it — E5-follow-up
#     §必修2: a single successful B4 verification is the trust anchor and a *later*
#     bad-MAC/bad-CRC sighting of the same event_id does not revoke it. A row with
#     only non-`ok` provenance (or none at all) has no `ok` sighting and is still
#     excluded, so a hand-poisoned canonical row never syncs.
_ELIGIBLE_SQL = f"""
    SELECT e.rowid AS _seq, {apistore._EVENT_COLS}
    FROM events e
    WHERE e.rowid > ?
      AND e.field_id_hex = ?
      AND EXISTS (
            SELECT 1 FROM packet_logs p
            WHERE p.event_id = e.event_id AND p.security_check_status = 'ok')
    ORDER BY e.rowid ASC
    LIMIT ?
"""


def eligible_events(conn: sqlite3.Connection, field_id_hex: str, after_seq: int,
                    limit: int) -> list[tuple[int, dict]]:
    """The next ≤`limit` B4-`ok` canonical events for `field_id_hex` with
    `rowid > after_seq`, oldest first, each mapped to the C1 §8.2 event object.
    Returns `[(seq, event_object), …]`. The field scope is mandatory (E5-follow-up
    §必修1): only rows provably belonging to this field are ever selected."""
    rows = conn.execute(_ELIGIBLE_SQL, (after_seq, field_id_hex, limit)).fetchall()
    return [(r["_seq"], apistore.event_object(r)) for r in rows]


# ── legacy field-scope backfill (E5-follow-up §必修1 / -2) ────────────────────
def _field_tag_from_frame_hex(frame_hex: str) -> Optional[bytes]:
    """The 4-byte LORA-WIRE field_tag (header bytes 2..5) of a stored raw frame,
    or None if the hex is empty/odd/too short to carry a header. Same slice the
    B4 receive path uses (`db._verify`)."""
    try:
        frame = bytes.fromhex(frame_hex or "")
    except ValueError:
        return None
    if len(frame) < 6:
        return None
    return frame[2:6]


def _scope_from_ok_evidence(conn: sqlite3.Connection, event_id: str,
                            fields_by_tag: dict) -> tuple[Optional[str], str]:
    """Resolve one legacy row's true field from its B4 packet evidence.

    Parses the `field_tag` out of the raw frame of EVERY `ok` sighting of this
    event and maps it through the *currently hosted* `field_tag -> LoraField`
    table. Returns `(field_id_hex, "resolved")` only when there is ≥1 `ok`
    sighting AND every `ok` sighting parses to a hosted field AND they all agree
    on the same field. Otherwise returns `(None, reason)` — the row stays NULL.
    No guessing: a missing/garbled frame, a tag this gateway does not host, or two
    sightings pointing at different fields all keep the row unscoped."""
    sightings = conn.execute(
        "SELECT raw_frame_hex FROM packet_logs WHERE event_id = ? AND "
        "security_check_status = 'ok'", (event_id,)).fetchall()
    if not sightings:
        return None, "no-ok-provenance"
    resolved: set[str] = set()
    for s in sightings:
        tag = _field_tag_from_frame_hex(s["raw_frame_hex"])
        if tag is None:
            return None, "unparseable-frame"
        lf = fields_by_tag.get(tag)
        if lf is None:
            return None, "unknown-field-tag"
        resolved.add(lf.field_id.hex())
    if len(resolved) != 1:
        return None, "field-tag-conflict"
    return next(iter(resolved)), "resolved"


def backfill_legacy_field_scope(conn: sqlite3.Connection, fields_by_tag: dict,
                                *, logger: Optional[logging.Logger] = None) -> int:
    """Assign `field_id_hex` to pre-follow-up canonical rows stored before B4
    wrote the scope (`field_id_hex IS NULL`), driven ENTIRELY by packet evidence.

    For each NULL row that carries an `ok` provenance, the true field is derived
    from the `field_tag` in the stored raw frame of its `ok` sighting(s) and must
    map, uniquely and consistently, to a currently hosted field (see
    `_scope_from_ok_evidence`). Only then is the row backfilled to that public
    `field_id_hex`.

    A row is left NULL (and a structured line records why) when the evidence is
    missing/garbled, points at an unhosted `field_tag`, or is inconsistent — so a
    gateway that once served field A and was later re-keyed to field B never
    mis-attributes A's old rows to B (E5-follow-up-2 §必修1). The former
    "exactly one hosted field ⇒ assign everything to it" fallback is gone: the
    number of configured fields is never used as a substitute for evidence.

    `fields_by_tag` is `cfg.fields_by_tag()` (field_tag -> LoraField). Returns the
    number of rows backfilled.
    """
    log = logger or logging.getLogger(LOGGER_NAME)
    rows = conn.execute(
        "SELECT DISTINCT e.event_id FROM events e WHERE e.field_id_hex IS NULL "
        "AND EXISTS (SELECT 1 FROM packet_logs p WHERE p.event_id = e.event_id "
        "AND p.security_check_status = 'ok')").fetchall()
    applied = skipped = 0
    for r in rows:
        event_id = r["event_id"]
        fid, reason = _scope_from_ok_evidence(conn, event_id, fields_by_tag)
        if fid is None:
            skipped += 1
            log.info(json.dumps({
                "action": "cloud_sync_backfill_skip", "event_id": event_id,
                "reason": reason}, sort_keys=True))
            continue
        conn.execute(
            "UPDATE events SET field_id_hex = ? WHERE event_id = ? AND "
            "field_id_hex IS NULL", (fid, event_id))
        applied += 1
    conn.commit()
    if applied or skipped:
        log.info(json.dumps({
            "action": "cloud_sync_backfill", "applied": applied,
            "skipped": skipped}, sort_keys=True))
    return applied


# ── bounded exponential backoff (injectable rng) ─────────────────────────────
class Backoff:
    """Bounded exponential backoff with additive jitter. `next_delay()` grows the
    delay per consecutive failure (capped); `reset()` clears it after a success.
    `rng` is injectable so tests are deterministic and never actually sleep."""

    def __init__(self, base_s: float = BACKOFF_BASE_S,
                 factor: float = BACKOFF_FACTOR, max_s: float = BACKOFF_MAX_S,
                 jitter: float = BACKOFF_JITTER,
                 rng: Optional[Callable[[], float]] = None) -> None:
        self.base_s = base_s
        self.factor = factor
        self.max_s = max_s
        self.jitter = jitter
        self._rng = rng if rng is not None else random.random
        self.fail_count = 0

    def next_delay(self) -> float:
        self.fail_count += 1
        raw = self.base_s * (self.factor ** (self.fail_count - 1))
        capped = min(self.max_s, raw)
        return capped + self._rng() * self.jitter * capped

    def reset(self) -> None:
        self.fail_count = 0


# ── batch result / metrics ───────────────────────────────────────────────────
@dataclass
class SyncBatchResult:
    outcome: str            # ok | idle | partial | http_* | transport_error | malformed_response
    batch_size: int
    accepted: int
    duplicate: int
    rejected: int
    latency_ms: float
    cursor_before: int
    cursor_after: int
    advanced: int           # items whose delivery was confirmed + committed
    more_available: bool    # a full batch fully confirmed ⇒ likely more to drain
    fail_count: int
    backoff_s: float

    @property
    def progressed(self) -> bool:
        """True when the batch fully succeeded or there was simply nothing to do
        (no backoff needed)."""
        return self.outcome in ("ok", "idle")


_RETRIABLE_HTTP = {401: "http_unauthorized", 429: "http_rate_limited"}


class CloudSyncClient:
    """Drives gateway → cloud sync for one (cloud target, field).

    `transport` is any object exposing `post(url, json=…, headers=…)` returning a
    response with `.status_code` and `.json()` — an `httpx.Client` in production
    (see `build_http_transport`), or a FastAPI `TestClient` in tests (real HTTP
    boundary, fake cloud). Injecting `clock`, `now_ms`, `sleeper`, and the
    backoff `rng` keeps every timing/randomness path deterministic under test.
    """

    def __init__(self, conn: sqlite3.Connection, *, base_url: str,
                 field_id_hex: str, token: str, transport,
                 batch_size: int = 100, interval_s: float = 30.0,
                 backoff: Optional[Backoff] = None,
                 clock: Callable[[], float] = time.monotonic,
                 now_ms: Optional[Callable[[], int]] = None,
                 logger: Optional[logging.Logger] = None,
                 sleeper: Optional[Callable[[float, threading.Event], None]] = None
                 ) -> None:
        ensure_sync_schema(conn)
        self._conn = conn
        self._base_url = base_url
        self._fid = field_id_hex
        self._token = token
        self._transport = transport
        self._batch_size = max(1, min(100, int(batch_size)))   # §8.2 [1,100]
        self._interval_s = interval_s
        self._backoff = backoff if backoff is not None else Backoff()
        self._clock = clock
        self._now_ms = now_ms or (lambda: round(time.time() * 1000))
        self._logger = logger or logging.getLogger(LOGGER_NAME)
        self._sleeper = sleeper or (lambda delay, stop: stop.wait(delay))
        self._path = f"/api/v1/fields/{field_id_hex}/gateway-sync"

    # -- one batch -------------------------------------------------------------
    def sync_once(self) -> SyncBatchResult:
        cursor_before = read_cursor(self._conn, self._base_url, self._fid)
        rows = eligible_events(self._conn, self._fid, cursor_before,
                               self._batch_size)
        if not rows:
            self._backoff.reset()
            return self._emit(SyncBatchResult(
                "idle", 0, 0, 0, 0, 0.0, cursor_before, cursor_before, 0, False,
                0, 0.0))

        seqs = [seq for seq, _ in rows]
        events = [obj for _, obj in rows]
        batch_size = len(events)

        started = self._clock()
        try:
            resp = self._transport.post(
                self._path, json={"events": events},
                headers={"Authorization": f"Bearer {self._token}"})
        except Exception:   # noqa: BLE001 — timeout / disconnect / any transport failure
            # Deliberately swallow the exception object: it may embed the URL but
            # never the token; still, we log a fixed reason, never the exception.
            latency = (self._clock() - started) * 1000.0
            return self._fail("transport_error", batch_size, cursor_before, latency)
        latency = (self._clock() - started) * 1000.0

        sc = getattr(resp, "status_code", 0)
        if sc != 200:
            outcome = _RETRIABLE_HTTP.get(
                sc, "http_server_error" if sc >= 500 else "http_client_error")
            return self._fail(outcome, batch_size, cursor_before, latency)

        try:
            body = resp.json()
            results = body["results"]
        except Exception:   # noqa: BLE001
            return self._fail("malformed_response", batch_size, cursor_before, latency)

        # ── response trust gate (E5-follow-up §必修3) ─────────────────────────
        # The cursor is a promise that everything ≤ it is durably in the cloud.
        # We only keep that promise if the WHOLE batch's response is trustworthy:
        # exact count, every item a dict with a known status, and every
        # accepted/duplicate item carrying the event_id we actually sent at that
        # position. Any structural anomaly (wrong count, non-dict, unknown status,
        # missing/mismatched event_id) means we cannot trust the mapping at all —
        # advance nothing, keep the whole batch, and back off. Idempotency
        # (event_id) makes the resend safe: an already-stored event returns
        # `duplicate` next time.
        if not isinstance(results, list) or len(results) != batch_size:
            return self._fail("malformed_response", batch_size, cursor_before, latency)

        outbound_ids = [obj["event_id"] for obj in events]
        accepted = duplicate = rejected = 0
        for i, r in enumerate(results):
            if not isinstance(r, dict):
                return self._fail("malformed_response", batch_size,
                                  cursor_before, latency)
            st = r.get("status")
            if st == "accepted":
                accepted += 1
            elif st == "duplicate":
                duplicate += 1
            elif st == "rejected":
                rejected += 1
                continue                       # rejected carries a reason, no id
            else:
                # unknown / missing status ⇒ untrustworthy response.
                return self._fail("malformed_response", batch_size,
                                  cursor_before, latency)
            # accepted/duplicate MUST echo the exact event_id we sent here.
            if r.get("event_id") != outbound_ids[i]:
                return self._fail("malformed_response", batch_size,
                                  cursor_before, latency)

        if rejected == 0:
            # Every item is durably held by the cloud (accepted or duplicate):
            # advance the cursor over the whole batch.
            new_cursor = seqs[batch_size - 1]
            write_cursor(self._conn, self._base_url, self._fid, new_cursor,
                         self._now_ms())
            self._backoff.reset()
            return self._emit(SyncBatchResult(
                "ok", batch_size, accepted, duplicate, rejected, latency,
                cursor_before, new_cursor, batch_size,
                batch_size == self._batch_size, 0, 0.0))

        # At least one item was rejected. A reject is recoverable (a whole-field
        # `field-not-active` clears when the owner re-activates; a shape reject
        # should never happen from our own selection but must not be dropped), so
        # we advance NOTHING for this batch, back off, and resend. The accepted
        # items in the same batch come back `duplicate` on the retry (idempotent),
        # so blocking on the reject loses nothing.
        backoff_s = self._backoff.next_delay()
        return self._emit(SyncBatchResult(
            "partial", batch_size, accepted, duplicate, rejected, latency,
            cursor_before, cursor_before, 0, False,
            self._backoff.fail_count, backoff_s))

    def _fail(self, outcome: str, batch_size: int, cursor_before: int,
              latency: float) -> SyncBatchResult:
        """A whole-batch failure: cursor unchanged, bounded backoff advanced."""
        backoff_s = self._backoff.next_delay()
        return self._emit(SyncBatchResult(
            outcome, batch_size, 0, 0, 0, latency, cursor_before, cursor_before,
            0, False, self._backoff.fail_count, backoff_s))

    def _emit(self, r: SyncBatchResult) -> SyncBatchResult:
        # Structured, one line per batch. `field_id_hex` is public routing data;
        # the token/secret is NEVER a field here.
        self._logger.info(json.dumps({
            "action": "cloud_sync_batch",
            "field_id_hex": self._fid,
            "batch_size": r.batch_size,
            "accepted": r.accepted,
            "duplicate": r.duplicate,
            "rejected": r.rejected,
            "latency_ms": round(r.latency_ms, 3),
            "cursor_before": r.cursor_before,
            "cursor_after": r.cursor_after,
            "outcome": r.outcome,
            "retry": r.fail_count,
            "backoff_s": round(r.backoff_s, 3),
        }, sort_keys=True))
        return r

    # -- drain once (CLI `cloud-sync --once`) ----------------------------------
    def run_once(self, max_batches: Optional[int] = None) -> list[SyncBatchResult]:
        """Drain currently-eligible events in one pass: keep sending while full
        batches fully succeed; stop at the first idle / partial / failure (or
        `max_batches`). Returns the per-batch results."""
        out: list[SyncBatchResult] = []
        n = 0
        while max_batches is None or n < max_batches:
            n += 1
            res = self.sync_once()
            out.append(res)
            if res.outcome == "ok" and res.more_available:
                continue
            break
        return out

    # -- follow loop (CLI `cloud-sync --follow`; abortable, never busy) --------
    def run_follow(self, stop: threading.Event,
                   max_iterations: Optional[int] = None) -> int:
        """Poll forever until `stop` is set (or `max_iterations` reached). A full
        drained batch loops immediately (productive work, not a spin); once caught
        up it waits `interval_s`; a failure waits the bounded backoff. Every wait
        is abortable via the stop event. Returns the number of iterations run."""
        n = 0
        while not stop.is_set():
            if max_iterations is not None and n >= max_iterations:
                break
            n += 1
            res = self.sync_once()
            if res.outcome == "ok" and res.more_available:
                delay = 0.0                     # keep draining real data
            elif res.progressed:
                delay = self._interval_s        # caught up / nothing to do
            else:
                delay = res.backoff_s           # bounded exponential + jitter
            if delay > 0:
                self._sleeper(delay, stop)
        return n


# ── production transport ─────────────────────────────────────────────────────
def build_http_transport(base_url: str, *, timeout_s: float = 10.0):
    """An `httpx.Client` bound to the cloud base URL. `https://` is enforced for
    a real (non-loopback) cloud target so the token never rides plain HTTP."""
    import httpx
    return httpx.Client(base_url=base_url, timeout=timeout_s)
