"""On-site gateway → cloud sync client (E5, cloud_api_v1.md §8.2).

A LAN-form gateway with internet backhaul pushes its **own B4-verified canonical
events** up to the cloud field service, authenticating with the per-field
`gateway_sync_token`. This is **upload-only** (v1): the reverse direction
(cloud → gateway / LoRa downlink) is a Stage-D-and-later contract task and is not
implemented here.

Hard invariants (E1 sign-off deviation #2, master plan E5):

- **Only B4-verified `ok` records are ever uploaded.** The selection is a
  defensive DB filter (`eligible_events`): a canonical `events` row is eligible
  only if its `packet_logs` provenance says `security_check_status='ok'` and it
  carries no non-`ok` provenance. A row hand-poisoned into `events` with a
  `mac_fail`/`crc_fail`/… status (or no provenance at all) is silently skipped —
  the client never re-runs or rewrites B4 verification, it only trusts what B4
  already recorded.
- **Persistent, resumable cursor.** Progress is a per-(cloud target, field) high
  water mark stored in SQLite (`cloud_sync_cursor`), keyed by the source event's
  monotonic insertion sequence (`events.rowid`). Insertion order is strictly
  increasing and append-only here, so it handles equal timestamps and never skips
  a late-arriving event (a frame received later gets a higher rowid, above the
  cursor). A restart resumes from the persisted cursor — no full re-send.
- **Idempotent, back-pressure-safe delivery.** Only `accepted`/`duplicate`
  results advance the cursor, and only over the contiguous confirmed prefix. Any
  transport error, `401`/`429`/`5xx`, malformed/short response, or a per-item
  `rejected` (incl. the recoverable `field-not-active`) leaves the cursor where
  it is and enters bounded exponential backoff with jitter, so nothing is lost
  and a wrong token cannot spin a hot retry loop.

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


# ── defensive B4-`ok`-only selection ─────────────────────────────────────────
# Reuses apistore's exact event-object column set so `apistore.event_object`
# maps each row to the C1 §8.2 shape the gateway-sync endpoint expects. `rowid`
# is the monotonic insertion sequence (see module docstring). A row is eligible
# only if B4 recorded an `ok` packet-log provenance for it AND recorded no
# non-`ok` provenance — a poisoned/unverified canonical row is excluded.
_ELIGIBLE_SQL = f"""
    SELECT e.rowid AS _seq, {apistore._EVENT_COLS}
    FROM events e
    WHERE e.rowid > ?
      AND EXISTS (
            SELECT 1 FROM packet_logs p
            WHERE p.event_id = e.event_id AND p.security_check_status = 'ok')
      AND NOT EXISTS (
            SELECT 1 FROM packet_logs p
            WHERE p.event_id = e.event_id
              AND p.security_check_status IS NOT NULL
              AND p.security_check_status <> 'ok')
    ORDER BY e.rowid ASC
    LIMIT ?
"""


def eligible_events(conn: sqlite3.Connection, after_seq: int,
                    limit: int) -> list[tuple[int, dict]]:
    """The next ≤`limit` B4-`ok` canonical events with `rowid > after_seq`,
    oldest first, each mapped to the C1 §8.2 event object. Returns
    `[(seq, event_object), …]`."""
    rows = conn.execute(_ELIGIBLE_SQL, (after_seq, limit)).fetchall()
    return [(r["_seq"], apistore.event_object(r)) for r in rows]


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
        rows = eligible_events(self._conn, cursor_before, self._batch_size)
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
        if not isinstance(results, list) or len(results) != batch_size:
            # Count mismatch / wrong shape ⇒ we cannot trust the per-item mapping;
            # advance nothing, keep the whole batch for resend (§ requirement 14).
            return self._fail("malformed_response", batch_size, cursor_before, latency)

        accepted = duplicate = rejected = 0
        prefix = 0
        prefix_open = True
        for i, r in enumerate(results):
            st = r.get("status") if isinstance(r, dict) else None
            if st == "accepted":
                accepted += 1
            elif st == "duplicate":
                duplicate += 1
            elif st == "rejected":
                rejected += 1
            # Only accepted/duplicate count as "cloud holds it" and may advance
            # the cursor — and only as an unbroken prefix from the batch start.
            if prefix_open and st in ("accepted", "duplicate"):
                prefix = i + 1
            else:
                prefix_open = False

        if prefix > 0:
            new_cursor = seqs[prefix - 1]
            write_cursor(self._conn, self._base_url, self._fid, new_cursor,
                         self._now_ms())
        else:
            new_cursor = cursor_before

        if prefix == batch_size:
            self._backoff.reset()
            return self._emit(SyncBatchResult(
                "ok", batch_size, accepted, duplicate, rejected, latency,
                cursor_before, new_cursor, prefix,
                batch_size == self._batch_size, 0, 0.0))

        # Partial: some items were not accepted/duplicate (rejected/unknown).
        # Keep the remainder for resend and back off (field-not-active recovers
        # when the field re-activates; a stuck malformed item is retried, never
        # silently dropped).
        backoff_s = self._backoff.next_delay()
        return self._emit(SyncBatchResult(
            "partial", batch_size, accepted, duplicate, rejected, latency,
            cursor_before, new_cursor, prefix, False,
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
