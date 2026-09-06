# IgniRelay Gateway — LAN HTTP API v1 (NORMATIVE, FROZEN)

> **Contract revision:** `gateway-api-v1-1`
> **Stage:** C1 (HTTP API spec freeze). Depends on B4 (`aa70db5`, real LORA-WIRE
> frame ingest + SQLite schema).
> **Status:** Ready for Owner / Codex review. Once signed off this file is a
> **frozen contract** (MASTER_EXECUTION_PLAN 附錄 B; changes follow G6: Owner
> approval → revision bump → dependent tasks re-scheduled).
> **Authority:** This document is the single normative source for the gateway's
> LAN HTTP API. The C2 server implementation MUST conform to it byte-for-byte at
> the response-schema level. Where this document and any other description
> disagree, this document wins for the LAN API surface (the frozen *wire* specs
> in `IgniRelay/docs/specs/` still outrank everything for on-the-air bytes).

This API is the read/ack surface a field administrator's browser uses on the
**local area network** while the gateway is running. It is the contract C2
(FastAPI server) implements, C3 (web UI) consumes, and C4 (live dashboard E2E)
asserts against. v1 is **read-only except for one ack POST**.

---

## §1 Scope & non-goals

**In scope (v1):**

- A token-gated JSON read API over the B4 SQLite store (`events`,
  `event_routes`, `packet_logs`).
- One write endpoint: `POST /api/sos/{id}/ack` (local audit only, never on wire).
- CSV / JSON export of the canonical event set.
- Static hosting of the frozen `webapp/` shell at `/`.

**Out of scope (NOT in v1, do not implement under C1/C2):**

- Any cloud / multi-field endpoint (`/api/v1/fields/...`) — that is Stage E (E1
  `cloud_api_v1.md`). §9 only reserves the namespace so v1 does not paint Stage E
  into a corner.
- Re-running, weakening, or recomputing B4's security verification at the API
  layer (G4 / G14). The API only *reads* the `security_check_status` /
  `security_check_reason` B4 already wrote.
- PDF export (master plan C6: explicitly deferred, not in v1).
- Mutating any `events` / `event_routes` / `packet_logs` row.
- Mutating wire / GATT / provisioning / LORA-WIRE contracts (those are App-repo
  frozen artifacts and are untouched by this stage).

---

## §2 Base, transport, surfaces

| Item | Value |
|---|---|
| Base URL | `http://<gateway-host>:8088` |
| Transport | Plain HTTP, **LAN only**. No TLS in LAN form (TLS is Stage E cloud). No external network resource of any kind. |
| Static web | `GET /` and the frozen `webapp/` assets (`/index.html`, `/app.js`, `/app.css`, `/tokens.css`). |
| API root | `/api/*` |
| Bind | The operator binds the listener (C5 `DEPLOY_LAN.md`). The contract assumes a single host serving one field. |

There are exactly two surface classes: **static** (served from `webapp/`) and
**API** (`/api/*`). Nothing else is served.

---

## §3 Conventions

These apply to every endpoint unless an endpoint overrides them explicitly.

1. **Time is always epoch milliseconds (UTC).** Every timestamp the API emits is
   an integer named with a `_ms` suffix (`first_seen_ms`, `last_seen_ms`,
   `now_ms`, `received_ms`, `seen_ms`, `acked_at_ms`, `last_heartbeat_ms`).
   The B4 store keeps timestamps as **ISO-8601 UTC text** (`db.now_iso()` =
   `datetime.now(timezone.utc).isoformat()`). The API layer converts ISO-8601 →
   epoch ms at serialization time:
   `round(datetime.fromisoformat(value).timestamp() * 1000)`.
   This conversion is an API-layer presentation rule; it does **not** change any
   stored column or B4 data semantics. The CLI `export` command (a separate B4
   surface) keeps its ISO-8601 output unchanged. (See §10.1.)
2. **Coordinates stay as scaled integers.** Latitude/longitude are emitted as
   `lat_1e7` / `lng_1e7` — signed integers equal to `degrees × 1e7` — exactly as
   stored. Accuracy is `acc_m` (metres, unsigned int). Clients divide by `1e7`
   for degrees. The epoch-ms rule in (1) is about time only; it never applies to
   coordinates.
3. **Absent data is `null`, never fabricated.** When a column is NULL (e.g. an
   event with no location, a presence with no battery), the API emits JSON
   `null`. The API MUST NOT substitute a sample, default, or placeholder
   coordinate, time, or identity (Owner red line: no fake coordinates). A SOS
   with no GPS fix has `lat_1e7 / lng_1e7 / acc_m = null`.
4. **Content type.** Every JSON response (success and error) is
   `Content-Type: application/json; charset=utf-8`. Bodies are UTF-8 JSON
   objects (never a bare array at top level — collections are wrapped, see §6).
5. **Identifiers.** `event_id` is the lowercase hex of the 16-byte event id
   (32 hex chars). `anon8` is the lowercase hex of the 8-byte anonymous user tag
   (16 hex chars) or `null`. `raw_frame_hex` is lowercase hex of the
   authenticated frame bytes (contains no key material — safe to expose; see
   §10.4).
6. **Unknown query parameters are ignored** (forward-compatible), EXCEPT that a
   recognised parameter with an out-of-range / malformed value is a `400` (§6).
   No endpoint accepts a field/scope selector in v1 (§9).
7. **Methods.** Only the methods listed per endpoint are allowed. Any other
   method on a defined path → `405` (§5). An undefined `/api/*` path → `404`.

---

## §4 Authentication

| Rule | Definition |
|---|---|
| Scheme | `Authorization: Bearer <admin_token>` |
| Token source | `gateway_config.json` → `admin_token` (created by `config-init`; gitignored; never in source). |
| Comparison | Constant-time (`hmac.compare_digest`). The token is never logged, never echoed in a response, never written to `event_routes`/`packet_logs`. |
| `/api/health` | **No token required.** |
| Static (`/`, `webapp/` assets) | **No token required** (the login page must load before a token exists). |
| All other `/api/*` | **Token required.** |
| Missing header, malformed header (not `Bearer <token>`), or wrong token | `401` with body `{"error":"unauthorized"}` and `Content-Type: application/json; charset=utf-8`. The body is exactly this for every auth failure — it does not distinguish "missing" from "wrong" (no oracle). |

There is no login/session/cookie endpoint in v1. The browser stores the token in
`localStorage` (C3) and sends it on every `/api/*` call. A `401` tells the UI to
clear the stored token and re-prompt.

---

## §5 Error model

Every error response is a JSON object:

```json
{ "error": "<machine_code>", "detail": "<optional human-readable string>" }
```

- `error` is a stable machine code from the table below. `detail` is optional,
  human-readable, English, and MUST NOT contain secrets, tokens, stack traces,
  or `field_join_secret` material.
- Error responses use the same `Content-Type: application/json; charset=utf-8`.

| HTTP | `error` code | When |
|---|---|---|
| `400` | `bad_request` | A recognised query/body parameter is malformed or out of range (e.g. `limit` > 500, `limit` < 1, negative `offset`, non-integer `since_ms`, unknown `type`/`priority` enum value, body not valid JSON object). `detail` names the offending parameter. |
| `401` | `unauthorized` | Auth failure (§4). Body is exactly `{"error":"unauthorized"}` (no `detail`). |
| `404` | `not_found` | Unknown `/api/*` path, or a path id that does not resolve (`/api/events/{id}` for an unknown event_id; `/api/sos/{id}/ack` for an unknown event_id). |
| `405` | `method_not_allowed` | A defined path called with a method it does not support. Response includes an `Allow` header listing the supported method(s). |
| `500` | `internal` | Unexpected server error. `detail` is a generic message; the real error is logged server-side (without secrets). |

Status codes not in this table are not part of the v1 contract.

---

## §6 Collections: pagination, filtering, incremental polling

Applies to `GET /api/events` and both `GET /api/export.*` (export ignores
`limit`/`offset`; see §8.8/§8.9). The other GET collections (`/api/sos/active`,
`/api/presence`, `/api/nodes`) are derived aggregates and return the full current
set (no pagination); they accept no filter params in v1.

**Envelope shape (all list endpoints):**

```json
{ "events": [ ... ], "total": <int> }
```

The collection key is named per endpoint (`events`, `active`, `presence`,
`nodes`). `total` is the count of the full filtered set **before** `limit`/
`offset` are applied (so the UI can show "showing N of total").

**Query parameters for `/api/events` and `/api/export.*`:**

| Param | Type | Default | Rules |
|---|---|---|---|
| `since_ms` | int ≥ 0 | none | Include only rows with `last_seen_ms > since_ms` (strictly greater). Used for incremental polling; the client advances its watermark to the largest `last_seen_ms` it has received. Non-integer or negative → `400`. |
| `type` | enum string | none | Match `events.event_type` exactly (case-sensitive label, §7.2). Unknown value → `400`. |
| `priority` | enum string | none | Match `events.priority` exactly (case-sensitive label, §7.3). Unknown value → `400`. |
| `limit` | int 1..500 | `100` | Max rows returned. `> 500` or `< 1` or non-integer → `400`. (Export ignores `limit`.) |
| `offset` | int ≥ 0 | `0` | Rows to skip after ordering. Negative or non-integer → `400`. (Export ignores `offset`.) |

**Ordering (deterministic, stable):** `/api/events` results are ordered by
`first_seen_ms DESC, event_id ASC` (newest canonical event first). This single
ordering applies whether or not `since_ms` is present; `since_ms` only filters,
it does not change ordering. Because ordering is independent of the polling
watermark, the client computes its next watermark as `max(last_seen_ms)` over the
rows it received (not as the last row in display order).

Combining filters is AND (a row must satisfy every supplied filter).

---

## §7 Data model mapping (B4 schema → API)

### 7.1 Tables read

The API reads the three B4 tables (`db.py`); it never writes them.

- `events` — one canonical row per `event_id`. Columns: `event_id`,
  `event_type` (label text), `priority` (label text), `first_seen_at`,
  `last_seen_at` (ISO-8601 UTC text), `source_node_id`, `last_hop_node_id`,
  `expires_at_ms` (currently always NULL — B4 does not populate it),
  `replay_epoch` (currently always NULL), `payload_json` (decoded compact dict,
  JSON text), `anon8` (hex text or NULL), `safety_state` (int or NULL),
  `lat_1e7`, `lng_1e7`, `acc_m` (int or NULL).
- `event_routes` — every forwarding observation of a stored event:
  `event_id`, `seen_at`, `src`, `dst`, `hop_node_id`, `packet_seq`, `action`,
  `reason`.
- `packet_logs` — every received frame (verified or rejected): `event_id`,
  `packet_seq`, `received_at`, `src`, `dst`, `last_hop_node_id`, `priority`,
  `ttl`, `security_check_status`, `security_check_reason`, `raw_frame_hex`,
  `action`, `reason`.

### 7.2 `event_type` label enum (`wire.EVENT_TYPE_LABELS`)

These are the exact strings stored in `events.event_type` and accepted by the
`type` filter. An event of an unmapped numeric type is stored as `TYPE_<n>`; such
a literal is a valid `type` filter value too.

| Label | Numeric (EventTypeV2) |
|---|---|
| `SOS` | 1 (STATUS_UPDATE / SOS) |
| `PRESENCE` | 3 |
| `CHECKPOINT` | 4 |
| `HAZARD` | 50 |
| `ADMIN_BROADCAST` | 82 |
| `HEARTBEAT` | 102 |
| `NODE_RECEIPT` | 105 |

### 7.3 `priority` label enum (`wire.PRIORITY_LABELS`)

Exact strings stored in `events.priority` and accepted by the `priority` filter
(lower number = more severe).

| Label | Numeric (PriorityV2) |
|---|---|
| `SOS_RED` | 1 |
| `SOS_YELLOW` | 2 |
| `ALERT` | 3 |
| `STATUS` | 4 |
| `RESOURCE` | 5 |
| `NORMAL` | 6 |

### 7.4 `safety_state` enum (App `SafetyState`)

`events.safety_state` (int, from the SOS compact payload). The API also emits a
derived `safety_label`.

| Value | `safety_label` | Active SOS? |
|---|---|---|
| 0 | `unspecified` | no |
| 1 | `safe` | no (resolves an active SOS) |
| 2 | `unsafe` | no (not TRAPPED/INJURED — excluded by master plan §7 active rule) |
| 3 | `injured` | **yes** |
| 4 | `trapped` | **yes** |
| `null` | `null` | no |

### 7.5 `security_check_status` enum (`wire._STATUS_BY_REASON`)

Emitted in `packets[]` (§8.3). The API passes through whatever B4 wrote — it
never recomputes it.

`ok` · `mac_fail` · `crc_fail` · `expired` · `replayed` · `malformed` ·
`no_field`. The paired `security_check_reason` is the §8.1 LORA-WIRE drop reason
(or `accepted`).

### 7.6 New table introduced by the C-stage: `sos_acks`

`POST /api/sos/{id}/ack` records to a **new, additive** table the C2 server
creates via an idempotent migration (same pattern as `db.migrate()`). It is
local audit data, **never on wire**, and does not touch `events`/`event_routes`/
`packet_logs`.

```sql
CREATE TABLE IF NOT EXISTS sos_acks (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id  TEXT NOT NULL,          -- the acked SOS event (events.event_id)
    acked_at  TEXT NOT NULL,          -- ISO-8601 UTC, server clock
    note      TEXT                    -- operator note (may be empty/NULL)
);
```

Defining this table here is within C1's authority because it is an API-layer
audit artifact, not part of the B4 wire-verification pipeline or its data
semantics. C2 creates it; C1 does not modify B4.

---

## §8 Endpoints

Path id placeholders: `{id}` = `event_id` hex (32 chars).

---

### 8.1 `GET /api/health`

- **Auth:** none.
- **Params:** none.
- **Response 200:**

```json
{ "status": "ok", "version": "v1", "now_ms": 1719655200123 }
```

  - `status`: always `"ok"` while the server is up.
  - `version`: the API contract major version, fixed string `"v1"`.
  - `now_ms`: server epoch ms now (lets a client measure clock skew and compute
    `elapsed`/`relTime` against the server clock).
- **Errors:** `405` for non-GET.
- **DB mapping:** none (liveness only; does not open a query).
- **Pagination/ordering:** n/a.
- **Example:**

```
GET /api/health
→ 200  {"status":"ok","version":"v1","now_ms":1719655200123}
```

---

### 8.2 `GET /api/events`

Canonical event list — the "事件總表" tab and the incremental KPI/feed poll.

- **Auth:** required.
- **Params:** `since_ms`, `type`, `priority`, `limit` (≤500, default 100),
  `offset` (default 0) — all per §6.
- **Response 200:**

```json
{
  "events": [
    {
      "event_id": "7c54e1d0a1b2c3d4e5f6a7b8c9d0e1f2",
      "event_type": "SOS",
      "priority": "SOS_RED",
      "first_seen_ms": 1719655200123,
      "last_seen_ms": 1719655260456,
      "source_node": "node-1",
      "last_hop": "NodeB",
      "anon8": "a3f29c01b2c3d4e5",
      "safety_state": 4,
      "safety_label": "trapped",
      "lat_1e7": 241583721,
      "lng_1e7": 1206849316,
      "acc_m": 35,
      "payload": {
        "anon8_hex": "a3f29c01b2c3d4e5",
        "safety": 4,
        "src": 1,
        "lat_e7": 241583721,
        "lng_e7": 1206849316,
        "acc_m": 35,
        "age_s": 240
      }
    }
  ],
  "total": 147
}
```

- **Per-event field → DB mapping:**

  | API field | Source | Notes |
  |---|---|---|
  | `event_id` | `events.event_id` | hex32 |
  | `event_type` | `events.event_type` | label (§7.2) |
  | `priority` | `events.priority` | label (§7.3) |
  | `first_seen_ms` | `events.first_seen_at` | ISO → epoch ms (§3.1) |
  | `last_seen_ms` | `events.last_seen_at` | ISO → epoch ms |
  | `source_node` | `events.source_node_id` | e.g. `node-1` (`node-<src_node>`) |
  | `last_hop` | `events.last_hop_node_id` | last reporting hop string |
  | `anon8` | `events.anon8` | hex16 or `null` |
  | `safety_state` | `events.safety_state` | int or `null` |
  | `safety_label` | derived from `safety_state` | §7.4, or `null` |
  | `lat_1e7` / `lng_1e7` / `acc_m` | same columns | int or `null` |
  | `payload` | `JSON.parse(events.payload_json)` | decoded compact dict; shape depends on `event_type` (see below) |
  | `created_ms` | `events.created_ms` | author HLC ms (W3 F11); `null` if unknown |
  | `created_counter` | `events.created_counter` | author HLC counter; `null` if unknown |
  | `author_subject` | `events.author_subject` | LWW subject: `ak:` + 64-hex verified author (envelope) or `a8:` + compact anon8 (LoRa). Compact `a8:` is rewritten to `ak:` only when exactly one possession-proof (`proof_version >= 1`) roster row in that field binds the anon8. Self-reported anon on Presence is not a binding. Display `anon8` is not itself the envelope author. |

- **`payload` shapes** (decoded by `wire.decode_compact`):
  - SOS (`type=1`): `{anon8_hex, safety, src, lat_e7, lng_e7, acc_m, age_s}`
  - PRESENCE (`type=3`): `{anon8_hex, battery, evid_src}`
  - CHECKPOINT (`type=4`): `{anon8_hex, checkpoint_node}`
  - HEARTBEAT (`type=102`): `{battery, solar, uptime_h, queue, storage_pct, fw}`
  - HAZARD (`type=50`): `{hazard_type, severity, src, lat_e7, lng_e7, acc_m, age_s, desc}`
  - unknown/undecodable payload: `{payload_hex: "<hex>"}`
- **Errors:** `400` (bad param, §6), `401`, `405`.
- **Ordering/pagination:** `first_seen_ms DESC, event_id ASC`; `limit`/`offset`/
  `total` per §6.
- **Example (filter + page):**

```
GET /api/events?type=SOS&priority=SOS_RED&limit=50&offset=0
Authorization: Bearer <admin_token>
→ 200  {"events":[ ...≤50 SOS_RED rows... ],"total":3}
```

```
GET /api/events?since_ms=1719655260000
Authorization: Bearer <admin_token>
→ 200  {"events":[ ...rows with last_seen_ms > 1719655260000... ],"total":12}
```

---

### 8.3 `GET /api/events/{id}`

One canonical event plus its full forwarding trail and raw packet log — the
"點開看 routes/packets" drill-down.

- **Auth:** required.
- **Params:** none (id in path).
- **Response 200:**

```json
{
  "event": { "...": "same object as one element of §8.2 events[]" },
  "routes": [
    {
      "seen_ms": 1719655260456,
      "src": "NodeB",
      "dst": "Gateway",
      "hop_node_id": "NodeB",
      "packet_seq": 7,
      "action": "store",
      "reason": "canonical-event"
    }
  ],
  "packets": [
    {
      "received_ms": 1719655260456,
      "src": "NodeB",
      "dst": "Gateway",
      "last_hop_node_id": "NodeB",
      "priority": "SOS_RED",
      "ttl": 1,
      "packet_seq": 7,
      "security_check_status": "ok",
      "security_check_reason": "accepted",
      "action": "store",
      "reason": "canonical-event",
      "raw_frame_hex": "11..."
    }
  ]
}
```

- **DB mapping:**
  - `event` ← the `events` row for `{id}`, mapped as §8.2.
  - `routes[]` ← `event_routes WHERE event_id = {id}`; `seen_ms` = `seen_at`
    ISO→epoch ms; other fields pass through.
  - `packets[]` ← `packet_logs WHERE event_id = {id}`; `received_ms` =
    `received_at` ISO→epoch ms; `security_check_status` / `security_check_reason`
    pass through unchanged (§7.5; the API never recomputes them).
- **Ordering:** `routes` by `seen_at ASC, id ASC`; `packets` by
  `received_at ASC, id ASC` (chronological trail).
- **Errors:** `404 not_found` if no `events` row has `event_id = {id}`; `401`;
  `405`.
- **Example:**

```
GET /api/events/7c54e1d0a1b2c3d4e5f6a7b8c9d0e1f2
Authorization: Bearer <admin_token>
→ 200  {"event":{...},"routes":[...],"packets":[...]}
```

---

### 8.4 `GET /api/sos/active`

Currently-active SOS, one row per person (`anon8`), derived by LWW.

- **Auth:** required.
- **Params:** none.
- **Active rule (normative):** consider only canonical `events` with
  `event_type = "SOS"` (numeric 1) and non-null `anon8`. For each `anon8`, take
  its **latest** such event by the ordering key `first_seen_at` (gateway
  receive-time; see §10.2 for why HLC is not the key). That person is **active**
  iff the latest event's `safety_state ∈ {3 (injured), 4 (trapped)}`. A later
  event with `safety_state = 1 (safe)` (or 2/0) removes them from the active set
  ("其後無 SAFE"). `unsafe (2)` and `unspecified (0)` are not active.
- **Response 200:**

```json
{
  "active": [
    {
      "event_id": "7c54e1d0a1b2c3d4e5f6a7b8c9d0e1f2",
      "anon8": "a3f29c01b2c3d4e5",
      "safety_state": 4,
      "safety_label": "trapped",
      "lat_1e7": 241583721,
      "lng_1e7": 1206849316,
      "acc_m": 35,
      "first_seen_ms": 1719655200123,
      "last_seen_ms": 1719655260456,
      "source_node": "node-1",
      "last_hop": "NodeB",
      "elapsed_s": 872
    }
  ],
  "total": 1,
  "now_ms": 1719655272000
}
```

- **Field mapping:** all from the person's latest SOS `events` row (§8.2 mapping)
  except:
  - `elapsed_s` = `floor((now_ms - first_seen_ms) / 1000)` — seconds since the
    active SOS was first seen by the gateway.
  - `now_ms` = server epoch ms at response time (so the client renders a
    consistent elapsed clock).
  - Location (`lat_1e7`/`lng_1e7`/`acc_m`) is the active SOS event's own location
    and may be `null` (no GPS fix — never fabricated, §3.3).
- **Ordering:** `active` by `safety_state DESC` (trapped before injured) then
  `first_seen_ms ASC` (oldest unresolved first). Deterministic.
- **Errors:** `401`, `405`.
- **Example:**

```
GET /api/sos/active
Authorization: Bearer <admin_token>
→ 200  {"active":[...],"total":1,"now_ms":1719655272000}
```

---

### 8.5 `POST /api/sos/{id}/ack`

Record that an operator acknowledged a SOS. Local audit only — **never on wire**,
never mutates `events`.

- **Auth:** required.
- **Path id:** `{id}` = the SOS `event_id` (hex32) being acknowledged.
- **Request body:** JSON object `{ "note": "<string>" }`.
  - `note` optional; if present must be a string (≤ 1000 chars). Missing/`null`
    note is allowed and stored as NULL.
  - A body that is absent or `{}` is valid (note → NULL). A body that is not a
    JSON object, or `note` that is not a string, or `note` > 1000 chars → `400`.
- **Content type:** request SHOULD be `application/json`; an empty body is
  treated as `{}`.
- **Behaviour:** validate that `{id}` exists in `events` with
  `event_type = "SOS"`. If so, insert one `sos_acks` row (§7.6) with server
  `acked_at`. Acking an already-resolved SOS is allowed (audit trail). The ack is
  idempotent only at the "another audit row" level — repeated acks append rows
  (each is a distinct operator action with its own timestamp).
- **Response 201:**

```json
{
  "ack_id": 12,
  "event_id": "7c54e1d0a1b2c3d4e5f6a7b8c9d0e1f2",
  "acked_at_ms": 1719655272000,
  "note": "巡守隊已派出"
}
```

  - `ack_id` = `sos_acks.id`.
  - `acked_at_ms` = `sos_acks.acked_at` ISO → epoch ms.
- **DB mapping:** inserts into `sos_acks` (§7.6); reads `events` to validate.
- **Errors:**
  - `404 not_found` — no `events` row for `{id}`, or that event's
    `event_type != "SOS"`.
  - `400 bad_request` — malformed body / `note` type / `note` too long.
  - `401`, `405` (only POST allowed on this path).
- **Example:**

```
POST /api/sos/7c54e1d0a1b2c3d4e5f6a7b8c9d0e1f2/ack
Authorization: Bearer <admin_token>
Content-Type: application/json

{"note":"巡守隊已派出"}
→ 201  {"ack_id":12,"event_id":"7c54e1d0...","acked_at_ms":1719655272000,"note":"巡守隊已派出"}
```

---

### 8.6 `GET /api/presence`

Last known footprint per person (`anon8`) — the "人員足跡" tab.

- **Auth:** required.
- **Params:** none.
- **Derivation (normative):** consider all `events` with non-null `anon8`
  (PRESENCE, SOS, CHECKPOINT all carry it). For each `anon8`:
  - `last_seen_ms` = max `last_seen_at` (ISO→ms) across that person's events.
  - `last_node` = `source_node_id` of that person's latest event (by
    `last_seen_at`, tie-break `event_id`).
  - `battery` = `battery` from that person's most recent PRESENCE
    (`payload.battery`); `null` if the person has no PRESENCE event.
  - `lat_1e7`/`lng_1e7`/`acc_m` = location of the person's most recent
    location-bearing event (PRESENCE has none; SOS does), else `null`.
- **Response 200:**

```json
{
  "presence": [
    {
      "anon8": "a3f29c01b2c3d4e5",
      "last_seen_ms": 1719655260456,
      "last_node": "node-1",
      "battery": 78,
      "lat_1e7": 241583721,
      "lng_1e7": 1206849316,
      "acc_m": 35
    }
  ],
  "total": 23
}
```

- **Ordering:** `presence` by `last_seen_ms DESC, anon8 ASC`.
- **Errors:** `401`, `405`.
- **UI note (non-normative):** C3 colours rows `>10min` warn / `>30min` sos using
  `last_seen_ms` vs the client clock; that threshold is presentation, not API.

---

### 8.7 `GET /api/nodes`

Node health from HEARTBEAT telemetry — the "節點健康" tab.

- **Auth:** required.
- **Params:** none.
- **Derivation (normative):** consider `events` with `event_type = "HEARTBEAT"`
  (numeric 102), grouped by `source_node_id`. For each node, take its latest
  HEARTBEAT (by `last_seen_at`, tie-break `event_id`):
  - `node_id` = `source_node_id`.
  - `last_heartbeat_ms` = `last_seen_at` ISO→ms of that heartbeat.
  - `battery`, `solar`, `uptime_h`, `queue_depth` (= `payload.queue`),
    `storage_pct`, `fw` from `payload` (`wire.decode_heartbeat`).
  - `stale` = `(now_ms - last_heartbeat_ms) > NODE_STALE_FACTOR ×
    NODE_HEARTBEAT_INTERVAL_MS` (§11; gateway config, default factor 3, default
    interval 300000 ms = 5 min ⇒ stale after 15 min).
- **Response 200:**

```json
{
  "nodes": [
    {
      "node_id": "node-1",
      "last_heartbeat_ms": 1719655260456,
      "battery": 78,
      "solar": 12,
      "uptime_h": 36,
      "queue_depth": 0,
      "storage_pct": 4,
      "fw": 10003,
      "stale": false
    }
  ],
  "total": 6,
  "now_ms": 1719655272000
}
```

- **Ordering:** `nodes` by `stale DESC` (problems first) then `node_id ASC`.
- **Errors:** `401`, `405`.
- **Note:** `NODE_HEARTBEAT_INTERVAL_MS` and `NODE_STALE_FACTOR` are gateway
  **operational config**, not wire contract (§10.3). A node that has never sent a
  HEARTBEAT does not appear in `/api/nodes` (there is no node registry in v1).

---

### 8.8 `GET /api/export.csv`

Download the canonical event set (current filter) as CSV.

- **Auth:** required.
- **Params:** `since_ms`, `type`, `priority` (same semantics as §8.2/§6).
  `limit`/`offset` are **ignored** — export returns the full filtered set.
- **Response 200:**
  - `Content-Type: text/csv; charset=utf-8`
  - `Content-Disposition: attachment; filename="ignirelay-events.csv"`
  - First row is the header. Columns (fixed order, epoch-ms times to match the
    JSON API — distinct from the B4 CLI `export`, see §10.1):

    ```
    event_id,event_type,priority,first_seen_ms,last_seen_ms,source_node,last_hop,anon8,safety_state,safety_label,lat_1e7,lng_1e7,acc_m,payload_json
    ```

  - `payload_json` is the raw `events.payload_json` text (compact JSON), quoted
    per RFC 4180. NULL columns are emitted as empty fields. No fabricated values.
- **Ordering:** `first_seen_ms ASC, event_id ASC` (chronological, archival).
- **Errors:** `400` (bad filter), `401`, `405`.
- **Example:**

```
GET /api/export.csv?type=SOS
Authorization: Bearer <admin_token>
→ 200  text/csv  (attachment; all SOS events, chronological)
```

---

### 8.9 `GET /api/export.json`

Download the canonical event set (current filter) as JSON.

- **Auth:** required.
- **Params:** `since_ms`, `type`, `priority` (same as §8.8); `limit`/`offset`
  ignored.
- **Response 200:**
  - `Content-Type: application/json; charset=utf-8`
  - `Content-Disposition: attachment; filename="ignirelay-events.json"`
  - Body:

    ```json
    { "events": [ { "...": "event object as in §8.2" } ], "total": <int>, "exported_ms": 1719655272000 }
    ```

    `events[]` use the same per-event object schema as §8.2 (epoch-ms times,
    `payload` decoded). `total` = number of events in the file. `exported_ms` =
    server epoch ms at export time.
- **Ordering:** `first_seen_ms ASC, event_id ASC` (matches CSV).
- **Errors:** `400`, `401`, `405`.

---

## §9 Forward compatibility (Stage E cloud twin)

C1 must not block the Stage E (E1 `cloud_api_v1.md`) multi-field cloud reuse.
Normative constraints carried by this freeze:

1. **Shared shapes.** The response object schemas (event, route, packet, sos
   active, presence, node) and the §5 error envelope are the **same** for the LAN
   form and the future cloud form. Stage E reuses them unchanged.
2. **LAN form is field-implicit and prefix-free.** LAN v1 paths are
   `/api/<resource>` (e.g. `/api/events`, `/api/sos/active`). They mean "this
   gateway's single hosted field". v1 defines **no** `field_id` / scope query
   parameter, and the server MUST NOT accept one to select a field. (Per §3.6
   unknown params are ignored, so a stray `field_id=` is silently dropped, never
   honoured.)
3. **Cloud form adds a prefix, not a query param.** The Stage E cloud multi-field
   API will live under `/api/v1/fields/{field_id_hex}/<resource>` (e.g.
   `/api/v1/fields/{field_id_hex}/events`). That namespace is **reserved** here
   and MUST NOT be used by C2. Field selection is therefore a *path* concern, not
   a query concern — field semantics are never hidden in a query parameter.
4. **No cloud-only endpoints in v1.** Ingest, auth/session, roles, visibility,
   and map endpoints are Stage E (E1+) and are out of scope; adding them is not
   permitted under C1/C2.

A C2 implementation that satisfies the LAN paths above can later be mounted under
the cloud prefix with the field resolved from the path, reusing every handler and
schema.

---

## §10 Limitations & deviations (explicit, for review)

These are honest constraints arising from the frozen B4 schema. None of them
changes B4 data semantics; each is an API-layer decision documented for Owner /
Codex sign-off.

1. **Times are ISO-8601 in the DB, epoch-ms in the API.** The API converts at
   serialization (§3.1). The B4 CLI `export` keeps ISO output; the *API* export
   (§8.8/§8.9) uses epoch ms for consistency with the JSON API. Both read the
   same rows; neither rewrites storage.
2. **`/api/sos/active` LWW orders by gateway receive time, not author HLC.** The
   B4 `events` schema does not persist the frame HLC (`replay_epoch` is NULL and
   there is no `hlc_ms` column), so the latest-state-per-person decision uses
   `first_seen_at` (gateway canonical first-seen). For a single-gateway LAN view
   this is the available and adequate ordering; cross-node clock skew (the thing
   HLC solves) is not reconstructable from the stored columns. This is a
   limitation to accept for v1, **not** a request to add an HLC column to B4. If
   author-HLC ordering is later required, that is a B4 schema change (G6) and a
   contract-revision bump here — flagged, not silently worked around.
3. **Node staleness uses a config interval, not a wire value.** There is no
   node registry or advertised heartbeat cadence in the B4 store, so `stale`
   (§8.7) is computed from gateway config constants (§11). They are operational
   tuning, not part of any frozen wire contract.
4. **`raw_frame_hex` is exposed in `/api/events/{id}` packets.** These are the
   authenticated LORA-WIRE frame bytes; they contain a `mac8` tag but **no key
   material** (the `lora_mac_key` / `field_join_secret` never appears in a
   frame), so exposing them to an authenticated admin is safe and useful for
   debugging. Secrets remain confined to `gateway_config.json` (§4, G14).
5. **`expires_at_ms` / `replay_epoch` are always `null` in v1.** B4 does not
   populate them; the API surfaces them only inside `payload`/detail as-is (it
   does not invent values). They are reserved for future use.

No conflict with the B4 frozen schema or its security results required a BLOCKED
stop: every point above is resolvable at the read/API layer without editing B4
contracts or data meaning.

---

## §11 Gateway config constants referenced by this API

These belong in `gateway_config.json` (operational; defaults below). They are not
wire contract and not secrets.

| Key | Default | Used by |
|---|---|---|
| `admin_token` | (random, from `config-init`) | §4 auth |
| `node_heartbeat_interval_ms` | `300000` (5 min) | §8.7 `stale` |
| `node_stale_factor` | `3` | §8.7 `stale` (stale after 15 min) |
| `events_default_limit` | `100` | §6 default `limit` |
| `events_max_limit` | `500` | §6 `limit` cap (master plan hard limit) |

(`config-init` already writes `admin_token`; C2 adds the rest with the defaults
above when absent, without rotating an existing token.)

---

## Changelog

- `gateway-api-v1-1` (C1) — initial freeze of the LAN HTTP API v1 contract.
  Endpoints: health, events (+ detail), sos/active, sos/{id}/ack, presence,
  nodes, export.csv, export.json. Conventions: epoch-ms time, 1e7 coordinates,
  Bearer auth, `{error}` envelope, limit/offset/since_ms pagination. Forward-
  compatible with Stage E `/api/v1/fields/{field_id_hex}/...`. Limitations §10
  recorded for review. No B4 contract or data semantics changed.
