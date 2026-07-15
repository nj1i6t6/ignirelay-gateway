# IgniRelay Cloud Field Service — HTTP API v1 (NORMATIVE DRAFT — E1)

> **Contract revision:** `cloud-api-v1-2` (was `cloud-api-v1-1`; §15 node
> deployment registry added additively under Owner G6 authority — E7-follow-up,
> 2026-07-15). The bump is **purely additive**: it adds a service-layer read
> model + owner CRUD and one additive app-bundle key (`nodes`). It changes NO
> existing endpoint, response key, or semantic, and touches **no** wire / GATT /
> provisioning byte — those frozen contracts are unchanged (Stage E invariant 1).
> **Stage:** E1 (cloud contract freeze draft). Depends on C1
> (`docs/API_V1.md` rev `gateway-api-v1-1`, frozen) and the App-repo frozen wire
> contracts (`envelope_v2_spec_2026-05-13.md` §21, `lora_wire_v1.md`,
> `node_provisioning_v1.md`, `app_node_gatt_v1.md`).
> **Status:** READY-FOR-REVIEW — awaiting Owner / Codex sign-off. Once signed
> off this file becomes a **frozen contract** (MASTER_EXECUTION_PLAN 附錄 B;
> changes then follow G6: Owner approval → revision bump → dependent tasks
> re-scheduled). E3 implements §1–§13; E7 implements §10 map/calibration and §15
> node registry.
> **Authority:** single normative source for the cloud (VPS, multi-field) HTTP
> surface. The frozen wire specs in `IgniRelay/docs/specs/` outrank everything
> for on-the-air/envelope bytes; `docs/API_V1.md` stays authoritative for the
> LAN form. This document adds — it never modifies — C1 semantics.

The cloud field service is the **same gateway codebase** running in the `cloud`
deployment form on the Owner's VPS (domain + HTTPS via the E2 reverse proxy).
One server hosts **many fields**. Phones with internet access upload event
envelopes directly; on-site gateways with backhaul sync their verified events
up; field owners and staff watch every field from any browser.

---

## §1 Scope & non-goals

**In scope (v1, this freeze):**

- Field lifecycle (`created → active → closed → archived`) and the manual
  `field-add` provisioning flow (v1's commercial onboarding).
- Role model `owner / staff / member`; staff QR; member join; `member_token`;
  app-bundle downlink.
- Visibility policy `peer_visibility ∈ {"all","staff_only"}` — **SOS is never
  maskable** (OD-11).
- `POST /api/v1/ingest` — envelope batch ingest, self-certifying, no account.
- The C1 read/ack surface re-exposed under `/api/v1/fields/{fid}/...` with
  **unchanged semantics** (C1 §9 forward-compatibility contract honoured).
- Owner/staff password login (PBKDF2-HMAC-SHA256, iterations ≥ 600000) +
  session cookie; per-field `gateway_sync_token` for gateway → cloud sync.
- Field map upload/download and map-calibration control points
  (`map_calibration_v1.md` is the transform contract).
- Nullable per-field `ecare_base_url` / `ecare_api_key` settings —
  **configuration only**, a prerequisite for the EC series; no EC endpoint,
  proxy, or behaviour is defined or permitted here.

**Out of scope (NOT in v1, do not implement under E1/E3):**

- Any change to wire bytes: EventEnvelope v3, LORA-WIRE v1, GATT,
  provisioning, B1 vectors and generators are untouched (Stage E invariant 1).
  Roles/policy/cloud concepts NEVER appear in an envelope or LoRa frame.
- Self-service registration, payments, e-mail, or any PII field (real name,
  phone, address). v1 stores anon8 / pubkey / event content / owner-typed
  notes only (Stage E invariant 5).
- Cloud → field downlink of events (E5 is uplink-only; LoRa downlink is a
  Stage-D-and-later contract task).
- EC-1..EC-4 behaviour (E-CARE chat/report proxying) — only the two nullable
  settings columns are provisioned here.
- Weakening or re-implementing envelope verification: the cloud MUST reuse the
  B4/C2-lineage verification pipeline (Stage E invariant 2). "TLS outside, so
  skip envelope checks" is a G4-level violation.

---

## §2 Base, transport, surfaces

| Item | Value |
|---|---|
| Base URL | `https://<cloud-domain>` (E2 provisions domain + TLS; TLS terminates at the reverse proxy) |
| Transport | HTTPS only. Plain HTTP is redirected or refused by the proxy (E2). The application never listens on a public plain-HTTP port. |
| Static web | `GET /` serves the **same frozen `webapp/`** shell (single-source rule; the console adapts to cloud capabilities — E6). Zero external resources, same as C1 §2. |
| API root | `/api/v1/*` |
| LAN coexistence | The LAN form keeps serving unprefixed `/api/*` per `API_V1.md`. The cloud form serves ONLY `/api/v1/*` (plus static). A single codebase, selected by deployment config. |

---

## §3 Conventions

C1 §3 conventions apply verbatim to every endpoint here (epoch-ms `_ms`
integers; `lat_1e7`/`lng_1e7` scaled-integer coordinates; absent data is
`null`, never fabricated — Owner red line; JSON object bodies, UTF-8; lowercase
hex identifiers; unknown query params ignored / malformed known params → 400;
undefined method → 405 with `Allow`). Additions:

1. **`{fid}`** in a path is the `field_id_hex` — lowercase hex of the 16-byte
   `field_id` (32 hex chars), where `field_id = SHA-256(field_join_secret)
   [0..15]` (envelope spec §21.3). It is public, non-secret routing data.
2. **Field selection is a path concern only** (C1 §9.3). No endpoint accepts a
   field selector as a query parameter.
3. **Tokens in headers, never in URLs.** `member_token` and
   `gateway_sync_token` travel exclusively as `Authorization: Bearer <token>`;
   they MUST NOT be accepted as query parameters (they would leak into proxy
   and access logs).
4. **Secrets never in responses.** No response body ever contains a
   `field_join_secret`, password hash, session id (other than the Set-Cookie
   header), full stored token, or `ecare_api_key` in full (display masking:
   see §12.4).

---

## §4 Field lifecycle

A field row has exactly one `status`:

```
created ──(activate)──► active ──(close)──► closed ──(archive)──► archived
                          ▲                    │
                          └────(re-open)───────┘
```

| Status | Meaning | join | ingest / gateway-sync | read API (owner/staff) | app-bundle / map GET | console config |
|---|---|---|---|---|---|---|
| `created` | Provisioned, being configured (map, calibration, policy, QRs printed) | ✅ allowed | ❌ rejected per-item, reason `field-not-active` | ✅ (empty data) | ✅ | ✅ |
| `active` | Live event | ✅ allowed | ✅ accepted | ✅ | ✅ | ✅ |
| `closed` | Event over; post-event review/export | ❌ `403 field_closed` | ❌ `field-not-active` | ✅ | ✅ (bundle carries `field_status:"closed"` so the App shows "field ended") | ✅ (policy/map edits still allowed) |
| `archived` | Long-term retention; terminal | ❌ `403 field_closed` | ❌ `field-not-active` | ✅ **owner only** (staff sessions → 403) | ❌ member tokens → `403 field_closed` | ❌ read-only (any mutating field endpoint → 403) |

Transitions are **owner-only** (CLI `field-set-status` or console PATCH, §8.4).
Legal transitions are exactly the four arrows above; anything else → `409
{"error":"invalid_transition"}`. `archived` is terminal.

### 4.1 `field-add` — manual provisioning (v1 commercial flow)

Performed by the Owner on the VPS shell; there is no self-service endpoint.

```
python -m ignirelay_gateway.cli field-add --name "<display name>"
```

Normative effects (E3 implements):

1. Generate a random 32-byte `field_join_secret` (CSPRNG).
2. Derive `field_id = SHA-256(secret)[0..15]` — the same derivation as App
   `FieldAuthV2.deriveFieldId` and B4 provisioning; keys for verification are
   derived on demand with the frozen HKDF labels (`ignirelay/field-mac/v3`,
   `ignirelay/lora-mac/v1`) — no new wire crypto.
3. Store the secret in the cloud secrets store (config file, permission 600,
   gitignored; repo carries only `*.example` — Stage E invariant 6). The DB
   `fields` row stores `field_id_hex`, name, `status='created'`,
   `peer_visibility='all'`, timestamps — never the secret.
4. Generate `staff_invite_token` and `gateway_sync_token` (random ≥ 32 bytes,
   URL-safe); store only their SHA-256 digests; print the plaintexts **once**
   to the operator terminal.
5. Print the member QR payload and staff QR payload (A7 `IGNI1` five-segment
   codec, frozen):
   - member: `IGNI1:<b64url(secret)>:<urlencode(name)>:<urlencode(https base)>`
   - staff: member payload + `:<urlencode(staff_invite_token)>`
6. Nothing is printed to any log file; the terminal output is the only place
   plaintext secrets appear (G14).

Owner accounts are created separately with `owner-add` (§7.4) and bound to the
field. A field with no bound owner account is valid (console-less field) but
cannot be managed via the web console.

---

## §5 Role model

| Role | Granted by | Console (web) | Read API | Ingest | app-bundle |
|---|---|---|---|---|---|
| `owner` | `owner-add` CLI binding an account to a field with role `owner` | full (config, roster, map, policy, status, staff-token rotate, exports) | full | n/a (accounts never ingest; phones do) | n/a |
| `staff` | account binding (owner console/CLI promotion), **roster-staff** via staff QR join (§6.2) | dashboards + exports, no field config | full read, ack allowed; no PATCH/PUT/rotate | n/a | staff-joined phones use `member_token` like anyone |
| `member` | member QR join (§6.1) | none (no login) | **none** | via envelope self-certification | ✅ `member_token` |

Two orthogonal notions, both called "staff":

- **Console-staff** — a username/password account bound to the field with role
  `staff`. Created/removed only by an owner (console or CLI). This is what the
  read-API role matrix means by "staff".
- **Roster-staff** — a field participant whose join redeemed a valid
  `staff_invite_token`. Recorded in the roster; reflected to Apps via
  join/app-bundle `role:"staff"` so the App applies the visibility policy from
  the staff perspective (E4). Roster-staff has **no** console or read-API
  access by itself.

Accounts are server-global (`username` unique per server); authorisation is
per-field via bindings `(account, field, role ∈ {owner, staff})`. One account
may own several fields.

**SOS invariant (normative, OD-11):** no endpoint, policy value, role rule, or
lifecycle state in this contract filters, delays, or suppresses SOS data for
an authenticated principal that is otherwise allowed to read that field. In
particular `peer_visibility` affects **only** non-SOS member footprints as
rendered by the App (E4) — the server-side read API is owner/staff-only and
always returns the full data set.

---

## §6 Join, member_token, roster

### 6.1 `POST /api/v1/fields/{fid}/join`

Called by the App automatically after scanning a member/staff QR (A7). No
account, no session — membership is proven cryptographically with the field
secret the QR delivered.

- **Auth:** none (the `join_mac` below is the authentication).
- **Request body:**

```json
{
  "anon8": "<hex16>",
  "author_pubkey": "<hex64 — 32-byte Ed25519 public key>",
  "ts_ms": 1782000000000,
  "join_mac": "<hex64 — 32-byte HMAC, see below>",
  "staff_invite_token": "<string, optional>"
}
```

- **`join_mac` (normative):**

```
cloud_join_key = HKDF-SHA256(ikm = field_join_secret, salt = empty,
                             info = "ignirelay/cloud-join/v1", L = 32)
preimage = UTF8("ignirelay/cloud-join/v1") ‖ 0x00 ‖ field_id (16B)
           ‖ anon8 (8B) ‖ author_pubkey (32B) ‖ ts_ms (u64 big-endian)
join_mac = HMAC-SHA256(cloud_join_key, preimage)        // full 32 bytes
```

  The HKDF construction and empty-salt rule are identical to the frozen
  `FieldAuthV2` derivations (envelope spec §21.3 / `lora_wire_v1.md` §6); only
  the `info` label is new, so the join key is domain-separated from the BLE
  `field_mac` key and the LoRa MAC key. This adds **no wire field and no new
  primitive** — it reuses the already-distributed field secret. Rationale:
  `field_id` is public (it rides every envelope), so an unauthenticated join
  would hand the app-bundle (map, broadcasts, policy) to any bystander; the
  join proof closes that hole with the same "possession of the field secret"
  trust anchor as the rest of the system (OD-9).
- **Server checks (in order):** body shape → `{fid}` provisioned (else 404) →
  field status allows join (§4; else `403 field_closed`) → `|server_now_ms −
  ts_ms| ≤ 48h` (else `401 join_rejected`, detail `replay-window`) →
  constant-time `join_mac` verify (else `401 join_rejected`) → if
  `staff_invite_token` present: constant-time digest match against the current
  (non-revoked) token (else `403 staff_token_invalid`, **no roster write**).
- **Effect:** upsert roster row keyed `(field_id, author_pubkey)`: stores
  anon8, role (`staff` if a valid staff token was redeemed, else `member`;
  re-joining never *downgrades* an existing `staff` roster row), `joined_ms`.
  Issues a fresh `member_token` (random 32 bytes URL-safe; server stores only
  its SHA-256). Re-join rotates the token — the previous token for that
  roster row is invalidated.
- **Response 200:**

```json
{
  "member_token": "<opaque string — store client-side, never logged>",
  "role": "member",
  "field": { "field_id_hex": "<fid>", "name": "…", "status": "active" },
  "policy": { "peer_visibility": "all" }
}
```

- **Errors:** `400` (shape), `401 join_rejected`, `403 field_closed`,
  `403 staff_token_invalid`, `404 not_found`, `405`, `429 rate_limited`.

### 6.2 Roster (owner/staff console data)

- `GET /api/v1/fields/{fid}/roster` — session, owner/staff. Response
  `{"roster":[{"anon8":"<hex16>","role":"member|staff","joined_ms":…,
  "note":"…|null"}],"total":n}`. `note` is the owner-typed alias (E6 anon8
  備註) — service-layer data, never on wire, visible only in this console.
- `PATCH /api/v1/fields/{fid}/roster/{anon8}` — session, **owner only**. Body
  any subset of `{"role":"member|staff","note":"<≤200 chars|null>"}`. Role
  changes here manage roster-staff (demote/promote); they never touch console
  accounts. `404` if the anon8 is not in the roster.

### 6.3 `POST /api/v1/fields/{fid}/staff-token/rotate`

Session, **owner only**. Revokes the current `staff_invite_token` and returns
a new plaintext **once**: `{"staff_invite_token":"<new>", "rotated_ms":…}`.
Old printed staff QRs stop granting roster-staff immediately (joins with the
old token → `403 staff_token_invalid`); existing roster rows are unaffected
(demote via §6.2 if needed). Also available as CLI `staff-token-rotate`.

---

## §7 Authentication

### 7.1 Owner/staff login (console)

| Rule | Definition |
|---|---|
| Endpoint | `POST /api/v1/auth/login`, body `{"username":"…","password":"…"}` |
| Password hashing | `hashlib.pbkdf2_hmac("sha256", password_utf8, salt, iterations)` with per-account random `salt` (≥ 16 bytes) and `iterations ≥ 600000` (default exactly 600000). Stored as `pbkdf2_sha256$<iterations>$<salt_b64>$<dk_b64>` (dkLen 32) so iterations can be raised later per-account without a contract change. Comparison constant-time. Plaintext passwords are never stored or logged. |
| Session | Success → `Set-Cookie: ig_cloud_session=<random 32B urlsafe>; HttpOnly; Secure; SameSite=Lax; Path=/`. Server-side session store; absolute lifetime 24 h; logout invalidates immediately. The session id never appears in a body or log. |
| Login response | `200 {"username":"…","fields":[{"field_id_hex":"…","name":"…","role":"owner"}]}` (the same shape as §7.3). Failure → `401 {"error":"unauthorized"}` — one uniform body for unknown user / wrong password (no oracle). |
| Throttle | ≥ 5 failures for the same username within 15 minutes → further attempts for that username → `429 rate_limited` until the window relaxes. Per-IP rate limiting also applies (§11). |
| Logout | `POST /api/v1/auth/logout` (session) → `204`, session destroyed, cookie cleared. |

### 7.2 What each credential may call

| Credential | May call |
|---|---|
| session cookie (owner/staff) | everything under `/api/v1/fields/{fid}/…` per the §5/§8 role matrix, `/api/v1/auth/*` |
| `member_token` (Bearer) | ONLY `GET …/app-bundle` and `GET …/map` of its own field |
| `gateway_sync_token` (Bearer) | ONLY `POST …/gateway-sync` of its own field |
| none | `GET /api/v1/health`, `POST /api/v1/ingest`, `POST …/join`, static webapp |

A valid credential of the wrong class (e.g. a member_token on `/events`) is
`401 {"error":"unauthorized"}` — the endpoint simply has no acceptable
credential, and the response does not reveal whether the token exists.

### 7.3 `GET /api/v1/auth/session`

Session required. Returns the signed-in principal and its per-field roles so
the single-source webapp can switch on capabilities (E6):
`{"username":"…","fields":[{"field_id_hex":"…","name":"…","status":"active",
"role":"owner"}]}`. No session → `401`.

### 7.4 Account CLI

`owner-add --username <u> --field <fid> --role owner|staff` — prompts for the
password interactively (never a CLI argument, never echoed), hashes per §7.1,
creates the account if new, adds the binding. `owner-remove` deletes a
binding. v1 has no password-reset endpoint; reset = Owner re-runs `owner-add`
for the same username (re-hash). All account mutation is CLI or owner console;
there is no self-service path.

---

## §8 Ingest & sync (write paths)

### 8.1 `POST /api/v1/ingest`

The phone/data-mule uplink. **No account credential** — every envelope is
self-certifying (Stage E trust boundary, OD-9): the cloud runs the SAME
envelope verification the App dispatcher and the B2-lineage Python reference
implement, with the SAME reason vocabulary.

- **Auth:** none. Rate-limited per-IP and per-field (§11).
- **Request body:** `{"envelopes":["<b64>", "<b64>", …]}` — standard base64 of
  the **unmodified envelope wire bytes** (EventEnvelope v3 exactly as
  broadcast over BLE). 1–100 items; anything else in the object is ignored.
  - Not a JSON object / `envelopes` missing, not an array, or empty → `400`.
  - More than 100 items → `413 {"error":"payload_too_large"}`.
- **Per-envelope pipeline (normative order; stops at first failure):**

| # | Check | On failure: `status:"rejected"`, `reason` |
|---|---|---|
| 1 | item is a string, valid base64, decoded length ≤ 4096 bytes | `malformed-base64` / `envelope-too-large` |
| 2 | envelope decodes structurally (required fields present) | `decode-required-field-missing` |
| 3 | `protocol_version == 3` | `unknown-protocol-version` |
| 4 | signature algorithm recognised | `unknown-sig-algo` |
| 5 | event type is NOT control-range (100–129) and `field_id` is non-zero (control frames are link negotiation — never ingested, spec §21.7) | `control-event` |
| 6 | `field_id` is a provisioned field on this server | `field-scope-mismatch` |
| 7 | field status is `active` (§4) | `field-not-active` |
| 8 | Ed25519 author signature over canonical bytes verifies | `signature-invalid` |
| 9 | `field_mac` (HMAC-SHA256, key = HKDF `ignirelay/field-mac/v3`) verifies | `field-mac-invalid` |
| 10 | envelope not expired per its own TTL rules (spec §11) | `envelope-expired` |
| 11 | HLC within the ±48 h replay window vs server clock | `replay-window` |
| 12 | `event_id` not already stored for this field → store canonical | already stored → `status:"duplicate"` (not an error; provenance recorded) |

  Checks 2–4 and 8–12 MUST be produced by the shared verification module
  (B2/B4-lineage), not re-implemented — E3 pins this with a same-reason-string
  test (LAN vs cloud, same bad envelope ⇒ same reason). Reasons 3, 4, 8, 9, 10
  and the ordering above are exactly the App dispatcher's
  (`envelope_dispatcher_v2.dart`) drop-reason vocabulary.
- **Uploader ≠ author:** acceptance depends only on the envelope. Any phone
  may carry and upload any member's envelopes (data-mule), including after
  regaining connectivity. Idempotence by `event_id` makes retry safe.
- **Response 200 (always 200 when the batch shape was valid):**

```json
{
  "results": [
    { "status": "accepted",  "event_id": "<hex32>" },
    { "status": "duplicate", "event_id": "<hex32>" },
    { "status": "rejected",  "reason": "field-mac-invalid" }
  ],
  "accepted": 1, "duplicates": 1, "rejected": 1
}
```

  `results[i]` corresponds to `envelopes[i]`. `event_id` is present for
  `accepted`/`duplicate` only. Rejected items never echo envelope content.
- **Errors:** `400` (batch shape), `413` (> 100), `429 rate_limited`, `405`.
- **Storage:** an accepted envelope is decoded into the same canonical event
  columns the LAN store uses (C1 §7) plus `field_id_hex` scoping, and the raw
  envelope bytes are retained (hex) for audit — they contain signatures and
  MACs but **no key material**, same argument as C1 §10.4.

### 8.2 `POST /api/v1/fields/{fid}/gateway-sync`

The on-site gateway uplink (E5). An on-site gateway holds **LoRa-derived**
events: the author Ed25519 signature never crossed LoRa (OD-2), so original
envelope bytes do not exist there and `/api/v1/ingest` cannot carry them.
Instead the gateway uploads its **already-B4-verified canonical records**, and
the trust anchor is possession of the per-field `gateway_sync_token`
(provisioned at `field-add`, §4.1 — only the field's real gateway has it).

- **Auth:** `Authorization: Bearer <gateway_sync_token>` for exactly `{fid}`.
  Missing/wrong → `401`. A valid token for a different field → `401` (tokens
  are per-field; no cross-field oracle).
- **Request body:** `{"events":[ <event object>, … ]}` — 1–100 items. Each
  event object uses **exactly the C1 §8.2 per-event schema** (the shape the
  gateway's own LAN API emits: `event_id`, `event_type` label, `priority`
  label, `first_seen_ms`, `last_seen_ms`, `source_node`, `last_hop`, `anon8`,
  `safety_state`, `lat_1e7`, `lng_1e7`, `acc_m`, `payload`). Reusing the C1
  shape means E5 can feed its own `/api/events` output forward without a
  third schema.
- **Server checks per item:** required keys present and typed (`event_id`
  hex32, labels within C1 §7.2/§7.3, ms integers) → field status `active` →
  `event_id` idempotence. Malformed item → `status:"rejected"`,
  `reason:"malformed-record"`; inactive field → `reason:"field-not-active"`.
- **Provenance:** stored records are marked `origin:"gateway"` (vs
  `origin:"envelope"` for §8.1). If an `event_id` already exists (either
  origin), the item is `duplicate`: `first_seen_ms` is kept, `last_seen_ms`
  advances if newer, and a sighting row is recorded. First accepted record
  wins as canonical; later arrivals never rewrite payload content.
- **Response / errors:** same envelope as §8.1 (`results[]` + counters);
  `400`, `401`, `404` (unknown fid), `413`, `429`, `405`.
- Cursor/back-off/retry behaviour is the client's (E5) responsibility; the
  endpoint is stateless per request and idempotent by `event_id`.

---

## §9 Read API (cloud twins of C1)

Every C1 endpoint is re-exposed per field with **identical semantics,
parameters, response schemas, ordering, and error model** — only the prefix,
the credential, and field scoping change (this is exactly the C1 §9 plan).

| Cloud path | C1 twin | Auth | Role |
|---|---|---|---|
| `GET /api/v1/health` | `GET /api/health` | none | – |
| `GET /api/v1/fields/{fid}/events` | §8.2 | session | owner/staff |
| `GET /api/v1/fields/{fid}/events/{id}` | §8.3 | session | owner/staff |
| `GET /api/v1/fields/{fid}/sos/active` | §8.4 | session | owner/staff |
| `POST /api/v1/fields/{fid}/sos/{id}/ack` | §8.5 | session | owner/staff |
| `GET /api/v1/fields/{fid}/presence` | §8.6 | session | owner/staff |
| `GET /api/v1/fields/{fid}/nodes` | §8.7 | session | owner/staff |
| `GET /api/v1/fields/{fid}/export.csv` | §8.8 | session | owner/staff |
| `GET /api/v1/fields/{fid}/export.json` | §8.9 | session | owner/staff |

Normative deltas (exhaustive — anything not listed here is C1-verbatim):

1. **Scope.** Every query reads only rows with the path's `field_id_hex`.
2. **Credential.** Session cookie replaces the LAN `admin_token` Bearer. `401`
   body unchanged. A session without a binding for `{fid}` → `403
   {"error":"forbidden"}`. `archived` fields: staff bindings → `403`
   (owner-only, §4).
3. **Health.** `/api/v1/health` responds `{"status":"ok","version":"cloud-v1",
   "now_ms":…}` — `version` distinguishes the deployment form; everything
   else per C1 §8.1. No field data, no auth.
4. **`sos_acks`** rows gain the field dimension (`field_id_hex` column); the
   §8.5 behaviour is otherwise identical. Acks remain local audit — never on
   wire, never synced back down to the field.
5. **`/nodes`** on a field that has no on-site hardware returns
   `{"nodes":[],"total":0,…}` — an empty list is the honest answer, not an
   error (software-only fields are a first-class product form).
6. **Member access: none.** There is no member read API in v1 (master plan:
   the member's information surface is the local mesh + app-bundle). A
   member_token on any of these paths → `401`.

`GET /api/v1/fields/{fid}` (session, owner/staff) returns field metadata:

```json
{
  "field_id_hex": "<fid>", "name": "…", "status": "active",
  "peer_visibility": "all", "created_ms": …, "status_changed_ms": …,
  "map": { "sha256": "<hex64>", "width": 2048, "height": 1536,
           "content_type": "image/png", "updated_ms": … },
  "calibration": { "control_points": [ {"px":…,"py":…,"lat":…,"lng":…} ],
                   "rms_px": 0.42, "rms_m": 0.21, "updated_ms": … },
  "ecare": { "base_url": null, "api_key_masked": null }
}
```

`map` / `calibration` are `null` until uploaded. `ecare.api_key_masked` shows
at most the last 4 characters (`"…abcd"`) — the full key never leaves the
server via any read path (§12.4).

### 9.1 `PATCH /api/v1/fields/{fid}` (session, **owner only**)

Body: any subset of

```json
{ "name": "<1..80 chars>",
  "peer_visibility": "all" | "staff_only",
  "status": "active" | "closed" | "archived",
  "ecare_base_url": "https://…" | null,
  "ecare_api_key": "<string ≤ 256>" | null }
```

- `status` must be a legal §4 transition, else `409 invalid_transition`.
- `peer_visibility` changes take effect immediately for subsequent
  app-bundle responses (Apps converge within their poll interval; that
  propagation delay is inherent and documented, not a violation).
- `ecare_base_url` must be `https://` when non-null (mirrors the A7 QR rule);
  setting it does not enable any EC behaviour in this contract — it is stored
  and delivered in the app-bundle only. The cloud service never calls or
  validates the E-CARE key (EC-3's proxy does, later).
- Response: the §9 field object (with masking). `400` on any malformed value.

---

## §10 Map & calibration & app-bundle

### 10.1 `PUT /api/v1/fields/{fid}/map` (session, owner only)

- Body: raw image bytes, `Content-Type: image/png` or `image/jpeg`;
  Content-Length ≤ 8 MB (`413` otherwise; wrong type → `415
  {"error":"unsupported_media_type"}`).
- Server re-encodes (Pillow, cloud form only — 附錄 F): longest edge ≤ 4096 px
  (downscale preserving aspect if larger), **metadata stripped** (EXIF — a
  photographed paper map may carry the photographer's GPS position), output
  PNG or JPEG matching the input class. The stored artefact is addressed by
  its post-encode SHA-256.
- Response `200 {"sha256":"<hex64>","width":…,"height":…,
  "content_type":"image/png","updated_ms":…}`.
- Replacing the map keeps the calibration row but marks it stale is NOT done —
  instead, calibration is **cleared** (`calibration: null`) whenever the new
  image's width/height differ from the previous one (pixel frame changed ⇒
  old pins are meaningless). Same dimensions ⇒ calibration retained.
  `403 field_closed` when status is `archived`.

### 10.2 `GET /api/v1/fields/{fid}/map`

- Auth: session (owner/staff) **or** member_token of that field.
- Response: the image bytes, `ETag: "<sha256>"`, `Cache-Control: private,
  max-age=86400`. `If-None-Match` match → `304`. No map uploaded → `404`.
- The App verifies the sha256 from the app-bundle before caching to disk (E4).

### 10.3 `PUT /api/v1/fields/{fid}/map/calibration` (session, owner only)

- Body: `{"control_points":[{"px":…,"py":…,"lat":…,"lng":…} × 2..10]}`.
- The server validates by running the **`map_calibration_v1.md` fit** (App
  repo spec; single normative transform). Any rejection reason from that spec
  (`too-few-points`, `too-many-points`, `invalid-coordinate`,
  `coincident-points`, `mirror-detected`, `degenerate-fit`) → `400
  {"error":"bad_request","detail":"<reason>"}`.
- **Single-source rule (normative):** the server stores ONLY the control
  points. It never stores or transmits fitted coefficients; every consumer
  (console JS, server Python, App Dart) refits from the points
  (`map_calibration_v1.md` §9). The fit summary in the response/`GET` is
  display data recomputed on demand, never an input.
- Response `200 {"control_points":[…],"rms_px":…,"rms_m":…,
  "scale_px_per_m":…,"updated_ms":…}`. A calibration PUT with no map uploaded
  yet → `409 {"error":"no_map"}`.
- `GET /api/v1/fields/{fid}/map/calibration` (session owner/staff) returns the
  same object, or `404` when unset.

### 10.4 `GET /api/v1/fields/{fid}/app-bundle`

The member downlink (E4 polls this, foreground-only, interval ≥ 60 s).

- **Auth:** `Authorization: Bearer <member_token>` of that field. Invalid /
  rotated-away → `401` (the App re-joins via §6.1 — it still holds the field
  secret). Field `archived` → `403 field_closed`.
- **Response 200:**

```json
{
  "field": { "field_id_hex": "<fid>", "name": "…", "status": "active" },
  "role": "member",
  "policy": { "peer_visibility": "all" },
  "map": { "sha256": "…", "width": …, "height": …, "content_type": "…",
           "updated_ms": … },
  "calibration": { "control_points": [ … ] },
  "nodes": [ { "node_id": 7, "display_name": "南口閘",
               "install_lat_e7": 250339805, "install_lng_e7": 1215654177,
               "install_accuracy_m": 8 } ],
  "admin_broadcasts": [ { "envelope_b64": "<b64>", "event_id": "<hex32>",
                          "first_seen_ms": … } ],
  "ecare": { "base_url": null, "api_key": null },
  "min_poll_interval_s": 60,
  "now_ms": …
}
```

- `role` is this roster row's current role (`member`/`staff`) — the App
  applies `peer_visibility` from that perspective (E4). SOS display is never
  affected by either value.
- `map`/`calibration` are `null` when unset; `calibration` carries **control
  points only** (§10.3 single-source rule — the App refits locally).
- `nodes` (additive, `cloud-api-v1-2`) = the field's **registered** deployment
  nodes that have an authoritative fixed install coordinate (§15), each as
  `{node_id, display_name, install_lat_e7, install_lng_e7, install_accuracy_m}`.
  `[]` when the field has no registered/positioned nodes. The App overlay draws
  node markers from these coordinates ONLY — never from a person / SOS / guessed
  position (§15.7). Health (battery/online/…) is an owner-console concern and is
  **not** delivered to members; only the fixed position + label ride the bundle.
  A node's install location is fixed infrastructure already broadcast locally
  over GATT HELLO 11/12/13 (`app_node_gatt_v1.md` §3) — it is not PII (§12.2).
- `admin_broadcasts` = the newest ≤ 50 stored `ADMIN_BROADCAST` events of
  this field that are within their own envelope TTL, ordered
  `first_seen_ms ASC`, each as the **original envelope bytes** (b64). The App
  MUST feed them through its normal decode + dispatcher verification path
  (E4) — a broadcast that fails verification is dropped client-side exactly
  like a BLE-received one. The bundle is **not** an event feed: no SOS, no
  presence, no member data rides it (member-visible events travel the mesh).
- `ecare.api_key` is delivered **in full here** (nullable) — this is the one
  deliberate exception to §12.4 masking: the App is the intended holder of
  the per-field E-CARE key (EC-1 sends it to the EC-3 proxy). It is delivered
  only to authenticated field members over TLS, is not a system secret
  (grants access to the field's E-CARE tenant only, not to this server), and
  is rotatable via §9.1. `null` (either value) ⇒ the App hides the AI-chat
  entry point entirely (EC-1).
- ETag semantics: response carries `ETag` over the bundle content;
  `If-None-Match` → `304` so 60-second polling is cheap.

---

## §15 Node deployment registry (`cloud-api-v1-2`, additive, Owner G6)

**Authority & scope.** Added under Owner G6 authorisation (E7-follow-up,
2026-07-15). This section is **purely additive service-layer state**: a cloud
read model + owner CRUD so a field owner can pin each installed node's
authoritative fixed position and the console/App can draw a deployment map. It
**changes no wire, GATT, provisioning, or compact-payload byte** — LORA-WIRE v1,
EventEnvelope v3, `node_provisioning_v1.md`, and `app_node_gatt_v1.md` frozen
fields are untouched (Stage E invariant 1). The registry is populated
operationally (owner console / Stage-D deploy tool), not from any envelope.

**Deployment-coordinate design (with Stage D).** A node does **not** carry GPS
and does **not** report its position over LoRa. Instead, at install time an
administrator captures the node's fixed coordinate standing beside it (phone GPS
or a map pick). The **same** triple —
`install_lat_e7` / `install_lng_e7` / `install_accuracy_m` — is written to
(a) the node's USB provisioning JSON (`node_provisioning_v1.md` §2/§3, persisted
on the node and echoed in GATT HELLO fields 11/12/13 — `app_node_gatt_v1.md`
§3), **and** (b) this cloud registry. Real-hardware USB write, node persistence,
and three-way parity (node config ↔ GATT HELLO 11/12/13 ↔ cloud registry) are a
**Stage D USER-GATE** obligation (MASTER_EXECUTION_PLAN Stage D); E7 provides
only the cloud registry half and never claims the hardware path is verified.

### 15.1 Registry row

| Field | Type | Notes |
|---|---|---|
| `node_id` | u16, `1..65535` | The LoRa `src_node` (`lora_wire_v1.md` §3 / `node_provisioning_v1.md` §2). Unique per field. `0` is reserved. |
| `api_id` | string | Canonical read id `node-{node_id}` — **MUST** equal the HEARTBEAT `source_node_id` (`docs/API_V1.md` §8.7 `node-<src_node>`), so health joins the registry. Derived, not stored. |
| `display_name` | string ≤ 64 \| null | Human-readable deploy label (e.g. 「南口閘」). Non-secret. |
| `install_lat_e7` / `install_lng_e7` | sint32 ×1e7 \| null | Fixed install coordinate. `\|lat_e7\| ≤ 900000000`, `\|lng_e7\| ≤ 1800000000`. Set together or both null. |
| `install_accuracy_m` | u32 (`0..100000`) \| null | Horizontal accuracy of the install coordinate. |
| `updated_ms` | epoch-ms | Last upsert. |

A node **may** be registered before its coordinate is captured (`install_*`
null) — it then shows in the health/registry list but is **not mappable**.

### 15.2 `GET /api/v1/fields/{fid}/nodes/registry` (session, owner/staff)

The **merged deployment read model**. Response
`{"nodes":[ <merged node> … ],"total":n,"now_ms":…}`, where each merged node is:

```json
{ "node_id": 7, "api_id": "node-7", "display_name": "南口閘",
  "install_lat_e7": 250339805, "install_lng_e7": 1215654177,
  "install_accuracy_m": 8, "registered": true, "mappable": true,
  "never_seen": false, "updated_ms": …,
  "health": { "last_heartbeat_ms": …, "battery": 78, "solar": 12,
              "uptime_h": 36, "queue_depth": 0, "storage_pct": 4, "fw": 10003,
              "stale": false } }
```

Merge rules (normative):

1. Every **registered** node is joined to its latest HEARTBEAT health on `api_id`
   == `source_node_id` (the §8.7 derivation). `health` is the §8.7 sub-object.
2. A registered node that has **never** sent a heartbeat still appears, with
   `health: null`, `never_seen: true` — so it can be drawn on the deployment map
   from its stored install coordinate.
3. A node that has sent heartbeats but is **not** registered appears too, with
   `registered: false`, `install_* : null`, `never_seen: false` — it is listed
   for the health view but is **NOT mappable**; the map never fabricates a
   position for it. `node_id` is the parsed `node-<u16>` id or `null`.
4. Ordering: registered nodes by `node_id` ASC, then unregistered by `api_id`.

Member tokens on this path → `401` (no member read API, §9.6). `archived`
fields: staff → `403` (owner-only reads, §4).

### 15.3 `PUT /api/v1/fields/{fid}/nodes/registry/{node_id}` (session, **owner only**)

Upsert one node. `node_id` in the path must be `1..65535` (else `400`). Body any
subset of `{"display_name":…, "install_lat_e7":…, "install_lng_e7":…,
"install_accuracy_m":…}` with §15.1 ranges. The update is **presence-aware and
atomic**:

- A key **absent** from the body **keeps** the stored value (a partial edit — e.g.
  「從地圖選點」sending only `install_lat_e7`/`install_lng_e7` — never wipes the
  `display_name` or `install_accuracy_m`).
- A key **present with `null`** **clears** that field.
- A brand-new node (first upsert) defaults every absent field to `null`.

`install_lat_e7` and `install_lng_e7` must be supplied **together** — either both
present (both values, or both `null` to clear the position) or both absent; a lone
coordinate → `400`. The upsert is a single statement, so concurrent single-field
edits cannot lose one another. Response: the merged §15.2 node object for
`node_id`. Owner-only mutation; `archived` → `403 field_closed` (§4).

### 15.4 `DELETE /api/v1/fields/{fid}/nodes/registry/{node_id}` (session, **owner only**)

Retire/delete the registry row → `204`. `404` when the node is not registered.
Owner-only mutation; `archived` → `403 field_closed`. Deleting a registry row
does not touch stored HEARTBEAT events — the node reverts to "unregistered
heartbeat" (health-only, not mappable) if it is still reporting.

### 15.5 Cross-field isolation

Every registry query and mutation is scoped to the path `{fid}`; a session with
no binding for `{fid}` → `403`, and rows never cross `field_id_hex`. A node with
the same `node_id` in two fields is two independent rows.

---

## §11 Rate limiting & abuse controls

Token-bucket limits (stdlib implementation, E3). Exceeding any bucket →
`429 {"error":"rate_limited"}` with a `Retry-After` header (seconds). These
are **operational config defaults** (cloud config keys, C1 §11 pattern), not
frozen semantics — but the *existence* of per-IP and per-field limits on the
unauthenticated paths is normative (OD-9).

| Config key | Default | Applies to |
|---|---|---|
| `ingest_ip_burst` / `ingest_ip_per_min` | 30 / 10 | `POST /api/v1/ingest` per client IP |
| `ingest_field_burst` / `ingest_field_per_min` | 300 / 100 | accepted-envelope budget per target field |
| `join_ip_burst` / `join_ip_per_min` | 10 / 3 | `POST …/join` per client IP |
| `login_fail_window_s` / `login_fail_max` | 900 / 5 | §7.1 per-username throttle |
| `bundle_ip_per_min` | 12 | `GET …/app-bundle` per client IP |
| `session_lifetime_s` | 86400 | §7.1 absolute session lifetime |

The client IP is taken from the E2 reverse proxy's forwarded header (the proxy
is the only listener; the app binds localhost — E2's concern, noted here only
because per-IP limiting depends on it).

---

## §12 Error model, privacy, security invariants

### 12.1 Error envelope

C1 §5 applies verbatim (`{"error":"<code>","detail":"<optional>"}`), extended
with:

| HTTP | `error` code | When |
|---|---|---|
| `403` | `forbidden` | valid session, insufficient role/binding for this field/endpoint |
| `403` | `field_closed` | lifecycle forbids this operation (§4) |
| `403` | `staff_token_invalid` | join presented a revoked/wrong staff token |
| `401` | `join_rejected` | join MAC/replay-window failure (uniform body; no oracle on which check failed beyond the optional generic detail) |
| `409` | `invalid_transition` | illegal lifecycle transition (§9.1) |
| `409` | `no_map` | calibration PUT before any map upload |
| `413` | `payload_too_large` | batch > 100 / map > 8 MB |
| `415` | `unsupported_media_type` | map upload with a type other than png/jpeg |
| `429` | `rate_limited` | §11 buckets / login throttle |

### 12.2 Privacy (Stage E invariant 5)

The cloud stores per person: `anon8`, author pubkey, event content, roster
role, owner-typed note. **No real-name, phone, address, e-mail, or any other
PII column may be added under this contract.** The owner note field is free
text under the field owner's responsibility and never leaves the console
surface (not in app-bundle, not on wire).

### 12.3 Secrets at rest / in transit (Stage E invariant 6, G14)

`field_join_secret`s, password hashes, token digests live in server config/DB
with file permission 600; the repo carries only `*.example` templates. TLS
private keys are E2's domain. No secret, token plaintext, password, or session
id is ever written to a log line or an error `detail`. Stored tokens
(`member_token`, `gateway_sync_token`, `staff_invite_token`) are kept as
SHA-256 digests; plaintexts exist only in the issuance response / CLI output.

### 12.4 Display masking

Any read surface that shows a configured secret-ish value (`ecare_api_key`)
masks it to at most the last 4 characters. The single full-value delivery
path is the app-bundle (§10.4, with rationale). `field_join_secret` and
`gateway_sync_token` have **no** read-back endpoint at all: lose them ⇒
rotate (`staff-token-rotate` / `gateway-token-rotate` CLI; re-provisioning a
field secret is a field-level operation with App-side re-join, Owner-driven).

### 12.5 Verification single-path (Stage E invariant 2)

The §8.1 pipeline MUST be the shared B2/B4-lineage code path. E3's DoD pins
it: the same tampered envelope produces byte-identical `reason` strings in
LAN-form tests and cloud-form tests. Any divergence is a contract violation,
not a tuning knob.

---

## §13 Forward compatibility

1. **Namespace.** Cloud v1 owns `/api/v1/…`. A future breaking revision uses
   `/api/v2/…`; `/api/v1` semantics never change silently (G6 applies once
   frozen).
2. **Additive JSON.** Consumers MUST ignore unknown response keys; the server
   MAY add keys without a revision bump. Removing/retyping a key requires a
   bump.
3. **Unknown query params ignored** (C1 §3.6) — same rule here.
4. **QR forward rule.** The A7 `IGNI1` codec's "unknown trailing segments are
   ignored" iron rule is what lets future QR fields ship without breaking
   deployed Apps; this contract adds no segment.
5. **EC series.** EC-1..EC-4 build on §9.1/§10.4's two nullable settings and
   the EC-3 proxy — they add endpoints under `/api/v1/fields/{fid}/ecare/…`
   (reserved namespace) in their own tasks; nothing else is reserved.

---

## §14 Deviations & design decisions (explicit, for review)

1. **Gateway sync is a separate endpoint, not envelope ingest.** The plan's
   diagrams put both uplinks through "the same envelope format", but a LoRa
   gateway physically does not possess envelope bytes (Ed25519 never crosses
   LoRa — OD-2). §8.2 therefore accepts C1-shaped verified records under the
   per-field `gateway_sync_token`. This honours "同一驗證管線" where the
   verification actually happened (B4, on-site) and keeps `/api/v1/ingest`
   purely self-certifying. Flagged for Owner sign-off.
2. **Join requires a MAC proof.** The plan's join bullet lists only
   anon8+pubkey; an unauthenticated join would leak the app-bundle (map,
   broadcasts, policy) to anyone who ever saw the public `field_id`. §6.1
   adds `join_mac` derived from the field secret with a new domain-separation
   label `ignirelay/cloud-join/v1` — no wire change, same HKDF pattern as B1.
   Requires a small additive App-side derivation (E4). Flagged for sign-off.
3. **Roster-staff vs console-staff** (§5): the staff QR grants field-side
   (App-visible) staff standing; console credentials remain owner-provisioned
   accounts. This keeps QR possession from ever granting server data access
   beyond app-bundle, and matches the v1.5 plan note that offline staff QR
   semantics were deferred to Stage E cloud staff tokens.
4. **First-accepted-wins canonical** (§8.1/§8.2): when the same `event_id`
   arrives via both paths, the first stored record stays canonical and later
   arrivals are recorded as sightings. Simple, deterministic, idempotent; a
   payload-richness upgrade rule was considered and rejected for v1
   (complexity, no consumer needs it — the LoRa compact SOS already carries
   the operational fields).
5. **`ecare_api_key` full delivery in app-bundle** (§10.4): deliberate,
   bounded exception to masking, with rationale and rotation path.
6. **member has no read API** — restated from the plan to make the §9.6 `401`
   behaviour explicit.

---

## Changelog

- `cloud-api-v1-2` (E7-follow-up, 2026-07-15; Owner G6) — **additive** node
  deployment registry (§15): service-layer per-field node rows
  (`node_id` u16 / `display_name` / `install_lat_e7·lng_e7·accuracy_m` /
  `updated_ms`; canonical `api_id = node-{node_id}` == the §8.7 heartbeat
  `source_node_id`), owner CRUD
  (`PUT`/`DELETE /nodes/registry/{node_id}`), a merged owner/staff read model
  (`GET /nodes/registry`) that joins registry install coordinates to §8.7
  HEARTBEAT health — registered-but-never-seen shows with `health:null`
  `never_seen:true`, unregistered-heartbeat shows health-only and non-mappable
  — and one additive app-bundle key `nodes` (registered positioned nodes only,
  §10.4) for the App overlay. No existing endpoint/key/semantic changed; no
  wire / GATT / provisioning / compact-payload byte touched. Real USB write +
  node persistence + three-way parity remain a Stage D USER-GATE.
- `cloud-api-v1-1` (E1 draft) — initial cloud multi-field contract: lifecycle
  (created/active/closed/archived + transitions), field-add flow, roles
  (owner/staff/member; console-staff vs roster-staff), join + `join_mac` +
  `member_token`, `peer_visibility` with the SOS-never-masked invariant,
  `POST /api/v1/ingest` (b64 envelope batch ≤ 100, accepted/duplicate/rejected
  with dispatcher-vocabulary reasons), gateway-sync (C1-shaped records,
  `gateway_sync_token`), C1 read twins under `/api/v1/fields/{fid}/…`,
  PBKDF2-HMAC-SHA256 (≥ 600000) + session cookie auth, map upload/download
  (≤ 8 MB in, ≤ 4096 px stored, sha256-addressed, EXIF-stripped),
  map-calibration control points (single-source, `map_calibration_v1.md`),
  app-bundle downlink, nullable `ecare_base_url`/`ecare_api_key` settings,
  rate limits, error model extension, privacy/secret invariants. No wire
  contract touched; no C1 semantic changed.
