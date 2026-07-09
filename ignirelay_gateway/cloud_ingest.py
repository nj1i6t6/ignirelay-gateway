"""EventEnvelope v3 ingest pipeline for the cloud form (E3, cloud_api_v1.md §8.1).

This runs the SAME verification the App dispatcher and the B2-lineage Python
reference implement — via the VENDORED `envelope` + `keys` modules, NOT a second
implementation (§8.1 / §12.5). The per-envelope pipeline is the frozen §8.1
ordered table; every reason string is the App dispatcher / B2 vocabulary.

`verify_envelope` performs checks 1–11 (self-certifying, no DB). Check 12
(canonical dedupe/store) is the caller's (cloudstore) — it needs the DB and the
field scope. `decode_canonical` maps an accepted envelope's payload into the same
canonical event columns the LAN store uses (C1 §7), so the read twins (§9) are
C1-verbatim.

anon8 note (documented deviation, cloud_api_v1.md §8.1 storage): the App's
`anon_user_id` is a CSPRNG value DELIBERATELY DECOUPLED from the Ed25519 author
key (privacy — footprints must not be linkable to the signing identity;
`anon_identity.dart`). Only PRESENCE/CHECKPOINT payloads carry it, so those set
anon8 = anon_user_id[:8]; STATUS/SOS envelopes carry no anon8 and it is stored
NULL (never author-derived — that would break the privacy contract).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Optional

from . import envelope as ev
from . import keys, wire

MAX_ENVELOPE_BYTES = 4096                    # §8.1 check 1
CONTROL_EVENT_LO, CONTROL_EVENT_HI = 100, 129  # §8.1 check 5 (spec §21.7)
REPLAY_WINDOW_MS = 48 * 60 * 60 * 1000       # §8.1 check 11 (± 48 h)


@dataclass(frozen=True)
class FieldVerifier:
    status: str          # created | active | closed | archived
    field_mac_key: bytes


@dataclass
class EnvResult:
    status: str                      # accepted | duplicate | rejected  (12 set by caller)
    reason: Optional[str]            # None if verification passed (checks 1–11)
    env: Optional[ev.EventEnvelopeV2] = None
    raw: Optional[bytes] = None


def verify_envelope(item: object, fields: dict[str, FieldVerifier],
                    now_ms: int) -> EnvResult:
    """§8.1 checks 1–11 in the normative order; stops at the first failure.

    Returns EnvResult(reason=<str>) on rejection, or EnvResult(reason=None,
    env=..., raw=...) when the envelope is authentic and in-window (the caller
    then does check 12: canonical dedupe/store for `env.field_id`).
    """
    # 1) string / base64 / size
    if not isinstance(item, str):
        return EnvResult("rejected", "malformed-base64")
    try:
        raw = base64.b64decode(item, validate=True)
    except (ValueError, base64.binascii.Error):
        return EnvResult("rejected", "malformed-base64")
    if len(raw) > MAX_ENVELOPE_BYTES:
        return EnvResult("rejected", "envelope-too-large")

    # 2) structural decode (required fields present)
    try:
        env = ev.EventEnvelopeV2.decode(raw)
    except ev.ProtoDecodeError:
        return EnvResult("rejected", "decode-required-field-missing")

    # 3) protocol version
    r = ev.check_protocol_version(env.protocol_version)
    if r is not None:
        return EnvResult("rejected", r)
    # 4) signature algorithm
    r = ev.check_sig_algo(env.sig_algo)
    if r is not None:
        return EnvResult("rejected", r)

    # 5) not a control-range event, and field_id non-zero
    if (CONTROL_EVENT_LO <= env.event_type <= CONTROL_EVENT_HI
            or env.field_id == b"\x00" * 16):
        return EnvResult("rejected", "control-event")

    # 6) field provisioned on this server
    fid_hex = env.field_id.hex()
    fv = fields.get(fid_hex)
    if fv is None:
        return EnvResult("rejected", "field-scope-mismatch")
    # 7) field active
    if fv.status != "active":
        return EnvResult("rejected", "field-not-active")

    # canonical signature input (single source: vendored envelope module)
    canonical = ev.canonical_sig_input_v3(
        protocol_version=env.protocol_version,
        envelope_id=env.envelope_id,
        field_id=env.field_id,
        event_type=env.event_type,
        priority=env.priority,
        created_ms=env.created_at_hlc.ms,
        created_counter=env.created_at_hlc.counter,
        expires_ms=env.expires_at_hlc.ms,
        expires_counter=env.expires_at_hlc.counter,
        max_hops=env.max_hops,
        author_key=env.author_key,
        sig_algo=env.sig_algo,
        payload_sha256=ev.payload_hash(env.payload),
    )

    # 8) Ed25519 author signature
    if not ev.ed25519_verify(env.author_key, canonical, env.signature):
        return EnvResult("rejected", "signature-invalid")
    # 9) field_mac (HMAC-SHA256, HKDF ignirelay/field-mac/v3)
    if not keys.verify_field_mac(fv.field_mac_key, canonical, env.field_mac):
        return EnvResult("rejected", "field-mac-invalid")

    # 10) not expired (own TTL rules)
    exp = env.expires_at_hlc.ms
    if exp and (exp < env.created_at_hlc.ms or now_ms > exp):
        return EnvResult("rejected", "envelope-expired")
    # 11) HLC within ±48 h replay window vs server clock
    if abs(env.created_at_hlc.ms - now_ms) > REPLAY_WINDOW_MS:
        return EnvResult("rejected", "replay-window")

    return EnvResult("accepted", None, env=env, raw=raw)


@dataclass
class Canonical:
    """The canonical event columns decoded from an accepted envelope (C1 §7)."""
    event_type: str
    priority: str
    anon8: Optional[str]
    safety_state: Optional[int]
    lat_1e7: Optional[int]
    lng_1e7: Optional[int]
    acc_m: Optional[int]
    payload: dict


def _loc(location) -> tuple[Optional[int], Optional[int], Optional[int]]:
    if location is None:
        return None, None, None
    lat = location.lat_e7 or None
    lng = location.lng_e7 or None
    acc = location.accuracy_m if location.accuracy_m else None
    return lat, lng, acc


def _anon8(anon_user_id: bytes) -> Optional[str]:
    return anon_user_id[:8].hex() if anon_user_id else None


def decode_canonical(env: ev.EventEnvelopeV2) -> Canonical:
    """Map an accepted envelope into the canonical columns (best-effort; unknown
    payloads keep raw hex and leave typed columns NULL, exactly like the LAN
    `wire.decode_compact`)."""
    et = env.event_type
    label = wire.event_type_label(et)
    prio = wire.priority_label(env.priority)
    anon = safety = lat = lng = acc = None
    payload: dict = {"payload_hex": env.payload.hex()}
    try:
        if et == 1:  # STATUS_UPDATE / SOS
            s = ev.StatusUpdateData.decode(env.payload)
            safety = s.safety_state or None
            lat, lng, acc = _loc(s.location)
            payload = {"safety_state": s.safety_state,
                       "needs": [{"category": n.category, "severity": n.severity}
                                 for n in s.needs]}
        elif et == 3:  # PRESENCE
            p = ev.PresenceData.decode(env.payload)
            anon = _anon8(p.anon_user_id)
            lat, lng, acc = _loc(p.location)
            payload = {"battery": p.battery_hint or None}
        elif et == 4:  # CHECKPOINT
            c = ev.CheckpointData.decode(env.payload)
            anon = _anon8(c.anon_user_id)
            lat, lng, acc = _loc(c.location)
            payload = {"checkpoint_id": c.checkpoint_id}
        elif et == 50:  # HAZARD
            h = ev.HazardMarkerData.decode(env.payload)
            lat, lng, acc = _loc(h.location)
            payload = {"hazard_type": h.hazard_type, "severity": h.severity,
                       "description": h.description}
        elif et == 82:  # ADMIN_BROADCAST
            a = ev.AdminBroadcastData.decode(env.payload)
            payload = {"scope": a.scope, "message": a.message}
    except (ev.ProtoDecodeError, ValueError, IndexError):
        payload = {"payload_hex": env.payload.hex()}
    return Canonical(event_type=label, priority=prio, anon8=anon,
                     safety_state=safety, lat_1e7=lat, lng_1e7=lng, acc_m=acc,
                     payload=payload)
