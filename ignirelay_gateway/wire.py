"""LORA-WIRE v1 codec — gateway-local vendored copy (B4).

VENDORED, NOT cross-repo imported (MASTER §6 B4). The byte logic is copied from
the lab Python reference so the gateway carries its own implementation and the
two are pinned identical by the shared App vectors:

    source      : ignirelay-lab @ 00a480b (B3)
                  ignirelay_lab/wire/lora_v1.py  (frame codec + §8 pipeline)
                  ignirelay_lab/wire/keys.py     (HKDF / HMAC / CRC key material)
                  ignirelay_lab/wire/compact.py  (§5 compact payload decode)
    spec        : IgniRelay/docs/specs/lora_wire_v1.md  (rev lora-wire-v1-1)
    vectors     : IgniRelay/docs/specs/lora_wire_v1_vectors.json
    pinned by   : tests/test_lora_vectors.py  (every positive + negative vector)

    frame = hdr(11) || body || mac8(8) || crc16(2)            (§3)
    mac8  = HMAC-SHA256(lora_mac_key, hdr||body)[0..7]         (§6)
    crc16 = CRC-16/CCITT-FALSE(hdr||body||mac8), LE            (§6)

Unlike the lab, this file derives `lora_mac_key` with a stdlib HKDF-SHA256
(hashlib/hmac) so the gateway needs **no third-party crypto dependency** (the
gateway never verifies the Ed25519 author signature — OD-2: the signature never
rides LoRa; the gateway authenticates the field HMAC + src_node only). The
stdlib HKDF reproduces the frozen corpus `lora_mac_key` byte-for-byte; the
vectors test asserts it.

INVENTS NO contract: every constant is taken from the frozen spec/vectors.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional

# ── Constants (lora_wire_v1.md §2/§3) ────────────────────────────────────────
WIRE_VERSION = 0x1
PTYPE_EVENT = 0x1
PTYPE_ACK = 0x2
HDR_BYTES = 11
MAC8_BYTES = 8
CRC16_BYTES = 2
EVENT_ID_BYTES = 16
ACK_FRAME_BYTES = 32                      # hdr 11 + body 11 + mac8 8 + crc16 2
MAX_PAYLOAD_BYTES = 64
EVENT_PREFIX_BYTES = EVENT_ID_BYTES + 1 + 1 + 8 + 1   # 27 (incl payload_len byte)
EVENT_MIN_FRAME_BYTES = HDR_BYTES + EVENT_PREFIX_BYTES + MAC8_BYTES + CRC16_BYTES  # 48
FIELD_TAG_BYTES = 4

FLAG_HLC_SYNCED = 0x01
FLAG_RETRANSMISSION = 0x02
FLAG_MULE_ORIGIN = 0x04

HLC_REPLAY_WINDOW_MS = 48 * 60 * 60 * 1000  # 172800000

# HKDF domain-separation label — MUST equal the App FieldAuthV2 constant
# (lora_wire_v1.md §6 / envelope_v2_spec §21.3).
LORA_MAC_HKDF_INFO = b"ignirelay/lora-mac/v1"

CRC_CHECK_INPUT = b"123456789"
CRC_CHECK_EXPECTED = 0x29B1

# event_type → label (logging / canonical record).
EVENT_TYPE_LABELS = {
    1: "SOS",
    3: "PRESENCE",
    4: "CHECKPOINT",
    50: "HAZARD",
    82: "ADMIN_BROADCAST",
    102: "HEARTBEAT",
    105: "NODE_RECEIPT",
}

# PriorityV2 (event_envelope_v2.dart) → label; lower number = more severe.
PRIORITY_LABELS = {
    1: "SOS_RED",
    2: "SOS_YELLOW",
    3: "ALERT",
    4: "STATUS",
    5: "RESOURCE",
    6: "NORMAL",
}

# §8.1 closed drop_reason vocabulary → gateway `security_check_status` schema.
# The required statuses (B1/B3) are ok / mac_fail / crc_fail / expired /
# replayed; structural rejections collapse to `malformed`; a frame whose
# field_tag the gateway does not host cannot be authenticated → `no_field`.
_STATUS_BY_REASON = {
    None: "ok",
    "crc-mismatch": "crc_fail",
    "mac-mismatch": "mac_fail",
    "ttl-expired": "expired",
    "replay-window": "replayed",
    "replay-duplicate": "replayed",
    "truncated": "malformed",
    "unknown-version": "malformed",
    "unknown-ptype": "malformed",
    "length-mismatch": "malformed",
    "payload-too-long": "malformed",
    "unknown-field-tag": "no_field",
}


def security_status(reason: Optional[str]) -> str:
    """Map a §8.1 drop_reason (or None=accepted) to the gateway status enum."""
    return _STATUS_BY_REASON.get(reason, "malformed")


def event_type_label(event_type: int) -> str:
    return EVENT_TYPE_LABELS.get(event_type, f"TYPE_{event_type}")


def priority_label(priority: int) -> str:
    return PRIORITY_LABELS.get(priority, f"PRIO_{priority}")


# ── Key derivation (stdlib HKDF-SHA256, salt=empty) ──────────────────────────
def _hkdf_sha256_32(ikm: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 (RFC 5869), L=32, empty salt.

    Empty salt → RFC 5869 substitutes HashLen (32) zero bytes; HMAC zero-pads a
    short key to the block size, so empty / 32-zero salt give the identical PRK.
    Reproduces the frozen corpus lora_mac_key (asserted by the vectors test).
    """
    salt = b"\x00" * hashlib.sha256().digest_size
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    # L=32 == HashLen ⇒ a single expand block T(1) = HMAC(PRK, info || 0x01).
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:32]


def derive_field_id(field_join_secret: bytes) -> bytes:
    """field_id = SHA-256(secret)[0..15] (envelope_v2_spec §21.3)."""
    return hashlib.sha256(field_join_secret).digest()[:16]


def derive_lora_mac_key(field_join_secret: bytes) -> bytes:
    """lora_mac_key = HKDF-SHA256(secret, info="ignirelay/lora-mac/v1")."""
    return _hkdf_sha256_32(field_join_secret, LORA_MAC_HKDF_INFO)


def lora_mac8(lora_mac_key: bytes, hdr_body: bytes) -> bytes:
    """mac8 = HMAC-SHA256(lora_mac_key, hdr||body)[0..7] (lora_wire_v1.md §6)."""
    return hmac.new(lora_mac_key, hdr_body, hashlib.sha256).digest()[:MAC8_BYTES]


@dataclass(frozen=True)
class LoraField:
    """A field the gateway hosts: its secret and derived LoRa MAC material.

    `field_tag` (field_id[0..3]) routes an inbound frame to the right secret;
    `lora_mac_key` authenticates the frame's mac8. Built from a base64 secret in
    the gateway config (config.py); never logged.
    """

    field_id: bytes
    lora_mac_key: bytes

    @property
    def field_tag(self) -> bytes:
        return self.field_id[:FIELD_TAG_BYTES]

    @classmethod
    def from_secret(cls, field_join_secret: bytes) -> "LoraField":
        return cls(
            field_id=derive_field_id(field_join_secret),
            lora_mac_key=derive_lora_mac_key(field_join_secret),
        )


# ── CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, xorout 0) ────
def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for raw in data:
        crc ^= (raw & 0xFF) << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


# ── LE helpers ───────────────────────────────────────────────────────────────
def _u16le(v: int) -> bytes:
    return bytes([v & 0xFF, (v >> 8) & 0xFF])


def _u48le(v: int) -> bytes:
    return bytes([(v >> (8 * i)) & 0xFF for i in range(6)])


def _rd_u16le(b: bytes, off: int) -> int:
    return b[off] | (b[off + 1] << 8)


def _rd_u48le(b: bytes, off: int) -> int:
    v = 0
    for i in range(6):
        v |= b[off + i] << (8 * i)
    return v


def _rd_i32le(b: bytes, off: int) -> int:
    u = b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)
    return u - 0x100000000 if u & 0x80000000 else u


# ── Parsed frame model ───────────────────────────────────────────────────────
@dataclass
class LoraParsedFrame:
    version: int
    ptype: int
    flags: int
    field_tag: bytes
    src_node: int
    packet_seq: int
    ttl: int
    # EVENT only
    event_id: Optional[bytes] = None
    event_type: Optional[int] = None
    priority: Optional[int] = None
    hlc_ms: Optional[int] = None
    hlc_counter: Optional[int] = None
    payload: Optional[bytes] = None
    # ACK only
    ack_seq: Optional[int] = None
    event_id_prefix: Optional[bytes] = None
    status: Optional[int] = None


@dataclass
class LoraVerifyResult:
    reason: Optional[str]
    parsed: Optional[LoraParsedFrame]


def _hdr(ptype: int, flags: int, field_tag: bytes, src_node: int, packet_seq: int,
         ttl: int) -> bytes:
    if len(field_tag) != FIELD_TAG_BYTES:
        raise ValueError("field_tag must be 4 bytes")
    return bytes([(WIRE_VERSION << 4) | (ptype & 0x0F), flags & 0xFF]) + \
        field_tag + _u16le(src_node) + _u16le(packet_seq) + bytes([ttl & 0xFF])


def _seal(hdr_body: bytes, lora_mac_key: bytes) -> bytes:
    body = hdr_body + lora_mac8(lora_mac_key, hdr_body)
    return body + _u16le(crc16_ccitt(body))


def encode_event_frame(*, lora_mac_key: bytes, flags: int, field_tag: bytes,
                       src_node: int, packet_seq: int, ttl: int, event_id: bytes,
                       event_type: int, priority: int, hlc_ms: int,
                       hlc_counter: int, payload: bytes) -> bytes:
    if len(event_id) != EVENT_ID_BYTES:
        raise ValueError("event_id must be 16 bytes")
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError("payload too long")
    body = (
        _hdr(PTYPE_EVENT, flags, field_tag, src_node, packet_seq, ttl)
        + event_id
        + bytes([event_type & 0xFF, priority & 0xFF])
        + _u48le(hlc_ms)
        + _u16le(hlc_counter)
        + bytes([len(payload) & 0xFF])
        + payload
    )
    return _seal(body, lora_mac_key)


def encode_ack_frame(*, lora_mac_key: bytes, flags: int, field_tag: bytes,
                     src_node: int, packet_seq: int, ttl: int, ack_seq: int,
                     event_id_prefix: bytes, status: int) -> bytes:
    if len(event_id_prefix) != 8:
        raise ValueError("event_id_prefix must be 8 bytes")
    body = (
        _hdr(PTYPE_ACK, flags, field_tag, src_node, packet_seq, ttl)
        + _u16le(ack_seq)
        + event_id_prefix
        + bytes([status & 0xFF])
    )
    return _seal(body, lora_mac_key)


def reencode_frame(f: LoraParsedFrame, lora_mac_key: bytes) -> bytes:
    if f.ptype == PTYPE_EVENT:
        return encode_event_frame(
            lora_mac_key=lora_mac_key, flags=f.flags, field_tag=f.field_tag,
            src_node=f.src_node, packet_seq=f.packet_seq, ttl=f.ttl,
            event_id=f.event_id, event_type=f.event_type, priority=f.priority,
            hlc_ms=f.hlc_ms, hlc_counter=f.hlc_counter, payload=f.payload,
        )
    return encode_ack_frame(
        lora_mac_key=lora_mac_key, flags=f.flags, field_tag=f.field_tag,
        src_node=f.src_node, packet_seq=f.packet_seq, ttl=f.ttl,
        ack_seq=f.ack_seq, event_id_prefix=f.event_id_prefix, status=f.status,
    )


def verify_lora_frame(frame: bytes, *, lora_mac_key: bytes,
                      local_est_ms: Optional[int] = None,
                      seen_event_ids: Optional[set] = None,
                      hlc_replay_window_ms: int = HLC_REPLAY_WINDOW_MS
                      ) -> LoraVerifyResult:
    """Full §8 receive pipeline. reason==None => accepted; mutates seen set.

    Order is fixed and matches lora_wire_v1.md §8 exactly: structural → CRC →
    MAC (constant-time) → ttl → hlc-window → dedupe.
    """
    # 1) structural minimum header
    if len(frame) < HDR_BYTES:
        return LoraVerifyResult("truncated", None)
    ver_ptype = frame[0]
    version = (ver_ptype >> 4) & 0x0F
    ptype = ver_ptype & 0x0F
    # 2) version
    if version != WIRE_VERSION:
        return LoraVerifyResult("unknown-version", None)
    # 3) ptype
    if ptype not in (PTYPE_EVENT, PTYPE_ACK):
        return LoraVerifyResult("unknown-ptype", None)
    flags = frame[1]
    field_tag = frame[2:6]
    src_node = _rd_u16le(frame, 6)
    packet_seq = _rd_u16le(frame, 8)
    ttl = frame[10]

    # 4) length determination
    payload_len: Optional[int] = None
    if ptype == PTYPE_ACK:
        if len(frame) < ACK_FRAME_BYTES:
            return LoraVerifyResult("truncated", None)
        if len(frame) != ACK_FRAME_BYTES:
            return LoraVerifyResult("length-mismatch", None)
    else:
        if len(frame) < EVENT_MIN_FRAME_BYTES:
            return LoraVerifyResult("truncated", None)
        payload_len = frame[HDR_BYTES + EVENT_PREFIX_BYTES - 1]
        if payload_len > MAX_PAYLOAD_BYTES:
            return LoraVerifyResult("payload-too-long", None)
        expected = EVENT_MIN_FRAME_BYTES + payload_len
        if len(frame) < expected:
            return LoraVerifyResult("truncated", None)
        if len(frame) != expected:
            return LoraVerifyResult("length-mismatch", None)

    # 5) CRC16 over hdr||body||mac8
    crc_got = _rd_u16le(frame, len(frame) - CRC16_BYTES)
    crc_want = crc16_ccitt(frame[: len(frame) - CRC16_BYTES])
    if crc_got != crc_want:
        return LoraVerifyResult("crc-mismatch", None)

    # 6) MAC8 over hdr||body (constant-time compare — §8 step 6, G14)
    mac_off = len(frame) - MAC8_BYTES - CRC16_BYTES
    mac_got = frame[mac_off: mac_off + MAC8_BYTES]
    mac_want = lora_mac8(lora_mac_key, frame[:mac_off])
    if not hmac.compare_digest(mac_got, mac_want):
        return LoraVerifyResult("mac-mismatch", None)

    # 7) TTL
    if ttl == 0:
        return LoraVerifyResult("ttl-expired", None)

    if ptype == PTYPE_ACK:
        ack_seq = _rd_u16le(frame, HDR_BYTES)
        prefix = frame[HDR_BYTES + 2: HDR_BYTES + 10]
        status = frame[HDR_BYTES + 10]
        return LoraVerifyResult(None, LoraParsedFrame(
            version=version, ptype=ptype, flags=flags, field_tag=field_tag,
            src_node=src_node, packet_seq=packet_seq, ttl=ttl,
            ack_seq=ack_seq, event_id_prefix=prefix, status=status,
        ))

    event_id = frame[HDR_BYTES: HDR_BYTES + 16]
    event_type = frame[HDR_BYTES + 16]
    priority = frame[HDR_BYTES + 17]
    hlc_ms = _rd_u48le(frame, HDR_BYTES + 18)
    hlc_counter = _rd_u16le(frame, HDR_BYTES + 24)
    payload = frame[HDR_BYTES + EVENT_PREFIX_BYTES:
                    HDR_BYTES + EVENT_PREFIX_BYTES + payload_len]

    # 8) HLC replay window (synced EVENT only, and only if locally time-synced)
    if (flags & FLAG_HLC_SYNCED) != 0 and local_est_ms is not None:
        if abs(hlc_ms - local_est_ms) > hlc_replay_window_ms:
            return LoraVerifyResult("replay-window", None)

    # 9) event_id dedupe ring (optional; the gateway dedupes canonically via the
    #    events table instead, so it passes seen_event_ids=None at ingest).
    id_hex = event_id.hex()
    if seen_event_ids is not None and id_hex in seen_event_ids:
        return LoraVerifyResult("replay-duplicate", None)
    if seen_event_ids is not None:
        seen_event_ids.add(id_hex)

    return LoraVerifyResult(None, LoraParsedFrame(
        version=version, ptype=ptype, flags=flags, field_tag=field_tag,
        src_node=src_node, packet_seq=packet_seq, ttl=ttl,
        event_id=event_id, event_type=event_type, priority=priority,
        hlc_ms=hlc_ms, hlc_counter=hlc_counter, payload=payload,
    ))


# ── §5 compact payload decode (lora_wire_v1.md §5) ───────────────────────────
# loc13 (13B) = src u8 | lat_e7 i32 | lng_e7 i32 | acc_m u16 | age_s u16
def decode_loc13(b: bytes, off: int = 0) -> dict:
    return {
        "src": b[off],
        "lat_e7": _rd_i32le(b, off + 1),
        "lng_e7": _rd_i32le(b, off + 5),
        "acc_m": _rd_u16le(b, off + 9),
        "age_s": _rd_u16le(b, off + 11),
    }


def decode_presence(payload: bytes) -> dict:
    if len(payload) != 10:
        raise ValueError("PRESENCE payload must be 10 bytes")
    return {
        "anon8_hex": payload[:8].hex(),
        "battery": payload[8],
        "evid_src": payload[9],
    }


def decode_sos(payload: bytes) -> dict:
    if len(payload) != 22:
        raise ValueError("SOS payload must be 22 bytes")
    out = {"anon8_hex": payload[:8].hex(), "safety": payload[8]}
    out.update(decode_loc13(payload, 9))
    return out


def decode_checkpoint(payload: bytes) -> dict:
    if len(payload) != 10:
        raise ValueError("CHECKPOINT payload must be 10 bytes")
    return {
        "anon8_hex": payload[:8].hex(),
        "checkpoint_node": _rd_u16le(payload, 8),
    }


def decode_heartbeat(payload: bytes) -> dict:
    if len(payload) != 8:
        raise ValueError("HEARTBEAT payload must be 8 bytes")
    return {
        "battery": payload[0],
        "solar": payload[1],
        "uptime_h": _rd_u16le(payload, 2),
        "queue": payload[4],
        "storage_pct": payload[5],
        "fw": _rd_u16le(payload, 6),
    }


def decode_hazard(payload: bytes) -> dict:
    # type u8 | sev u8 | loc13(13) | desc_len u8 | desc(<=24)
    if len(payload) < 16:
        raise ValueError("HAZARD payload must be >= 16 bytes")
    out = {"hazard_type": payload[0], "severity": payload[1]}
    out.update(decode_loc13(payload, 2))
    desc_len = payload[15]
    out["desc"] = payload[16:16 + desc_len].decode("utf-8", errors="replace")
    return out


@dataclass
class CompactFields:
    """The C-stage query columns decoded from a §5 compact payload."""

    anon8: Optional[str] = None
    safety_state: Optional[int] = None
    lat_1e7: Optional[int] = None
    lng_1e7: Optional[int] = None
    acc_m: Optional[int] = None
    decoded: Optional[dict] = None


def decode_compact(event_type: int, payload: bytes) -> CompactFields:
    """Decode a verified §5 compact payload into the canonical query columns.

    Unknown / malformed payloads keep the raw hex (decoded) and leave the typed
    columns NULL — they still upsert as canonical events, just without the
    convenience columns the C-stage API reads.
    """
    try:
        if event_type == 1:  # SOS / STATUS_UPDATE
            d = decode_sos(payload)
            return CompactFields(anon8=d["anon8_hex"], safety_state=d["safety"],
                                 lat_1e7=d["lat_e7"], lng_1e7=d["lng_e7"],
                                 acc_m=d["acc_m"], decoded=d)
        if event_type == 3:  # PRESENCE
            d = decode_presence(payload)
            return CompactFields(anon8=d["anon8_hex"], decoded=d)
        if event_type == 4:  # CHECKPOINT
            d = decode_checkpoint(payload)
            return CompactFields(anon8=d["anon8_hex"], decoded=d)
        if event_type == 102:  # HEARTBEAT (node telemetry — no anon8)
            return CompactFields(decoded=decode_heartbeat(payload))
        if event_type == 50:  # HAZARD (loc but no anon8/safety)
            d = decode_hazard(payload)
            return CompactFields(lat_1e7=d["lat_e7"], lng_1e7=d["lng_e7"],
                                 acc_m=d["acc_m"], decoded=d)
    except (ValueError, IndexError):
        pass
    return CompactFields(decoded={"payload_hex": payload.hex()})
