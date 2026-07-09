"""Auth primitives for the cloud form (E3): password hashing, token digests,
and the in-memory abuse controls (cloud_api_v1.md §7 / §11).

- Passwords: PBKDF2-HMAC-SHA256, per-account random salt (>= 16 B), iterations
  >= 600000, stored `pbkdf2_sha256$<iters>$<salt_b64>$<dk_b64>`. Constant-time
  compare. Plaintext is never stored or logged (§7.1 / §12.3).
- Tokens (member_token / staff_invite_token / gateway_sync_token): the server
  stores only the SHA-256 digest; the plaintext exists once, in the issuance
  response / CLI output (§12.3).
- Rate limits are per-process token buckets keyed by (bucket, key); the login
  throttle counts per-username failures in a sliding window (§11). One uvicorn
  process behind the reverse proxy, so in-memory is correct and simple.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from typing import Deque

_PBKDF2_PREFIX = "pbkdf2_sha256"
_SALT_BYTES = 16
_DK_LEN = 32
MIN_ITERATIONS = 600_000


# ── passwords ────────────────────────────────────────────────────────────────
def hash_password(password: str, *, iterations: int = MIN_ITERATIONS) -> str:
    if iterations < MIN_ITERATIONS:
        raise ValueError(f"iterations must be >= {MIN_ITERATIONS}")
    salt = secrets.token_bytes(_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                             iterations, dklen=_DK_LEN)
    return (f"{_PBKDF2_PREFIX}${iterations}$"
            f"{base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}")


def verify_password(password: str, stored: str) -> bool:
    try:
        prefix, iters_s, salt_b64, dk_b64 = stored.split("$")
        if prefix != _PBKDF2_PREFIX:
            return False
        iterations = int(iters_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
    except (ValueError, base64.binascii.Error):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                             iterations, dklen=len(expected))
    return hmac.compare_digest(dk, expected)


# ── tokens ───────────────────────────────────────────────────────────────────
def new_token() -> tuple[str, str]:
    """(plaintext, sha256_hex). Store only the digest; return plaintext once."""
    plain = secrets.token_urlsafe(32)
    return plain, token_digest(plain)


def token_digest(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def token_matches(plaintext: str, digest_hex: str) -> bool:
    return hmac.compare_digest(token_digest(plaintext), digest_hex)


# ── rate limiting (token bucket, per process) ────────────────────────────────
class _Bucket:
    __slots__ = ("tokens", "burst", "refill_per_s", "last")

    def __init__(self, burst: int, per_min: int, now: float) -> None:
        self.tokens = float(burst)
        self.burst = float(burst)
        self.refill_per_s = per_min / 60.0
        self.last = now

    def take(self, now: float) -> bool:
        self.tokens = min(self.burst,
                          self.tokens + (now - self.last) * self.refill_per_s)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def retry_after_s(self) -> int:
        if self.refill_per_s <= 0:
            return 1
        return max(1, int((1.0 - self.tokens) / self.refill_per_s) + 1)


class RateLimiter:
    """Named token buckets. `check(bucket, key, burst, per_min)` → (ok, retry)."""

    def __init__(self) -> None:
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    def check(self, bucket: str, key: str, burst: int, per_min: int,
              now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        k = (bucket, key)
        b = self._buckets.get(k)
        if b is None:
            b = _Bucket(burst, per_min, now)
            self._buckets[k] = b
        ok = b.take(now)
        return ok, (0 if ok else b.retry_after_s())


class LoginThrottle:
    """Per-username failure window (§7.1). `>= max` failures within `window_s`
    → locked until the window relaxes."""

    def __init__(self, window_s: int, max_fails: int) -> None:
        self.window_s = window_s
        self.max_fails = max_fails
        self._fails: dict[str, Deque[float]] = defaultdict(deque)

    def _trim(self, username: str, now: float) -> None:
        dq = self._fails[username]
        while dq and (now - dq[0]) > self.window_s:
            dq.popleft()

    def is_locked(self, username: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self._trim(username, now)
        return len(self._fails[username]) >= self.max_fails

    def record_failure(self, username: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self._fails[username].append(now)
        self._trim(username, now)

    def reset(self, username: str) -> None:
        self._fails.pop(username, None)
