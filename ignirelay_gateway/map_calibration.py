"""Server-side implementation of IgniRelay Map Calibration v1.

Normative contract: ``IgniRelay/docs/specs/map_calibration_v1.md`` (App repo)
— the single transform every IgniRelay component uses to draw people, nodes
and SOS markers on a field owner's uploaded picture and to read a coordinate
back off it. This module is the cloud (E3 §10.3 validation, E7 server-side
recompute) consumer; the App Dart overlay and the console JS are the others.
Every consumer implements the document independently and must pass the SAME
``map_calibration_v1_vectors.json`` (never a copy) — see
``tests/test_map_calibration_vectors.py``.

Design rules honoured (spec §1):
  * Single source = the control-point set. This module stores/returns NO fitted
    coefficients on the wire or in the DB; callers refit from the points.
  * Deterministic pipeline: IEEE-754 binary64 (Python ``float``), all sums run
    sequentially in control-point index order — byte-for-byte the same order
    as the frozen Dart reference generator, so both ends agree to the vectors
    tolerance (§10).
  * No mirroring: a flipped correspondence is REJECTED, never silently fixed.
  * Fail closed with one machine reason from §8; a rejected calibration
    produces no transform at all.

Pure standard library (``math`` only). Importing this module has no side
effects and pulls in no third-party package — the LAN form never imports it.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import List, Optional, Tuple

# ── frozen contract constants (spec §3–§8) ───────────────────────────────────
SPEC_REV = "map-calibration-v1-1"

# Byte-for-byte the A10b RelativePositionProjector constants (spec §3): the App
# radar and the map overlay must agree to the metre. Do NOT "improve" these.
METRES_PER_DEG_LAT = 110574.0
METRES_PER_DEG_LNG_EQUATOR = 111320.0

MIN_CONTROL_POINTS = 2
MAX_CONTROL_POINTS = 10
MAX_ABS_LAT_DEG = 85.0
MAX_ABS_LNG_DEG = 180.0
MAX_PIXEL = 65535.0

MIN_PAIR_GROUND_M = 0.01
MIN_PAIR_PIXEL_PX = 0.01
MIN_SCALE_PX_PER_M = 1e-12
MIN_ORIENTATION_RATIO = 1e-9

# The closed rejection-reason set (spec §8). Adding one is a contract revision.
REASONS = (
    "too-few-points",
    "too-many-points",
    "invalid-coordinate",
    "coincident-points",
    "degenerate-fit",
    "mirror-detected",
)


@dataclass(frozen=True)
class ControlPoint:
    """One pin: image pixel position paired with a WGS-84 coordinate (spec §4).
    Array order is significant; index 0 defines the projection origin."""

    px: float
    py: float
    lat: float
    lng: float


def wrap_lng_delta(d: float) -> float:
    """Wrap a longitude DELTA into (-180, +180] (spec §3.1 — A10b antimeridian
    rule). Matches the frozen Dart ``wrapLngDelta`` loop exactly."""
    out = d
    while out > 180.0:
        out -= 360.0
    while out <= -180.0:
        out += 360.0
    return out


def wrap_lng(lng: float) -> float:
    """Wrap an absolute longitude into (-180, +180]."""
    return wrap_lng_delta(lng)


@dataclass(frozen=True)
class Transform:
    """Fitted similarity transform: pixel = R(theta)*s*(u, v) + (tx, ty) where
    (u, v) = (east, -north) metres from the origin control point (spec §5).
    The linear part is non-reflective by construction (det = a^2 + b^2 > 0)."""

    lat0: float
    lng0: float
    a: float
    b: float
    tx: float
    ty: float

    @property
    def scale_px_per_m(self) -> float:
        """Uniform scale in pixels per metre (spec §5)."""
        return math.sqrt(self.a * self.a + self.b * self.b)

    @property
    def rotation_deg(self) -> float:
        """Rotation in degrees normalised into [0, 360) (spec §5; y-down screen
        sense — positive is clockwise as displayed)."""
        d = math.atan2(self.b, self.a) * 180.0 / math.pi
        if d < 0:
            d += 360.0
        if d >= 360.0:
            d -= 360.0
        return d

    def radius_px_for(self, uncertainty_m: float) -> float:
        """Uncertainty-circle conversion (spec §5): metres -> pixels."""
        return uncertainty_m * self.scale_px_per_m

    def project_ground(self, lat: float, lng: float) -> Tuple[float, float]:
        """Geographic -> ground metres (spec §3; east = +x, north = +y)."""
        e = (
            wrap_lng_delta(lng - self.lng0)
            * METRES_PER_DEG_LNG_EQUATOR
            * math.cos(self.lat0 * math.pi / 180.0)
        )
        n = (lat - self.lat0) * METRES_PER_DEG_LAT
        return e, n

    def forward(self, lat: float, lng: float) -> Tuple[float, float]:
        """Geographic -> pixel (spec §7 forward). Returns (px, py)."""
        e, n = self.project_ground(lat, lng)
        u = e
        v = -n
        return (self.a * u - self.b * v + self.tx,
                self.b * u + self.a * v + self.ty)

    def inverse(self, px: float, py: float) -> Tuple[float, float]:
        """Pixel -> geographic (spec §7 inverse). Returns (lat, lng)."""
        d = self.a * self.a + self.b * self.b
        dx = px - self.tx
        dy = py - self.ty
        u = (self.a * dx + self.b * dy) / d
        v = (-self.b * dx + self.a * dy) / d
        e = u
        n = -v
        lat = self.lat0 + n / METRES_PER_DEG_LAT
        lng = wrap_lng(
            self.lng0
            + e / (METRES_PER_DEG_LNG_EQUATOR * math.cos(self.lat0 * math.pi / 180.0))
        )
        return lat, lng


@dataclass(frozen=True)
class FitResult:
    """Result of :func:`fit_calibration`. ``reason is None`` ⇒ accepted."""

    reason: Optional[str]
    transform: Optional[Transform] = None
    residuals_px: Optional[List[Tuple[float, float]]] = None
    rms_px: Optional[float] = None
    rms_m: Optional[float] = None

    @property
    def ok(self) -> bool:
        return self.reason is None


def _reject(reason: str) -> FitResult:
    return FitResult(reason=reason)


def fit_calibration(points: List[ControlPoint]) -> FitResult:
    """Full validation + fit pipeline in the spec §7 fixed order. All sums are
    sequential in control-point index order (spec §1.2). Mirrors the frozen
    Dart ``fitCalibration`` reference statement-for-statement."""
    # 1) count
    if len(points) < MIN_CONTROL_POINTS:
        return _reject("too-few-points")
    if len(points) > MAX_CONTROL_POINTS:
        return _reject("too-many-points")

    # 2) per-point validity (spec §4)
    for p in points:
        if not (
            math.isfinite(p.px)
            and math.isfinite(p.py)
            and math.isfinite(p.lat)
            and math.isfinite(p.lng)
        ):
            return _reject("invalid-coordinate")
        if abs(p.lat) > MAX_ABS_LAT_DEG or abs(p.lng) > MAX_ABS_LNG_DEG:
            return _reject("invalid-coordinate")
        if p.px < 0 or p.px > MAX_PIXEL or p.py < 0 or p.py > MAX_PIXEL:
            return _reject("invalid-coordinate")

    # Project to ground (origin = control point 0, spec §3).
    lat0 = points[0].lat
    lng0 = points[0].lng
    cos0 = math.cos(lat0 * math.pi / 180.0)
    ground: List[Tuple[float, float]] = []
    for p in points:
        e = wrap_lng_delta(p.lng - lng0) * METRES_PER_DEG_LNG_EQUATOR * cos0
        n = (p.lat - lat0) * METRES_PER_DEG_LAT
        ground.append((e, n))

    # 3) pairwise coincidence (spec §4)
    for i in range(len(points)):
        for j in range(i + 1, len(points)):
            ge = ground[i][0] - ground[j][0]
            gn = ground[i][1] - ground[j][1]
            if ge * ge + gn * gn < MIN_PAIR_GROUND_M * MIN_PAIR_GROUND_M:
                return _reject("coincident-points")
            dpx = points[i].px - points[j].px
            dpy = points[i].py - points[j].py
            if dpx * dpx + dpy * dpy < MIN_PAIR_PIXEL_PX * MIN_PAIR_PIXEL_PX:
                return _reject("coincident-points")

    # 4) closed-form least-squares similarity fit (spec §5) in the y-down fit
    # frame u = east, v = -north.
    n = len(points)
    sum_u = sum_v = sum_x = sum_y = 0.0
    for i in range(n):
        sum_u += ground[i][0]
        sum_v += -ground[i][1]
        sum_x += points[i].px
        sum_y += points[i].py
    mean_u = sum_u / n
    mean_v = sum_v / n
    mean_x = sum_x / n
    mean_y = sum_y / n

    s_src = s_dst = 0.0
    p_sum = q_sum = 0.0
    sxu = syv = sxv = syu = 0.0
    for i in range(n):
        u = ground[i][0] - mean_u
        v = -ground[i][1] - mean_v
        x = points[i].px - mean_x
        y = points[i].py - mean_y
        s_src += u * u + v * v
        s_dst += x * x + y * y
        p_sum += u * x + v * y
        q_sum += u * y - v * x
        sxu += x * u
        syv += y * v
        sxv += x * v
        syu += y * u

    a = p_sum / s_src
    b = q_sum / s_src
    tx = mean_x - (a * mean_u - b * mean_v)
    ty = mean_y - (b * mean_u + a * mean_v)

    scale = math.sqrt(a * a + b * b)
    if scale <= MIN_SCALE_PX_PER_M:
        return _reject("degenerate-fit")

    # 5) mirror check (spec §6): N >= 3 requires rho > 1e-9; N = 2 is
    # non-reflective by definition (rho is structurally 0).
    if n >= 3:
        det_m = sxu * syv - sxv * syu
        rho = det_m / (s_src * s_dst)
        if not (rho > MIN_ORIENTATION_RATIO):
            return _reject("mirror-detected")

    transform = Transform(lat0=lat0, lng0=lng0, a=a, b=b, tx=tx, ty=ty)

    residuals: List[Tuple[float, float]] = []
    sum_sq = 0.0
    for i in range(n):
        u = ground[i][0]
        v = -ground[i][1]
        rx = points[i].px - (a * u - b * v + tx)
        ry = points[i].py - (b * u + a * v + ty)
        residuals.append((rx, ry))
        sum_sq += rx * rx + ry * ry
    rms_px = math.sqrt(sum_sq / n)
    rms_m = rms_px / scale

    return FitResult(
        reason=None,
        transform=transform,
        residuals_px=residuals,
        rms_px=rms_px,
        rms_m=rms_m,
    )


def parse_control_points(raw: object) -> List[ControlPoint]:
    """Build a control-point list from decoded JSON (``[{px,py,lat,lng}]``).

    Raises ``ValueError`` when the shape is wrong (missing key, non-numeric,
    bool) — callers map that to a ``bad_request`` before running the fit, so a
    malformed body never reaches the numeric pipeline. Numeric RANGE / count /
    geometry validation is the fit's job (§7), returning a §8 reason instead.
    """
    if not isinstance(raw, list):
        raise ValueError("control_points must be a list")
    out: List[ControlPoint] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each control point must be an object")
        vals = []
        for key in ("px", "py", "lat", "lng"):
            v = item.get(key)
            # bool is a subclass of int — reject it explicitly so True/False
            # can never masquerade as a coordinate.
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"control point {key} must be a number")
            vals.append(float(v))
        out.append(ControlPoint(vals[0], vals[1], vals[2], vals[3]))
    return out
