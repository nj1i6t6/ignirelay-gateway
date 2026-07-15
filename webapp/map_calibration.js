/* IgniRelay Map Calibration v1 — console (JS) consumer.
 *
 * Normative contract: IgniRelay/docs/specs/map_calibration_v1.md. This is the
 * console's INDEPENDENT implementation of the one transform the App Dart
 * (lib/app/services/map_calibration.dart) and the cloud Python
 * (ignirelay_gateway/map_calibration.py) also implement — all three MUST pass
 * the SAME docs/specs/map_calibration_v1_vectors.json (never a copy). This file
 * is the PRODUCTION code: app.js draws with it in the browser, and the Node
 * conformance harness (tests/js/map_calibration_conformance.js, run by
 * tests/test_map_calibration_js_vectors.py) exercises THIS module against the
 * frozen vectors — so the console is proven equal to the other two ends, not
 * merely grepped.
 *
 * Single source (spec §9): the input is ONLY the control-point array; fitted
 * coefficients are never stored/transmitted — mcFit refits every call. Sums run
 * sequentially in control-point index order (spec §1.2) so this agrees with the
 * Dart / Python ends to the vectors tolerance (§10). Pure arithmetic — no DOM,
 * no network, no color/URL literals (DESIGN_LANGUAGE §6 clean).
 *
 * Dual export: attaches window.IgniMapCal in the browser and module.exports
 * under Node — the exact same functions in both, so there is one source. */
(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.IgniMapCal = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // Frozen contract constants (spec §3) — byte-for-byte the A10b radar values.
  var SPEC_REV = "map-calibration-v1-1";
  var METRES_PER_DEG_LAT = 110574.0;
  var METRES_PER_DEG_LNG_EQUATOR = 111320.0;
  var MAX_PIXEL = 65535;

  // Wrap a longitude DELTA into (-180, +180] (spec §3.1 antimeridian rule).
  function mcWrapLngDelta(d) {
    while (d > 180) d -= 360;
    while (d <= -180) d += 360;
    return d;
  }

  // Full validation + closed-form similarity fit (spec §5-§7 order). Returns
  // { ok:false, reason } on any §8 rejection, else
  // { ok:true, t:{lat0,lng0,a,b,tx,ty,scale}, rmsPx, rmsM }.
  function mcFit(points) {
    var n = points.length;
    if (n < 2) return { ok: false, reason: "too-few-points" };
    if (n > 10) return { ok: false, reason: "too-many-points" };
    for (var k = 0; k < n; k++) {
      var p = points[k];
      if (![p.px, p.py, p.lat, p.lng].every(Number.isFinite)) {
        return { ok: false, reason: "invalid-coordinate" };
      }
      if (Math.abs(p.lat) > 85 || Math.abs(p.lng) > 180) {
        return { ok: false, reason: "invalid-coordinate" };
      }
      if (p.px < 0 || p.px > MAX_PIXEL || p.py < 0 || p.py > MAX_PIXEL) {
        return { ok: false, reason: "invalid-coordinate" };
      }
    }
    var lat0 = points[0].lat, lng0 = points[0].lng;
    var cos0 = Math.cos(lat0 * Math.PI / 180);
    var g = points.map(function (q) {
      return { e: mcWrapLngDelta(q.lng - lng0) * METRES_PER_DEG_LNG_EQUATOR * cos0,
               n: (q.lat - lat0) * METRES_PER_DEG_LAT };
    });
    for (var i = 0; i < n; i++) {
      for (var j = i + 1; j < n; j++) {
        var ge = g[i].e - g[j].e, gn = g[i].n - g[j].n;
        if (ge * ge + gn * gn < 0.0001) return { ok: false, reason: "coincident-points" };
        var dpx = points[i].px - points[j].px, dpy = points[i].py - points[j].py;
        if (dpx * dpx + dpy * dpy < 0.0001) return { ok: false, reason: "coincident-points" };
      }
    }
    var sU = 0, sV = 0, sX = 0, sY = 0;
    for (var a1 = 0; a1 < n; a1++) {
      sU += g[a1].e; sV += -g[a1].n; sX += points[a1].px; sY += points[a1].py;
    }
    var mU = sU / n, mV = sV / n, mX = sX / n, mY = sY / n;
    var sSrc = 0, sDst = 0, pS = 0, qS = 0, sxu = 0, syv = 0, sxv = 0, syu = 0;
    for (var b1 = 0; b1 < n; b1++) {
      var u = g[b1].e - mU, v = -g[b1].n - mV;
      var x = points[b1].px - mX, y = points[b1].py - mY;
      sSrc += u * u + v * v; sDst += x * x + y * y;
      pS += u * x + v * y; qS += u * y - v * x;
      sxu += x * u; syv += y * v; sxv += x * v; syu += y * u;
    }
    var a = pS / sSrc, b = qS / sSrc;
    var tx = mX - (a * mU - b * mV), ty = mY - (b * mU + a * mV);
    var scale = Math.sqrt(a * a + b * b);
    if (scale <= 1e-12) return { ok: false, reason: "degenerate-fit" };
    if (n >= 3) {
      var detM = sxu * syv - sxv * syu, rho = detM / (sSrc * sDst);
      if (!(rho > 1e-9)) return { ok: false, reason: "mirror-detected" };
    }
    var sq = 0;
    for (var c1 = 0; c1 < n; c1++) {
      var uu = g[c1].e, vv = -g[c1].n;
      var rx = points[c1].px - (a * uu - b * vv + tx);
      var ry = points[c1].py - (b * uu + a * vv + ty);
      sq += rx * rx + ry * ry;
    }
    var rmsPx = Math.sqrt(sq / n);
    return { ok: true, t: { lat0: lat0, lng0: lng0, a: a, b: b, tx: tx, ty: ty, scale: scale },
             rmsPx: rmsPx, rmsM: rmsPx / scale };
  }

  // Geographic -> pixel (spec §7 forward).
  function mcForward(t, lat, lng) {
    var e = mcWrapLngDelta(lng - t.lng0) * METRES_PER_DEG_LNG_EQUATOR * Math.cos(t.lat0 * Math.PI / 180);
    var nn = (lat - t.lat0) * METRES_PER_DEG_LAT, u = e, v = -nn;
    return { x: t.a * u - t.b * v + t.tx, y: t.b * u + t.a * v + t.ty };
  }

  // Pixel -> geographic (spec §7 inverse).
  function mcInverse(t, px, py) {
    var d = t.a * t.a + t.b * t.b;
    var dx = px - t.tx, dy = py - t.ty;
    var u = (t.a * dx + t.b * dy) / d;
    var v = (-t.b * dx + t.a * dy) / d;
    var e = u, nn = -v;
    var lat = t.lat0 + nn / METRES_PER_DEG_LAT;
    var lng = mcWrapLngDelta(t.lng0 + e / (METRES_PER_DEG_LNG_EQUATOR * Math.cos(t.lat0 * Math.PI / 180)));
    return { lat: lat, lng: lng };
  }

  // Clamp a dragged pin to the ACTUAL image extent (spec §4 pins live on the
  // image) — NOT the loose 65535 validity bound (that is mcFit's job).
  function mcClampToImage(px, py, w, h) {
    return { px: Math.min(w, Math.max(0, px)), py: Math.min(h, Math.max(0, py)) };
  }

  return {
    SPEC_REV: SPEC_REV,
    METRES_PER_DEG_LAT: METRES_PER_DEG_LAT,
    METRES_PER_DEG_LNG_EQUATOR: METRES_PER_DEG_LNG_EQUATOR,
    MAX_PIXEL: MAX_PIXEL,
    mcWrapLngDelta: mcWrapLngDelta,
    mcFit: mcFit,
    mcForward: mcForward,
    mcInverse: mcInverse,
    mcClampToImage: mcClampToImage,
  };
});
