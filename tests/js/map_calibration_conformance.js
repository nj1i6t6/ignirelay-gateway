/* Node conformance harness for the console (JS) map-calibration consumer (E7-
 * follow-up D-JS). It loads the PRODUCTION module webapp/map_calibration.js and
 * runs it against the SAME frozen docs/specs/map_calibration_v1_vectors.json the
 * App Dart + cloud Python ends pass — read in place, NEVER copied. Every
 * positive vector must refit + forward-project + inverse within the spec §10
 * tolerances; every negative vector must reject with its declared reason; a
 * reflected positive must trip the mirror check. This EXECUTES the real fit —
 * it is not a string grep.
 *
 * Usage: node map_calibration_conformance.js <vectors.json>
 * On success prints a JSON summary and exits 0; on any mismatch prints the
 * failure and exits 1. Invoked by tests/test_map_calibration_js_vectors.py. */
"use strict";

const fs = require("fs");
const path = require("path");

const mc = require(path.join(__dirname, "..", "..", "webapp", "map_calibration.js"));

const vectorsPath = process.argv[2];
if (!vectorsPath) {
  console.error("usage: node map_calibration_conformance.js <vectors.json>");
  process.exit(2);
}

const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
const tol = vectors.meta.tolerances;

const failures = [];
function check(cond, msg) { if (!cond) failures.push(msg); }

function rotDeg(t) {
  let d = Math.atan2(t.b, t.a) * 180 / Math.PI;
  if (d < 0) d += 360;
  if (d >= 360) d -= 360;
  return d;
}

// ── metadata: the module's constants ARE the vectors' constants (spec §3) ──
check(vectors.meta.spec_rev === mc.SPEC_REV,
  "spec_rev " + vectors.meta.spec_rev + " != module " + mc.SPEC_REV);
check(vectors.meta.projection.metres_per_deg_lat === mc.METRES_PER_DEG_LAT,
  "metres_per_deg_lat mismatch");
check(vectors.meta.projection.metres_per_deg_lng_equator === mc.METRES_PER_DEG_LNG_EQUATOR,
  "metres_per_deg_lng_equator mismatch");
check(vectors.positive.length >= 12, "need >=12 positive vectors");
check(vectors.negative.length >= 4, "need >=4 negative vectors");

// ── positive: refit + forward + inverse within tolerance ──
let probeCount = 0, invCount = 0;
for (const s of vectors.positive) {
  const res = mc.mcFit(s.control_points);
  if (!res.ok) { failures.push('positive "' + s.name + '" rejected: ' + res.reason); continue; }
  const t = res.t, exp = s.expect;
  const tf = tol.fit_params, tr = tol.rms, tp = tol.probe_px, ti = tol.inverse_deg;
  check(Math.abs(t.a - exp.a) <= tf, s.name + ": a " + t.a + " vs " + exp.a);
  check(Math.abs(t.b - exp.b) <= tf, s.name + ": b " + t.b + " vs " + exp.b);
  check(Math.abs(t.tx - exp.tx) <= tf, s.name + ": tx");
  check(Math.abs(t.ty - exp.ty) <= tf, s.name + ": ty");
  check(Math.abs(t.scale - exp.scale_px_per_m) <= tf, s.name + ": scale");
  check(Math.abs(rotDeg(t) - exp.rotation_deg) <= tf, s.name + ": rotation " + rotDeg(t) + " vs " + exp.rotation_deg);
  check(Math.abs(res.rmsPx - exp.rms_px) <= tr, s.name + ": rms_px");
  check(Math.abs(res.rmsM - exp.rms_m) <= tr, s.name + ": rms_m");
  for (const pr of s.probes) {
    const q = mc.mcForward(t, pr.lat, pr.lng);
    check(Math.abs(q.x - pr.px) <= tp, s.name + ": probe px " + q.x + " vs " + pr.px);
    check(Math.abs(q.y - pr.py) <= tp, s.name + ": probe py " + q.y + " vs " + pr.py);
    probeCount++;
  }
  for (const pr of s.inverse_probes) {
    const ll = mc.mcInverse(t, pr.px, pr.py);
    check(Math.abs(ll.lat - pr.lat) <= ti, s.name + ": inverse lat " + ll.lat + " vs " + pr.lat);
    check(Math.abs(ll.lng - pr.lng) <= ti, s.name + ": inverse lng " + ll.lng + " vs " + pr.lng);
    // forward∘inverse round-trip returns to the same pixel.
    const rt = mc.mcForward(t, ll.lat, ll.lng);
    check(Math.abs(rt.x - pr.px) <= tp, s.name + ": round-trip px");
    check(Math.abs(rt.y - pr.py) <= tp, s.name + ": round-trip py");
    invCount++;
  }
}

// ── negative: every sample rejects with its declared reason ──
const seenReasons = new Set();
for (const s of vectors.negative) {
  const res = mc.mcFit(s.control_points);
  check(!res.ok, 'negative "' + s.name + '" was accepted');
  check(res.reason === s.expect_reason,
    'negative "' + s.name + '": ' + res.reason + " != " + s.expect_reason);
  seenReasons.add(s.expect_reason);
}
for (const need of ["too-few-points", "too-many-points", "coincident-points", "mirror-detected"]) {
  check(seenReasons.has(need), "missing mandated negative class: " + need);
}

// ── the mirror rule is LIVE: reflecting an accepted layout is rejected ──
const exemplar = vectors.positive.find((s) => s.control_points.length >= 3);
if (exemplar) {
  const mirrored = exemplar.control_points.map((p) =>
    ({ px: 2000 - p.px, py: p.py, lat: p.lat, lng: p.lng }));
  const res = mc.mcFit(mirrored);
  check(res.reason === "mirror-detected", "reflection did not trip mirror check: " + res.reason);
}

// ── clamp helper: to image extent, not the 65535 bound ──
const c = mc.mcClampToImage(70000, -5, 2048, 1536);
check(c.px === 2048 && c.py === 0, "mcClampToImage did not clamp to image extent");

if (failures.length) {
  console.error("FAIL (" + failures.length + "):");
  for (const f of failures) console.error("  - " + f);
  process.exit(1);
}
console.log(JSON.stringify({
  ok: true, positive: vectors.positive.length, negative: vectors.negative.length,
  probes: probeCount, inverse: invCount,
}));
