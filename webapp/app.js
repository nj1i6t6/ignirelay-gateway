/* 烽傳 IgniRelay 管理台 — C3 wiring.
 * Spec: IgniRelay/docs/DESIGN_LANGUAGE.md + ignirelay-gateway/docs/API_V1.md.
 *
 * Rules honoured here:
 *   - Single fetch path: every request goes through apiGet() (token / Bearer /
 *     401 handling / setConn() live in one place; no second fetch() anywhere).
 *   - No color literals in this file; visual state via app.css classes only.
 *   - Reads the frozen API as-is; never recomputes B4 security fields.
 *   - Coordinates only shown when the API returns a real fix; never fabricated.
 */
"use strict";

/* ── DOM helpers ──────────────────────────────────────────────────────── */
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function byId(id) { return document.getElementById(id); }
function setText(id, v) { const n = byId(id); if (n) n.textContent = String(v); }
function show(id, on) {
  const n = byId(id);
  if (n) { if (on) n.removeAttribute("hidden"); else n.setAttribute("hidden", ""); }
}
function clear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

/* ── tabs ─────────────────────────────────────────────────────────────── */
let activePanel = "sos";
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    byId("panel-" + tab.dataset.panel).classList.add("active");
    activePanel = tab.dataset.panel;
    if (activePanel === "events") { evFilter.offset = 0; }
    if (activePanel === "manage") { refreshManage(); }
    if (activePanel === "map") { refreshMap(); }
    refresh();
  });
});

/* ── clock ────────────────────────────────────────────────────────────── */
function tickClock() {
  const el = byId("clock");
  if (el) el.textContent = new Date().toLocaleTimeString("zh-TW", { hour12: false });
}
setInterval(tickClock, 1000);
tickClock();

/* ── relative time (use everywhere a timestamp is shown) ─────────────── */
function relTime(epochMs) {
  const s = Math.max(0, Math.floor((Date.now() - epochMs) / 1000));
  if (s < 60) return s + " 秒前";
  if (s < 3600) return Math.floor(s / 60) + " 分鐘前";
  if (s < 86400) return Math.floor(s / 3600) + " 小時前";
  return Math.floor(s / 86400) + " 天前";
}
function absTime(epochMs) {
  return new Date(epochMs).toLocaleString("zh-TW", { hour12: false });
}

/* ── connection state (appbar dot) ───────────────────────────────────── */
let lastOkMs = null;
function setConn(ok, lastMs) {
  const el = byId("conn");
  if (!el) return;
  clear(el);
  const dot = document.createElement("span");
  dot.className = "dot " + (ok ? "ok" : "sos");
  const label = document.createElement("span");
  label.className = "sub";
  label.textContent = ok
    ? "已連線 · " + new Date().toLocaleTimeString("zh-TW", { hour12: false })
    : "失聯（最後成功 " + (lastMs ? relTime(lastMs) : "—") + "）";
  el.append(dot, label);
}

/* ── deployment mode (LAN vs cloud) ──────────────────────────────────────
 * ONE webapp, two server forms (DESIGN_LANGUAGE single-source rule; E6).
 *   LAN   : admin-token Bearer, unprefixed /api/*, one implicit field.
 *   cloud : owner/staff session cookie, /api/v1/fields/{fid}/*, field switcher,
 *           owner/staff management. Detected at boot from /api/v1/health. */
const MODE = { cloud: false, healthPath: "/api/health" };
let curFid = null;          // cloud: selected field_id_hex
let curRole = null;         // cloud: this account's role on curFid
let sessionUser = null;
let sessionFields = [];
// Monotonic guard: bumped on every field switch / logout / 401. A field-scoped
// async response is only rendered when its captured (fid, epoch) still matches
// the live pair — so a slow response for field A can never paint field B.
let fieldEpoch = 0;
function fieldGuard() { return { fid: curFid, epoch: fieldEpoch }; }
function guardStale(g) { return g.fid !== curFid || g.epoch !== fieldEpoch; }
// Session-identity generation: bumped by clearSession() (logout / 401). A slow
// /auth/session response (bootstrap or refresh) that resolves AFTER the account
// has been cleared must NOT re-populate sessionUser / sessionFields / switcher —
// that would resurrect a signed-out session. Every async path that writes session
// identity captures this before its await and discards on mismatch (必修1).
let sessionEpoch = 0;

function apiBase() { return MODE.cloud ? ("/api/v1/fields/" + curFid) : "/api"; }
function authReady() { return MODE.cloud ? (curFid !== null) : !!getToken(); }

/* ── token storage (LAN only) ────────────────────────────────────────── */
const TOKEN_KEY = "ig_admin_token";
function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }
function setToken(t) { localStorage.setItem(TOKEN_KEY, t); }
function clearToken() { localStorage.removeItem(TOKEN_KEY); }

/* ── API single entry point ──────────────────────────────────────────────
 * The ONLY place that calls fetch(). LAN attaches the Bearer admin token;
 * cloud sends the HttpOnly session cookie (credentials:include) — password /
 * session / token are NEVER placed in localStorage in cloud mode. 401 maps to
 * the mode's login; every success/failure reports to setConn().
 * options: { method, body (json), raw (return Response), silent (no 401/conn
 * side effects — for probes / login where the caller handles errors), keepalive
 * (fetch keepalive — the request survives an immediate tab close / navigation) }.
 * A rejected HTTP response throws an Error carrying `.status` (the numeric code);
 * a transport failure throws the raw fetch error (no `.status`). Callers that must
 * branch on the outcome (durable logout) key off `.status`, never the message. */
function httpError(status, msg) {
  const e = new Error(msg || ("HTTP " + status));
  e.status = status;                 // reliable, machine-checkable — not display text
  return e;
}
async function apiGet(path, options = {}) {
  const opts = { method: options.method || "GET", headers: {} };
  if (MODE.cloud) {
    opts.credentials = "include";              // session cookie
  } else {
    const token = getToken();
    if (token) opts.headers["Authorization"] = "Bearer " + token;
  }
  if (options.rawBody !== undefined) {
    // Binary upload (E7 map PUT) — a raw body with a caller-chosen Content-Type,
    // still through the ONE fetch path (no second fetch() for file upload).
    opts.headers["Content-Type"] = options.contentType || "application/octet-stream";
    opts.body = options.rawBody;
  } else if (options.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  if (options.keepalive) opts.keepalive = true;   // survive tab close / navigation
  let res;
  try {
    res = await fetch(path, opts);
  } catch (err) {
    if (!options.silent) setConn(false, lastOkMs);
    throw err;
  }
  if (res.status === 401) {
    if (!options.silent) {
      if (MODE.cloud) { onCloudUnauthorized(); }
      else { clearToken(); setConn(false, lastOkMs); showLogin(true); }
    }
    throw httpError(401, "unauthorized");
  }
  if (!res.ok) {
    if (!options.silent) setConn(false, lastOkMs);
    throw httpError(res.status, "HTTP " + res.status);
  }
  lastOkMs = Date.now();
  if (!options.silent) setConn(true, lastOkMs);
  if (options.raw) return res;
  return res.json();
}

/* ── LAN token login overlay ─────────────────────────────────────────── */
function showLogin(withError) {
  show("login", true);
  show("login-msg", !!withError);
  const i = byId("login-token");
  if (i) { i.value = ""; i.focus(); }
}
function hideLogin() { show("login", false); }

byId("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const v = byId("login-token").value.trim();
  if (!v) return;
  setToken(v);
  hideLogin();
  await refresh();           // a 401 here re-opens the overlay with an error
});

/* ── cloud owner/staff login overlay ─────────────────────────────────── */
function showCloudLogin(withError) {
  show("cloud-login", true);
  show("cl-msg", !!withError);
  const i = byId("cl-user");
  byId("cl-pass").value = "";
  if (i) i.focus();
}
function hideCloudLogin() { show("cloud-login", false); }
function onCloudUnauthorized() {
  clearSession();                    // bumps generations + drops identity/field data
  setConn(false, lastOkMs);
  showCloudLogin(false);
}

// Wipe every trace of the signed-in principal AND the selected field. Used by
// logout and by a 401 (session expired / revoked). After this the DOM carries
// no username, no field-switcher options and no panel / management / detail
// residue, so a re-login — possibly as a different account — can never surface
// the previous session's data (E6-follow-up-2 必修2).
function clearSession() {
  sessionEpoch++;                    // invalidate any in-flight session-identity load
  fieldEpoch++;                      // invalidate any in-flight field-scoped response
  sessionUser = null; sessionFields = []; curFid = null; curRole = null;
  setText("cloud-username", "—");
  const sel = byId("field-switch"); if (sel) clear(sel);
  show("field-role", false);
  clearAllPanels();
  // A durable-logout failure banner belongs only to a pending teardown; a fresh
  // 401 / login must start with the login form usable and the banner hidden.
  show("cl-logout-error", false);
  setCloudLoginBusy(false);
}

byId("cloud-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const u = byId("cl-user").value.trim();
  const p = byId("cl-pass").value;
  if (!u || !p) return;
  try {
    // silent: this call handles its own errors (bad password / throttle).
    await apiGet("/api/v1/auth/login",
                 { method: "POST", body: { username: u, password: p }, silent: true });
  } catch (err) {
    show("cl-msg", true);
    byId("cl-pass").value = "";       // never keep the password around
    return;
  }
  byId("cl-pass").value = "";
  hideCloudLogin();
  await cloudBootstrap();
});

// Durable server-side logout (E6-follow-up-4). clearSession() has already wiped the
// DOM + bumped the session generation, so the screen is safe the instant the button
// is pressed; this makes the *server* teardown durable. `keepalive` lets the POST
// outlive an immediate tab close / navigation, so the session AND its HttpOnly
// cookie are really destroyed (frozen contract: logout destroys session + cookie).
// The login form stays PAUSED until the outcome is TERMINAL; `raw`: logout answers
// 204 (no body) — never call res.json().
//
// Outcome classification (E6-follow-up-5) keys off the numeric status, never the
// message — an expired / revoked session is a legitimate 401 from the frozen API,
// and for a *logout* that is success: there is no session left to destroy, so the
// login form must be restored instead of dead-locked behind an unrecoverable retry:
//   204        → session destroyed now.            } terminal success:
//   401        → session already gone (expired /   }   hide warning, re-enable login.
//                revoked); nothing to tear down.   }
//   network /  → the session may still be alive;   → keep the form paused + surface a
//   other HTTP    the teardown is NOT confirmed.       warning + retry (never swallow).
// This 401-as-success handling is scoped to THIS path (silent:true keeps apiGet from
// running its global onCloudUnauthorized) — 401 stays authoritative everywhere else.
function setCloudLoginBusy(on) {
  const form = byId("cloud-login-form");
  if (!form) return;
  Array.prototype.forEach.call(form.elements, (elm) => { elm.disabled = !!on; });
}

async function durableLogout() {
  setCloudLoginBusy(true);            // no fresh login until the outcome is terminal
  show("cl-logout-error", false);
  try {
    await apiGet("/api/v1/auth/logout",
                 { method: "POST", raw: true, silent: true, keepalive: true });
  } catch (e) {
    if (!(e && e.status === 401)) {   // network / non-401 HTTP: teardown NOT confirmed
      show("cl-logout-error", true);  //   → NOT silent; form stays paused; retry offered
      return false;
    }
    // 401 → the server has no such session anymore: terminal success, fall through.
  }
  show("cl-logout-error", false);
  setCloudLoginBusy(false);           // 204 or 401 confirmed — a fresh login is now safe
  return true;
}

byId("logout").addEventListener("click", () => {
  clearSession();                     // wipe DOM + bump generation FIRST (instantly safe)
  showCloudLogin(false);
  durableLogout();                    // then tear the server session down durably
});
byId("cl-logout-retry").addEventListener("click", () => durableLogout());

/* ── formatters ──────────────────────────────────────────────────────── */
function trunc(s, n) { s = s == null ? "" : String(s); return s.length > n ? s.slice(0, n) + "…" : s; }
function pad2(x) { return String(x).padStart(2, "0"); }
function fmtElapsed(sec) {
  sec = Math.max(0, sec | 0);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const hms = pad2(h) + ":" + pad2(m) + ":" + pad2(s);
  return d > 0 ? d + " 天 " + hms : hms;
}
function fmtCoord(lat1e7, lng1e7) {
  return (lat1e7 / 1e7).toFixed(7) + ", " + (lng1e7 / 1e7).toFixed(7);
}
function fmtBattery(v) { return v == null ? "—" : v + "%"; }

const SAFETY_ZH = { trapped: "受困", injured: "受傷", safe: "安全",
                    unsafe: "危險", unspecified: "未指定" };
const PRIO_CLS = { SOS_RED: "p0", SOS_YELLOW: "p1", ALERT: "p1", NORMAL: "p3" };

function prioChip(label) {
  const cls = PRIO_CLS[label] || "";
  return el("span", "chip" + (cls ? " " + cls : ""), label || "—");
}
function timeCell(ms) {
  const td = el("td", "mono", relTime(ms));
  td.title = absTime(ms);
  return td;
}

/* ── KPI row ──────────────────────────────────────────────────────────── */
function renderKpis(sos, nodes, presence, events24) {
  setText("kpi-sos", sos.total);
  setText("kpi-events", events24.total);
  setText("kpi-presence", presence.total);
  const online = nodes.nodes.filter((n) => !n.stale).length;
  setText("kpi-nodes", online + " / " + nodes.total);
}

/* ── SOS board ────────────────────────────────────────────────────────── */
const acked = new Set();

function sosCard(item) {
  const trapped = item.safety_state === 4;
  const card = el("div", "sos-card " + (trapped ? "red" : "yellow"));

  const dot = el("span", "dot " + (trapped ? "sos pulse" : "warn"));
  dot.style.marginTop = "6px";
  card.append(dot);

  const who = el("div", "who");
  who.append(el("div", "state", SAFETY_ZH[item.safety_label] + (trapped ? " RED" : " YELLOW")));
  const id8 = el("div", "mono", trunc(item.anon8, 8));
  id8.title = "anon_user_id：" + item.anon8;
  who.append(id8);
  card.append(who);

  const meta = el("div", "meta");
  const loc = el("div");
  loc.append(el("span", "k", "最後可信位置"));
  if (item.lat_1e7 != null && item.lng_1e7 != null) {
    loc.append(el("span", "mono", fmtCoord(item.lat_1e7, item.lng_1e7)));
    const acc = item.acc_m != null ? "±" + item.acc_m + "m · " : "";
    loc.append(el("span", "k", acc + relTime(item.first_seen_ms)));
  } else {
    loc.append(el("span", "k", "無 GPS 定位，依最後節點 " +
      (item.last_hop || item.source_node || "—") + " 推估"));
  }
  meta.append(loc);

  const node = el("div");
  node.append(el("span", "k", "最後節點"));
  node.append(document.createTextNode(item.last_hop || item.source_node || "—"));
  node.append(el("span", "k", " · 來源"));
  node.append(el("span", "mono", item.source_node || "—"));
  meta.append(node);

  const ev = el("div");
  ev.append(el("span", "k", "事件"));
  const evid = el("span", "mono", trunc(item.event_id, 8));
  evid.title = item.event_id;
  ev.append(evid);
  meta.append(ev);
  card.append(meta);

  card.append(el("div", "elapsed", fmtElapsed(item.elapsed_s)));

  const isAcked = acked.has(item.event_id);
  const btn = el("button", "btn" + (trapped ? " primary" : ""),
                 isAcked ? "已確認處理" : "確認處理");
  if (isAcked) btn.disabled = true;
  btn.addEventListener("click", () => ackSos(item.event_id, btn));
  card.append(btn);
  return card;
}

function renderSosActive(active) {
  const host = byId("sos-active");
  clear(host);
  show("sos-empty", active.length === 0);
  active.forEach((it) => host.append(sosCard(it)));
}

async function ackSos(eventId, btn) {
  const g = fieldGuard();
  try {
    await apiGet(apiBase() + "/sos/" + eventId + "/ack", { method: "POST", body: {} });
  } catch (e) { return; }   // setConn / 401 already handled in apiGet
  if (guardStale(g)) return;   // switched away before the ack returned — no residue
  acked.add(eventId);
  btn.disabled = true;
  btn.textContent = "已確認處理";
}

/* Resolved SOS: derive from the events feed (same first_seen LWW key the API
 * uses for /api/sos/active) — a person whose latest SOS state is safe/unsafe. */
async function refreshResolved() {
  const host = byId("sos-resolved");
  const g = fieldGuard();
  let data;
  try {
    data = await apiGet(apiBase() + "/events?type=SOS&limit=500");
  } catch (e) { return; }
  if (guardStale(g)) return;    // field switched mid-flight — discard
  const latest = new Map();   // anon8 -> latest-by-first_seen SOS event
  data.events.forEach((e) => {
    if (e.anon8 == null) return;
    const cur = latest.get(e.anon8);
    if (!cur || e.first_seen_ms > cur.first_seen_ms ||
        (e.first_seen_ms === cur.first_seen_ms && e.event_id > cur.event_id)) {
      latest.set(e.anon8, e);
    }
  });
  const dayAgo = Date.now() - 86400000;
  const resolved = [];
  latest.forEach((e) => {
    if ((e.safety_state === 1 || e.safety_state === 2) && e.last_seen_ms > dayAgo) {
      resolved.push(e);
    }
  });
  resolved.sort((a, b) => b.last_seen_ms - a.last_seen_ms);

  clear(host);
  show("sos-resolved-empty", resolved.length === 0);
  resolved.forEach((e) => {
    const card = el("div", "sos-card resolved");
    const dot = el("span", "dot ok"); dot.style.marginTop = "6px";
    card.append(dot);
    const who = el("div", "who");
    who.append(el("div", "state", "已解除"));
    const id8 = el("div", "mono", trunc(e.anon8, 8));
    id8.title = "anon_user_id：" + e.anon8;
    who.append(id8);
    card.append(who);
    const meta = el("div", "meta");
    const hist = el("div");
    hist.append(el("span", "k", "歷程"));
    hist.append(document.createTextNode(
      (SAFETY_ZH[e.safety_label] || "回報") + " → 回報安全（LWW 收斂）"));
    meta.append(hist);
    const t = el("div");
    t.append(el("span", "k", "最後更新"));
    const tv = el("span", "mono", relTime(e.last_seen_ms));
    tv.title = absTime(e.last_seen_ms);
    t.append(tv);
    meta.append(t);
    card.append(meta);
    card.append(el("div", "elapsed", "已結案"));
    host.append(card);
  });
}

/* ── events table ─────────────────────────────────────────────────────── */
const evFilter = { type: "", priority: "", offset: 0, limit: 50 };

byId("f-type").addEventListener("change", (e) => {
  evFilter.type = e.target.value; evFilter.offset = 0; refreshEvents();
});
byId("f-priority").addEventListener("change", (e) => {
  evFilter.priority = e.target.value; evFilter.offset = 0; refreshEvents();
});
byId("ev-prev").addEventListener("click", () => {
  evFilter.offset = Math.max(0, evFilter.offset - evFilter.limit); refreshEvents();
});
byId("ev-next").addEventListener("click", () => {
  evFilter.offset += evFilter.limit; refreshEvents();
});

async function refreshEvents() {
  const q = new URLSearchParams();
  if (evFilter.type) q.set("type", evFilter.type);
  if (evFilter.priority) q.set("priority", evFilter.priority);
  q.set("limit", String(evFilter.limit));
  q.set("offset", String(evFilter.offset));
  const g = fieldGuard();
  let data;
  try { data = await apiGet(apiBase() + "/events?" + q.toString()); }
  catch (e) { return; }
  if (guardStale(g)) return;    // field switched mid-flight — discard
  renderEvents(data);
}

function renderEvents(data) {
  const body = byId("events-body");
  clear(body);
  show("events-empty", data.total === 0);
  data.events.forEach((e) => {
    const tr = el("tr", "row-link");
    tr.append(timeCell(e.last_seen_ms));
    tr.append(el("td", null, e.event_type));
    const ptd = el("td"); ptd.append(prioChip(e.priority)); tr.append(ptd);
    const src = el("td", "mono", e.anon8 ? trunc(e.anon8, 8) : (e.source_node || "—"));
    if (e.anon8) src.title = e.anon8;
    tr.append(src);
    tr.append(el("td", null, e.last_hop || "—"));
    const idtd = el("td", "mono", trunc(e.event_id, 8)); idtd.title = e.event_id;
    tr.append(idtd);
    tr.addEventListener("click", () => openDetail(e.event_id));
    body.append(tr);
  });

  const from = data.total === 0 ? 0 : evFilter.offset + 1;
  const to = Math.min(evFilter.offset + evFilter.limit, data.total);
  setText("events-count", "共 " + data.total + " 筆");
  setText("ev-page", data.total === 0 ? "—" : (from + "–" + to + " / " + data.total));
  byId("ev-prev").disabled = evFilter.offset === 0;
  byId("ev-next").disabled = evFilter.offset + evFilter.limit >= data.total;
}

/* ── event detail (routes / packets) ─────────────────────────────────── */
const SEC_CLS = { ok: "ok" };   // anything else renders as an sos chip

function detailRow(grid, k, valueNode) {
  grid.append(el("div", "k", k));
  if (valueNode instanceof Node) grid.append(valueNode);
  else grid.append(el("div", null, valueNode == null ? "—" : String(valueNode)));
}

function buildTable(headers, rows) {
  const table = el("table", "table");
  const thead = el("thead"); const htr = el("tr");
  headers.forEach((h) => htr.append(el("th", null, h)));
  thead.append(htr); table.append(thead);
  const tbody = el("tbody");
  if (rows.length === 0) {
    const tr = el("tr"); const td = el("td", "empty", "（無）");
    td.colSpan = headers.length; tr.append(td); tbody.append(tr);
  } else {
    rows.forEach((cells) => {
      const tr = el("tr");
      cells.forEach((c) => tr.append(c instanceof Node ? wrapTd(c) : el("td", null, c == null ? "—" : String(c))));
      tbody.append(tr);
    });
  }
  table.append(tbody);
  return table;
}
function wrapTd(node) { const td = el("td"); td.append(node); return td; }
function monoCell(text, full) {
  const span = el("span", "mono", text);
  if (full) span.title = full;
  return span;
}

async function openDetail(id) {
  const g = fieldGuard();
  let d;
  try { d = await apiGet(apiBase() + "/events/" + id); }
  catch (e) { return; }
  if (guardStale(g)) return;   // switched away mid-flight — never open field A's
                               // detail over field B
  renderDetail(d);
  show("detail", true);
}

function renderDetail(d) {
  const body = byId("detail-body");
  clear(body);
  const e = d.event;

  const grid = el("div", "detail-grid");
  detailRow(grid, "事件 ID", monoCell(e.event_id));
  detailRow(grid, "類型", e.event_type);
  const ptd = el("div"); ptd.append(prioChip(e.priority)); detailRow(grid, "優先級", ptd);
  detailRow(grid, "安全狀態", e.safety_label ? (SAFETY_ZH[e.safety_label] || e.safety_label) : "—");
  detailRow(grid, "首次接收", absTime(e.first_seen_ms));
  detailRow(grid, "最後更新", absTime(e.last_seen_ms));
  detailRow(grid, "來源節點", monoCell(e.source_node || "—"));
  detailRow(grid, "最後節點", e.last_hop || "—");
  detailRow(grid, "人員", e.anon8 ? monoCell(e.anon8) : "—");
  if (e.lat_1e7 != null && e.lng_1e7 != null) {
    detailRow(grid, "最後可信位置",
      monoCell(fmtCoord(e.lat_1e7, e.lng_1e7) + (e.acc_m != null ? "  ±" + e.acc_m + "m" : "")));
  }
  body.append(grid);

  body.append(el("div", "section-label", "轉送紀錄 routes（" + d.routes.length + "）"));
  body.append(buildTable(
    ["時間", "來源", "目的", "節點", "seq", "動作", "原因"],
    d.routes.map((r) => {
      const t = monoCell(relTime(r.seen_ms)); t.title = absTime(r.seen_ms);
      return [t, monoCell(r.src), monoCell(r.dst), r.hop_node_id, r.packet_seq, r.action, r.reason];
    })));

  body.append(el("div", "section-label", "封包紀錄 packets（" + d.packets.length + "）"));
  body.append(buildTable(
    ["時間", "最後節點", "優先級", "ttl", "seq", "驗證結果", "原因", "原始幀"],
    d.packets.map((p) => {
      const t = monoCell(relTime(p.received_ms)); t.title = absTime(p.received_ms);
      const sec = el("span", "chip " + (SEC_CLS[p.security_check_status] || "p0"),
                     p.security_check_status);
      const raw = monoCell(trunc(p.raw_frame_hex, 16), p.raw_frame_hex);
      return [t, p.last_hop_node_id, p.priority, p.ttl, p.packet_seq, sec, p.security_check_reason, raw];
    })));

  body.append(el("div", "section-label", "payload"));
  body.append(el("pre", "pre", JSON.stringify(e.payload, null, 2)));
}

byId("detail-close").addEventListener("click", () => show("detail", false));
byId("detail").addEventListener("click", (ev) => {
  if (ev.target === byId("detail")) show("detail", false);   // click backdrop
});

/* ── presence table ──────────────────────────────────────────────────── */
function presenceStatus(lastMs) {
  const min = (Date.now() - lastMs) / 60000;
  if (min > 30) return el("span", "chip p0", "逾 30 分鐘");
  if (min > 10) return el("span", "chip p1", "逾 10 分鐘");
  return el("span", "chip ok", "正常");
}
function renderPresence(rows) {
  const body = byId("presence-body");
  clear(body);
  show("presence-empty", rows.length === 0);
  rows.forEach((p) => {
    const tr = el("tr");
    const who = el("td", "mono", trunc(p.anon8, 8)); who.title = p.anon8;
    tr.append(who);
    tr.append(el("td", "mono", p.last_node || "—"));
    tr.append(timeCell(p.last_seen_ms));
    tr.append(el("td", null, fmtBattery(p.battery)));
    const loc = el("td");
    if (p.lat_1e7 != null && p.lng_1e7 != null) {
      loc.append(monoCell(fmtCoord(p.lat_1e7, p.lng_1e7) +
        (p.acc_m != null ? "  ±" + p.acc_m + "m" : "")));
    } else { loc.textContent = "—"; }
    tr.append(loc);
    const st = el("td"); st.append(presenceStatus(p.last_seen_ms)); tr.append(st);
    body.append(tr);
  });
}

/* ── nodes table ─────────────────────────────────────────────────────── */
function renderNodes(rows) {
  const body = byId("nodes-body");
  clear(body);
  show("nodes-empty", rows.length === 0);
  rows.forEach((n) => {
    const tr = el("tr");
    const idtd = el("td");
    const dot = el("span", "dot " + (n.stale ? "sos" : "ok"));
    idtd.append(dot, monoCell(n.node_id));
    tr.append(idtd);
    tr.append(timeCell(n.last_heartbeat_ms));
    tr.append(el("td", null, fmtBattery(n.battery)));
    tr.append(el("td", null, n.solar == null ? "—" : n.solar + "%"));
    tr.append(el("td", "mono", n.queue_depth == null ? "—" : n.queue_depth));
    tr.append(el("td", null, n.storage_pct == null ? "—" : n.storage_pct + "%"));
    const st = el("td");
    st.append(el("span", "chip " + (n.stale ? "p0" : "ok"), n.stale ? "離線" : "在線"));
    tr.append(st);
    body.append(tr);
  });
}

/* ── exports ─────────────────────────────────────────────────────────── */
async function downloadExport(kind) {
  const path = apiBase() + (kind === "csv" ? "/export.csv" : "/export.json");
  const name = kind === "csv" ? "ignirelay-events.csv" : "ignirelay-events.json";
  const g = fieldGuard();
  try {
    const res = await apiGet(path, { raw: true });
    if (guardStale(g)) return;   // switched away — never save field A's export while on B
    const blob = await res.blob();
    if (guardStale(g)) return;
    const url = URL.createObjectURL(blob);
    const a = el("a"); a.href = url; a.download = name;
    document.body.append(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
  } catch (e) { /* setConn / 401 already handled */ }
}
document.querySelectorAll("[data-act]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (btn.dataset.act === "export-csv") downloadExport("csv");
    else if (btn.dataset.act === "export-json") downloadExport("json");
  });
});

/* ── poll loop ────────────────────────────────────────────────────────── */
const POLL_MS = 3000;

async function refresh() {
  if (document.hidden || !authReady()) return;
  const base = apiBase();
  const g = fieldGuard();
  let sos, nodes, presence, events24;
  try {
    [sos, nodes, presence, events24] = await Promise.all([
      apiGet(base + "/sos/active"),
      apiGet(base + "/nodes"),
      apiGet(base + "/presence"),
      apiGet(base + "/events?since_ms=" + (Date.now() - 86400000) + "&limit=1"),
    ]);
  } catch (e) { return; }       // 401 / network already surfaced via apiGet
  if (guardStale(g)) return;    // field switched mid-flight — discard stale data
  renderKpis(sos, nodes, presence, events24);
  if (activePanel === "sos") { renderSosActive(sos.active); await refreshResolved(); }
  else if (activePanel === "nodes") renderNodes(nodes.nodes);
  else if (activePanel === "presence") renderPresence(presence.presence);
  else if (activePanel === "events") await refreshEvents();
  // map: the poll refreshes ONLY the marker layer (never the pins / lat-lng
  // inputs) so a live SOS appears without clobbering an owner mid-calibration.
  else if (activePanel === "map") updateMapMarkers(sos, presence);
  // manage panel is loaded on demand (tab switch / field switch), not on the
  // 3 s dashboard poll — the poll must not clobber owner inputs.
}

/* version label (health needs no auth, so this works pre-login too). */
async function loadVersion() {
  try { const h = await apiGet(MODE.healthPath, { silent: true });
        setText("ver", h.version || "v—"); }
  catch (e) { /* leave placeholder */ }
}

/* ── boot ─────────────────────────────────────────────────────────────── */
async function detectMode() {
  // Probe the cloud health endpoint (goes through the single fetch path). A
  // cloud server answers 200 with version "cloud-*"; the LAN form has no
  // /api/v1/health (404) → LAN.
  try {
    const r = await apiGet("/api/v1/health", { raw: true, silent: true });
    const j = await r.json();
    if (j && typeof j.version === "string" && j.version.indexOf("cloud") === 0) {
      MODE.cloud = true;
      MODE.healthPath = "/api/v1/health";
      return;
    }
  } catch (e) { /* not the cloud form */ }
  MODE.cloud = false;
  MODE.healthPath = "/api/health";
}

function applyModeToUi() {
  if (!MODE.cloud) return;                 // LAN: cloud-only stays hidden
  show("field-name", false);               // replaced by the field switcher
  show("field-switch-wrap", true);
  show("cloud-user", true);
  const fn = byId("foot-note");
  if (fn) fn.textContent = "烽傳 IgniRelay 雲端場域後台 · 不連外網";
}

async function boot() {
  await detectMode();
  applyModeToUi();
  await loadVersion();
  if (MODE.cloud) {
    await cloudBootstrap();
  } else {
    if (getToken()) { refresh(); } else { showLogin(false); }
  }
  setInterval(refresh, POLL_MS);
}
boot();

/* ════════════════════════════════════════════════════════════════════════
 * E6 cloud console — owner/staff session, field switcher, management panels.
 * Every request goes through apiGet() (no fetch() is added here — single path).
 * Role gating here is cosmetic; the API layer enforces owner/staff/member.
 * ════════════════════════════════════════════════════════════════════════ */
const STATUS_ZH = { created: "建立中", active: "運作中",
                    closed: "已結束", archived: "已封存" };
const TRANSITIONS = {
  created: [["active", "啟用場域"]],
  active: [["closed", "結束場域"]],
  closed: [["active", "重新開啟"], ["archived", "封存"]],
  archived: [],
};

async function cloudBootstrap() {
  const gen = sessionEpoch;
  let sess;
  try { sess = await apiGet("/api/v1/auth/session"); }
  catch (e) { showCloudLogin(false); return; }
  if (gen !== sessionEpoch) return;   // logged out mid-bootstrap — do not resurrect
  onSession(sess);
}

function onSession(sess) {
  hideCloudLogin();
  sessionUser = sess.username;
  sessionFields = Array.isArray(sess.fields) ? sess.fields : [];
  setText("cloud-username", sessionUser);
  if (sessionFields.length === 0) {
    curFid = null; curRole = null;
    populateSwitcher();
    setConn(true, lastOkMs);
    return;
  }
  const keep = sessionFields.find((f) => f.field_id_hex === curFid);
  const active = keep || sessionFields[0];
  curFid = active.field_id_hex;
  curRole = active.role;
  populateSwitcher();
  applyRole();
  refresh();
  if (activePanel === "manage") refreshManage();
}

async function refreshSessionField() {
  const gen = sessionEpoch;
  let s;
  try { s = await apiGet("/api/v1/auth/session"); }
  catch (e) { return; }                 // handled in apiGet
  if (gen !== sessionEpoch) return;     // logged out / re-authed mid-flight — discard
  sessionFields = Array.isArray(s.fields) ? s.fields : [];
  const f = sessionFields.find((x) => x.field_id_hex === curFid);
  if (f) curRole = f.role;
  populateSwitcher();
  applyRole();
}

function curFieldName() {
  const f = sessionFields.find((x) => x.field_id_hex === curFid);
  return f ? f.name : null;
}
function curFieldStatus() {
  const f = sessionFields.find((x) => x.field_id_hex === curFid);
  return f ? f.status : null;
}
// Owner may READ an archived field but not mutate it (§4 — archived is terminal
// read-only); management controls are gated on this, mirroring the API.
function canManageField() {
  return curRole === "owner" && curFieldStatus() !== "archived";
}

function populateSwitcher() {
  const sel = byId("field-switch");
  if (!sel) return;
  clear(sel);
  sessionFields.forEach((f) => {
    const o = el("option", null,
                 f.name + "（" + (STATUS_ZH[f.status] || f.status) + "）");
    o.value = f.field_id_hex;
    sel.append(o);
  });
  if (curFid) sel.value = curFid;
  updateFieldLabel();
}

function updateFieldLabel() {
  const rc = byId("field-role");
  if (!rc) return;
  rc.textContent = curRole === "owner" ? "場域主"
                 : (curRole === "staff" ? "staff" : "—");
  rc.classList.toggle("brand", curRole === "owner");
  show("field-role", !!curRole);
}

byId("field-switch").addEventListener("change", (e) => switchField(e.target.value));

function switchField(fid) {
  if (!fid || fid === curFid) return;
  fieldEpoch++;                   // invalidate any in-flight response for the old field
  curFid = fid;
  const f = sessionFields.find((x) => x.field_id_hex === fid);
  curRole = f ? f.role : null;
  clearAllPanels();               // no residue from the previous field
  applyRole();
  updateFieldLabel();
  refresh();
  if (activePanel === "manage") refreshManage();
}

function applyRole() {
  // Management surfaces (`.owner-only` inside #panel-manage: name edit, lifecycle,
  // policy, invite, E-CARE, roster edit column) appear only when the account can
  // MUTATE this field — owner AND not archived. Archived → read-only banner, no
  // mutation controls; owner still reads/exports. The API enforces the same.
  const manage = canManageField();
  document.querySelectorAll(".tab.cloud-only").forEach((t) => t.removeAttribute("hidden"));
  document.querySelectorAll("#panel-manage .owner-only").forEach((n) => {
    if (manage) n.removeAttribute("hidden"); else n.setAttribute("hidden", "");
  });
  show("mg-archived-banner", curRole === "owner" && curFieldStatus() === "archived");
  updateFieldLabel();
}

function clearAllPanels() {
  acked.clear();
  // dashboard + roster + lifecycle table bodies
  ["sos-active", "sos-resolved", "events-body", "presence-body",
   "nodes-body", "roster-body", "mg-transitions"].forEach((id) => {
    const n = byId(id); if (n) clear(n);
  });
  // Each field-specific empty state is a CONCLUSION about a loaded field ("no
  // SOS", "no nodes"). Hide them all on switch/logout/401 so that until the NEW
  // field's data renders successfully, we never show the previous field's — or a
  // FAILED load's — "nothing here" verdict on a disaster board (E6-follow-up-3 必修2).
  ["sos-empty", "sos-resolved-empty", "events-empty",
   "presence-empty", "nodes-empty", "roster-empty"].forEach((id) => show(id, false));
  // KPIs are field-scoped too — reset them so a switch/logout/401 never leaves
  // the previous field's counts on screen (fix: E6-follow-up).
  ["kpi-sos", "kpi-events", "kpi-presence", "kpi-nodes"].forEach((id) => setText(id, "—"));
  // Management readouts are field-scoped — blank the field identity / policy /
  // E-CARE lines so a FAILED load of a NEW field can never keep showing the
  // PREVIOUS field's values (E6-follow-up-2 必修2).
  ["mg-fid", "mg-name", "mg-created", "mg-changed", "mg-status"].forEach((id) => setText(id, "—"));
  setText("mg-policy-current", "目前：—");
  setText("ecare-current", "目前金鑰：—");
  show("mg-archived-banner", false);
  show("mg-archived-note", false);
  ["ecare-url", "ecare-key", "mg-name-input"].forEach((id) => {
    const n = byId(id); if (n) n.value = "";
  });
  // event-detail overlay is field-scoped — close it and drop its body.
  show("detail", false);
  { const b = byId("detail-body"); if (b) clear(b); }
  // map mount is field-scoped — reset to the empty state (no stale tiles/markers).
  { const m = byId("map-mount"); if (m) { clear(m); show("map-mount", false); } }
  show("map-empty", true);
  evFilter.offset = 0;
}

/* ── field custom map + calibration (E7) ─────────────────────────────────
 * Console consumer of map_calibration_v1.md: an INDEPENDENT JS implementation
 * of the SAME transform the App Dart + cloud Python use — all three pass the
 * one docs/specs/map_calibration_v1_vectors.json. Refits from control POINTS
 * only (§9 single-source); never consumes fitted coefficients. Projected pixels
 * are display-only (§1.5) — never written to any wire/DB path. */
let mapState = { hasMap: false, w: 0, h: 0, sha: null, points: [], markers: [], nodes: [] };

// The calibration transform is the SHARED production module (map_calibration.js,
// loaded before this script) — the SAME code the Node conformance harness runs
// against the frozen vectors, so the console is proven equal to the App Dart +
// cloud Python ends, not merely grepped.
const { mcFit, mcForward, mcInverse, mcClampToImage } = IgniMapCal;

async function refreshMap() {
  if (!MODE.cloud || !curFid) return;
  const g = fieldGuard();
  let meta, sos, presence, registry;
  try {
    [meta, sos, presence, registry] = await Promise.all([
      apiGet(apiBase()),
      apiGet(apiBase() + "/sos/active"),
      apiGet(apiBase() + "/presence"),
      apiGet(apiBase() + "/nodes/registry"),
    ]);
  } catch (e) { return; }
  if (guardStale(g)) return;      // field switched mid-flight — discard
  renderMapPanel(meta, sos, presence, registry);
}

function collectMarkers(sos, presence) {
  const out = [];
  for (const s of (sos && sos.active) || []) {
    if (s.lat_1e7 != null && s.lng_1e7 != null) {
      out.push({ lat: s.lat_1e7 / 1e7, lng: s.lng_1e7 / 1e7, kind: "sos",
                 unc: s.acc_m != null ? s.acc_m : null, stale: false });
    }
  }
  for (const p of (presence && presence.presence) || []) {
    if (p.lat_1e7 != null && p.lng_1e7 != null) {
      out.push({ lat: p.lat_1e7 / 1e7, lng: p.lng_1e7 / 1e7, kind: "person",
                 unc: p.acc_m != null ? p.acc_m : null, stale: !!p.stale });
    }
  }
  return out;
}

// Node markers are drawn ONLY from the registry's AUTHORITATIVE fixed install
// coordinate (§15.7) — never inferred from people / SOS. A registered node with
// no coordinate is not mappable and is skipped here.
function collectNodeMarkers(registry) {
  const out = [];
  for (const nd of (registry && registry.nodes) || []) {
    if (nd.install_lat_e7 != null && nd.install_lng_e7 != null) {
      out.push({ lat: nd.install_lat_e7 / 1e7, lng: nd.install_lng_e7 / 1e7,
                 kind: "node",
                 unc: nd.install_accuracy_m != null ? nd.install_accuracy_m : null,
                 stale: false });
    }
  }
  return out;
}

function renderMapPanel(meta, sos, presence, registry) {
  const mount = byId("map-mount");
  if (!mount) return;
  clear(mount);
  const hasMap = !!(meta && meta.map);
  const canEdit = canManageField();
  mapState = { hasMap, w: hasMap ? meta.map.width : 0, h: hasMap ? meta.map.height : 0,
               sha: hasMap ? meta.map.sha256 : null, canEdit,
               points: hasMap && meta.calibration
                 ? meta.calibration.control_points.map((p) => ({ px: +p.px, py: +p.py, lat: +p.lat, lng: +p.lng }))
                 : [],
               markers: collectMarkers(sos, presence),
               registry: registry || { nodes: [] },
               pickNodeId: null };
  // Owner always sees the uploader (to set / replace the map); staff never.
  if (canEdit) mount.append(buildUploader(hasMap));
  if (hasMap) {
    show("map-empty", false);
    show("map-mount", true);
    mount.append(buildMapView());
    if (canEdit) mount.append(buildCalibControls());
    redrawOverlay();
    updateRms();
  } else {
    show("map-empty", !canEdit);       // owner sees the uploader instead of the note
    show("map-mount", true);           // still show the node registry card below
  }
  // Node deployment registry management + health (owner edit / staff read). It
  // renders even without a map so an owner can register nodes early; map-pick of
  // a coordinate needs a calibrated map (guarded inside).
  mount.append(buildNodeRegistry());
}

function buildUploader(hasMap) {
  const card = el("div", "card map-tools");
  card.append(el("div", "sub", hasMap ? "更換地圖（新圖尺寸不同會清除既有對位點）" : "上傳場域底圖（PNG/JPEG，≤8MB）"));
  const input = el("input");
  input.type = "file"; input.accept = "image/png,image/jpeg"; input.className = "input";
  input.id = "map-file";
  input.addEventListener("change", () => uploadMap(input));
  card.append(input);
  const msg = el("div", "sub", ""); msg.id = "map-upload-msg"; card.append(msg);
  return card;
}

function buildMapView() {
  const wrap = el("div", "cal-wrap");
  // Build the <img> + <svg> via innerHTML: the HTML parser assigns the SVG
  // namespace to the <svg> subtree automatically, so we avoid a namespace URL
  // literal (§6 gate) and the imperative DOM-NS builder. Same-origin <img src> carries the
  // session cookie (owner/staff) — NOT a fetch(), so the single-fetch rule holds.
  // Every interpolated value is server-derived hex / a number — no user text.
  wrap.innerHTML =
    '<img class="cal-img" alt="場域地圖" src="' + apiBase()
      + "/map?v=" + encodeURIComponent(mapState.sha) + '">'
    + '<svg id="cal-svg" class="cal-svg" viewBox="0 0 ' + mapState.w + " " + mapState.h
      + '" preserveAspectRatio="xMidYMid meet"></svg>';
  return wrap;
}

// Radii in image-px so they scale with the viewBox; strokes stay crisp.
function _r() { return Math.max(6, mapState.w * 0.009); }

function _circle(cx, cy, r, cls) {
  return '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" class="' + cls
    + '" vector-effect="non-scaling-stroke"></circle>';
}

function redrawOverlay() {
  const s = byId("cal-svg");
  if (!s) return;
  let out = "";
  const fit = mcFit(mapState.points);
  // marker layer FIRST, pins on top for the owner; SOS markers last within the
  // marker layer so a live SOS is never hidden under a person/node dot. Node
  // markers come from the registry's authoritative install coordinate (§15.7).
  if (fit.ok) {
    const all = mapState.markers.concat(collectNodeMarkers(mapState.registry));
    const ordered = all.slice().sort((a, b) => (a.kind === "sos") - (b.kind === "sos"));
    for (const m of ordered) {
      const q = mcForward(fit.t, m.lat, m.lng);
      const st = m.stale ? " stale" : "";
      if (m.unc != null && m.unc > 0) {
        out += _circle(q.x, q.y, m.unc * fit.t.scale, "mk-unc " + m.kind + st);
      }
      out += _circle(q.x, q.y, m.kind === "sos" ? _r() * 1.2 : _r(), "mk " + m.kind + st);
    }
  }
  if (mapState.canEdit) {
    mapState.points.forEach((p, i) => {
      out += _circle(p.px, p.py, _r() * 1.1, "cal-pin");
      out += '<text x="' + p.px + '" y="' + p.py + '" class="cal-pin-label">' + (i + 1) + "</text>";
    });
  }
  s.innerHTML = out;
  if (mapState.canEdit) {
    const pins = s.querySelectorAll(".cal-pin");
    pins.forEach((c, i) => c.addEventListener("pointerdown", (ev) => startPinDrag(ev, i)));
  }
}

// The poll refreshes ONLY the marker set — never touches the pins / inputs.
function updateMapMarkers(sos, presence) {
  if (!mapState.hasMap || !byId("cal-svg")) return;
  mapState.markers = collectMarkers(sos, presence);
  redrawOverlay();
}

let _drag = null;
function _svgPx(ev) {
  const s = byId("cal-svg"); const r = s.getBoundingClientRect();
  return { px: (ev.clientX - r.left) / r.width * mapState.w,
           py: (ev.clientY - r.top) / r.height * mapState.h };
}
function startPinDrag(ev, i) {
  if (!mapState.canEdit) return;
  ev.preventDefault();
  _drag = i;
  const move = (e) => {
    const p = _svgPx(e);
    // Clamp to the ACTUAL image extent (not the loose 16-bit validity bound), so
    // a pin can never be dragged off the picture it belongs to (§4).
    const c = mcClampToImage(p.px, p.py, mapState.w, mapState.h);
    mapState.points[i].px = c.px;
    mapState.points[i].py = c.py;
    redrawOverlay(); updateRms();
  };
  const up = () => { _drag = null; window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", up);
}

function buildCalibControls() {
  const card = el("div", "card map-tools");
  card.append(el("h3", null, "對位點校準"));
  card.append(el("div", "sub", "在圖上拖曳對位點，填入該點的實際經緯度（可由 App 位置卡複製）。2–10 點。"));
  const list = el("div", "cal-list"); list.id = "cal-list";
  card.append(list);
  const row = el("div", "cal-actions");
  const add = el("button", "btn", "＋ 新增對位點"); add.type = "button";
  add.addEventListener("click", addPoint);
  const save = el("button", "btn primary", "儲存校準"); save.type = "button"; save.id = "cal-save";
  save.addEventListener("click", saveCalibration);
  row.append(add, save);
  card.append(row);
  const rms = el("div", "cal-rms"); rms.id = "cal-rms"; card.append(rms);
  const msg = el("div", "sub"); msg.id = "cal-msg"; card.append(msg);
  // build the input rows after the container is in the DOM
  setTimeout(renderCalList, 0);
  return card;
}

function renderCalList() {
  const list = byId("cal-list");
  if (!list) return;
  clear(list);
  mapState.points.forEach((p, i) => {
    const r = el("div", "cal-row");
    r.append(el("span", "cal-idx", String(i + 1)));
    const lat = el("input", "input mono"); lat.type = "number"; lat.step = "any";
    lat.placeholder = "緯度"; lat.value = Number.isFinite(p.lat) ? String(p.lat) : "";
    // Editing a coordinate must REDRAW the marker overlay immediately (its fit
    // changed), not only recompute the RMS number.
    lat.addEventListener("input", () => { p.lat = parseFloat(lat.value); redrawOverlay(); updateRms(); });
    const lng = el("input", "input mono"); lng.type = "number"; lng.step = "any";
    lng.placeholder = "經度"; lng.value = Number.isFinite(p.lng) ? String(p.lng) : "";
    lng.addEventListener("input", () => { p.lng = parseFloat(lng.value); redrawOverlay(); updateRms(); });
    const del = el("button", "btn small", "移除"); del.type = "button";
    del.addEventListener("click", () => { mapState.points.splice(i, 1); redrawOverlay(); renderCalList(); updateRms(); });
    r.append(lat, lng, del);
    list.append(r);
  });
}

function addPoint() {
  if (mapState.points.length >= 10) return;
  mapState.points.push({ px: mapState.w / 2, py: mapState.h / 2, lat: NaN, lng: NaN });
  redrawOverlay(); renderCalList(); updateRms();
}

function updateRms() {
  const out = byId("cal-rms");
  if (!out) return;
  const fit = mcFit(mapState.points);
  if (fit.ok) {
    out.textContent = "RMS 殘差：" + fit.rmsM.toFixed(2) + " m（" + fit.rmsPx.toFixed(1) + " px）";
    out.className = "cal-rms ok";
  } else {
    out.textContent = "校準未就緒：" + calReasonText(fit.reason);
    out.className = "cal-rms bad";
  }
  const save = byId("cal-save"); if (save) save.disabled = !fit.ok;
}

function calReasonText(reason) {
  const m = {
    "too-few-points": "至少需要 2 個對位點",
    "too-many-points": "最多 10 個對位點",
    "invalid-coordinate": "有對位點的經緯度無效或未填",
    "coincident-points": "有兩個對位點重疊",
    "degenerate-fit": "對位點退化，無法擬合",
    "mirror-detected": "偵測到鏡像/共線，請讓對位點不共線",
  };
  return m[reason] || reason;
}

async function saveCalibration() {
  const msg = byId("cal-msg");
  const fit = mcFit(mapState.points);
  if (!fit.ok) { if (msg) msg.textContent = "無法儲存：" + calReasonText(fit.reason); return; }
  const g = fieldGuard();
  const body = { control_points: mapState.points.map((p) => ({ px: p.px, py: p.py, lat: p.lat, lng: p.lng })) };
  try {
    await apiGet(apiBase() + "/map/calibration", { method: "PUT", body });
  } catch (e) {
    if (guardStale(g)) return;
    if (msg) msg.textContent = "儲存失敗：" + (e && e.status === 400 ? "伺服器拒絕（請檢查對位點）" : "連線問題");
    return;
  }
  if (guardStale(g)) return;
  if (msg) msg.textContent = "已儲存校準。";
  refreshMap();
}

async function uploadMap(input) {
  const msg = byId("map-upload-msg");
  const f = input.files && input.files[0];
  if (!f) return;
  if (f.size > 8 * 1024 * 1024) { if (msg) msg.textContent = "檔案超過 8MB。"; input.value = ""; return; }
  const ctype = f.type === "image/jpeg" ? "image/jpeg" : "image/png";
  const g = fieldGuard();
  let buf;
  try { buf = await f.arrayBuffer(); } catch (e) { if (msg) msg.textContent = "讀取檔案失敗。"; return; }
  try {
    await apiGet(apiBase() + "/map", { method: "PUT", rawBody: buf, contentType: ctype });
  } catch (e) {
    if (guardStale(g)) return;
    const code = e && e.status;
    if (msg) msg.textContent = code === 413 ? "檔案超過 8MB。"
      : code === 415 ? "格式不支援（請用 PNG 或 JPEG）。" : "上傳失敗。";
    input.value = "";
    return;
  }
  if (guardStale(g)) return;
  if (msg) msg.textContent = "地圖已更新。";
  input.value = "";
  refreshMap();
}

/* ── node deployment registry (E7-follow-up §15) ─────────────────────────
 * Owner registers each node's AUTHORITATIVE fixed install coordinate (typed, or
 * picked on the calibrated map via mcInverse). Same triple that Stage D writes
 * to USB provisioning + GATT HELLO 11/12/13. Staff/member: read-only. Map
 * markers come from these coordinates only — never people/SOS (§15.7). */
function buildNodeRegistry() {
  const card = el("div", "card map-tools");
  card.append(el("h3", null, "節點部署登記"));
  card.append(el("div", "sub", mapState.canEdit
    ? "登記每個節點的固定安裝座標（手機 GPS 或在已校準地圖上選點）。同一組座標亦由部署工具寫入 USB provisioning／GATT（Stage D 硬體驗收）。"
    : "節點部署與健康（唯讀）。"));
  const list = el("div", "node-reg-list"); list.id = "node-reg-list";
  card.append(list);
  if (mapState.canEdit) {
    const row = el("div", "cal-actions");
    const idInput = el("input", "input mono"); idInput.type = "number";
    idInput.min = "1"; idInput.max = "65535"; idInput.id = "node-add-id";
    idInput.placeholder = "節點 ID (1–65535)";
    const add = el("button", "btn primary", "＋ 新增節點"); add.type = "button";
    add.addEventListener("click", addNode);
    row.append(idInput, add);
    card.append(row);
  }
  const msg = el("div", "sub"); msg.id = "node-reg-msg"; card.append(msg);
  setTimeout(renderNodeList, 0);
  return card;
}

function nodeHealthBadge(nd) {
  if (nd.registered && nd.never_seen) return el("span", "chip", "未上線");
  const h = nd.health;
  if (!h) return el("span", "chip", "—");
  const bits = [];
  if (h.battery != null) bits.push("電 " + h.battery + "%");
  bits.push(h.stale ? "離線" : "在線");
  return el("span", "chip " + (h.stale ? "p1" : "ok"), bits.join(" · "));
}

function renderNodeList() {
  const list = byId("node-reg-list");
  if (!list) return;
  clear(list);
  const nodes = (mapState.registry && mapState.registry.nodes) || [];
  if (nodes.length === 0) { list.append(el("div", "sub", "尚無節點。")); return; }
  const canEdit = mapState.canEdit;
  const canPick = mcFit(mapState.points).ok;   // map-pick needs a calibration
  nodes.forEach((nd) => {
    const r = el("div", "node-reg-row");
    r.append(el("span", "cal-idx", nd.api_id || ("node-" + nd.node_id)));
    r.append(nodeHealthBadge(nd));
    if (canEdit && nd.registered) {
      const name = el("input", "input"); name.value = nd.display_name || "";
      name.maxLength = 64; name.placeholder = "名稱";
      const lat = el("input", "input mono"); lat.type = "number"; lat.step = "any";
      lat.placeholder = "緯度";
      lat.value = nd.install_lat_e7 != null ? String(nd.install_lat_e7 / 1e7) : "";
      const lng = el("input", "input mono"); lng.type = "number"; lng.step = "any";
      lng.placeholder = "經度";
      lng.value = nd.install_lng_e7 != null ? String(nd.install_lng_e7 / 1e7) : "";
      const acc = el("input", "input mono"); acc.type = "number"; acc.min = "0";
      acc.placeholder = "誤差 m";
      acc.value = nd.install_accuracy_m != null ? String(nd.install_accuracy_m) : "";
      const save = el("button", "btn", "儲存"); save.type = "button";
      save.addEventListener("click", () => saveNodeFromInputs(nd.node_id, name, lat, lng, acc));
      const del = el("button", "btn small", "退役"); del.type = "button";
      del.addEventListener("click", () => deleteNode(nd.node_id));
      r.append(name, lat, lng, acc, save);
      if (canPick) {
        const pick = el("button", "btn small", "從地圖選點"); pick.type = "button";
        pick.addEventListener("click", () => startNodePick(nd.node_id));
        r.append(pick);
      }
      r.append(del);
    } else {
      r.append(el("span", null,
        nd.display_name || (nd.registered ? "（未命名）" : "（未登記，僅心跳）")));
      if (nd.install_lat_e7 != null) {
        r.append(el("span", "mono", (nd.install_lat_e7 / 1e7).toFixed(5) + ", "
          + (nd.install_lng_e7 / 1e7).toFixed(5)));
      }
    }
    list.append(r);
  });
}

async function saveNodeFromInputs(nodeId, name, lat, lng, acc) {
  const body = { display_name: name.value.trim() || null };
  const latv = lat.value.trim(), lngv = lng.value.trim(), accv = acc.value.trim();
  if (latv !== "" && lngv !== "") {
    body.install_lat_e7 = Math.round(parseFloat(latv) * 1e7);
    body.install_lng_e7 = Math.round(parseFloat(lngv) * 1e7);
  } else {
    body.install_lat_e7 = null; body.install_lng_e7 = null;
  }
  body.install_accuracy_m = accv !== "" ? Math.round(parseFloat(accv)) : null;
  await saveNode(nodeId, body);
}

async function saveNode(nodeId, body) {
  const msg = byId("node-reg-msg");
  const g = fieldGuard();
  try {
    await apiGet(apiBase() + "/nodes/registry/" + nodeId, { method: "PUT", body });
  } catch (e) {
    if (guardStale(g)) return;
    if (msg) msg.textContent = "儲存失敗：" + (e && e.status === 400 ? "座標或 ID 無效" : "連線問題");
    return;
  }
  if (guardStale(g)) return;
  if (msg) msg.textContent = "已儲存節點 " + nodeId + "。";
  refreshMap();
}

async function deleteNode(nodeId) {
  const g = fieldGuard();
  try {
    await apiGet(apiBase() + "/nodes/registry/" + nodeId, { method: "DELETE", raw: true });
  } catch (e) { if (guardStale(g)) return; }
  if (guardStale(g)) return;
  refreshMap();
}

function addNode() {
  const idInput = byId("node-add-id");
  const msg = byId("node-reg-msg");
  const v = parseInt(idInput.value, 10);
  if (!(v >= 1 && v <= 65535)) { if (msg) msg.textContent = "節點 ID 必須為 1–65535。"; return; }
  saveNode(v, { display_name: null });
}

function startNodePick(nodeId) {
  const s = byId("cal-svg");
  const fit = mcFit(mapState.points);
  const msg = byId("node-reg-msg");
  if (!s || !fit.ok) { if (msg) msg.textContent = "需要已校準的地圖才能在圖上選點。"; return; }
  if (msg) msg.textContent = "在地圖上點一下，設定節點 " + nodeId + " 的安裝座標。";
  mapState.pickNodeId = nodeId;
  const onClick = (ev) => {
    s.removeEventListener("click", onClick);
    mapState.pickNodeId = null;
    const p = _svgPx(ev);
    const c = mcClampToImage(p.px, p.py, mapState.w, mapState.h);
    const ll = mcInverse(fit.t, c.px, c.py);
    saveNode(nodeId, { install_lat_e7: Math.round(ll.lat * 1e7),
                       install_lng_e7: Math.round(ll.lng * 1e7) });
  };
  s.addEventListener("click", onClick);
}

/* ── management data ─────────────────────────────────────────────────── */
async function refreshManage() {
  if (!MODE.cloud || !curFid) return;
  const g = fieldGuard();
  let meta, roster;
  try {
    [meta, roster] = await Promise.all([
      apiGet(apiBase()),                 // GET /api/v1/fields/{fid}
      apiGet(apiBase() + "/roster"),
    ]);
  } catch (e) { return; }
  if (guardStale(g)) return;    // field switched mid-flight — discard
  renderFieldMeta(meta);
  renderRoster(roster.roster || []);
}

function statusChipCls(status) {
  if (status === "active") return "ok";
  if (status === "archived") return "p0";
  if (status === "closed") return "p1";
  return "";
}

function renderFieldMeta(meta) {
  const fidCell = byId("mg-fid");
  fidCell.textContent = meta.field_id_hex; fidCell.title = meta.field_id_hex;
  setText("mg-name", meta.name);
  const ni = byId("mg-name-input");
  if (ni && document.activeElement !== ni) ni.value = meta.name;
  const st = byId("mg-status"); clear(st);
  st.append(el("span", "chip " + statusChipCls(meta.status),
               STATUS_ZH[meta.status] || meta.status));
  byId("mg-created").textContent = absTime(meta.created_ms);
  byId("mg-changed").textContent = absTime(meta.status_changed_ms);
  const tr = byId("mg-transitions"); clear(tr);
  (TRANSITIONS[meta.status] || []).forEach(([target, label]) => {
    const b = el("button", "btn", label);
    b.addEventListener("click", () => patchField({ status: target }));
    tr.append(b);
  });
  show("mg-archived-note", meta.status === "archived");
  setText("mg-policy-current",
          "目前：" + (meta.peer_visibility === "staff_only" ? "僅 staff 可見" : "全部可見"));
  document.querySelectorAll("#mg-policy-card [data-visibility]").forEach((b) => {
    b.classList.toggle("primary", b.dataset.visibility === meta.peer_visibility);
  });
  const eu = byId("ecare-url");
  if (eu && document.activeElement !== eu) {
    eu.value = (meta.ecare && meta.ecare.base_url) || "";
  }
  const masked = meta.ecare && meta.ecare.api_key_masked;
  setText("ecare-current", "目前金鑰：" + (masked ? masked : "（未設定）"));
}

function renderRoster(rows) {
  const body = byId("roster-body"); clear(body);
  show("roster-empty", rows.length === 0);
  const isOwner = canManageField();   // archived → read-only even for the owner
  rows.forEach((r) => {
    const tr = el("tr");
    const who = el("td", "mono", trunc(r.anon8, 8)); who.title = r.anon8; tr.append(who);
    if (isOwner) {
      const rtd = el("td");
      const sel = el("select", "select roster-role-select");
      ["member", "staff"].forEach((role) => {
        const o = el("option", null, role); o.value = role;
        if (r.role === role) o.selected = true;
        sel.append(o);
      });
      rtd.append(sel); tr.append(rtd);
    } else {
      tr.append(el("td", null, r.role));
    }
    tr.append(timeCell(r.joined_ms));
    if (isOwner) {
      const ntd = el("td");
      const inp = el("input", "input roster-note-input");
      inp.value = r.note || ""; inp.maxLength = 200; inp.placeholder = "別名備註";
      ntd.append(inp); tr.append(ntd);
      const atd = el("td", "owner-only");
      const save = el("button", "btn", "更新");
      save.addEventListener("click", () => {
        const role = tr.querySelector(".roster-role-select").value;
        const note = tr.querySelector(".roster-note-input").value;
        patchRoster(r.anon8, { role: role, note: note });
      });
      atd.append(save); tr.append(atd);
    } else {
      tr.append(el("td", null, r.note || "—"));
    }
    body.append(tr);
  });
}

/* ── management mutations (owner; the API enforces role) ─────────────── */
async function patchField(body) {
  const g = fieldGuard();
  let meta;
  try { meta = await apiGet(apiBase(), { method: "PATCH", body }); }
  catch (e) { return; }
  if (guardStale(g)) return;         // switched away before the PATCH returned
  renderFieldMeta(meta);
  await refreshSessionField();      // status/name change → refresh switcher labels
}

async function patchRoster(anon8, body) {
  const g = fieldGuard();
  try { await apiGet(apiBase() + "/roster/" + anon8, { method: "PATCH", body }); }
  catch (e) { return; }
  if (guardStale(g)) return;   // switched away — do not re-load the new field off the old patch
  refreshManage();
}

byId("btn-name-save").addEventListener("click", () => {
  const v = byId("mg-name-input").value.trim();
  if (v.length < 1 || v.length > 80) return;
  patchField({ name: v });
});

document.querySelectorAll("#mg-policy-card [data-visibility]").forEach((b) => {
  b.addEventListener("click", () => patchField({ peer_visibility: b.dataset.visibility }));
});

byId("btn-ecare-save").addEventListener("click", () => {
  const url = byId("ecare-url").value.trim();
  const key = byId("ecare-key").value;
  if (url !== "" && !/^https:\/\//i.test(url)) {
    setText("ecare-current", "Base URL 需以 https 開頭，或留空。");
    return;
  }
  const body = { ecare_base_url: url === "" ? null : url };
  if (key !== "") body.ecare_api_key = key;   // empty ⇒ leave the key unchanged
  byId("ecare-key").value = "";                // never keep the key in the DOM
  patchField(body);
});

byId("btn-ecare-clear").addEventListener("click", () => {
  byId("ecare-key").value = "";
  patchField({ ecare_api_key: null });
});

/* ── staff-token rotation — CLI-only ──────────────────────────────────────
 * There is deliberately NO web control that rotates the staff token. A web
 * rotate would invalidate the old QR the instant it is pressed yet cannot hand
 * back a printable poster for the new one (the join secret has no HTTP read-back,
 * §12.4) — a destructive, useless button. Invite issuance and staff-token
 * rotation happen out-of-band via the CLI (`field-add` / `staff-token-rotate
 * --qr-out`), which writes the printable poster atomically at that moment. The
 * console shows only a static status line (index.html #mg-invite-status). The
 * frozen HTTP rotate endpoint still exists (contract) but is not called here.
 * (E6-follow-up-2 必修3.) */

/* expose utils (keeps the template contract: relTime / setConn / apiGet) */
window.IgniShell = { relTime, setConn, apiGet };
