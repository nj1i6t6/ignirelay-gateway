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

/* ── token storage ───────────────────────────────────────────────────── */
const TOKEN_KEY = "ig_admin_token";
function getToken() { return localStorage.getItem(TOKEN_KEY) || ""; }
function setToken(t) { localStorage.setItem(TOKEN_KEY, t); }
function clearToken() { localStorage.removeItem(TOKEN_KEY); }

/* ── API single entry point ──────────────────────────────────────────────
 * The ONLY place that calls fetch(). Attaches the Bearer token, maps 401 to a
 * token reset + re-login, and reports every success/failure to setConn().
 * options: { method, body (json-serialised), raw (return Response) }. */
async function apiGet(path, options = {}) {
  const opts = { method: options.method || "GET", headers: {} };
  const token = getToken();
  if (token) opts.headers["Authorization"] = "Bearer " + token;
  if (options.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (err) {
    setConn(false, lastOkMs);
    throw err;
  }
  if (res.status === 401) {
    clearToken();
    setConn(false, lastOkMs);
    showLogin(true);
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    setConn(false, lastOkMs);
    throw new Error("HTTP " + res.status);
  }
  lastOkMs = Date.now();
  setConn(true, lastOkMs);
  if (options.raw) return res;
  return res.json();
}

/* ── login overlay ───────────────────────────────────────────────────── */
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
  try {
    await apiGet("/api/sos/" + eventId + "/ack", { method: "POST", body: {} });
    acked.add(eventId);
    btn.disabled = true;
    btn.textContent = "已確認處理";
  } catch (e) { /* setConn / 401 already handled in apiGet */ }
}

/* Resolved SOS: derive from the events feed (same first_seen LWW key the API
 * uses for /api/sos/active) — a person whose latest SOS state is safe/unsafe. */
async function refreshResolved() {
  const host = byId("sos-resolved");
  let data;
  try {
    data = await apiGet("/api/events?type=SOS&limit=500");
  } catch (e) { return; }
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
  let data;
  try { data = await apiGet("/api/events?" + q.toString()); }
  catch (e) { return; }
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
  let d;
  try { d = await apiGet("/api/events/" + id); }
  catch (e) { return; }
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
  const path = kind === "csv" ? "/api/export.csv" : "/api/export.json";
  const name = kind === "csv" ? "ignirelay-events.csv" : "ignirelay-events.json";
  try {
    const res = await apiGet(path, { raw: true });
    const blob = await res.blob();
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
  if (!getToken() || document.hidden) return;
  let sos, nodes, presence, events24;
  try {
    [sos, nodes, presence, events24] = await Promise.all([
      apiGet("/api/sos/active"),
      apiGet("/api/nodes"),
      apiGet("/api/presence"),
      apiGet("/api/events?since_ms=" + (Date.now() - 86400000) + "&limit=1"),
    ]);
  } catch (e) { return; }       // 401 / network already surfaced via apiGet
  renderKpis(sos, nodes, presence, events24);
  if (activePanel === "sos") { renderSosActive(sos.active); await refreshResolved(); }
  else if (activePanel === "nodes") renderNodes(nodes.nodes);
  else if (activePanel === "presence") renderPresence(presence.presence);
  else if (activePanel === "events") await refreshEvents();
}

/* version label (health needs no token, so this works pre-login too). */
async function loadVersion() {
  try { const h = await apiGet("/api/health"); setText("ver", h.version || "v—"); }
  catch (e) { /* leave placeholder */ }
}

/* ── boot ─────────────────────────────────────────────────────────────── */
loadVersion();
if (getToken()) { refresh(); } else { showLogin(false); }
setInterval(refresh, POLL_MS);

/* expose utils (keeps the template contract: relTime / setConn / apiGet) */
window.IgniShell = { relTime, setConn, apiGet };
