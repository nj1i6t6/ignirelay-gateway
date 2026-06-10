/* 烽傳 IgniRelay 管理台 — shell behaviors (DL template).
 * Spec: IgniRelay/docs/DESIGN_LANGUAGE.md.
 *
 * C3 contract:
 *   - Keep tab switching / clock / relTime as-is.
 *   - Wire data through apiGet() ONLY (single fetch path -> single place to
 *     attach the Bearer token and connection-state handling).
 *   - Replace every [data-sample] node with rendered API data, then delete
 *     the sample markup (gate: grep data-sample == 0).
 *   - No color literals in this file; classes from app.css only.
 */
"use strict";

/* ── tabs ─────────────────────────────────────────────────────────────── */
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById("panel-" + tab.dataset.panel).classList.add("active");
  });
});

/* ── clock ────────────────────────────────────────────────────────────── */
function tickClock() {
  const el = document.getElementById("clock");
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

/* ── connection state (appbar dot) ───────────────────────────────────── */
function setConn(ok, lastOkMs) {
  const el = document.getElementById("conn");
  if (!el) return;
  el.innerHTML = "";
  const dot = document.createElement("span");
  dot.className = "dot " + (ok ? "ok" : "sos");
  const label = document.createElement("span");
  label.className = "sub";
  label.textContent = ok
    ? "已連線"
    : "失聯（最後成功 " + (lastOkMs ? relTime(lastOkMs) : "—") + "）";
  el.append(dot, label);
}

/* ── API single entry point ───────────────────────────────────────────
 * C3-WIRE: implement token prompt (localStorage), Bearer header, 401
 * handling (clear token + re-prompt), and since_ms incremental polling
 * loops that call setConn() on success/failure. Until wired, this throws
 * so nothing can silently pretend to be live. */
async function apiGet(_path) {
  throw new Error("C3-WIRE: API not wired yet (see MASTER_EXECUTION_PLAN C2/C3)");
}

/* sample-only buttons: make it obvious nothing is wired */
document.querySelectorAll("[data-act]").forEach((btn) => {
  btn.addEventListener("click", () => {
    console.warn("C3-WIRE: action '" + btn.dataset.act + "' not wired yet");
  });
});

/* expose utils for C3 modules */
window.IgniShell = { relTime, setConn, apiGet };
