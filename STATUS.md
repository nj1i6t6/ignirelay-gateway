# Status

## Completed

- Created Gateway fake receiver prototype.
- Added SQLite schema for `events`, `event_routes`, and `packet_logs`.
- Added `event_id` dedupe for canonical events.
- Preserved repeated route/log records for duplicate forwarding.
- Added placeholder columns/checkpoints for expiry, replay epoch, and security
  validation status without defining the final security contract.
- Added JSON and CSV export commands.
- Added fake packet fixtures and integration tests from JSONL ingest to SQLite
  and CSV/JSON export.

## Incomplete

- No real LoRa receiver.
- No web UI/API server yet; CLI is the current testable surface.
- No PDF export.
- No final App-to-Node/Gateway packet schema.
- Expired/replay handling is a placeholder checkpoint, not final validation.

## Blockers

- Gateway packet contract is not frozen.
- Radio profile and security/MAC validation are not frozen.
- App-to-Node EventEnvelope/GATT contract remains outside this repo.

## Next Steps

- Wire more lab scenarios into gateway CLI integration.
- Replace placeholder replay/expired checks after contract freeze.
- Add a local read-only event API when CLI behavior stabilizes.

## App-to-Node Contract Dependency

Yes. Imported fake packets are JSON placeholders, not final wire or GATT
payloads. The schema preserves room for future MAC/checksum fields via raw
packet logs.

---

## [2026-06-10] DL（設計語言範本）DONE — 執行者：Claude（主理 AI）

- repo/commit: ignirelay-gateway @（見本 commit）
- 交付: `webapp/` 殼與設計系統 — `tokens.css`（唯一色彩來源，值對齊 App
  IgniPalette dark）、`app.css`（appbar/kpi/tabs/card/sos-card/chip/table/btn）、
  `index.html`（版面殼 + SOS 看板完成例，sample 資料以 data-sample 標記）、
  `app.js`（tab/clock/relTime/setConn；apiGet 刻意 throw 待 C2/C3 接線）、
  `DESIGN_README.md`（接手 AGENT 第一頁守則）。
- 規範本體: `IgniRelay/docs/DESIGN_LANGUAGE.md` v1.0（凍結，G6 管制）。
- gates（DESIGN_LANGUAGE §6，全數通過）: gradient=0、CDN=0、外部 URL=0、
  index.html/app.js/app.css 色字面值=0、emoji 掃描 clean。
- C2/C3 約束: 殼不得重做；data-sample 結案時須為 0；資料一律走 apiGet()。
