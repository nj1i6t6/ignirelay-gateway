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

---

## [2026-06-27] B4 — Gateway 升級：真驗證 + 真封包 DONE — 執行者：Claude（主理 AI session）

- repo/commit: ignirelay-gateway code `aa70db5`（`[B4] gateway verifies real LORA-WIRE frames`）／本 STATUS commit。
  lab E2E glue 同刀於 lab repo `ffd79dc`（`[B4] lab gateway_cli E2E sends real LoRa frames`）。
- 前置: B1 契約包凍結（App `f207194`）、B2/B3 lab 真位元組（lab `4cc1e5f`/`00a480b`）。
  Owner 已接受 B2/B3 G13 環境偏差（Python 3.14.1 用 `cryptography==47.0.0`）——本刀 **gateway 端不引入任何第三方依賴**（純 stdlib `hashlib`/`hmac`），故與該偏差無關。

### 交付
- `ignirelay_gateway/wire.py`（新）：**vendored** LORA-WIRE v1 codec，不跨 repo import。檔頭註明
  來源＝`ignirelay-lab @ 00a480b`（B3 `wire/lora_v1.py`+`keys.py`+`compact.py`）、spec＝
  `lora_wire_v1.md` rev `lora-wire-v1-1`、由 `tests/test_lora_vectors.py` 對 App vectors 逐筆鎖位元一致。
  含：CRC-16/CCITT-FALSE、**stdlib HKDF-SHA256**（空 salt，重現 frozen corpus `lora_mac_key`）、
  `lora_mac8`、`verify_lora_frame` §8 全管線（結構→CRC→MAC〔常數時間〕→ttl→hlc-window→去重）、
  `encode/reencode`（vectors round-trip）、§5 緊湊 payload decode（loc13/PRESENCE/SOS/CHECKPOINT/
  HEARTBEAT/HAZARD）、§8.1 reason→gateway status 映射、`LoraField`（secret→field_id/field_tag/key）。
  **OD-2**：gateway 只驗 LoRa 場域 HMAC + src_node 出處，**不**驗 Ed25519 作者簽章（簽章不上 LoRa），
  故無需 crypto 依賴。
- `ignirelay_gateway/config.py`（新）：`gateway_config.json {field_secrets_b64, admin_token, db_path}`，
  **gitignored**（G14）。`config-init` 產生隨機 `admin_token`（`secrets.token_urlsafe(32)`）+ **空** field
  secrets（場域 secret 由 provisioning 帶入），**production code 零 hardcode token/secret**。
- `ignirelay_gateway/db.py`：`events` 加 `anon8`/`safety_state`/`lat_1e7`/`lng_1e7`/`acc_m`（自 §5 緊湊
  payload 解出，供 C 階段直接查）；冪等 `migrate()`（events guarded ALTER；packet_logs 由 placeholder
  `raw_json` 形改建為 `raw_frame_hex` 真幀形）；`ingest_frame` 驗證+分類 store/dedupe/ack/drop；
  **驗證失敗的幀只進 `packet_logs`，永不 upsert `events`**；誠實多跳重複＝dedupe（canonical 1 筆、
  routes 多筆），**非**安全失敗（gateway 去重靠 events PK，不在 ingest 用 in-frame replay ring）。
- `ignirelay_gateway/cli.py`：`config-init`/`init`/`ingest --config`/`export`/`list`/`demo`；ingest 輸出
  `by_action` + `by_security_check_status` 統計。
- `fake_packets/*.jsonl`：改為**真幀**（自 frozen vectors 衍生）；新 `negative_frames.jsonl`（mac_fail/
  crc_fail/expired/replayed 各 1）。
- tests（GATE-GW 26 條）：`test_lora_vectors`（App vectors 全 62 筆逐筆過）、`test_gateway_ingest`
  （解碼欄位 + ≥4 負樣本永不 upsert + dedupe + 混流红线）、`test_gateway_dedupe`（自 placeholder API
  升級為真幀，G3a）、`test_migration`（pre-B4 DB 就地升級）。
- `README.md`/`SETUP.md`/`.gitignore` 同步（`.gitignore` 加 `gateway_config.json`）。

### security_check_status 映射（§8.1 reason → gateway schema，字面對齊 B1/B3）
| §8.1 drop_reason | security_check_status |
|---|---|
| （None=accepted） | `ok` |
| `mac-mismatch` | `mac_fail` |
| `crc-mismatch` | `crc_fail` |
| `ttl-expired` | `expired` |
| `replay-window` / `replay-duplicate` | `replayed` |
| `truncated`/`unknown-version`/`unknown-ptype`/`length-mismatch`/`payload-too-long`/invalid-hex | `malformed` |
| 未託管 field_tag（無法驗 HMAC） | `no_field` |

### DoD / gates（G17 原樣指令 + exit code + 輸出）
- **D1 placeholder grep = 0**：原樣 `grep -rn "TODO_CONTRACT\|security_placeholder\|PLACEHOLDER" ignirelay_gateway/`
  → **無輸出，grep_exit=1（1=clean/no-match）**。
- **D2 GATE-GW 綠且 ≥10 測試（含 ≥4 負樣本）**：原樣 `python -m unittest discover -s tests`（於 ignirelay-gateway）
  → **exit 0**，`Ran 26 tests ... OK`（≥10 ✓）。負樣本安全案：`mac_fail`、`crc_fail`、`expired`、
  `replayed`（≥4 ✓）+ `no_field`、`malformed`(invalid-hex/truncated)。輸出末：
  ```
  ----------------------------------------------------------------------
  Ran 26 tests in 0.053s

  OK
  [B4] lora negative frames: 11

  [B4] lora positive frames: 51 (event=45, ack=6)
  [B4] lora total vectors: 62
  ```
- **D3 lab `gateway_cli` E2E 端到端綠（真幀進、canonical 一筆、routes 多筆、重複 frame 不造成 duplicate
  canonical）**：原樣 `python -m ignirelay_lab.cli --all`（於 ignirelay-lab）→ **exit 0**，9/9 PASS：
  ```
  === GATE-SCEN ===
    [PASS] busy_sos: sos_delivery=ok delivered=2
    [PASS] duplicate_storm_10_nodes: canonical=1 (10 relays) dedupe=ok
    [PASS] expired_event: delivered=0 expired-rejected=logged
    [PASS] gateway_cli: delivered=2 sos=ok
    [PASS] gateway_reboot: canonical=1 (sqlite dedupe across restart)
    [PASS] loss_20: sos_delivery=100% delivered=2
    [PASS] node_reboot: delivered=1 replay-duplicate=logged
    [PASS] normal: delivered=2 sos=ok
    [PASS] replayed_valid_packet: delivered=1 replay-duplicate=logged
  scenarios: 9  pass: 9  fail: 0
  ```
  真幀進 gateway 之 DB 證據（gateway 在子程序中以真 `--config` field secret 重新驗 mac8/crc16/ttl）：
  ```
  gateway_cli:    events=2 routes=2 packet_logs=2 (status ok=2)   # presence + sos，2 canonical
  gateway_reboot: events=1 routes=2 packet_logs=2 (status ok=2)   # 同 event_id 跨重啟 → 1 canonical、2 routes
  ```
- **D4 vectors 全過（與 B2 同口徑，總數 ≥50）**：`test_lora_vectors` 讀
  `IgniRelay/docs/specs/lora_wire_v1_vectors.json`，正樣本 51 全 verify + decode→re-encode 位元一致、
  mac8/crc16 trailer 重算相符；負樣本 11 全以宣告 §8.1 reason 拒；總 **62 ≥ 50** ✓；HKDF 重現 corpus
  `lora_mac_key`、CRC `"123456789"→0x29B1`。

### 範圍紀律 / 紅線
- **App repo 全程 CLEAN**（`git status --short` 空）——未改 frozen contracts、未重生/手寫 corpus 或 vectors。
- 驗證失敗的幀 **0 筆** upsert `events`（`test_gateway_ingest` 4+ 負樣本 + 混流測試逐條斷言）。
- production code 無 hardcode token/secret；secret 僅以 base64 入 gitignored config / 測試明標 TEST-ONLY。
- `wire.py` 為 **vendored 複本**，gateway runtime **未** import lab 套件（檔頭註來源 + vectors 鎖一致）。
- 未降測試門檻、未 skip、未移除既有情境（9 情境不減；舊 dedupe 測試升級非刪除）。
- 僅做 B4——**未動 gateway↔Stage C/B5/B6**，**未宣稱 Stage B DONE / STAGE-B-EXIT**。

### deviations
- gateway 端 **零新依賴**（純 stdlib），與 B2/B3 的 G13 `cryptography` 偏差無涉。其餘無偏差。

### caveat / next
- B4 為純模擬端到端（lab 真幀 → gateway 真驗證）；尚無真 LoRa 硬體（Stage D）。
- 下一棒：**B5（Zephyr/NCS 環境，ENV-GATE）／B6（field-node 真實作）**——本刀未開工。

---

## [2026-06-29] C1 — LAN HTTP API v1 規格凍結 READY FOR OWNER REVIEW — 執行者：Claude（施工 AI，Owner 授權 C1）

- repo/commit: ignirelay-gateway code `8afe99b`（`[C1] freeze LAN HTTP API v1 contract`）／本 STATUS commit。
- 前置: B4 DONE（`aa70db5`，真 LORA-WIRE 幀 ingest + SQLite schema）。
- 任務性質: **僅 C1（規格凍結）**——docs-only，零 server code、零 webapp 改動、零 B4 schema/安全語意改動。
- 交付: `docs/API_V1.md`（contract rev `gateway-api-v1-1`）。MASTER_EXECUTION_PLAN 附錄 B「`docs/API_V1.md`（gateway repo）C1 產出後凍結」就位，待 Owner/Codex 簽核後正式 G6 凍結。

### API_V1.md 摘要
- Base `http://<gateway-host>:8088`；靜態 web 在 `/`（沿用凍結 `webapp/`），API 在 `/api/*`。
- 驗證：`Authorization: Bearer <admin_token>`（來源 gitignored `gateway_config.json`，常數時間比對、不入 log）；
  `/api/health` 與靜態資產免 token；其餘 `/api/*` 缺/錯 token 一律 `401 {"error":"unauthorized"}`。
- 慣例（§3）：時間一律 epoch ms（`*_ms`；B4 存 ISO-8601 UTC，API 層序列化時轉換，不改 DB）；座標 `lat_1e7/lng_1e7` 整數（÷1e7 得度）；缺值一律 `null`，**禁止偽造座標/時間/身分**（Owner 紅線）；JSON `application/json; charset=utf-8`。
- 錯誤模型（§5）：`{"error":<code>,"detail"?}`；`400 bad_request`／`401 unauthorized`／`404 not_found`／`405 method_not_allowed`／`500 internal`。
- 分頁/篩選（§6）：`since_ms`(>，增量輪詢)／`type`／`priority`／`limit`(1..500，預設 100)／`offset`(≥0)；list 回 `{<key>:[...],total}`，`total`＝套用 limit/offset 前的全集數。
- 端點（§8，每個含 auth/params/response schema/error/與 B4 DB 欄位對應/排序+分頁/範例 req+resp）：
  `GET /api/health`、`GET /api/events`、`GET /api/events/{id}`（+routes[]+packets[]）、`GET /api/sos/active`（anon8 LWW，safety∈{injured(3),trapped(4)}）、`POST /api/sos/{id}/ack`（寫新增 `sos_acks` 稽核表，不上 wire）、`GET /api/presence`、`GET /api/nodes`（HEARTBEAT 衍生 + `stale`）、`GET /api/export.csv`、`GET /api/export.json`。
- 列舉表（§7）：event_type／priority／safety_state／security_check_status 字面值對齊 `wire.py`＋App `SafetyState`；新增 additive `sos_acks` 表 schema（C2 建立，不動 B4 三表）。
- 雲端孿生前向相容（§9）：response/error schema 兩形態共用；LAN 路徑 `/api/<resource>` 無前綴＝本閘道唯一場域；Stage E 以 `/api/v1/fields/{field_id_hex}/...` **路徑前綴**擴充（已保留、C2 禁用）；**v1 不定義也不接受任何 field/scope query 參數**（field 語意不藏進 query）。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1（C1 DoD：文件無 TBD/TODO_CONTRACT/PLACEHOLDER）**：原樣
  `grep -n "TBD\|TODO_CONTRACT\|PLACEHOLDER" docs/API_V1.md` → **無輸出，grep_exit=1（1=clean/no-match）**。
  （另掃 `grep -nE "TODO|FIXME|XXX" docs/API_V1.md` → 無輸出，exit 1。）
- **V2（GATE-GW 維持綠；docs-only 不影響）**：原樣 `python -m unittest discover -s tests` → **exit 0**：
  ```
  ----------------------------------------------------------------------
  Ran 26 tests in 0.060s

  OK
  [B4] lora negative frames: 11

  [B4] lora positive frames: 51 (event=45, ack=6)
  [B4] lora total vectors: 62
  ```

### deviations / 已知限制（§10，已書面記錄供 Owner/Codex 審；皆 API 層可解，無一需 BLOCKED）
- **D-1 時間單位**：B4 `events.first_seen_at/last_seen_at` 等為 ISO-8601 UTC 文字；API 對外一律 epoch ms，於序列化時轉換（`round(fromisoformat().timestamp()*1000)`）。**不改任何 DB 欄位或 B4 資料語意**；B4 CLI `export` 之 ISO 輸出維持不變，API 之 export（§8.8/8.9）用 epoch ms 與 JSON API 一致。
- **D-2 `/api/sos/active` LWW 排序鍵**：B4 `events` schema **未持久化作者 HLC**（無 `hlc_ms` 欄、`replay_epoch` 為 NULL），故 active 判定以 gateway 收幀時間 `first_seen_at` 為 LWW 鍵。單閘道 LAN 視圖足夠；若日後需作者-HLC 排序＝B4 schema 變更（走 G6）+ 本契約 rev bump，**不在 C1 自行加欄位**。
- **D-3 節點 stale**：B4 無節點註冊表/心跳節律；`/api/nodes` 的 `stale` 由 gateway config 常數（`node_heartbeat_interval_ms` 預設 300000、`node_stale_factor` 預設 3 ⇒ 15 分）計算＝營運參數，非 wire 契約。
- **D-4 `raw_frame_hex` 於 `/api/events/{id}` packets 揭露**：為已驗證 LORA-WIRE 幀位元（含 mac8 但**無金鑰素材**；`lora_mac_key`/`field_join_secret` 不入幀），對已驗證 admin 揭露安全且利於除錯；secret 仍僅在 gitignored config（G14）。
- **D-5 `expires_at_ms`/`replay_epoch` v1 恆 `null`**：B4 未填，API 原樣呈現、不臆造。

### 範圍紀律 / 紅線（全數遵守）
- **未實作 API server**（無 FastAPI/uvicorn code）——屬 C2。
- **未改 webapp**——屬 C3。
- **未改 App frozen contracts / B1 vectors / LORA-WIRE / provisioning / lab / field-node**；App repo 全程未觸碰。
- **未新增 Stage E 雲端端點**——僅 forward-compatible 設計。
- production code 無 hardcode token/secret；token 來源 gitignored config。
- **未宣稱 Stage C DONE / STAGE-C-EXIT**；C2/C3 未開工。
- C1 與 B4 gateway schema/security 結果**無衝突需 BLOCKED**（§10 五點皆 API 層解，未改 B4 契約或資料語意）。

### next
- 等 Owner/Codex 審查 `docs/API_V1.md`。通過後：附錄 B 正式 G6 凍結本檔 → 才放 **C2（API server 實作）**。
- 施工 AI **不自行開 C2**（Owner 規則）。
