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

> **C1 後續**：Owner/Codex 已簽核 C1（2026-06-29），`docs/API_V1.md` rev `gateway-api-v1-1` 視為凍結；C2 未修改此檔。

---

## [2026-06-29] C2 — LAN HTTP API server 實作 DONE — 執行者：Claude（施工 AI，Owner 授權 C2）

- repo/commit: ignirelay-gateway code `9a8a29b`（`[C2] implement LAN HTTP API server`）／本 STATUS commit。
- 前置: C1 DONE + Owner/Codex 簽核（`docs/API_V1.md` rev `gateway-api-v1-1` 凍結，未改）。
- 任務性質: **僅 C2（API server 實作）**——未開 C3（webapp 未改）、未開 C4、未宣稱 Stage C DONE / STAGE-C-EXIT。

### 交付
- `ignirelay_gateway/api.py`（新）：FastAPI app。auth dependency（`Authorization: Bearer`，常數時間 `hmac.compare_digest`，token 來源 gitignored `gateway_config.json`，不入 log，未配置 token＝fail-closed 全 401）；9 端點全實作；靜態 `webapp/` 服務於 `/`；§5 `{error,detail}` envelope（400/401/404/405/500）；unknown `/api/*`→404、wrong-method→405（含 `Allow`）；每請求開/關獨立 sqlite 連線（threadpool 安全）；`default_response_class` 強制 `application/json; charset=utf-8`；`docs_url/redoc_url/openapi_url=None`（§2 只服務 static+api）。
- `ignirelay_gateway/apistore.py`（新）：純資料/聚合層（不 import FastAPI，可獨立單測）。`iso_to_ms`（ISO-8601→epoch ms，§3.1）；event 物件映射；**sos_active LWW**（per anon8 用 gateway 收幀時間 `first_seen_at`，injured(3)/trapped(4) active、後續 safe 解除）；presence/nodes 聚合；CSV/JSON export；**additive idempotent `sos_acks` migration**（ack 稽核、不上 wire、不動 B4 三表）。
- `ignirelay_gateway/config.py`（改，additive）：新增 API 調校欄位 `node_heartbeat_interval_ms`(300000)/`node_stale_factor`(3)/`events_default_limit`(100)/`events_max_limit`(500)；`from_dict` 以預設值讀取（pre-C2 config 照常載入），`to_dict` 一併輸出（config-init 自動帶預設、不旋轉既有 token）。
- `requirements.txt`（新）：`fastapi==0.111.1`／`uvicorn[standard]==0.30.6`／`httpx==0.27.2`（附錄 F 白名單；於 Python 3.14.1 以 cp314 wheel 安裝、落在 0.111.x/0.30.x/0.27.x 範圍內）。
- `tests/test_api.py`（新）：36 個 FastAPI TestClient 案例。
- `README.md`/`SETUP.md`（改）：C2 安裝（`pip install -r requirements.txt`）＋啟動（`uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088`）說明。

### DoD（master plan §7 C2）
- **D1 全端點實作**：health／events（since_ms/type/priority/limit/offset）／events/{id}（+routes[]+packets[]）／sos/active／sos/{id}/ack／presence／nodes／export.csv／export.json。
- **D2 靜態 web 200**：`/`＋`/app.js`/`/app.css`/`/tokens.css`/`/index.html` 皆 200（`test_static_index_and_assets`）。
- **D3 Auth**：health＋static 免 token；其餘 `/api/*` 必 Bearer；缺/錯/格式錯→401 `{"error":"unauthorized"}`（`AuthTests` 5 案）。
- **D4 只讀 B4、零重算安全欄位**：API 僅讀 events/event_routes/packet_logs，passthrough `security_check_status`/`security_check_reason`（`test_real_detail_has_route_and_packet` 斷言 `ok`）；未改 B4 三表語意。
- **D5 sos_acks additive**：idempotent migration，POST ack 寫稽核列（`test_ack_writes_row_201` 驗 DB 落列）。
- **D6 時間 epoch ms**：DB ISO→API epoch ms（所有 `*_ms` 欄位斷言 int）。
- **D7 sos/active LWW**：trapped+injured active、後續 SAFE 解除、ordering trapped→injured（`test_active_lww_trapped_and_injured_only`）。
- **D8 邊界 400**：limit>500／limit<1／offset<0／since_ms 非整數／unknown type→400（`EventsTests`）。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 GATE-GW**：原樣 `python -m unittest discover -s tests` → **exit 0**：
  ```
  Ran 62 tests in 2.057s

  OK
  [B4] lora negative frames: 11

  [B4] lora positive frames: 51 (event=45, ack=6)
  [B4] lora total vectors: 62
  ```
  62 = 26（B4 既有，未動）+ **36（新 C2 API 測試，≥15 ✓）**。
- **V2 uvicorn 啟動證據**：原樣命令 `uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088`（以子程序執行、自動關閉）→ exit 0：
  ```
  INFO:     Started server process [5716]
  INFO:     Application startup complete.
  INFO:     Uvicorn running on http://0.0.0.0:8088 (Press CTRL+C to quit)
  GET /api/health (no token)   -> 200 {"status":"ok","version":"v1","now_ms":...}
  GET /api/events (no token)   -> 401 {"error":"unauthorized"}
  GET /api/events (Bearer tok) -> 200 {"events":[...],"total":...}
  ```
- **V3 無 hardcoded token/secret（production code）**：原樣
  `grep -rniE "token *= *['\"][A-Za-z0-9._-]{8,}|secret *= *['\"][A-Za-z0-9+/]{8,}|password|api[_-]?key *=" ignirelay_gateway/`
  → **無輸出，exit 1（clean）**。測試 token `test-admin-token-do-not-ship` 明標 TEST-ONLY、僅在 `tests/`。
- **V4 frozen 檔未改 / sibling 未碰**：`docs/API_V1.md` 不在本刀 diff；`git -C IgniRelay status --short`、lab、field-node 皆空（clean）。

### 範圍紀律 / 紅線（全數遵守）
- **未改 `docs/API_V1.md`**（C1 凍結，rev `gateway-api-v1-1`）。
- **未改 `webapp/`**（C3 才接 UI；`apiGet()` 仍刻意 throw、data-sample 仍在＝C3 負責）。
- **未改 App frozen contracts / B1 vectors / LORA-WIRE / provisioning / lab / field-node**——三 repo `git status` 皆 clean。
- **未新增 Stage E 雲端端點**；LAN 路徑無 field 前綴、無 field/scope query 參數（forward-compat 保留 `/api/v1/fields/{field_id_hex}/...`）。
- production code 無 hardcode token/secret；`gateway_config.json`/`data/` 維持 gitignored、未提交。
- 未降測試門檻、未 skip、未移除既有 26 個 B4 測試（全數續綠）。

### deviations
- **無依賴版本偏差**：fastapi/uvicorn/httpx 以附錄 F 範圍內版本（0.111.1/0.30.6/0.27.2）在 Python 3.14.1 安裝成功（cp314 wheel）。與 B2/B3 的 `cryptography` 偏差不同——本刀無需版本偏差。
- **upstream caveat（非偏差、不影響）**：fastapi/starlette 在 Python 3.14 觸發 `asyncio.iscoroutinefunction` DeprecationWarning（上游程式碼），測試全綠 exit 0、功能不受影響；未以 filterwarnings 遮蔽（保持誠實）。

### caveat / next
- C2 為純本機 LAN API（TestClient + 本機 uvicorn 驗證）；跨機瀏覽器實連屬 C5 USER-GATE。
- 下一棒＝**Owner/Codex 審查 C2**；通過後才放 **C3（webapp 接線）**。施工 AI **不自行開 C3/C4**，未宣稱 Stage C Exit。

---

## [2026-06-29] C2 follow-up — API auth edge + deterministic aggregations DONE — 執行者：Claude（施工 AI，Owner/Codex 授權的 C2 補件）

- repo/commit: ignirelay-gateway code `bc72053`（`[C2-fix] tighten API auth edge cases and deterministic aggregations`）／本 STATUS commit。
- 前置: C2 DONE（`9a8a29b`）。Codex 審查 C2 後要求**先完成本 follow-up 才放 C3**。
- 任務性質: **僅 C2 補件**——未改 `docs/API_V1.md`（C1 凍結 `gateway-api-v1-1`）、未改 `webapp/`、未碰 App/lab/field-node、未動 B1 frozen contracts；未開 C3。
- 改動檔（3）：`ignirelay_gateway/api.py`、`ignirelay_gateway/apistore.py`、`tests/test_api.py`。

### 修正 1 — `/api/*` auth edge（api.py）
- **問題**：未知 `/api/...` 路徑會落到 static catch-all、錯 method 會落到 partial route match，兩者在**無 token 檢查**下直接回 404/405。C1 §4 / C7 baseline 要求 `/api/health` 以外的 `/api/*` 無/錯/格式錯 token 一律 `401`。資料不外洩，但會卡住 C7「`/api/*` 無 token 全 401」自動測試。
- **修法**：新增 routing 前的 `_api_auth_gate` HTTP middleware，gate 整個 `/api/*` 命名空間（含裸 `/api`，排除 `/api/health`）：
  - 缺 / 錯 / malformed Bearer → `401 {"error":"unauthorized"}`，**不論 endpoint 是否存在、不論 method 是否正確**（token 檢查先於 routing）。
  - token 正確且未知 `/api/...` → `404 {"error":"not_found"}`。
  - token 正確且 method 錯（例 `POST /api/events`）→ `405 {"error":"method_not_allowed"}` 並保留 `Allow` header。
  - middleware 直接回 `_error_response`（中介層拋出的例外不經 app exception handler，故不在此 raise）。
  - `require_token` 重構為共用 `_token_valid`，仍掛在已知端點上（defence in depth）；已知端點既有行為**不退化**。
- 靜態 `/`、`/app.js`、`/app.css`、`/tokens.css`、`/index.html` 維持免 token（非 `/api/*`，middleware 放行）。

### 修正 2 — deterministic tie-break（apistore.py，對齊 API_V1.md §8.6/§8.7）
- **問題**：`presence()` / `nodes()` 的「最新」原本只比 `last_seen_at`（嚴格 `>`），同時間時依 SQLite 掃描（插入）順序決定 winner＝**順序相依、非確定**。契約寫「by `last_seen_at`, tie-break `event_id`」。
- **修法**：以 `(last_seen_ms, event_id)` tuple 為鍵比較，**較大 event_id 勝出**（對齊 API 其餘 hex 穩定排序）、與插入順序無關。`presence()` 的 `last_node`／`battery`（最新 PRESENCE）／location（最新含座標事件）三個子判定一致採用同一 tuple 鍵；`nodes()` 最新 HEARTBEAT 同理。`last_seen_ms` 仍＝該人全集 max（event_id 僅作平手鍵，不改 max 值）。
- 契約未明訂平手方向＝確定性即合規；本刀選「較大 event_id 勝」並於 code 註解＋本 STATUS 載明（未改凍結契約）。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 GATE-GW**：原樣 `python -m unittest discover -s tests` → **exit 0**：
  ```
  Ran 73 tests in 3.609s

  OK
  [B4] lora negative frames: 11

  [B4] lora positive frames: 51 (event=45, ack=6)
  [B4] lora total vectors: 62
  ```
  73 = 62（既有，全數續綠）+ **11 新**（`ApiAuthEdgeTests`×8、`TieBreakTests`×3）。C2 API 測試由 36 → **47（≥15 ✓）**。
- **V2 live uvicorn 邊界證據**（真 ASGI，非僅 TestClient；`uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088` 子程序）：
  ```
  GET  /api/does-not-exist  no-token    -> 401 {"error":"unauthorized"}
  GET  /api/does-not-exist  wrong-token -> 401 {"error":"unauthorized"}
  GET  /api/does-not-exist  valid-token -> 404 {"error":"not_found"}
  GET  /api                 no-token    -> 401 {"error":"unauthorized"}
  POST /api/events          no-token    -> 401 {"error":"unauthorized"}
  POST /api/events          valid-token -> 405 {"error":"method_not_allowed"}  Allow=GET
  ```
- **V3 無 hardcoded token/secret（production code）**：`ignirelay_gateway/` 內無 `token=/secret=` 字面量、無 `test-admin-token-do-not-ship`（測試 token 僅在 `tests/`）。
- **V4 範圍**：gateway `git status --short` 僅 `api.py`/`apistore.py`/`tests/test_api.py`；`docs/API_V1.md` 與 `webapp/` **不在 diff**；App/lab/field-node `git status` 皆 clean。

### deviations
- **無**。無依賴變更（未動 requirements.txt）、無契約變更、無 BLOCKED。
- upstream caveat 同 C2：fastapi/starlette 在 Python 3.14 觸發 `asyncio.iscoroutinefunction` DeprecationWarning（不影響、exit 0、未遮蔽）。

### caveat / next
- 下一棒＝**Owner/Codex 複審本 follow-up**；通過後才放 **C3（webapp 接線）**。施工 AI **不自行開 C3/C4**，未宣稱 Stage C Exit。

---

## [2026-06-29] C3 — Web UI 接線 START — 執行者：Claude（施工 AI，Owner 授權 C3，C1+C2+C2-fix 已簽核）

- 前置: C1（`docs/API_V1.md` rev `gateway-api-v1-1` 凍結）+ C2（`9a8a29b`）+ C2-fix（`bc72053`）皆 DONE + Owner/Codex 簽核。
- **開工聲明（DESIGN_README 必要項）**：**已讀 `IgniRelay/docs/DESIGN_LANGUAGE.md` 全文（尤其 §3 Web 規則 / §5 禁用清單 / §6 enforcement gates）與 `ignirelay-gateway/webapp/DESIGN_README.md` 全文。** 確認：殼（appbar/kpis/tabs/panel）為凍結範本不得重做；`tokens.css` 為唯一色彩來源、`index.html`/`app.js` 禁 hex/rgb、`app.css` 僅 `var(--ig-*)`；SOS 看板為完成例，接線後 `data-sample` 全數移除；資料一律經 `app.js` 單一 `apiGet()`；§6 gates 視同 DoD。
- 任務範圍: **僅 C3（在既有範本上接線）**——不開 C4/C5/C7、不宣稱 Stage C DONE / STAGE-C-EXIT。
- 將改: `webapp/index.html`（移除 data-sample、依完成例鋪 events/presence/nodes panel、加 token 登入與事件詳情 overlay）、`webapp/app.js`（實作 `apiGet()` token/401/setConn、3 秒輪詢、各頁籤 render、ack/匯出）、`webapp/app.css`（新增 overlay/filter/pager/table 樣式，僅 `var(--ig-*)`）。**不改** `tokens.css`、`docs/API_V1.md`、`api.py`、`apistore.py`、App/lab/field-node。
- 結束時補 C3 DONE 條目（含 commit hash、§6 gates 輸出、TestClient/headless 證據）。

---

## [2026-06-29] C3 — Web UI 接線 DONE — 執行者：Claude（施工 AI，Owner 授權 C3）

- repo/commit: ignirelay-gateway code `d1b6a3b`（`[C3] wire LAN web dashboard to API`）／本 STATUS commit；開工聲明 `a86f3b2`（C3 START，已讀設計文件）。
- 任務性質: **僅 C3（在凍結 DL 範本上接線）**——殼未重做、未改 `tokens.css`/`docs/API_V1.md`/`api.py`/`apistore.py`、未碰 App/lab/field-node；**未開 C4/C5/C7，未宣稱 Stage C DONE / STAGE-C-EXIT**。
- 改動檔（4）：`webapp/index.html`、`webapp/app.js`、`webapp/app.css`（皆改）、`tests/test_webapp.py`（新）。

### 交付（對齊 §7 C3 七頁籤 + DESIGN_LANGUAGE §3）
- **單一資料路徑**：`app.js` 的 `apiGet()` 為唯一 `fetch()` 呼叫點——Bearer token（localStorage `ig_admin_token`）、401→清 token+重新要求登入、每次成功/失敗都 `setConn()`。POST（ack）與匯出 blob 皆走同一函式（`{method}`/`{raw}` 選項）；範本的刻意 `throw` 已移除（不假回傳）。
- **token 登入**：首次無 token→登入 overlay；輸入存 localStorage；401→清除並重開 overlay 顯示錯誤。
- **KPI 列（3 秒輪詢）**：活躍 SOS（`/api/sos/active.total`）/ 24h 事件（`/api/events?since_ms=now-24h` 的 total）/ 在場人員（`/api/presence.total`）/ 節點在線（`!stale` 計數 / 總數）。
- **SOS 看板**：active 紅（trapped）/黃（injured）卡（anon8、最後可信位置、最後節點、來源、事件 id、已過時間、ack 按鈕）；ack→`POST /api/sos/{id}/ack`（成功則鈕轉「已確認處理」+disabled，session 內維持）；已解除區由 `/api/events?type=SOS` 以**與 `/api/sos/active` 相同的 first_seen LWW 鍵**推導（最新狀態為 safe/unsafe 者）。
- **事件表**：type/priority 篩選、limit/offset 分頁（50/頁，頁碼+總數）、點列開詳情 overlay（event 摘要 + routes[] + packets[]（passthrough `security_check_status` chip）+ payload）。
- **人員足跡**：anon8 / 最後節點 / 最後時間（相對+hover 絕對）/ 電量 / 最後可信位置；>10 分鐘 warn chip、>30 分鐘 sos chip。
- **節點健康**：node_id（stale 加 sos dot）/ 心跳 / 電量 / 太陽能 / 佇列 / 儲存 / 在線·離線 chip；stale 排前。
- **匯出**：CSV / JSON 下載（經 `apiGet` raw + blob）。
- **位置文案鐵則（§3.6）**：一律「最後可信位置 / 推估」，無「目前位置」；無 GPS 時顯示「依最後節點推估」、不臆造座標。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 GATE-GW**：原樣 `python -m unittest discover -s tests`（於 ignirelay-gateway）→ **exit 0**：
  ```
  Ran 77 tests in 2.675s

  OK
  [B4] lora negative frames: 11

  [B4] lora positive frames: 51 (event=45, ack=6)
  [B4] lora total vectors: 62
  ```
  77 = 73（既有，全數續綠）+ **4 新**（`tests/test_webapp.py`：static 200 / shell+overlay 在 / 無 data-sample / apiGet 已接非 throw / 單一 `await fetch(` 呼叫點）。
- **V2 DESIGN_LANGUAGE §6 enforcement gates（逐字、皆期望空）**（於 ignirelay-gateway）：
  ```
  grep -rn "linear-gradient\|radial-gradient" webapp/                                    → 無輸出，exit 1（clean）
  grep -rn "googleapis\|cdn\.\|unpkg\|jsdelivr\|fontawesome" webapp/                      → 無輸出，exit 1（clean）
  grep -rEn "https?://" webapp/ --include=*.html --include=*.css --include=*.js | ...     → 無輸出，exit 1（clean）
  grep -rn "#[0-9a-fA-F]\{6\}\|#[0-9a-fA-F]\{3\}\b\|rgb(" webapp/index.html webapp/app.js → 無輸出，exit 1（clean）
  python -c "<§6 emoji 掃描>"                                                             → 無輸出，exit 0（clean）
  ```
- **V3 C3 DoD D4（data-sample == 0）**：原樣 `grep -n "data-sample" webapp/index.html` → **無輸出，exit 1（0 行）**。（全 repo 僅 `webapp/DESIGN_README.md` 提及該字串＝描述 gate 本身的規範文件，非 UI 檔。）
- **V4 C3 DoD D1（零外部 URL）**：`grep -rn "http://\|https://" webapp/` → 僅相對路徑（`/api/*`）與註解；零外部 URL。
- **V5 端對端 API 流（live uvicorn + 種子資料）**：seed＝標準 `_seed`（2 active SOS=trapped+injured、1 resolved、4 presence、node-1 fresh+node-9 stale）：
  ```
  health (no token)        : 200 ok v1
  events (no token)        : 401 {"error":"unauthorized"}
  events (token)           : 200 total=8
  sos/active (token)       : 200 total=2 first=trapped
  presence (token)         : 200 total=4
  nodes (token)            : 200 online=1 total=2
  export.csv (token)       : 200 header=event_id,event_type,priority,...
  GET / (static, no token) : 200（含「場域管理台」）
  ```
- **V6 headless 瀏覽器 UI（Claude Preview，真 ASGI uvicorn:8090 + 種子 DB）**：
  - 載入無 token → 登入 overlay 顯示、`kpi-sos="—"`、`ver="v1"`（`/api/health` 免 token 通）。
  - 填 token 送出 → `loginVisible=false`、localStorage 存 `c3-demo-token`、KPI 更新為 SOS=2 / 事件=8 / 人員=4 / 節點=1/2、active 卡 2 張（首張「受困 RED」）、已解除 1 張。
  - 事件頁：8 列、頁碼「1–8 / 8」、優先級 chip；點列開詳情 overlay（摘要 9 欄 + routes/packets/payload 區塊）。
  - 人員頁：4 列（電量 80%/50%/—）；節點頁：node-9「離線」（stale 排前）/ node-1「在線」。
  - ack：點「確認處理」→「已確認處理」(disabled)；種子 DB `sos_acks` 寫入 1 列（event=aaaa…2）＝POST 真落地。
  - 截圖證據：登入閘、SOS 看板（含 KPI/active/resolved）、事件詳情 overlay（已附於回報）。
- **V7 無 hardcoded token/secret**：`grep -rniE "admin_token *[:=].../c3-demo-token/test-admin-token" webapp/` → 無輸出，exit 1。`ig_admin_token` 僅為 localStorage 鍵名、非 secret。
- **V8 範圍**：gateway `git status` 僅 `webapp/{index.html,app.js,app.css}`+`tests/test_webapp.py`；`tokens.css`/`docs/API_V1.md`/`api.py`/`apistore.py` **不在 diff**；App/lab/field-node 皆 clean（headless 驗證用的暫時 `IgniRelay/.claude/launch.json` 已刪除、App 復原 clean）。

### deviations / 已知限制（皆 UI 層、無一需 BLOCKED、未改契約）
- **D-1 已解除 SOS 為前端推導**：API v1 僅 `/api/sos/active` 回 active；已解除卡由 `/api/events?type=SOS` 以與 server 相同的 first_seen LWW 鍵在前端分桶（最新狀態 safe/unsafe）。為唯讀視圖推導，**不重算 B4 安全欄位、不開第二條 fetch（仍走 apiGet）**。
- **D-2 ack 狀態 session-local**：v1 無 GET acks 端點，故「已確認」以前端 Set 維持於本 session；重整後不持久（不影響 SOS 本體；可於 C6 強化）。
- **D-3 種子事件無 routes/packets**：`_seed` 直接寫 events 表，故詳情 routes/packets 顯「（無）」；真幀（B4 ingest）之 routes/packets 由 `test_api.RealFrameTests` 證實會填入並顯示。
- **D-4 視覺/跨機驗收**：C3 DoD D3 明定視覺驗收＝USER-GATE（C5 一併）；本刀提供 headless 單機證據，**未宣稱** USER-GATE。

### caveat / next
- C3 為單機 LAN 接線（TestClient + 本機 uvicorn + headless 瀏覽器驗證）；跨機瀏覽器/SOS ≤5 秒浮現屬 **C4（即時看板 E2E）/ C5（LAN 部署 USER-GATE）**。
- 下一棒＝**Owner/Codex 審查 C3**；通過後才放 C4。施工 AI **不自行開 C4/C5/C7**，未宣稱 Stage C Exit。

---

## [2026-06-29] C4 — 即時看板 E2E（gateway 側）DONE — 執行者：Claude（施工 AI，Owner 授權 C4，C3 已簽核）

- repo/commit: ignirelay-gateway code `f3751bd`（`[C4] live gateway follow-ingest pipeline`）／本 STATUS commit。**搭配 lab `c5ec34b`（`[C4] live-out support for real stack E2E`）。**
- 前置: C1/C2/C2-fix/C3 皆 DONE + Owner/Codex 簽核。
- 任務性質: **僅 C4（live pipeline）**——未開 C5/C7、未宣稱 Stage C DONE / STAGE-C-EXIT。
- 改動檔（2）：`ignirelay_gateway/cli.py`（+`ingest --follow`）、`tests/test_live_pipeline.py`（新）。**未改** `api.py`/`apistore.py`/`db.py`/`docs/API_V1.md`/`webapp/`。

### 交付（對齊 §7 C4）
- **`ingest --follow <jsonl>`（cli.py）**：tail/serial-stream 模式，檔案每被 append 一行 frame 就走**同一條 B4 `ingest_frame`**（真 CRC/MAC/ttl/replay 驗證 → canonical upsert / packet_logs）。**不直接寫 events 表、不繞過驗證**。預設長跑（live gateway）；`--idle-timeout N` 供測試 harness 乾淨自終止（亦可由 harness terminate）。follow 迴圈放在 cli.py，故 `db.py` 零改。
- **`tests/test_live_pipeline.py`（新）**：C4 真 live E2E。真 subprocess 啟 `uvicorn` API server + `ingest --follow` + lab `e2e_real_stack --live-out`（兩顆**真 C node bsim** exe + LoRa hub）；輪詢 `/api/sos/active`（HTTP），斷言 **SOS 從 frame 進 feed 到 API 可見 ≤ 5 秒**（wall-clock 時間戳相減，門檻未放寬）；另斷言 `/api/presence`、`/api/nodes` 有資料。`/api/nodes` 用的合法 HEARTBEAT frame 由**同一條 follow feed** 注入（corpus `heartbeat_flags00_ttl1`，**非直接 seed DB**）——因 e2e node runtime 不自然產生 HEARTBEAT（誠實記錄）。缺 bsim exe 時 **skip（不假裝通過）**，與 B7/B8 real-stack gate 同模式；正式 gate 在 WSL 跑 bsim。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 GATE-GW（Windows）**：`python -m unittest discover -s tests` → **`Ran 78 tests ... OK (skipped=1)`，exit 0**。78 = 77（既有全綠）+ 1（live test，Windows 無 bsim exe → skip）。
- **V2 C4 live test（WSL2，真 bsim：`IGNIRELAY_NODE_EXE=/root/b7_app_bsim/ignirelay-field-node/zephyr/zephyr.exe`，跑 `/mnt/c` repos，venv 裝附錄 F pin 的 fastapi/uvicorn/httpx + 繼承系統 cryptography 41.0.7）**：原樣 `python -m unittest discover -s tests -p test_live_pipeline.py -v` → **兩次連續 PASS、exit 0**：
  ```
  test_sos_visible_within_5s ... ok
  Ran 1 test in 1.5s
  OK
  [C4] SOS feed->API latency_ms=132.1 (budget 5000 ms) event_id=0cc2e83997f723cc9e63dd54d1b6d500   # run 1
  [C4] SOS feed->API latency_ms=134.3 (budget 5000 ms) event_id=0cc2e83997f723cc9e63dd54d1b6d500   # run 2（重現）
  ```
  事件鏈為真：lab 兩顆真 C node bsim 簽真 LORA-WIRE frame（LORA_TX 證據在 nodeA.out）→ live feed → `ingest --follow` 真 B4 驗證 → SQLite → uvicorn `/api/sos/active`（trapped）。
- **V3 follow-ingest 真實性（Windows plumbing smoke，corpus frame 當 producer，無 node）**：live append presence+heartbeat+sos → `ingest --follow` → API：`/api/sos/active` latency≈187ms total=1 first=trapped、`/api/presence`=2、`/api/nodes`=1、`/api/events`=3。證實 follow→真 B4→DB→API 整條路非假（不依賴 bsim 亦成立）。
- **V4 範圍**：gateway `git status` 僅 `cli.py`+`tests/test_live_pipeline.py`；`api.py`/`apistore.py`/`db.py`/`docs/API_V1.md`/`webapp/` 不在 diff；App/field-node clean。

### deviations / 已知限制（皆無需 BLOCKED）
- **D-1 執行環境**：bsim node exe 為 Linux i386 ELF，**僅能在 WSL2 跑**（Windows native 無法 exec）；故 C4 live test 在 Windows GATE-GW **skip**、在 WSL2 真跑（與 B7/B8 同）。WSL2 venv 安裝的 fastapi/uvicorn/httpx 為**附錄 F 既白名單**版本（0.111.1/0.30.6/0.27.2，與 Windows requirements.txt 同 pin），非新依賴。
- **D-2 HEARTBEAT 注入**：e2e 真 node runtime 不發 HEARTBEAT，故 `/api/nodes` 用 corpus 合法 HEARTBEAT frame **經同一 follow feed** 注入（非 seed DB）——符合任務指定路徑。
- **D-3 修一個自身 bug**：初版 `stream_e2e_real_stack` 會 truncate live-out 檔（誤抹掉 test 先寫入的 HEARTBEAT 行並使 follow 讀取位移失準）→ 改為 append-only（不 truncate caller-owned feed）。已於 lab `c5ec34b` 修正並重現綠。

### caveat / next
- C4 為 WSL2 單機 live（真 node bsim + 本機 uvicorn）；**跨機瀏覽器 ≤5 秒實看屬 C5 USER-GATE**（未宣稱）。
- 下一棒＝**Owner/Codex 審查 C4**；通過後才放 C5/C6/C7。施工 AI **不自行開 C5/C7**，未宣稱 Stage C Exit。

---

## [2026-07-01] C5 — LAN 部署 + 瀏覽器驗收（USER-GATE）READY-FOR-USER-GATE — 執行者：Claude（施工 AI，Owner 授權 C5，C4 已簽核）

- repo/commit: ignirelay-gateway doc `c2fd943`（`docs: add C5 LAN deployment user-gate guide`）／本 STATUS commit。
- 前置: C1/C2/C2-fix/C3/C4 皆 DONE + Owner/Codex 簽核（C4 Owner PASS，latency 實測 128.1 ms）。
- 任務性質: **僅 C5（USER-GATE 文件與證據表）**——未開 C6/C7、未宣稱 Stage C DONE / STAGE-C-EXIT。
- **USER-GATE（G12）**：本項的「通過」只能由 **Owner 實機執行並回填 `docs/DEPLOY_LAN.md` §9 證據表**；AGENT **未代填、未宣稱 USER-GATE PASS**。目前狀態＝**READY-FOR-USER-GATE**。
- 改動檔（1）：新增 `docs/DEPLOY_LAN.md`。**未改** `docs/API_V1.md`／`webapp/`／`api.py`／`apistore.py`／`db.py`／B1/B4/C4 wire·ingest。

### 交付（對齊 §7 C5）
- **`docs/DEPLOY_LAN.md`**：LAN 部署 + 瀏覽器驗收 runbook。§0 前置、§1 Windows 防火牆開 8088（`New-NetFirewallRule` Private profile + 移除指令）、§2 `config-init` 產 admin token（只印長度、實值讀 gitignored `gateway_config.json`）、§3 `field_secrets_b64` 佈建（未知 field＝`no_field` 不進看板）、§4 `uvicorn ... --host 0.0.0.0 --port 8088` + 本機 curl health/401/200 自測、§5 查 LAN IPv4（`Get-NetIPAddress`）+ 第二台裝置開 `http://<gateway-ip>:8088` 登入（token 存 localStorage `ig_admin_token`、401 自動清 token 重登）、§6 產 live SOS 兩路徑、§7 CSV/JSON 匯出（web `/api/export.*` 鈕 + CLI）、§8 troubleshooting（401／連不到／防火牆·bind·子網／port 占用／token 錯／`no_field`）、§9 Owner 回填證據表。
- **live SOS 兩路徑**：**路徑 A**＝完整真實 stack（WSL2 bsim lab `--live-out` → gateway `ingest --follow`，即 C4 已證路徑，feed→API ≈130 ms）；**路徑 B**＝Windows-only 煙霧測試，用一筆**真簽章的 TEST corpus SOS frame**（走完整 B4 CRC/MAC/ttl/HLC 驗證，**非直接塞 DB 的假列**），以獨立 demo config（`IGNIRELAY_GATEWAY_CONFIG` 環境變數選定）隔離，**明確警語 TEST secret／座標不可用於正式部署**。
- **§9 Owner 證據表**：環境記錄（閘道 IP/port、第二台裝置、路徑 A/B、時間、觀察延遲）+ 四張必附截圖（401 畫面／登入後看板／SOS 卡出現／匯出檔開啟）+ Owner 判定簽核欄。**AGENT 不得代填**。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 GATE-GW（Windows）**：`python -m unittest discover -s tests` → **`Ran 78 tests ... OK (skipped=1)`，exit 0**（僅新增 doc，測試數與 C4 一致、未退化）。
- **V2 文件無禁用佔位字**：`grep -nE "TBD|TODO_CONTRACT|PLACEHOLDER" docs/DEPLOY_LAN.md` → **0 行**（clean）。
- **V3 路徑 B 端到端實證（doc 內範例真的成立）**：以 doc 的 TEST corpus SOS frame + demo config（`field_secrets_b64` 填 doc §6-B 的 base64、`db_path=demo.sqlite`）：
  - `cli --config <demo> ingest --input <frame>` → `security_check_status=ok`、`canonical_events=1`、exit 0。
  - 該 event＝`event_type=SOS`、`priority=SOS_RED`、`safety_state=4`（trapped）、`lat_1e7=250339805`/`lng_1e7=1215654177`（TEST 向量座標）＝doc 承諾的「受困紅卡」。
  - `IGNIRELAY_GATEWAY_CONFIG=<demo>` 載入 API（TestClient）：`GET /api/sos/active` **無 token→401**、**帶 demo token→200** 且 `active` 含該筆 SOS（`safety_label=trapped`）。證 doc §6-B「demo config→API 顯 SOS」為真、非假路徑。
- **V4 範圍**：gateway `git status` 僅 `docs/DEPLOY_LAN.md`（新增）+ 本 STATUS；`docs/API_V1.md`/`webapp/`/`api.py`/`apistore.py`/`db.py` 不在 diff；App/lab/field-node clean。

### deviations / 已知限制（皆無需 BLOCKED）
- **D-1 路徑 B 用 TEST corpus**：為讓 Owner 不需 WSL2/bsim 也能驗 LAN/瀏覽器/登入/SOS 卡/匯出流程，提供路徑 B。其 frame 是**真簽章、走真 B4 驗證**（非假列），但 field secret 與座標為 **TEST-ONLY**、以獨立 demo config 隔離、doc 內強警語不可入正式部署——不違「正式路徑零假座標」紅線。正式驗收建議走路徑 A（完整真實 stack）。
- **D-2 uvicorn 選 config**：`api:app` 以 `IGNIRELAY_GATEWAY_CONFIG` 環境變數選 config（config 內含 `db_path`），故 demo 隔離不碰正式 `gateway_config.json`。此為既有機制、非本刀新增。

### caveat / next
- C5 現況＝**READY-FOR-USER-GATE**；實機跨機瀏覽器驗收與 §9 四項證據**由 Owner 回填**方滿足 DoD。
- 下一棒＝**Owner 執行 C5 LAN 驗收並回填證據表**。施工 AI **不自行開 C6/C7**、**未宣稱 C5 USER-GATE PASS、未宣稱 Stage C Exit**（Stage C Exit 另需 C1–C5、C7 全 DONE，§7.8）。

---

## [2026-07-01] C5 — no-BOM 文件修正（Owner 退修）READY-FOR-USER-GATE — 執行者：Claude（施工 AI）

- repo/commit: ignirelay-gateway doc `f702d97`（`docs: fix C5 PowerShell JSONL no-BOM append`）／本 STATUS commit。
- 任務性質: **僅 C5 follow-up（文件指令 bug 補修）**——未開 C6/C7、未宣稱 C5 USER-GATE PASS / Stage C Exit。**現況仍＝READY-FOR-USER-GATE**。
- 改動檔（1）：`docs/DEPLOY_LAN.md`。**未改** 任何 code / `docs/API_V1.md` / `webapp/` / B1/B4/C4。

### 問題（Owner 實測抓到）
- `docs/DEPLOY_LAN.md` 路徑 B 原用 `Add-Content -Path data\live_feed.jsonl -Encoding utf8 -Value ...`。**Windows PowerShell 5.1 的 `-Encoding utf8` 會在檔首寫入 UTF-8 BOM（`EF BB BF`）**，gateway ingest 讀 JSONL 第一行即 `JSONDecodeError: Unexpected UTF-8 BOM (decode using utf-8-sig)`。Owner 照文件實跑會失敗。

### 修正
- 路徑 B §6-B 的 append 範例改為 **.NET no-BOM 寫法**：`New-Item -ItemType Directory -Force data` + `[System.IO.File]::AppendAllText($feed, $line + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))`；並加註「不要用 `Add-Content -Encoding utf8`」的原因。
- §8 troubleshooting 新增一列：`Unexpected UTF-8 BOM` → 說明 PS 5.1 `-Encoding utf8`／編輯器存檔會加 BOM，用 no-BOM append 重建 feed，config 一律由 `config-init` 產生（不手改編碼）。

### 驗證（G17：原樣指令 + exit code + 輸出）
- **V1 PS 5.1 位元組實證（PSVersion 5.1.26100.8655）**：`Add-Content -Encoding utf8` → 檔首 `EF BB BF`（BOM）；`AppendAllText(..., UTF8Encoding($false))` → 檔首 `7B 22 66`（`{"f`，no-BOM）。
- **V2 ingest 對照**：**BOM feed** → `python -m ignirelay_gateway.cli --config <demo> ingest --input <feed>` **rc 1**，`json.decoder.JSONDecodeError: Unexpected UTF-8 BOM`（重現 Owner bug）；**no-BOM feed** → **rc 0**、`by_security_check_status={"ok":1}`、`canonical_events=1`、`ingested=1`。
- **V3 API（env-var demo config → TestClient）**：`GET /api/sos/active` **無 token→401**、**帶 demo token→200** 且 `total=1`、`active[0].safety_label=trapped`。
- **V4 GATE-GW**：`python -m unittest discover -s tests` → **`Ran 78 tests ... OK (skipped=1)`，exit 0**（未退化）。
- **V5 佔位字閘**：`grep -nE "TBD|TODO_CONTRACT|PLACEHOLDER" docs/DEPLOY_LAN.md` → **0 行**。
- **V6 範圍**：gateway `git status` 僅 `docs/DEPLOY_LAN.md` + 本 STATUS；code/`docs/API_V1.md`/`webapp/` 不在 diff；App/lab/field-node clean。

### caveat / next
- C5 現況＝**READY-FOR-USER-GATE**（文件已可照跑）；實機跨機瀏覽器驗收與 §9 四項證據仍**由 Owner 回填**方滿足 DoD。
- 下一棒＝**Owner 執行 C5 LAN 驗收並回填證據表**。施工 AI **不自行開 C6/C7、未宣稱 C5 USER-GATE PASS / Stage C Exit**。

---

## [2026-07-01] C6 — 匯出強化 DONE — 執行者：Claude（施工 AI，Owner 授權 C6+C7）

- repo/commit: ignirelay-gateway code `8d72311`（`[C6] export regression matrix and scope docs`）／本 STATUS commit。
- 任務性質: **C6（選配、可後移）**。C5 仍 **READY-FOR-USER-GATE**（未動其結論）；**未宣稱 Stage C Exit**。
- 改動檔（2）：`tests/test_api.py`（+ExportFilterMatrixTests 11 案）、`docs/DEPLOY_LAN.md`（§7 匯出範圍註記）。**未改** `docs/API_V1.md`（凍結）/`api.py`/`apistore.py`/`webapp/`。

### 契約判定（G6：以 C1 為準，未改凍結契約）
- C1 凍結契約（API_V1.md §8.8/§8.9/§6）已明定匯出篩選 = **`since_ms`/`type`/`priority`**、`limit`/`offset` 忽略、CSV 14 欄固定表頭、`first_seen_ms ASC, event_id ASC` 排序、錯誤 400/401/405。**此契約在 C2 已完整實作**——故 C6 **零 filter-code 變更**，價值在「回歸測試矩陣 + 範圍文件」。
- Owner C6 指令列的 `node_id`/`field_id` **不新增為匯出篩選**：`field_id` 為 **Stage E 保留參數**（§9），v1 對未知參數靜默忽略；新增即改凍結契約 → 依「以 C1 為準」不做（非 BLOCKED，係 C1 本就未定義）。**PDF 明確延後（future/非 v1）**——契約 §Non-goals 已載。

### 交付
- **ExportFilterMatrixTests（11 案）**：①兩格式 auth-required（無 token→401 `{"error":"unauthorized"}`）②CSV 首列＝凍結 14 欄字串③CSV/JSON 同篩選集合一致（count + event_id 集合，跑 4 種 filter）④篩選計數（全 8／type=SOS 4／priority=SOS_YELLOW 2／SOS+SOS_RED 1）⑤空集合確定性（CSV 只剩表頭、JSON `{events:[],total:0,exported_ms:int}`）⑥`limit`/`offset` 被忽略（含 malformed `limit=abc&offset=-9` **不** 400）⑦排序 ASC（first_seen 單調不減）⑧`since_ms` 浮水印（未來值→空、0→全 8；CSV/JSON 一致）⑨malformed 參數（type/priority/since_ms 壞值）兩端點皆 400 `bad_request`+§5 `detail`⑩無 secret 外洩（匯出 JSON 事件鍵＝白名單、無 TOKEN/`secret` 字樣；CSV 欄位＝白名單）⑪未知參數（`field_id`/`node_id`/`foo`）靜默忽略、不當篩選不報錯（§9 前向相容）。
- **docs/DEPLOY_LAN.md §7**：匯出範圍註記（支援參數、limit/offset 無效、排序、白名單無 secret、node_id/field_id 不在 v1＝field_id→Stage E、PDF 延後）。

### 驗證（G17）
- **V1 GATE-GW**：`python -m unittest discover -s tests` → **`Ran 89 tests ... OK (skipped=1)`，exit 0**（78→89，+11 export matrix）。
- **V2 佔位字閘**：`grep -nE "TBD|TODO_CONTRACT|PLACEHOLDER" docs/DEPLOY_LAN.md` → **0 行**。
- **V3 範圍**：gateway `git status` 僅 `tests/test_api.py`+`docs/DEPLOY_LAN.md`（+本 STATUS）；`docs/API_V1.md`/`api.py`/`apistore.py`/`webapp/` 不在 diff；App/lab/field-node clean。

### caveat / next
- C6 DONE（純測試 + 文件、零 code 變更；契約本就達標，係加固+範圍澄清）。
- **未宣稱 Stage C Exit**（另需 C1–C5、C7 全 DONE）。接續 C7 安全基線。

---

## [2026-07-01] C7 — 安全基線檢查 READY-FOR-USER-GATE — 執行者：Claude（施工 AI，Owner 授權 C6+C7）

- repo/commit: ignirelay-gateway code `9994269`（`[C7] security baseline checklist and tests`）／本 STATUS commit。
- 任務性質: **C7 安全基線**。C5 仍 **READY-FOR-USER-GATE**（未動其結論）；**未宣稱 Stage C Exit**。
- 改動檔（2，皆新增）：`docs/SECURITY_BASELINE_C7.md`、`tests/test_security_baseline.py`。**未改** 任何 code / `docs/API_V1.md`（凍結）/`api.py`/`apistore.py`/`webapp/`。

### 交付 — `docs/SECURITY_BASELINE_C7.md`（8 項逐條證據）
- **C7-1 token 必填 + fail-closed**：正確 Bearer 全 200；`admin_token=""` 時受保護端點連帶 Bearer 一律 401（空 token 永不通過）。
- **C7-2 `/api/*`（除 health）壞 token 全 401**：pre-routing `_api_auth_gate` gate 整個 `/api/*`（含裸 `/api`）；8 種壞 header shape × 6 端點、未知路徑、錯 method 皆先 401，valid token 才進 routing 回真 404/405。
- **C7-3 靜態/健康免 token、其餘需 token**：`/`=200、`/api/health`=200；webapp 單一 `apiGet()` 401→清 token 重登（C1/C2/C3 一致）。
- **C7-4 bind/防火牆/LAN 曝險**：DEPLOY_LAN.md §1/§4/§5（`--host 0.0.0.0`、單一入站規則、LAN-only、公用網路警語）。
- **C7-5 secrets 不入版控**：`.gitignore` 覆蓋 data//exports//gateway_config.json/*.config.local.json；`git log ... -- gateway_config.json` 空（從未進版控）；`.py` 歷史無 token 字面值；工作區無 config/db。
- **C7-6 log 不含 secret**：capturing-logger 測試證 token 不入任何 log record；`api.py` 無記錄 Authorization 之敘述；常數時間比較。
- **C7-7 webapp 無外部網路依賴**：`grep -rniE "https?:" webapp/`→NONE；無 CDN/analytics；單一相對 `/api/*` fetch。**DevTools 零外網請求截圖＝USER-GATE，Owner 回填（§9）**。
- **C7-8 回應/匯出不外洩 secret 欄位**：白名單鍵、無 token/secret 字樣（C6 + 本刀測試）。

### 交付 — `tests/test_security_baseline.py`（12 案）
- `AuthMatrixTests`（9）：每受保護 GET 拒 8 種壞 auth、valid token 放行、ack 寫入需 token、未知路徑/裸 api/錯 method 先被 gate、靜態與 health 開放、回應本文無 token。
- `FailClosedTests`（2）：空 config token → 全 401（含 `Bearer `/`Bearer x`）、health 仍開放。
- `NoSecretInLogsTests`（1）：跑成功/失敗/無-token 認證，斷言 token 不入 log。
- 重用 `test_api.py` 種子 fixtures，非重複既有 auth 測試而係列舉完整矩陣供 checklist 引用。

### 驗證（G17）
- **V1 GATE-GW**：`python -m unittest discover -s tests` → **`Ran 101 tests ... OK (skipped=1)`，exit 0**（89→101，+12 security）。
- **V2 佔位字閘**：`grep -rnE "TBD|TODO_CONTRACT|PLACEHOLDER" docs/SECURITY_BASELINE_C7.md docs/DEPLOY_LAN.md` → **0 行**。
- **V3 embedded 證據可重現**：`git log ... -- gateway_config.json`＝空；token 字面值 grep＝無；`grep -rniE "https?:" webapp/`＝NONE。
- **V4 範圍**：gateway `git status` 僅本二新增檔（+本 STATUS）；`docs/API_V1.md`/code/`webapp/` 不在 diff；App/lab/field-node clean。

### caveat / next
- C7 現況＝**READY-FOR-USER-GATE**：8 項中 7 項全自動證明 DONE；**唯 C7-7 的 DevTools 零外網請求截圖為 USER-GATE，待 Owner 回填**（§9，AGENT 未代填）。
- **未宣稱 C7 全 DONE、未宣稱 C5 USER-GATE PASS、未宣稱 Stage C Exit。** Stage C Exit 前置＝C1–C5 + C7 全 DONE（§7.8）；目前仍卡 **C5（Owner LAN 驗收）** 與 **C7-7（Owner DevTools 截圖）** 兩個 USER-GATE。兩者可於晚上同一輪一起補。

---

## [2026-07-01] C5 USER-GATE PASS + C7 DONE + STAGE-C-EXIT: PASS — 執行者：Claude（施工 AI，ADB-assisted；Owner 裁定）

- 任務性質: **ADB-assisted USER-GATE 收尾**。Owner 授權以 ADB 代跑真手機/真 LAN/真瀏覽器採證，**Owner 檢視證據後本人裁定 PASS**（AGENT 未代宣稱、未代填判定）。
- 改動檔（3）：`docs/DEPLOY_LAN.md`（§9 回填 Owner-executed 證據 + PASS）、`docs/SECURITY_BASELINE_C7.md`（§9 + C7-7 狀態 + 現況→DONE）、本 STATUS。**未改** code / `docs/API_V1.md`（凍結）/`api.py`/`apistore.py`/`webapp/`。demo config/db/feed/token/截圖**未 commit**（gitignored）。

### C5 — LAN 部署瀏覽器驗收：USER-GATE PASS（Owner-executed / Claude-witnessed）
- 環境：閘道 `192.168.1.104:8088`（uvicorn 0.0.0.0）；手機 小米 2311DRK48G / Android 15 / Chrome 149.0.7827.115（Wi-Fi 192.168.1.109，同子網）；真 LAN（防火牆入站 TCP 8088 限 LocalSubnet，**驗收後已移除、8088 無監聽**）。
- live SOS 路徑 **A（完整真實 stack）**：WSL2 兩顆真 field-node bsim → `--live-out` → gateway `ingest --follow` → 真 B4 驗證 → demo db。
- 四證（gitignored `data/evidence/`）：①登入遮罩 `c5_1_login.png`；②登入後看板 KPI（活躍SOS 1/24H 2/在場 1）`c5_2_dashboard.png`；③**真 live 0→1 轉場** `c5_3a_before.png`→`c5_3b_sos_appeared.png`（歸零→觸發 Path A→3 秒輪詢內 RED 紅卡浮現、事件 0cc2e839…、18 秒前）；④匯出 `c5_4a/4b_*` ＋下載 `ignirelay-events.csv`（C1 §8.9 14 欄、2 列非空）與 API `/api/export.csv` **SHA256 byte 相同**。
- 誠實：正式 config `field_secrets_b64` 為空（Stage D 才有真 field），故用凍結向量 TEST field secret；證的是 **LAN/登入/SOS卡/匯出「管線」在真網路真手機運作**，座標係測試向量（真 B4 驗證過的簽章 frame，符 Stage B 純 bsim caveat）。

### C7 — 安全基線：DONE（C7-7 收尾）
- C7-7 以**裝置端網路證據**（`adb forward tcp:9222 localabstract:chrome_devtools_remote` + CDP `Runtime.evaluate(performance.getEntriesByType('resource'/'navigation'))`）證明：手機 Chrome 實際載入 **251** 個資源、**EXTERNAL_URLS=[]（零外網）**、唯一主機只有 `192.168.1.104:8088`（`/`,`app.js`,`app.css`,`tokens.css`,`favicon.ico`,`/api/*`）。證據 `data/evidence/c7_7_network_{summary,full}.txt`。此為裝置端實測請求清單，較 DevTools 手動截圖更硬。
- C7 八項全 **DONE**（C7-1~6、C7-8 前已自動證明；C7-7 現以裝置端證據 + Owner 裁定 PASS 收尾）。

### 驗證（G17）
- **GATE-GW**：`python -m unittest discover -s tests` → **`Ran 101 tests ... OK (skipped=1)`，exit 0**（程式碼未動）。
- **佔位字閘**：`grep -rnE "TBD|TODO_CONTRACT|PLACEHOLDER" docs/DEPLOY_LAN.md docs/SECURITY_BASELINE_C7.md` → **0 行**。
- **潔淨**：拆除後 firewall 規則移除、8088 無監聽、uvicorn/follow-ingest 全停；`git status` 僅本三檔改動（gitignored `data/` 不列）；demo config/db/feed 已刪、從未進版控。App/lab/field-node clean。

### STAGE-C-EXIT: PASS
- 前置（§7.8：C1–C5 + C7 全 DONE，C6 選配）逐項核對：
  - C1 API 契約凍結 ✅／C2 API server ✅／C2-fix auth edge+tie-break ✅／C3 Web UI ✅／C4 即時看板 E2E ✅（Owner PASS）
  - C5 LAN 瀏覽器驗收 ✅ **USER-GATE PASS（Owner-executed 2026-07-01）**
  - C6 匯出強化 ✅ DONE（選配）
  - C7 安全基線 ✅ DONE（八項全，含 C7-7 裝置端證據 + Owner 裁定）
- 結論：**`STAGE-C-EXIT: PASS`（Owner-authorized 2026-07-01）**。Stage C 結案。
- caveat 不變：純 bsim / native 模擬，DK 交叉未燒錄、零實機 RF、零續航；LAN 管線以 test-signed SOS 證明（正式 field secret 待 Stage D）。
- next：**不自行入場 Stage D/E**，待 Owner 指示。硬體採購由 Owner 依 B10 報告執行；Stage D 入場條件（B10 DONE）已滿足。

---

## [2026-07-09] E1 — cloud_api_v1 契約草案 READY-FOR-REVIEW — 執行者：Claude（施工 AI，Owner 明示授權代作主理 AI 任務 E1）

- repo\commit: ignirelay-gateway `162ade7`（`[E1] cloud API and map calibration contract draft`，新增 `docs/specs/cloud_api_v1.md`，docs-only）；本 STATUS commit。**搭配 App repo `75a2f59`**（map_calibration_v1.md＋generator＋vectors＋Dart conformance 測試；完整 E1 條目與 gate 證據記於 App repo STATUS.md 2026-07-09 條目）。
- 任務性質: **僅 E1（雲端契約草案）**——零 code 變更、零實作（E3 才實作）；`docs/API_V1.md`（C1 凍結）與 `webapp/` 未動（`git diff` 空）；`api.py`/`apistore.py`/`db.py`/`cli.py` 未動；**未宣稱 E1 frozen / E1 contract sign-off / Stage E DONE**——現況＝READY-FOR-REVIEW，等 Owner/Codex 簽核後才依 MASTER 附錄 B 凍結。
- 交付: `docs/specs/cloud_api_v1.md`（rev `cloud-api-v1-1`）＝生命週期 created→active→closed→archived＋field-add／owner-staff-member＋staff QR＋member join（join_mac）＋member_token／peer_visibility（SOS 永不可遮蔽）／`POST /api/v1/ingest`（≤100 b64、dispatcher 逐字 reason、必須重用 B2/B4 系驗證管線）／gateway-sync（C1 schema＋gateway_sync_token）／C1 讀 API `/api/v1/fields/{fid}` 前綴（語意零變更）／PBKDF2 ≥600000＋session／map＋calibration（只存 control points）／app-bundle／ecare 兩欄 nullable（EC 前置，不開 EC）／rate limit／錯誤模型擴充／§14 deviations 供審。
- 驗證: 佔位字閘 `TBD|TODO_CONTRACT|PLACEHOLDER` → 0 hits；`git status` 僅 1 新檔；GATE-GW 未重跑（docs-only、零 code 變更，C 階段測試面不受影響）。
- 審查重點（§14）: ①gateway-sync 為獨立端點（OD-2：LoRa 不攜 Ed25519，閘道無原信封可傳）②join 需 join_mac 證明（新 HKDF info `ignirelay/cloud-join/v1`，零 wire 變更）③roster-staff vs console-staff 拆分④duplicate＝first-accepted-wins⑤ecare_api_key 僅 app-bundle 全值下行。
- next: 等 Owner/Codex 審查簽核；簽核後 Owner 記 `E1 contract sign-off` → 附錄 B 凍結 → 才開 E3。

---

## [2026-07-09] E1 contract sign-off（Owner/Codex 審查通過；Owner 授權施工 AI 代記）

E1 contract sign-off: 2026-07-09

- 簽核者: Owner（simon），2026-07-09 檢視 Codex 獨立審查結論後裁定「原則通過」，授權施工 AI 代記（關閉本 STATUS 2026-07-09 E1 條目之 sign-off 待辦）。完整簽核條目（審查基礎＋4 項 deviations 裁定全文）記於 App repo STATUS.md 同日條目。
- 效力: `docs/specs/cloud_api_v1.md`（rev `cloud-api-v1-1`，@ `162ade7`）自本 commit 起入 MASTER 附錄 B 凍結集（G6：改動須 Owner 核准 → rev bump）。App repo 三檔（map_calibration_v1.md＋vectors＋generator）同步凍結，見 App STATUS。
- 附帶條件（E5 硬性 DoD，屆時驗）: gateway-sync 實作**只同步本地 B4 驗證通過（security_check_status=ok）的 records**；未驗證 record 不得同步；測試必須覆蓋兩者。
- 範圍紀律: 本 commit STATUS-only（append-only）；不開 E2/E3、不宣稱 Stage E DONE。
- next: E3 待 Owner 指示開工。

---

## [2026-07-09] E2 — 雲端 VPS/網域/TLS 佈建（文件＋腳本）READY-FOR-USER-GATE — 執行者：Claude（施工 AI，Owner 明示授權；E1 已 sign-off，先開 E2 不開 E3）

- repo\commit: ignirelay-gateway `3f3e448`（`[E2] cloud VPS / domain / TLS deploy docs + scripts`）＋本 STATUS commit。**純 docs＋scripts、零 Python/app code 變更、零契約變更**。
- 任務性質: **僅 E2（佈建文件＋可重跑腳本）**——雲端伺服器本體（多場域 schema／登入／ingest 端點）屬 **E3，未實作**。佈建執行（VPS／DNS／TLS／systemd／備份還原）＝**Owner USER-GATE（G12）**；**未代跑、未代填、未宣稱 E2 PASS / Stage E DONE**。DoD-D2（Owner 全項回填）＝PENDING。E3–E7 未開；`d0-hw-retarget` 未碰。
- 交付（全新增，gateway repo）:
  1. `docs/DEPLOY_CLOUD.md`＝MASTER §E2 全小節 runbook：§0 今日（LAN 形態，`/api/health`）vs E3 之後（雲端形態，`/api/v1/health`）；§2 DNS A 記錄；§4 一鍵佈建序（00→50）；§5 TLS 憑證鏈＋自動續期驗證；§6 nginx+certbot 替代方案；§7 每日備份＋還原演練（`restore.sh --drill`）；§8 換鑰程序（field secret 今日可行＝改 config+restart；staff-token/owner 密碼/gateway_sync_token 明標需 **E3 CLI**、不偽稱已存在）；§9 troubleshooting；§10 **Owner USER-GATE 證據表（AGENT 不代填）**＝8 項（HTTPS health 200／HTTP→HTTPS 轉址／真 LE 憑證鏈非自簽／systemd 非 root active／ufw 僅 22/80/443／app 只綁 loopback／備份檔存在／還原演練 DRILL PASS）。
  2. `deploy/` idempotent bash：`_lib.sh`（env 載入＋`render_tmpl`）／`00_prereqs`（套件＋非 root 服務使用者＋目錄）／`10_firewall`（ufw 僅 22/80/443，**8088 永不對外**並自我檢查）／`20_app`（venv＋附錄 F 白名單依賴＋`config-init` 產 0600 config）／`30_proxy`（Caddy 官方 repo 安裝＋自動 LE＋自動續期＋X-Forwarded-For）／`40_service`（systemd `User=` 非 root＋`ProtectSystem=strict`/`NoNewPrivileges`/`ReadWritePaths` 僅狀態目錄＋loopback uvicorn）／`50_backup_install`（每日 timer）／`backup_now`（SQLite 線上 `.backup`＋`PRAGMA integrity_check`＋gzip＋清舊）／`restore`（`--drill` 演練不動正式 DB／`--to-prod` 真還原前先另存＋驗證）／`verify`（唯讀證據收集、**不做判定**）。
  3. `deploy/` 樣板＋範本：`deploy.env.example`／`cloud_config.json.example`（完整鍵集含 cloud_api_v1 §11 rate-limit 鍵＋§7 `pbkdf2_iterations=600000`；今日 LAN loader 忽略未知鍵、E3 讀取，前向相容；`field_secrets_b64=[]`、`admin_token=""` 無 secret）／`Caddyfile.example`／`nginx-ignirelay.conf.example`／systemd unit＋backup service/timer `.tmpl`。
  4. `deploy/.gitattributes`＝對 VPS 產物（shell/systemd/Caddy）強制 `eol=lf`（避免 Windows autocrlf 把 shebang/config 寫成 CRLF）。`.gitignore`＝忽略真 `deploy/deploy.env` 與 `cloud_config.json`（repo 只留 `*.example`，G14／§12.3）。腳本以 `git update-index --chmod=+x` 標記 100755。
- 紅線遵守（MASTER §E2）: ①非自簽——真 Let's Encrypt 經反向代理；②服務非 root——systemd `User=<非 root>`；③repo 無真密鑰/網域 token——secret 在機器上 `config-init` 生成、0600、位於 repo 外，repo 只放 `.example`。C1/E1 契約未動；零 Python code 變更；E3–E7 未開。
- 驗證（G1 證據，2026-07-09 實測，本 repo）:
  - `bash -n` 全 10 支腳本 → 全 OK（過程修 `_lib.sh` 兩個 `${VAR:?...}`/註解內單引號撇號導致的 quote 解析錯，改字後通過）。
  - env 載入＋`render_tmpl` 煙霧：Caddyfile／systemd unit／backup unit+timer 渲染後**無殘留 `${IGNI_*}` token**（Git-Bash 本機 `envsubst` 實跑；`/opt` 路徑被 MSYS 轉譯屬本機假象，Linux VPS 不受影響）。
  - `cloud_config.json.example` `python -m json.tool` 通過；`field_secrets_b64=[]`、`admin_token=""`。
  - 佔位字閘 `TBD|TODO_CONTRACT|PLACEHOLDER` over `docs/DEPLOY_CLOUD.md`＋`deploy/` → **0 hits**（過程移除 nginx 範例註解內 `@PLACEHOLDER@` 字樣，改為 `@DOMAIN@/@BIND@` sentinel）。
  - secret 掃描：`deploy/`＋`DEPLOY_CLOUD.md` 無 40+ 字 base64/hex 串。
  - 凍結面 `git diff` 空：`ignirelay_gateway/`／`webapp/`／`docs/API_V1.md`／`docs/specs/cloud_api_v1.md`／`requirements.txt`／`tests/` → 全未動；working tree 僅 `.gitignore`（M）＋`deploy/`＋`docs/DEPLOY_CLOUD.md`（新增）。
  - GATE-GW 未重跑（零 code 變更、C 階段測試面不受影響）。
- next: 等 **Owner 在真 VPS 實跑 §10 八項並回填裁定**（USER-GATE）。E2 PASS≠Stage E DONE。**下一步依 Owner 指示才開 E3**（雲端伺服器實作，前置 E1＋C2 已具備）。

---

## [2026-07-09] E2 審查結果 — AI 交付物 ACCEPTED（仍 READY-FOR-USER-GATE，非 PASS）— Owner/Codex 裁定

- 裁定: Owner 審 E2 交付物**通過**，接受 **E2 READY-FOR-USER-GATE**。**E2 尚未 USER-GATE PASS**——VPS/DNS/TLS/systemd/backup-restore 尚未由 Owner 在真機實跑回填 §10；正式部署可延後到 E/EC 穩定後再做。
- 審核佐證（Owner/Codex）: 只動 gateway repo；只新增 `docs/DEPLOY_CLOUD.md`／`deploy/`／`.gitignore`／`STATUS.md`；未改 Python code／webapp／`API_V1.md`／`cloud_api_v1.md`／tests／requirements；bash 腳本語法 OK（Codex 本機預設 `bash` 指到壞掉 WSL 故首次失敗，改 Git Bash 後 `bash -n deploy/*.sh` OK——非交付物問題）；`cloud_config.json.example` 合法 JSON；無疑似真 secret 長字串；腳本有 exec bit；文件明講 E3 才是 cloud server、E2 只做部署基礎；未代填 USER-GATE、未宣稱 PASS。
- 效力: E2 AI 交付物凍結為 READY 狀態；**Owner 授權開 E3**（雲端伺服器實作）。E2 §10 八項證據待 Owner 日後真 VPS 回填才轉 PASS。
- repo 同步備註: gateway `main` 本地 ahead 5、App `main` ahead 4，尚未 push 到 GitHub（不影響施工；日後同步再處理）。
- next: **開 E3**——只做 E3，不執行 VPS 部署、不填 E2 PASS、不開 E4/E5/E6/E7/EC；嚴守 `cloud_api_v1.md`，不改 frozen contracts，不改 C1 API 語意。

---

## [2026-07-09] E3 — 雲端伺服器實作 DONE — 執行者：Claude（施工 AI，Owner 授權；E1 sign-off + C2 前置已具備）

- repo\commit: ignirelay-gateway `e0126f7`（`[E3] cloud server: multi-field ingest / auth / read twins / join`）＋本 STATUS commit。**未執行 VPS 部署、未填 E2 PASS、未開 E4/E5/E6/E7/EC。嚴守 `cloud_api_v1.md`（rev cloud-api-v1-1，凍結），不改 frozen contracts，不改 C1 API 語意。**
- 形態切換: **同一 codebase**，config `deployment_form`（"lan" 預設｜"cloud"）；`api.create_app` 在 cloud 時回傳 cloud app，E2 systemd 同一支 `api:app`（cloud_api_v1 §2）。LAN 形態行為零變更。
- 驗證「重用非重寫」（§8.1／§12.5，MASTER §E3 point 3）:
  - 新增 vendored `ignirelay_gateway/keys.py`＋`envelope.py`（lab B2 reference 的逐位元組拷貝，同 `wire.py` vendoring 紀律），以 `tests/test_envelope_conformance.py` 釘死於凍結 App corpus `IgniRelay/docs/specs/wire_conformance_v1.json`（**108 樣本、38 signed、1 control 全過**）。
  - 依賴 `cryptography==47.0.0`（附錄 F 為 lab/gateway 白名單，Ed25519/HKDF；同 lab B2 記錄的 py3.14 環境 pin 偏差——43.x 無 cp314 wheel、47.x API 相同、由 conformance 證）。
  - `cloud_ingest.verify_envelope` 跑 §8.1 順序管線（checks 1–11）**全走 vendored 模組**；reason 字彙＝App dispatcher（`envelope_dispatcher_v2.dart`）。`test_cloud_same_path` 以**模組 identity**（`cloud_ingest.ev is envelope`）＋reason 字串等值證同一 code path。
- 交付端點（cloud_api_v1.md）: `POST /api/v1/ingest`（EventEnvelope v3 batch ≤100 b64、per-item accepted/duplicate/rejected+reason、per-IP+per-field token bucket）／`POST …/{fid}/join`（join_mac＝HKDF `ignirelay/cloud-join/v1`、member_token 發放/輪換、staff QR 兌換）／`auth/{login,logout,session}`（PBKDF2-HMAC-SHA256 ≥600000+per-account salt、server-side session、HttpOnly/Secure cookie、per-username 登入節流 5/15min）／讀取孿生 `events`·`events/{id}`·`sos/active`·`presence`·`nodes`·`export.{csv,json}`＋`sos/{id}/ack`＋`GET/PATCH {fid}` meta＋`roster`＋`staff-token/rotate`（session、owner/staff 角色矩陣、archived=owner-only、逐 field scoped）。
- 資料層: 新增 cloud tables（fields／owner_accounts／account_bindings／sessions／staff_tokens／gateway_sync_tokens／roster）additive；events 加 `field_id_hex`/`origin`/`raw_envelope_hex`（LAN 列 NULL）；sos_acks 加 `field_id_hex`。apistore 讀取函式加 additive `field_id_hex` scope（None=LAN 不變）。CLI：`field-add`/`owner-add`/`owner-remove`/`staff-token-rotate`（secret 存 600 config、DB 只存 token DIGEST、plaintext 只印一次）。
- **DoD 全 PASS（G1 證據，2026-07-09）**:
  - **D1 GATE-GW 綠**：`python -m unittest discover -s tests` → **Ran 155 tests, OK (skipped=1)**（C7 時 101 → E3 +~54：conformance 4／ingest 18／auth+read 18／join 8／same-path 2／cli 4）。skipped=1＝LAN live-pipeline bsim 測試（Windows 無 bsim，C4 既有）。
  - **D2 cloud 形態本機啟動**：`IGNIRELAY_GATEWAY_CONFIG=<cloud cfg> uvicorn ignirelay_gateway.api:app --host 127.0.0.1 --port 8099` → `/api/v1/health` 200 `{"version":"cloud-v1"}`；無 session 讀取 401；login 200；帶 session events 200；`/api/v1/auth/session` 回 `{"username":"owner","fields":[{...,"role":"owner"}]}`；ingest 無憑證可達（回 per-item malformed-base64）。
  - **D3 同一驗證 code path**：`test_cloud_same_path`（module identity + reason 等值）綠。
  - **D4 LAN 零退化**：E3 前既有測試（B4/C2/C4/C6/C7）原樣全綠（155 內含）。
- frozen/scope 檢查: `wire.py`／`docs/API_V1.md`／`docs/specs/cloud_api_v1.md`／`webapp/` `git diff` 空（未動）；App repo clean（未動）；`d0-hw-retarget` 未碰；未開 E4–E7/EC。
- deviations（如實記載，供 Owner/Codex 審）:
  1. **envelope SOS 無 anon8**：App 的 `anon_user_id` 為 CSPRNG、**刻意與 author key 解耦**（隱私，`anon_identity.dart`），且 `StatusUpdateData` payload 不帶 anon 欄；故 cloud 只從 PRESENCE/CHECKPOINT payload 取 anon8，SOS/STATUS 存 NULL（**絕不由 author key 推導**——否則破壞隱私契約）。影響：E3 直接 envelope ingest 的 SOS 不進 `sos/active`（該 twin 需 anon8）；SOS 看板的 anon8 來源屬 E5 gateway-sync（C1 schema 帶 anon8）／E6。此為 §8.1 storage 對 envelope SOS anon8 未明定的忠實、非發明填法。
  2. **「LAN vs cloud 同 reason」**落實為「cloud reason == vendored 共用模組字彙」：LAN 驗的是 LORA-WIRE frame（Ed25519 不過 LoRa，OD-2），無法餵同一「壞信封」；故以 §8.1（凍結後定義 ingest＝EventEnvelope v3 驗證＋App dispatcher 字彙）為準，證 cloud 走 vendored 模組同 code path。
  3. **source_node（envelope 來源）**＝`last_relay_id` 或 `author-<pubkey[:8]>` 短標（server-side 顯示用；envelope 本就公開帶 author_pubkey，wire 零新增鏈結）。
  4. 未實作 map/calibration/app-bundle/gateway-sync 端點（屬 E5/E6/E7，MASTER §E3 列舉外）。gateway_sync_token 仍於 field-add 佈建（存 digest，供 E5）。
- next: 等 Owner/Codex 審 E3。之後依 Owner 指示才開後續（E4 App 整合／E5 gateway-sync／E6 後台／E7 地圖）。E2 §10 VPS USER-GATE 仍待 Owner 真機回填（與 E3 無關）。

---

## [2026-07-09] E3-follow-up — 直上雲 SOS 進 sos/active ＋ app-bundle 端點 DONE — 執行者：Claude（施工 AI，Owner/Codex 審 E3 後要求「先補一刀才放 E4」）

- 背景: Codex 審 E3「本體很強、GATE 真綠、scope 乾淨」，但**尚未放行 E4**，指出兩個會卡後續的點，要求只做 **E3-follow-up**（不開 E4/E5/E6/E7/EC、不改 frozen `cloud_api_v1.md`、不宣稱 Stage E DONE）。
- repo\commit: ignirelay-gateway `4a8afea`（`[E3-follow-up] direct-envelope SOS -> sos/active via roster anon8; app-bundle endpoint`）＋本 STATUS commit。**scope 極窄**：只改 `ignirelay_gateway/cloud.py`＋`cloudstore.py`＋`README.md`（一段）＋測試（`tests/_cloudhelp.py`、`tests/test_cloud_ingest.py`、新 `tests/test_cloud_app_bundle.py`）。**未改** `api.py`／`apistore.py`／`db.py`／`config.py`／`cli.py`／`requirements.txt`／`docs/`／`webapp/`／`cloud_api_v1.md`／`API_V1.md`／`wire.py`。App／lab／field-node 未碰。
- **修 1 — 直接 envelope 的 SOS 現在會出現在 `/api/v1/fields/{fid}/sos/active`**（解掉 E3 deviation #1，非重做）:
  - 根因: `apistore.sos_active` 依 C1 §8.4 以 `anon8` 分組（`WHERE anon8 IS NOT NULL`）；EventEnvelope v3 的 SOS（`StatusUpdateData`）payload 不帶 anon8 → 舊版存 NULL → 永不進看板。
  - 修法（**不從 author key 推 anon8**，遵 Codex 指示與隱私紅線）: `cloudstore.store_envelope` 於 storage 前，若 `canonical.anon8 is None`，以 **roster** `(field_id, author_pubkey)` 反查 join 時**成員自報、且經 `join_mac` 證明** anon8↔pubkey↔field 綁定的 anon8 回填。這是「成員自報值」非「由簽章身分計算」——隱私解耦（anon8 不得由簽章身分*推導*）維持不變。payload 自帶 anon8（PRESENCE/CHECKPOINT）永不覆寫；**未 join 的 author 仍存 NULL**（保留審計、不進 active）。
  - `apistore.sos_active` **零改**（修在 storage 上游，更乾淨）。
  - 測試（`test_cloud_ingest.py`，真 ASGI round-trip）: ①成員 join（自報 anon8、join_mac 證明）→ 用**同一把 Ed25519 key** 簽 SOS envelope → ingest → owner 讀 `/sos/active` **看得到該 SOS 且 anon8==roster 值、safety_state==4**；②未 join 的 author 上傳 SOS → 存 NULL、`/sos/active` 空、但 `/events?type=SOS` 仍見該筆且 `anon8` 為 null（相容選擇，明記）。
- **修 2 — 實作 `GET /api/v1/fields/{fid}/app-bundle`（§10.4，E4 前置的成員下行接口）**:
  - Auth: `Authorization: Bearer <member_token>` of that field；缺/錯/輪換掉/他 field 的 token 一律 **401**（無跨 field oracle、不洩 field 存在）；`archived` field → **403 field_closed**（§4 狀態矩陣：archived 切斷 member token）。
  - 回應（§10.4 逐欄）: `field{field_id_hex,name,status}`／`role`（roster 現行 member|staff）／`policy{peer_visibility}`／`map:null`／`calibration:null`（E7 才有，先給 spec 的 null）／`admin_broadcasts`（本 field 仍在自身 envelope TTL 內、最新 ≤50 筆 ADMIN_BROADCAST，以**原始 envelope bytes b64**、`first_seen_ms ASC`；App 走自身 decode+dispatcher 驗證）／`ecare{base_url:null,api_key:null}`（EC-* 才有）／`min_poll_interval_s:60`／`now_ms`。
  - `bundle_ip` per-IP 限流（§11，預設 12/min）。**ETag** over 穩定內容（排除 now_ms）→ `If-None-Match` 命中回 **304**，60 秒輪詢便宜（§10.4 ETag 語意）。
  - `created`/`active`/`closed` 皆 200（`closed` 的 bundle 帶 `field.status:"closed"`，App 顯示「場域已結束」）。
  - 測試（新 `test_cloud_app_bundle.py`，10 案）: no-token 401／wrong-token 401／valid member_token 200（驗 role/policy/null map·calibration/ecare/min_poll_interval_s=60/ETag 存在）／**wrong-field 401**（field2 的 token 用在 field1→401，用在自己→200）／rotated-away token 401（re-join 輪換舊 token 失效）／staff 角色反映／closed 帶 status／archived 403 field_closed／admin_broadcast 列為原始 envelope bytes／ETag 304。
- **GATE-GW**: `python -m unittest discover -s tests` → **Ran 167 tests, OK (skipped=1)**（E3 的 155 → +12：SOS backfill 2＋app-bundle 10）。skipped=1＝LAN live-pipeline bsim（Windows 無 bsim，C4 既有）。
- frozen/scope 檢查: `git status` 只列上述檔；`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`ignirelay_gateway/wire.py`／`webapp/` diff **空**（未動 frozen contract 與 C1 語意）；App repo clean；`d0-hw-retarget` 未碰；**未開 E4/E5/E6/E7/EC**（gateway-sync 仍留 E5、map/calibration 仍留 E7 以 null 佔位）。
- 誠實點: ①修 1 讓「有網手機直上雲 → 場域主看到 SOS」成立（此為 Stage E 核心產品定義），且 anon8 來源合法（join 自報＋join_mac 證明，非簽章推導）——原 E3 deviation #1 **RESOLVED**；未 join 者 SOS 仍存 NULL 不進 active（相容、明記）。②app-bundle 的 map/calibration/ecare 目前恆 null（E7/EC 才有內容），係 spec 允許的 unset 值，非缺漏。③測試以 FastAPI TestClient（真 ASGI stack：routing/auth/限流/DB）覆蓋，與 HTTP 等效，同 E3 其餘端點驗證方式。
- next: 回報 Codex，等其確認可放 E4。E4/E5/E6/E7/EC 未開；E2 §10 VPS USER-GATE 仍待 Owner 真機回填。

---

## [2026-07-10] E5 — 現場閘道 → 雲端 verified-event 同步 READY-FOR-REVIEW — 執行者：Claude（施工 AI，Owner 授權；前置 E1 sign-off + E3/E3-follow-up 已具備，E4 已簽核）

- repo\commit: ignirelay-gateway `c8b64d0`（`[E5] gateway to cloud verified-event sync`）＋本 STATUS commit。**獨立分支 `e5-gateway-cloud-sync`（自 gateway main `22978f6`）；未 merge、未 push；App 的 `e4-app-cloud-integration` 未碰。未開 E6/E7/EC，不宣稱 E5 sign-off／Stage E DONE／Stage E Exit。嚴守 frozen `cloud_api_v1.md`（rev cloud-api-v1-1）與 C1 `API_V1.md`，不改任何 frozen 契約與 B4 驗證。**
- **v1 僅上行（upload-only，明列）**：E5 只做現場 gateway → cloud 上行；cloud → gateway / LoRa 下行明確標 **future**（涉 Stage D radio scheduling，另案）。程式與文件無任何下行路徑。
- **只有 `security_check_status == "ok"` 可同步（E1 sign-off deviation #2 硬性 DoD，明列）**：同步來源為本地 canonical `events`，經 `cloudsync.eligible_events` 的**防禦性過濾**——一列只有在其 `packet_logs` 佐證存在 `security_check_status='ok'` **且**不存在任何非 ok 佐證時才合格。手動塞進 `events` 的非 ok 列（`mac_fail`/`crc_fail`/… 或**完全無 packet_logs**）一律跳過。**E5 不重算也不改寫 B4 verification**——只信 B4 已寫的狀態。測試雙向覆蓋：真 B4 混流（bad-mac／good／bad-crc）只上傳 1 筆 good；poison 列（mac_fail／無佐證）零上傳。
- 交付一（雲端接收端）: `POST /api/v1/fields/{fid}/gateway-sync`（cloud.py，frozen §8.2）:
  - Auth＝`Authorization: Bearer <gateway_sync_token>` 綁 `{fid}`；缺／錯／**跨 field**／未知 fid 一律 **401**（DB 只存 SHA-256 digest、constant-time `token_matches`、**無跨 field 存在 oracle**；spec 允許 unknown-fid→404，此處採更強的 no-oracle 401，inline 註記）。
  - Body＝`{"events":[…]}`，1–100；空／shape 錯 **400**、>100 **413**。每筆用 **C1 §8.2 事件物件 schema**（gateway 自身 `/api/events` 輸出，不另創第三種 schema）；逐筆檢 required keys/type/enum（event_id hex32、type/priority 屬 C1 §7.2/§7.3、ms 整數、bool 不當 int）。
  - `results[]` 與 request 一一對應：`accepted`／`duplicate`／`rejected`（malformed→`malformed-record`；欄位 shape 先檢、再檢 field 狀態，inactive→`field-not-active`）。**first-accepted-wins**：duplicate 保留 canonical payload/first_seen_ms，只在較新時前進 last_seen_ms，並記 provenance sighting（event_routes `gateway-sync-sighting`）。新列標 **`origin='gateway'`、`raw_envelope_hex=NULL`**（LoRa 無原信封 bytes，OD-2；**絕不把 gateway record 偽裝成 Ed25519 envelope**）。走 cloudstore 公開邊界，client 不直寫 cloud DB。
- 交付二（LAN 同步 client）: 新 `ignirelay_gateway/cloudsync.py` + CLI `cloud-sync --once|--follow`（`--batch-size` 覆寫仍強制 1–100）:
  - **持久化游標**：additive `cloud_sync_cursor` 表，按 **(cloud_base_url, field_id_hex)** 隔離；排序鍵＝來源 `events.rowid`（append-only 單調遞增，**同 timestamp 不撞、晚到事件必得更大 rowid → 不漏**）。程式重啟從持久游標續傳，不重送全量。有 additive migration test（見下）。
  - **可靠重送**：只有 `accepted`/`duplicate` 前進游標，且只推進**連續已確認前綴**；transport error／`401`／`429`／`5xx`／partial／results 數量不符／未知 status **一律不前進游標**並進**有界指數退避＋jitter**（`Backoff`，注入式 rng/clock/sleeper，測試零真 sleep）。**401 不死循環**（退避 1→2→4s 遞增、游標恆 0）。`field-not-active` 保留游標＋退避、**不永久丟棄**，場域 re-activate 後自動補送。event_id 冪等：重送 accepted copy 得 `duplicate` 並安全前進。
  - **指標 log**（structured，每批一行 `action=cloud_sync_batch`）：`field_id_hex`（可公開）、`batch_size`、`accepted`/`duplicate`/`rejected`、`latency_ms`、`cursor_before`/`cursor_after`、`retry`/`backoff_s`。**絕不含 gateway_sync_token／field secret／完整 Authorization header**（測試斷言 batch_size+latency_ms 存在且 token 不在 log 行）。
  - `--follow`＝可中止背景 loop（`threading.Event` stop＋SIGINT/SIGTERM handler，非 busy-loop：滿批連續 drain、追平後 sleep interval、失敗 sleep backoff，皆 abortable）。`--once`＝一次 drain 到 idle／首個失敗；conn/transport 於 finally 關閉。
- 設定（config.py，additive、空值＝未配置即拒跑）: `cloud_base_url`（正式值只允許 https，loopback 允許 http 供 dev）、`cloud_field_id_hex`、`gateway_sync_token`、`cloud_sync_batch_size`（clamp 1–100）、`cloud_sync_interval_s`。**秘密規則**：token 只從 mode-600 config 或 `IGNIRELAY_GATEWAY_SYNC_TOKEN` env 讀（env 優先）；不進 repo（`deploy/cloud_config.json.example` 只放 redacted 空值）、不進 SQLite plaintext、不進 log／exception／URL（只走 Authorization header）。
- **DoD 全 PASS（G1 證據，2026-07-10，本 repo）**:
  - **D1 GATE-GW 綠**：`python -m unittest discover -s tests` → **Ran 203 tests, OK (skipped=1)、exit 0**（E3-follow-up 的 167 → **+36**：gateway-sync 端點 14／client 17（涵蓋 accepted・duplicate-不覆寫・token 三態 401・inactive・malformed・>100・≤100・only-ok・非 ok 零傳・游標持久重啟續傳・同 timestamp 不漏・斷線/timeout/429/5xx 退避・401 不死循環・partial/未知不前進・accepted/duplicate 前進・structured log・真 HTTP 邊界整合）／cursor additive migration 5）。skipped=1＝LAN live-pipeline bsim（Windows 無 bsim，C4 既有；與 E5 無關）。
  - **D2 指標 log 存在且測試斷言**：`test_cloud_sync_client.LogTests` 以 `assertLogs` 斷言 `batch_size`/`latency_ms` 在 log dict、token 不在 log 行。
  - **真 HTTP 端到端煙霧（超出 TestClient）**：uvicorn 起 cloud app（127.0.0.1:8099）＋LAN DB 以真 B4 corpus SOS frame ingest 得 1 ok event → `python -m ignirelay_gateway.cli cloud-sync --once`（token 由 env）→ `{"accepted":1,"cursor_after":1,"outcome":"ok"}` exit 0；stderr 見 `cloud_sync_batch` log（`batch_size=1, latency_ms≈10.0`，**無 token**）。CLI 守衛實測：未配置→SystemExit「not configured」；http 非 loopback→SystemExit「must be https」；`cloud-sync` 未帶 `--once/--follow`→argparse error。
- frozen/scope 檢查: `git diff main -- docs/specs/cloud_api_v1.md docs/API_V1.md` **空**；`wire.py`／`webapp/` 未動；佔位字 `TBD|TODO_CONTRACT|PLACEHOLDER` over `cloudsync.py`＋example → 0；tracked source 無 hardcoded secret/token 字面值；example config `gateway_sync_token=""`。App repo `e4-app-cloud-integration` clean（未碰）；lab／field-node clean。變更僅 gateway repo 8 檔（cloud.py／cloudstore.py／apistore.py〔加 `ms_to_iso`〕／config.py／cli.py／deploy example／tests/_cloudhelp.py〔加 `set_gateway_sync_token`〕＋新 cloudsync.py）＋3 新測試檔。
- 誠實點 / caveat: ①unknown-fid 採 **401（no-oracle）** 而非 spec 允許的 404——選更強的「無跨 field 存在 oracle」語意，與 app-bundle member auth 一致，inline 註記；非弱化。②gateway-sync 列在 cloud packet_logs 記 `security_check_status='ok', reason='gateway-sync'`＝忠實記錄「on-site B4 已驗、信任錨為 gateway_sync_token」，**未宣稱雲端重驗 bytes**（origin='gateway' 標明 provenance）。③全量測試合併跑時 harness 會噴 benign `ResourceWarning: unclosed database`（json 編碼期 GC 觸發）——經 instrument 兩次證實**每條開啟的 sqlite 連線皆有 close()**（0 unclosed），單檔跑 0 warning，**不影響 exit code（0）**；同 repo 既有 fastapi/asyncio DeprecationWarning 類別，非資源洩漏，生產每請求連線於 finally 關閉。④測試以 FastAPI TestClient（真 ASGI：routing/auth/DB）＋一次真 uvicorn+httpx 端到端覆蓋。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 覆審 E5。通過才由 Owner/Codex 記 E5 sign-off；E6/E7/EC 未開，等 Owner/Codex 指令。E2 §10 VPS USER-GATE 仍待 Owner 真機回填（與 E5 無關；本輪以本地 TestClient/loopback uvicorn 完成，不需真 VPS）。

---

## [2026-07-13] E5-follow-up — field-scoped lossless cloud sync READY-FOR-REVIEW — 執行者：Claude（施工 AI，Codex 審 E5 退修）

- repo\commit: ignirelay-gateway `c70517e`（`[E5-follow-up] enforce field-scoped lossless cloud sync`）＋本 STATUS commit。**續留分支 `e5-gateway-cloud-sync`（接 E5 `c8b64d0`/`cab133d`）；未 merge、未 push；App 的 `e4-app-cloud-integration` 未碰。不重做 E5、不開 E6/E7/EC；不宣稱 E5 sign-off／Stage E DONE／Stage E Exit。嚴守 frozen `cloud_api_v1.md`（rev cloud-api-v1-1）與 C1 `API_V1.md`、B4 wire 驗證與 reason 詞彙。**
- 背景: Codex 審 E5「本體約九成五、203 tests 獨立確認全綠」，但暫不簽核，指三個會漏傳/跨場域誤傳的必修 + 一項 ResourceWarning 查核。本輪四項全數處理。
- **必修1 — per-field source isolation（最嚴重）**：
  - 根因＝B4 寫 canonical event 時 `field_id_hex` 為 NULL（db.py），而 client 把所有合格事件送到 config 指定的單一 cloud field ⇒ 多 field secret 時可能把 A 場域送進 B。
  - 修＝B4 驗證成功寫 canonical 列時，**同刀寫入該 frame 實際對應的 public `field_id_hex`**——值取自「其 lora_mac_key 通過驗證的 hosted 場域」（`_verify` 額外回傳 matched `LoraField`）。純 additive scope metadata：於 verdict **之後**讀取，**不改 B4 CRC/MAC/ttl/hlc 判斷順序或 reason**；LAN 讀取傳 `field_id_hex=None` 不 filter（apistore `_field_clause`），C1 讀 shape 不變。
  - `cloudsync.eligible_events(conn, field_id_hex, …)` SQL 強制 `e.field_id_hex = ?`；`CloudSyncClient` selection 傳自身 fid。**field_id NULL 的 legacy 列絕不靜默送到任意 field**（scope 不等即不選）。
  - legacy 列 backfill＝`backfill_legacy_field_scope`：**唯一可確認場域（單一 hosted field）**才 backfill（frame 無其 key 不可能達 `ok`，故指派為精確非猜測），且只碰帶 `ok` 佐證的列；**0 或多 field 一律不 backfill**（留 NULL＋structured log `ambiguous-field-not-backfilled`，**絕不猜場域**）。CLI 於 sync 前呼叫。
  - 測試：①兩 field 各一 verified event，fid-A client 只上傳 A、fid-B 只上傳 B（雲端讀 twin 逐 field 驗證零跨場域滲漏）②legacy NULL＋多 field → backfill 0、client 零上傳（idle）③單 field legacy backfill 1 後可同步④poison NULL（無 ok 佐證）不被 backfill⑤B4 真幀存的 `field_id_hex` == `derive_field_id(secret)`（`test_gateway_ingest`；既有 12 個 B4 驗證/拒絕測試全綠＝驗證結果與 frozen wire bytes 不變）。
- **必修2 — 修正 mixed provenance**：`eligible_events` **移除 `NOT EXISTS(non-ok)`** 條件。canonical event 只要至少一筆 `packet_logs.security_check_status='ok'` 即為 B4 verified；後續壞 MAC/壞 CRC 副本**不撤銷**既有 ok，游標亦不再永久跳過該列。只有 non-ok、或完全無 ok 佐證的 poison 列仍不可同步。測試：同 event_id 同時有 ok+mac_fail → 仍同步一次；再放一筆較新正常事件 → 兩筆皆同步、cursor 不漏第一筆（rowid 1）。
- **必修3 — response trust gate**：游標推進改為**整批可信才推進**（移除「已確認前綴」推進）。逐項檢：results 數量須與 request 完全一致、每筆須 dict、status 僅 accepted/duplicate/rejected、accepted/duplicate 須帶 `event_id` 且**逐項等於 outbound event_id**。缺/錯 event_id、未知 status、非 dict、short/extra → `malformed_response`；**任一 rejected**（含可恢復的 `field-not-active`）→ `partial`；兩者皆 **cursor 完全不前進**＋退避重送（event_id 冪等，accepted prefix 重送得 duplicate 安全）。改 `test_partial_advances_only_confirmed_prefix`→`test_unknown_in_batch_never_advances_cursor`（partial/unknown `cursor_before==cursor_after`）；新增 wrong/missing event_id、extra results、accepted-then-rejected（accepted 在前仍零推進）測試。
- **必修4 — ResourceWarning 查核（tracemalloc）**：`python -X tracemalloc=25 -W always::ResourceWarning -m unittest discover -s tests` 定位 allocation site＝**三個既有 B4 測試模組**在 `sqlite3.connect(":memory:")` 開的連線從未 close：`tests/test_gateway_ingest.py:37`（setUp）、`tests/test_gateway_dedupe.py:30`（`_conn`）、`tests/test_migration.py:70`（`_pre_b4_conn`）。**非 E5 code、亦非前一輪 E5 STATUS 誤判的「FastAPI TestClient GC」**——前一輪 caveat ③「0 unclosed / json GC」判斷有誤，此處據 tracemalloc 更正並修正真因。修＝加 `tearDown`/`addCleanup(conn.close)`。**未用 warning filter 遮蓋。** 修後：`-W always::ResourceWarning` 全量 **`ResourceWarning` 0 條**（任何類別）。
- **驗證（G1 證據，2026-07-13，本 repo）**：
  - `python -m unittest discover -s tests` → **Ran 213 tests, OK (skipped=1)、exit 0**（E5 的 203 → **+10**：client 17→26〔加 FieldIsolation×4、mixed-provenance、ResponseTrust×6 等〕、ingest 11→12〔加 scope 斷言〕）。skipped=1＝LAN live-pipeline bsim（Windows 無 bsim，與 E5 無關）。
  - `-X tracemalloc=25 -W always::ResourceWarning` 重跑 → **213 OK、`ResourceWarning` 0**。
  - **真 HTTP 端到端煙霧（CLI 走 必修1 legacy 路徑）**：uvicorn 起 cloud app（127.0.0.1:8099，單一 active field＋sync token digest）＋LAN DB 塞一筆 **legacy NULL-scoped ok** event → `python -m ignirelay_gateway.cli --config <lan> cloud-sync --once`：log 見 `cloud_sync_backfill applied=1 reason=single-hosted-field` → `cloud_sync_batch batch_size=1 accepted=1 cursor 0→1 outcome=ok`（**無 token**）→ summary `{"accepted":1,"outcome":"ok"}` exit 0。事後查：LAN 列 `field_id_hex` 已補為 fid；cloud 收到 `origin='gateway'`（**未偽裝 envelope**）於正確 field；uvicorn.log **不含 token**；二次 `--once` → `outcome=idle, accepted=0`（冪等、游標持久）。
- **只有 `security_check_status == "ok"` 可同步（明列，E1 sign-off deviation #2 硬性 DoD）**：本輪 必修2 放寬的是「同一 event 後續非 ok 副本不撤銷既有 ok」，**仍要求至少一筆 ok 佐證**；無 ok 佐證/純非 ok 的 poison 列零上傳（測試覆蓋）。E5 不重算也不改寫 B4 verification。
- **v1 僅上行（upload-only，明列）**：本輪未新增任何下行；cloud → gateway / LoRa 下行仍明確標 **future**（Stage D radio scheduling，另案）。
- frozen/scope 檢查: `git diff main -- docs/specs/cloud_api_v1.md docs/API_V1.md ignirelay_gateway/wire.py ignirelay_gateway/webapp` **空**；本輪變更僅 gateway repo 7 檔（`db.py`／`cloudsync.py`／`cli.py` ＋ 4 測試檔 `test_cloud_sync_client`／`test_gateway_ingest`／`test_gateway_dedupe`／`test_migration`）；未動 `cloud.py`／`cloudstore.py`／`config.py`／example／`cloud_api_v1.md`／`API_V1.md`。tracked source 無 hardcoded secret/token 字面值；example config `gateway_sync_token=""`。App `e4-app-cloud-integration` clean（未碰）；lab／field-node 未碰。文件無 `TBD/TODO_CONTRACT/PLACEHOLDER`。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 覆審 E5-follow-up。通過才由 Owner/Codex 記 E5 sign-off；E6/E7/EC 未開，等 Owner/Codex 指令。E2 §10 VPS USER-GATE 仍待 Owner 真機回填（與本輪無關）。

---

## [2026-07-13] E5-follow-up-2 — evidence-based legacy field backfill READY-FOR-REVIEW — 執行者：Claude（施工 AI，Codex 覆審 E5-follow-up 退修）

- repo\commit: ignirelay-gateway `e0d49e1`（`[E5-follow-up-2] make legacy field backfill evidence-based`）＋本 STATUS commit。**續留分支 `e5-gateway-cloud-sync`（接 `c70517e`/`691aa48`）；未 merge、未 push；App `e4-app-cloud-integration` 未碰。不重做 E5、不開 E6/E7/EC；不宣稱 E5 sign-off／Stage E DONE／Exit。嚴守 frozen `cloud_api_v1.md`/C1 `API_V1.md`/B4 wire 驗證與 reason 詞彙。**
- 背景: Codex 覆審 E5-follow-up「三主修＋213 tests 已過」，但指出 legacy backfill 仍有**跨場域誤歸屬**風險（只判「目前恰好一個 field」就把全部舊 NULL 歸給它，對「gateway 換場域／re-key／舊 DB 沿用」不安全），且 dedupe 路徑收到真 verified duplicate 時未順手補 NULL scope。兩項本輪修正；其餘三項（mixed provenance、response trust gate、ResourceWarning）Codex 已確認通過。
- **必修1 — legacy backfill 改依 packet evidence，禁止依「目前只有一個 field」猜測**：
  - `backfill_legacy_field_scope(conn, fields_by_tag)` 改收完整 `field_tag -> LoraField` mapping（`cfg.fields_by_tag()`），**移除「恰一 hosted field ⇒ 全歸給它」fallback**。
  - 對每個 `field_id_hex IS NULL` 且有 `ok` 佐證的 canonical event：取其**所有** `ok` packet_logs、從非空 `raw_frame_hex` 解析 LORA-WIRE header `field_tag`（bytes 2..5，同 B4 `_verify`）、對照目前 hosted mapping。**唯有**「≥1 ok 佐證 且 每筆 ok 佐證皆解析到 hosted field 且全部一致指向同一 field」才 backfill 該 public `field_id_hex`。
  - raw_frame 缺失／壞 hex／unknown tag（非 hosted）／tag 衝突（多個不同 field）→ 保持 NULL、structured log 記 `cloud_sync_backfill_skip` + reason，**絕不猜場域**。CLI 改傳 `cfg.fields_by_tag()`（非 `field_verifiers().keys()`）。
- **必修2 — 真 duplicate 順手補 legacy NULL scope**：`db.ingest_frame` 驗證成功後取本次 matched field id；**dedupe 分支**：`field_id_hex = COALESCE(field_id_hex, matched_fid)`——只在**現值 NULL** 時補、**只由本次通過 MAC 的 matched field** 補、**已有非 NULL scope 不覆寫**；若已有 scope 與 matched scope **不同**＝scope collision，**保留 first canonical scope** 並 `_LOG.warning` 記 `b4_scope_collision`（絕不靜默把 canonical event 換場域）。`exists` 查詢由 `SELECT 1` 改 `SELECT field_id_hex`（僅多讀一欄，判斷邏輯不變）。**CRC/MAC/TTL/HLC verdict 與 reason 完全不變**（既有 12+ B4 驗證/拒絕/dedupe 測試全綠為證）。
- **必要測試（7 項全覆蓋）**：①legacy raw frame 屬 A、目前只配 B → 保持 NULL＋零同步（client 對 B `calls==0`、idle）②legacy raw frame 屬 A、配置含 A → 正確補 A 並同步③同配 A/B 各自 legacy → 依 field_tag 分補 A/B、不串場④raw_frame 空/unparseable、及 poison（無 ok 佐證）→ 保持 NULL⑤legacy NULL event 再收同一真 verified duplicate → dedupe 補正確 field_id⑥已有 A scope、再收同 event_id 的 B verified frame → 保留 A、記 `b4_scope_collision`（`assertLogs`）⑦frozen CRC/MAC/TTL/HLC verdict/reason 測試全不變。
- **驗證（G1 證據，2026-07-13，本 repo）**：
  - `python -m unittest discover -s tests` → **Ran 217 tests, OK (skipped=1)、exit 0**（follow-up 的 213 → **+4**：ingest 12→14〔dedupe backfill＋scope collision〕、client 26→28〔FieldIsolation 4→6，evidence-based〕）。skipped=1＝LAN live-pipeline bsim（Windows 無，與 E5 無關）。
  - `python -X tracemalloc=25 -W always::ResourceWarning -m unittest discover -s tests` → **217 OK、`ResourceWarning` 0 條**（follow-up 修的三個 B4 測試連線洩漏維持乾淨）。
- frozen/scope 檢查: `git diff main -- docs/specs/cloud_api_v1.md docs/API_V1.md ignirelay_gateway/wire.py ignirelay_gateway/webapp` **空**；本輪變更僅 gateway repo 5 檔（`db.py`／`cloudsync.py`／`cli.py` ＋ 測試 `test_cloud_sync_client`／`test_gateway_ingest`）；未動 `cloud.py`／`cloudstore.py`／`config.py`／example／frozen 契約。tracked source 無 hardcoded secret/token；App `e4-app-cloud-integration` clean（未碰）；lab／field-node 未碰。
- 只有 `security_check_status=='ok'` 可同步、v1 僅上行——兩鐵則本輪不變（backfill 只碰帶 ok 佐證的列；未新增下行）。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終覆審 E5-follow-up-2。通過才由 Owner/Codex 記 E5 sign-off；E6/E7/EC 未開，等 Owner/Codex 指令。E2 §10 VPS USER-GATE 仍待 Owner 真機回填（與本輪無關）。

---

## [2026-07-13] E5-follow-up-3 — prevent cross-field legacy scope laundering READY-FOR-REVIEW — 執行者：Claude（施工 AI，Codex 最終覆審 E5-follow-up-2 退修一項 P1）

- repo\commit: ignirelay-gateway `90c9cfa`（`[E5-follow-up-3] prevent cross-field legacy scope laundering`）＋本 STATUS commit。**續留分支 `e5-gateway-cloud-sync`（接 follow-up-2 `e0d49e1`/`9515f4a`）；未 merge、未 push；App `e4-app-cloud-integration` 未碰。不重做 E5、不開 E6/E7/EC；不宣稱 E5 sign-off／Stage E DONE／Exit。嚴守 frozen `cloud_api_v1.md`(rev cloud-api-v1-1)/C1 `API_V1.md`/B4 wire 驗證與 reason 詞彙。**
- 背景: Codex 最終覆審 E5-follow-up-2「backfill 修正正確（evidence-based）、response trust gate/測試/凍結面皆無新問題」，但以真實 wire/DB 路徑重現出 **1 個 P1 跨場域資料外送漏洞**，暫不放行。**follow-up-2 的 dedupe scope repair 只信『最新 duplicate 的 matched field』，未核對原 canonical event 的歷史封包證據。**
- **重現（Codex 提供、本輪已本地覆核）**：①field A ingest 一筆 canonical SOS（scope=A）②模擬 legacy＝該列 `field_id_hex` 設回 NULL，歷史 `packet_logs` 仍存 A 的 `ok` `raw_frame_hex`（tag A）③gateway 現在只託管 field B④B 傳入**相同 event_id、B MAC 合法**的 frame⑤follow-up-2 的 dedupe 分支 `COALESCE(NULL, matched_fid=B)` 直接把 scope 補成 B⑥canonical payload 仍是舊 A 的 SOS，但 `eligible_events(...B...)` 隨即選中它、準備上傳 **B 雲端** ⇒ 跨場域資料外送。
- **必修1 — 修正 legacy duplicate repair（改依 canonical event 自身歷史證據）**：
  - `db.ingest_frame` dedupe 分支的 `existing_scope is None` 子路徑：在寫入本次 packet_log **之前**，以新 `_canonical_ok_field_tag(conn, event_id)` 查該 canonical event **所有歷史 `security_check_status='ok'` 的 `raw_frame_hex`**，逐筆安全解析 LORA header `field_tag`（bytes 2..5，`_frame_field_tag`，永不 raise）。
  - **唯有全部成立才把 NULL 補成 `matched_fid`**：①至少一筆歷史 ok 佐證；②每筆 raw frame 皆合法 hex 且長度足取 field_tag；③所有歷史 field_tag 完全一致；④該歷史 field_tag **==** 本次 `matched.field_tag`。
  - 任一不符：保持 `field_id_hex=NULL`、**不改 canonical payload**、structured `_LOG.warning` 記 `action=b4_scope_repair_skip` 且 reason 區分 **no-ok-provenance / unparseable-frame / historical-tag-conflict / matched-tag-mismatch**。
  - **關鍵**：不因「歷史 tag 目前未託管」就當作本次 matched field——**直接比對歷史 raw field_tag 與 `matched.field_tag`**，故「舊 A、現只配 B」穩定判為 `matched-tag-mismatch`（重現情境⑤⑥被擋）。查詢在本 frame packet_log 落庫**前**執行，反映的是「事件到目前為止的 provenance」而非闖入的 duplicate。
  - existing **non-NULL** scope 行為維持不變：**絕不覆寫**；不同 field 續記 `b4_scope_collision`。**CRC/MAC/TTL/HLC verdict、reason、wire bytes、frozen 契約全不變。**
- **必修2 — 回歸測試（6 項全覆蓋）**：①A canonical→NULL→現只配 B→B 同 event_id verified duplicate：`action=dedupe`、scope 仍 NULL、canonical payload 不變、`eligible_events(...B...)==[]`、有 `b4_scope_repair_skip`/`matched-tag-mismatch` log（db 級 `test_cross_field_duplicate_never_repairs_null_scope` + client 級端到端 `test_cross_field_dedupe_repair_never_makes_event_eligible`）②A canonical→NULL→A verified duplicate：歷史 A tag 與 matched A 一致 → 正確修復為 A（既有 `test_legacy_null_scope_backfilled_on_verified_duplicate` 續綠）③歷史 ok raw_frame_hex 空白/壞 hex → duplicate 不修 scope（`test_duplicate_wont_repair_scope_from_unparseable_history`）④歷史 ok 佐證含兩個不同 tag → scope 保持 NULL（`test_duplicate_wont_repair_scope_from_conflicting_history`）⑤既有 non-NULL A + B collision → 保留 A、續記 `b4_scope_collision`（既有 `test_scope_collision_keeps_first_canonical_and_logs`）⑥frozen B4 verdict/reason 全不變（既有 mac/crc/ttl/replay/dedupe 測試全綠）。
- **驗證（G1 證據，2026-07-13，本 repo）**：
  - `python -m unittest discover -s tests` → **Ran 221 tests, OK (skipped=1)、exit 0**（follow-up-2 的 217 → **+4**：ingest 14→17〔cross-field/unparseable/conflict 三個 dedupe repair-skip〕、client 28→29〔端到端 eligible==[]〕）。skipped=1＝LAN live-pipeline bsim（Windows 無，與 E5 無關）。
  - `python -X tracemalloc=25 -W always::ResourceWarning -m unittest discover -s tests` → **221 OK、`ResourceWarning` 0 條**（任何類別）。
- frozen/scope 檢查: `git diff main -- docs/specs/cloud_api_v1.md docs/API_V1.md ignirelay_gateway/wire.py ignirelay_gateway/webapp` **空**；本輪變更僅 gateway repo 3 檔（`db.py` ＋ 測試 `test_gateway_ingest`／`test_cloud_sync_client`）；未動 `cloudsync.py`／`cli.py`／`cloud.py`／`cloudstore.py`／`config.py`／example／frozen 契約。tracked source 無 hardcoded secret/token；App `e4-app-cloud-integration` clean（未碰）；lab／field-node 未碰。
- 只有 `security_check_status=='ok'` 可同步、v1 僅上行——兩鐵則本輪不變（scope repair 只在證據一致時發生、只碰帶 ok 佐證的列；未新增下行）。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終覆審 E5-follow-up-3。通過才由 Owner/Codex 記 E5 sign-off；E6/E7/EC 未開，等 Owner/Codex 指令。E2 §10 VPS USER-GATE 仍待 Owner 真機回填（與本輪無關）。

---

## [2026-07-13] E5 sign-off — accept gateway cloud sync @ 90c9cfa — 執行者：Owner 授權 / Codex 最終覆審 PASS（STATUS-only）

- **Codex 最終覆審 E5：PASS，Owner 授權正式簽核。本 entry 僅追加 STATUS，零 code/契約變更。**
- 接受 functional commits（分支 `e5-gateway-cloud-sync`，未 merge／未 push）：
  - `c8b64d0` — [E5] gateway to cloud verified-event sync（gateway-sync 端點 §8.2 + cloudsync client + 持久游標 + 只同步 ok）
  - `c70517e` — [E5-follow-up] enforce field-scoped lossless cloud sync（per-field isolation + mixed-provenance 修正 + response trust gate + ResourceWarning 真因）
  - `e0d49e1` — [E5-follow-up-2] make legacy field backfill evidence-based（backfill 依 packet evidence，禁「單一 field ⇒ 全歸」猜測 + dedupe COALESCE 補 NULL scope）
  - `90c9cfa` — [E5-follow-up-3] prevent cross-field legacy scope laundering（dedupe scope repair 改依 canonical event 自身歷史 ok 證據，封閉跨場域外送 P1）
- **Codex 獨立驗證（覆審採證）**：
  - `python -m unittest discover -s tests` → **Ran 221 tests, OK (skipped=1)**（skipped=1＝LAN live-pipeline bsim，Windows 無 bsim，與 E5 無關）。
  - tracemalloc ResourceWarning gate（`-X tracemalloc=25 -W always::ResourceWarning`）→ **221 OK、ResourceWarning 0**。
  - **A→B 跨場域攻擊重現**：`action=dedupe`、`scope_after=None`、`payload_unchanged=True`、`eligible_for_B=0`、`reason=matched-tag-mismatch`——跨場域 scope laundering 已封閉。
  - frozen `cloud_api_v1.md` / `API_V1.md` / `wire.py` / `webapp` diff **空**。
  - 分支 `e5-gateway-cloud-sync` 乾淨。
- **E5 sign-off 明列（接受的安全不變量）**：
  - **僅同步本場域 B4 `security_check_status='ok'` records**（per-field scope 強制；NULL-scoped legacy 列在證據不足時絕不上送任意 field）。
  - **evidence-based legacy field isolation**：legacy NULL scope 只在 canonical event 自身歷史 ok 佐證一致且與 matched field_tag 相符時才 backfill／repair，否則保持 NULL＋structured `b4_scope_repair_skip`/`cloud_sync_backfill_skip`；絕不猜場域。
  - **response trust gate + persistent cursor**：整批可信（results 數量／型別／status／逐項 event_id 全對）才推進游標；任一 rejected/malformed/未知 → 游標零推進 + 有界指數退避；游標＝`events.rowid`，按 (cloud_base_url, field_id_hex) 持久隔離、程式重啟續傳、event_id 冪等。
  - **v1 僅上行（upload-only）**：沒有 cloud→gateway／LoRa downlink（downlink 明確標 future，Stage D radio scheduling 另案）。
  - **跨場域 scope laundering 已封閉**（E5-follow-up-3 P1 修正）。
  - **未宣稱 Stage E DONE**：E5＝現場 gateway→雲端上行同步 sign-off；E6/E7/EC 尚未開；E2 §10 真 VPS USER-GATE 仍待 Owner 部署回填（與 E5 本地驗收無關）。
- **正式階段狀態**：E1 DONE、E3 DONE、E4 PASS、**E5 sign-off DONE**（本 entry）；E2＝VPS USER-GATE pending。下一步＝Owner 授權開 **E6 雲端場域主後台**（新分支 `e6-cloud-owner-console`，從本 tip 建立，不 merge/push）。
- **deviation / BLOCKED: none。**
- commit: `docs: E5 sign-off — accept gateway cloud sync @ 90c9cfa`

---

## [2026-07-13] E6 — 雲端場域主後台 READY-FOR-REVIEW — 執行者：Claude（施工 AI，Owner 授權開 E6）

- repo\commit: ignirelay-gateway `ed5a278`（`[E6] cloud owner and staff console`）＋本 STATUS commit。**新分支 `e6-cloud-owner-console`（從 E5 sign-off tip `2934d66` 建立）；未 merge、未 push；App 的 `e4-app-cloud-integration`、`d0-hw-retarget` 未碰。不宣稱 E6 sign-off／Stage E DONE；不開 E7/EC。嚴守 frozen `cloud_api_v1.md`(rev cloud-api-v1-1)／`API_V1.md`／`wire.py`／`tokens.css`／任何 wire contract。**
- 前置：E3 DONE（雲端多場域伺服器，`/api/v1/*` 已具 login/session/read-twins/roster/staff-token/app-bundle）；E5 sign-off DONE。E6＝在**同一份 `webapp/`** 依 server capabilities 擴充雲端 owner/staff 後台，並補齊 console 所需的 E6-new 伺服器面（E-CARE 設定落地 + 伺服器端 QR SVG）。**單源原則：不 fork 第二份 webapp、不 fork 第二份 server。**

### 一、伺服器（additive；frozen 契約零改）
- `config.py`：additive `public_base_url`（該雲端伺服器自身 public https base，僅供產生 member/staff join QR 的 seg3；**非 secret**；與 E5 `cloud_base_url`〔上行目標〕語意不同）。空值＝QR 端點回 `409 no_public_base_url`（誠實：operator 未設定）。
- `cloudstore.py`：`fields` 表 additive `ecare_base_url`／`ecare_api_key` 兩欄（ALTER 遷移，pre-E6 DB 自動補欄）；`set_ecare`/`set_field_name` setter；`ecare_view()`＝§9 field 物件的 masked ecare block（`mask_api_key`＝`…`＋末 4 碼，未設定＝None）。**全 additive；C1 讀 shape 不變、既有 `test_read_twins_shapes`（斷言 unset 時 `api_key_masked` 為 None）續綠。**
- `cloud.py`：
  - `GET /api/v1/fields/{fid}`＋`PATCH`：回真 `ecare`（masked）；PATCH additive 接受 `name`(1..80)／`ecare_base_url`(https 或 null)／`ecare_api_key`(≤256 或 null)。回傳統一為 §9.1 field 物件（含 masking）＝additive 擴充（既有斷言 `["status"]` 續綠）。
  - **新** `GET /api/v1/fields/{fid}/member-qr.svg`（session、**owner-only**、`Cache-Control: no-store`）＝伺服器端產生成員邀請 QR SVG。**邀請碼（field secret）只在 QR bitmap 內**，不進 response header／body 明碼／log／URL／localStorage。
  - `POST …/staff-token/rotate`：response additive 加 `staff_qr_svg`（§13.2 additive key；**只在輪換當下產生**，因 plaintext 僅此刻存在；未設 `public_base_url` 則省略此 key、輪換仍成功回 plaintext token）。
- `fieldqr.py`（新）：單一 IGNI1 payload builder（`member_qr_payload`/`staff_qr_payload`）— 與 `cli.py field-add` **byte-identical**（cli 已重構為呼叫此 builder）；`render_qr_svg` 以 **segno** 產生 SVG（黑白高對比，掃描/列印可靠；QR 係影像 artifact、非 webapp 色彩 token 範圍）。
- `cli.py`：`field-add` QR payload 改呼叫 `fieldqr`（輸出不變，`test_cloud_cli` 續綠）。
- `deploy/cloud_config.json.example`：additive 記 `public_base_url`（redacted 空值＋說明）。

### 二、前端（延伸 DL 範本；顏色只用 `var(--ig-*)`；LAN 零退化）
- **capability 偵測**：boot 時經 `apiGet` 探 `/api/v1/health`（走**唯一** `await fetch(` 站點，`test_webapp` 斷言 count==1 續綠）；`version` 開頭 `cloud` ⇒ cloud 模式，否則 LAN。
- **mode-aware `apiGet`**：cloud＝session cookie（`credentials:include`，**password/session/token 不入 localStorage**）、401→cloud 登入；LAN＝Bearer admin token（行為完全不變）。`apiBase()` 統一 read 端點前綴。
- **owner/staff session 登入 overlay**（帳號/密碼；密碼用後即清、不留存）＋登出。
- **場域切換器**（appbar `<select>`，來源 `/api/v1/auth/session` 的 fields）；切換 `clearAllPanels()`＝**無跨場域殘留**；每 read/mutation 綁目前 fid。
- **管理頁（owner 全權）**：場域資訊/更名、生命週期合法轉換、可見性政策（SOS 永不遮蔽文案）、名冊 roster（anon8/role/別名備註 owner 可編、staff 唯讀）、staff token 輪換＋staff QR、成員 QR 海報（fetch SVG 經 apiGet inline、關閉即從 DOM 移除）、E-CARE 設定（masked 回讀）。**staff：dashboard＋roster 唯讀＋export＋SOS ack；管理鈕/區塊隱藏，且 API 層 403。member：無 console（無帳號可登入；member_token 打 console 端點一律 401）。**
- **地圖頁**：E7 掛載點＋正常 empty state（不做 calibration/georeferencing）。

### 三、驗證（G1 證據，2026-07-13，本 repo）
- **角色矩陣＋QR＋隔離 自動測試**：新 `tests/test_cloud_console.py` **17 案**全綠（member 無 console 4 端點 401／staff 讀可管理 403／staff 可 ack／owner 全權／archived owner-only staff 403／events+roster per-field 隔離／SOS 不受 `peer_visibility` 遮蔽〔owner+staff 皆見〕／roster note 只在 console 不進 app-bundle／staff token 輪換後舊 token join→403 staff_token_invalid／E-CARE key masked 回讀＋full key 不進 body 也不進 log／member-qr owner-only＋no-store＋409 無 base／member-qr SVG byte-identical 期望＋**b64 secret 不以明文出現在 SVG**＋**獨立 decoder(zbar) 從伺服器真 SVG 解回精確 IGNI1 payload**〔解析出正確 secret/name/base〕／staff_qr_svg additive＋zbar 解回含正確 token／無 base 時 staff_qr_svg 省略）＋webapp shell 2 案（cloud 標記齊備、LAN 標記未失、單 fetch 站點）。
- `python -m unittest discover -s tests` → **Ran 238 tests, OK (skipped=1)、exit 0**（E5 的 221 → **+17**）。skipped=1＝LAN live-pipeline bsim（Windows 無，與 E6 無關）。
- `python -X tracemalloc=25 -W always::ResourceWarning -m unittest discover -s tests` → **238 OK、`ResourceWarning` 0 條**。
- **DESIGN_LANGUAGE §6 enforcement gates（逐字，全空）**：`linear/radial-gradient`＝空；`googleapis|cdn.|unpkg|jsdelivr|fontawesome`＝空；`https?://`（html/css/js，去註解）＝空；`index.html`+`app.js` hex/rgb＝空、`app.css` 非 `var(--ig-*)` 色值＝空；emoji 掃描＝空。`grep -rn "data-sample" webapp/`＝0（僅 DESIGN_README.md 描述 gate 本身）。`TODO_CONTRACT|PLACEHOLDER|TBD`（webapp+fieldqr）＝0。
- **UI smoke（in-app Chromium＋真 uvicorn:8098＋種子 DB，兩場域＋owner/staff＋joined members＋真簽章 SOS）**：cloud 模式偵測正確（cloud 登入/切換器/user 顯示、LAN token overlay 隱藏、LAN 場域 chip 隱藏）；owner 登入→dashboard→切換場域（板橋 0 事件 ↔ 台北 2 事件，**無殘留**）→管理頁（場域資訊/生命週期「結束場域」/政策/名冊 2 員/邀請 QR/E-CARE）→**成員 QR 海報 overlay 顯示可掃 QR**→地圖 empty state；console **無 JS error**；`localStorage` **空**、`document.cookie` **空**（session cookie HttpOnly 不可見）；LAN 場域 chip 隱藏。
- **零外網請求**：network 面板全部請求皆 `localhost:8098` 同源（3 秒輪詢 `/api/v1/fields/{fid}/…`），**無任何外部 host**。
- **視覺/版面（無水平爆版）**：以 JS 量測 `scrollWidth>clientWidth`（比目視截圖更硬）逐 panel 檢查——**1440×900、1024×768、390×844 三視窗全部 7 個 panel 皆 0 水平溢出**（390 初版 appbar 不 wrap 致 597px 溢出，已加 `@media(max-width:640px)` 讓 appbar 換行＋KPI 4→2 欄＋寬表在卡片內 `overflow-x:auto`，修後 390 全 panel sw==390）。截圖：owner dashboard／管理頁（場域資訊+政策、名冊+QR+E-CARE）／成員 QR 海報／地圖 empty state 已於 1280 視窗採到；本 session 後段 in-app 瀏覽器**截圖服務逾時**（navigate/click/JS/console 皆正常，僅 screenshot 卡住＝pane 基建問題非本 app），故 1024/390 版面以 JS overflow 量測為證。
- frozen/scope 檢查: `git diff main -- docs/specs/cloud_api_v1.md docs/API_V1.md ignirelay_gateway/wire.py webapp/tokens.css` **空**；本輪變更僅 gateway repo **11 檔**（`config.py`／`cloudstore.py`／`cloud.py`／`cli.py`／新 `fieldqr.py`／`requirements.txt`／`deploy/cloud_config.json.example`／`webapp/{index.html,app.css,app.js}`／新 `tests/test_cloud_console.py`）。App `e4-app-cloud-integration` clean（未碰）；`d0-hw-retarget`／lab／field-node 未碰。tracked source 無 hardcoded secret/token。

### 四、deviation（明列，交 Codex 覆審）
1. **附錄 F 依賴新增（G13）**：`segno==1.6.6`（runtime，純 Python 零依賴 QR SVG）＋`pyzbar==0.1.9`（**TEST-ONLY** 獨立 decoder，Windows wheel 內含 zbar；無 zbar 後端時 QR 解碼斷言自動 skip、可攜的 byte-identity 斷言仍跑）。**附錄 F 尚未列 Python QR 庫**；此為 E6 任務規格明授（「使用成熟 QR library、不可手刻 QR algorithm」）之新增，**旗標請 Owner 追認 附錄 F 條目**。未動 master plan（G11）。
2. **member-qr 與 §12.4 的張力（已依 E6 指令解消、旗標覆審）**：§12.4 稱 `field_join_secret` 無 readback 端點。E6 任務要求「member/staff QR 海報列印視圖＋伺服器端產可掃 SVG」，而 QR 本質即承載 join secret（成員掃碼加入的產品核心通道，類同 §10.4 app-bundle ecare_api_key 的明示例外）。落地方式：member-qr owner-only session＋`no-store`，**secret 僅在 QR bitmap**、絕不以明碼進 header/body/log/URL/localStorage/DOM 文字（測試 `test_member_qr_encodes_exact_payload_and_hides_secret` 斷言 SVG 內無 b64 secret 明文）。**未修改 frozen `cloud_api_v1.md`。**
3. **E-CARE 範圍**：E6 落地「設定的儲存＋console CRUD＋masked 回讀」（§9.1/§12.4）。app-bundle 對 member **交付 ecare 全值**（§10.4）之路徑屬 **EC-1** 消費端，**本輪 app-bundle 維持 E3 的 `null`（不變更、既有 app-bundle 測試不動）**，待 EC 系列接。
4. **unknown-fid／member-qr 無 base 用 409**：QR 端點在 `public_base_url` 未設時回 `409 no_public_base_url`（console-support 端點的誠實錯誤碼，非 §12.1 凍結表項；不弱化任何既有語意）。
- **安全紅線自檢**：owner/staff/member 由 API 層強制（非僅隱藏鈕）；未新增姓名/電話/email 等 PII；owner note 不進 wire/app-bundle（測試證）；E-CARE key readback 一律 masked、full 值不進 log；未記 secret/token/password/session；未改 `cloud_api_v1.md`/`API_V1.md`/任何 wire contract。
- **deviation / BLOCKED: none（上列 4 點為交付範圍說明＋依賴追認旗標，非 blocker）。**
- next: 回報 Codex 覆審 E6。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開，等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關；本輪以 loopback uvicorn+in-app 瀏覽器完成）。
- commit：`docs: STATUS entry — E6 READY-FOR-REVIEW @ ed5a278`

---

## E6-follow-up — archived 隔離 + console consistency + QR 安全方案 — READY-FOR-REVIEW（2026-07-14）

分支 `e6-cloud-owner-console`（承 E6 `ed5a278`）。Codex E6 覆審提五必修，本輪逐項落地；**未改 frozen `cloud_api_v1.md`/`API_V1.md`/wire/`tokens.css`，未開 E7/EC，未 merge/push；App `e4-app-cloud-integration`/`d0-hw-retarget`/lab/field-node 未碰。** 全部確認為真並修復（無反駁）。

### 一、五必修（逐項）
1. **archived 真正唯讀**（bug：原 `_require_field_role` 僅擋 staff，owner 仍可改）。新增 `mutation=True` gate：archived 場域對 **field PATCH／roster PATCH／staff-token rotate／SOS ack** 一律 `403 field_closed`（連 owner），owner 仍可 read/export、staff 仍 403。`closed` 不受影響（§4 政策/地圖仍可編）。UI 同步：`canManageField()=owner && status!=archived`，archived 隱藏名稱/生命週期/政策/名冊編輯/邀請/E-CARE 全部 mutation 控制，只留唯讀橫幅＋read/export。測 `test_archived_owner_cannot_mutate_anything`（六路 mutation 全 403 field_closed＋名稱未變）＋`test_archived_owner_only`（read 200/staff 403）。
2. **E-CARE app-bundle 下行**（bug：原 §10.4 硬寫 `null`，App 永遠拿不到）。app-bundle 改回傳該 field 真實 `ecare_base_url`＋**完整 `ecare_api_key`**（§10.4 唯一授權全值路徑，僅對已驗證 member、走 TLS）；console GET/log 仍一律 masked（§12.4）；值納入 ETag stable content ⇒ 改金鑰即換 ETag。測 `test_ecare_full_only_in_app_bundle`（bundle 全值／console masked／他場域拿不到／改 key→ETag 變）＋`test_archived_member_bundle_403`＋`test_ecare_key_masked_never_full_never_logged`。
3. **PATCH 原子性**（bug：原逐欄 set＋逐欄 commit，合法名稱＋非法 URL 會留半寫）。`patch_field` 先驗**整包＋lifecycle transition**，全合法才 `cloudstore.apply_field_patch` 單一 UPDATE＋單一 commit（全有或全無）。測 `test_patch_is_atomic_on_partial_invalid`（合法名＋非法 https URL→400、名稱與 ecare 皆不變）＋`test_patch_invalid_name_does_not_apply_status`。
4. **切換/登出/401 隔離**（bug：慢回應覆蓋新場域、clearAllPanels 未清 KPI、401 未清 DOM）。加單調 `fieldEpoch`：switch/logout/401 各遞增；所有 field-scoped async（refresh 四路、refreshResolved、refreshEvents、refreshManage、patchField）render 前核對 `(fid,epoch)`，不符即丟。`clearAllPanels` 併清 KPI＋橫幅；`onCloudUnauthorized` 先清 DOM 再顯示登入。測 `test_field_switch_has_epoch_guard`（結構）；**deterministic delayed-response 於真瀏覽器驗證**：monkeypatch fetch 延遲 F1 1600ms→切 F1 再切 F2（archived），F1 慢回應 resolve 後 `mg-fid` 仍為 F2、archived 橫幅仍在（`stalePaintPrevented:true`）。
5. **QR 契約採安全方案**：移除 HTTP `member-qr.svg` read-back＋staff rotate 回應的 `staff_qr_svg`（join secret 依 §12.4 無 readback 端點）。保留 `fieldqr.py`＋`segno`，改由 CLI `field-add`／`staff-token-rotate` 的 `--qr-out <dir>` 一次性產可列印 mode-600 SVG 海報；rotate HTTP 只回明碼 token 一次（畫面僅顯示尾碼），web 僅顯示「海報於建立/輪換當下由 CLI 產生」狀態、無 secret/token 全文。`pyzbar` 移到 `requirements-dev.txt`（正式 `requirements.txt` 不含）；`segno==1.6.6` 續留 runtime。QR 專項 gate 於本機（有 zbar 後端）**non-skipped PASS**：`test_cli_issues_decodable_member_and_staff_qr`（CLI 產出的真 SVG 由獨立 zbar decoder 解回精確 IGNI1、成員/staff 皆對，且 SVG 內無 b64 secret 明碼）。並移除地圖 empty-state 的「將於 E7 提供」內部里程碑字樣。

### 二、驗證
- `python -m unittest discover -s tests`：**243 OK（skipped=1＝Windows 無 bsim 的 live-pipeline）**，較 E6 的 238 +5 net（新增 archived-full-readonly／atomic-patch×2／ecare-app-bundle×2／rotate-no-qr／no-member-qr-endpoint／cli-qr-decode×2／epoch-guard；移除 5 個舊 member-qr HTTP 測試）。
- `python -W always::ResourceWarning -X tracemalloc`：**0 ResourceWarning**。
- DESIGN_LANGUAGE §6 gates 逐條：gradient 0／CDN 0／external-URL 0（webapp 三檔已無任何字面 `https://`）／index.html+app.js 色字面值 0／app.css 非 `var(--ig-*)` 色 0／true-emoji 0；`data-sample` 0；`TODO_CONTRACT|PLACEHOLDER|TBD|FIXME` 0。
- **frozen diff 空**：`cloud_api_v1.md`／`API_V1.md`／`tokens.css`／`wire` 對 E5 base `2934d66` 零改。
- 檔數：12 gateway-only（11 改＋新 `requirements-dev.txt`）；App/lab/field-node 未碰。
- **真 uvicorn（loopback:8099，cloud form，TEST-ONLY 隨機 field secret）＋ in-app 瀏覽器煙霧**：cloud 模式偵測（cloud-login 顯示、localStorage 空、session cookie HttpOnly 不見於 JS）；登入後 password 欄清空、localStorage 仍空；場域切換器列 active＋archived；切 archived→KPI 歸「—」、唯讀橫幅、mutation 卡全隱、role chip 仍「場域主」；delayed-response 競態守衛如上；logout 清 KPI/roster/DOM 並回登入；**網路請求全為 127.0.0.1:8099（零外網主機）**、console 0 error；水平溢出於 1440/1024/390（＋appbar）與各 panel 全 0。（截圖服務逾時＝既知 pane infra 問題，非 app；改以 JS 量測 `scrollWidth−clientWidth` 為客觀證據。）

### 三、deviation（明列，交 Codex 覆審）
1. **附錄 F 依賴（G13）**：`segno==1.6.6`（runtime，純 Python 零依賴 QR SVG）留存；`pyzbar==0.1.9`＋`Pillow==12.1.1` **移至 `requirements-dev.txt`（TEST-ONLY，正式 VPS 不裝）**。附錄 F 尚未列 QR 庫，旗標請 Owner 追認 `segno` runtime 條目。未動 master plan（G11）。
2. **QR＝一次性 CLI issuance（已解 §12.4 張力）**：join QR 承載 field secret，依 §4.1 只在 `field-add`／`staff-token-rotate` 當下由 CLI 產可列印 SVG，**無任何 HTTP/web readback**（§12.4「join secret 無 readback 端點」硬規已滿足）；未改 frozen spec。
3. **E-CARE app-bundle 全值本輪已交付（supersede E6 的 EC 延後）**：E6 曾將 app-bundle ecare 延 EC-1；Codex 指正契約 §10.4 明定 app-bundle 為唯一全值路徑，故本輪落地全值下行＋ETag 覆蓋，console 端仍 masked。EC 系列僅剩 proxy/端點（`/ecare/…`）。
- **安全紅線自檢**：角色於 API 層強制（非僅隱藏鈕）；未新增 PII；owner note 不進 wire/app-bundle（測證）；E-CARE key 全值只走 app-bundle、其餘一律 masked、永不進 log；未記 secret/token/password/session；未改任何 frozen/wire 契約。
- **deviation / BLOCKED: none（上列 3 點為範圍/依賴說明，非 blocker）。**
- next: 回報 Codex 覆審 E6-follow-up。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開、等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關）。
- commit：`docs: STATUS entry — E6-follow-up READY-FOR-REVIEW @ c1f4981`

---

## E6-follow-up-2 — 完整 field isolation + 安全邀請輪換 — READY-FOR-REVIEW（2026-07-14）

分支 `e6-cloud-owner-console`（承 E6-follow-up `c1f4981`）。Codex 覆審裁定「E6-follow-up 後端修正原則接受」（獨立重跑 243 OK/skipped=1、QR decoder non-skipped PASS、frozen diff 空），但點出 **6 個前端隔離 / CLI 安全殘餘問題**，要求只做 follow-up-2，仍留本分支、**不改 frozen、不開 E7/EC、不 merge/push**。逐項確認為真並修（無反駁）。

### 一、四必修（逐項）
1. **完整 field epoch isolation**（bug：只有 poll/refresh 系列有 guard；`ackSos`／`openDetail`／`downloadExport`／`patchRoster` 的 await 後續無 guard，慢回應可污染新場域）。所有 field-scoped async continuation 現一律先 `const g = fieldGuard()`、await 後 `if (guardStale(g)) return` 才動 DOM/global/觸發下載，涵蓋 `ackSos`（不污染全域 `acked`／按鈕）、`openDetail`（不把 A 詳情開在 B 上）、`downloadExport`（切走後不下載舊場域匯出，blob 前後雙檢）、`patchRoster`（切走後不 refresh 新場域）＋既有 `refresh`/`refreshResolved`/`refreshEvents`/`refreshManage`/`patchField`。
2. **真正清除跨場域殘留**（bug：`clearAllPanels` 只清表格/KPI；管理頁 field ID/名稱/狀態/政策/E-CARE 尾碼/事件詳情/地圖未清；401/logout 未清 `sessionUser`/`sessionFields`/使用者名稱/場域選單）。新增 `clearSession()`（logout 與 401 共用）：清 `sessionUser`/`sessionFields`/`curFid`/`curRole`、`cloud-username`→「—」、清空 field 選單、隱 role chip，再 `clearAllPanels()`。`clearAllPanels` 擴充：清 `mg-transitions`、`mg-fid`/`mg-name`/`mg-created`/`mg-changed`/`mg-status`→「—」、`mg-policy-current`/`ecare-current` 復位、關閉並清空事件詳情 overlay、清地圖掛載並回 empty-state。⇒ **新場域載入失敗時絕不殘留上一場域資料**。
3. **修正 Web staff-token UX（安全方案 A）**（bug：web「輪換 staff token」按鈕會立即失效舊 QR 卻發不出新海報、又叫使用者去跑會再輪一次的 CLI＝破壞性且無用）。移除該按鈕與其 HTTP 呼叫；invite card 只留靜態狀態「邀請與輪換由一次性 issuance 管理」（無操作教學、無內部里程碑）。frozen HTTP rotate 端點依契約保留但 web 不再呼叫。CLI `staff-token-rotate --qr-out` 改為**先驗 field 非 archived＋secret 存在＋https base＋輸出目錄可用，成功寫出 SVG 海報後才 commit 新 token digest**（`set_staff_token` 移到最後）；SVG 寫入失敗 ⇒ raise、**舊 token digest 完全不變**（無 dead rotation）。archived 場域一律拒絕輪換。
4. **測試**：CLI `test_staff_rotate_writes_poster_then_commits`（happy path：海報存在＋digest 變）、`test_staff_rotate_poster_write_failure_keeps_old_token`（mock `_write_svg_600` OSError→command fail＋digest 不變）、`test_staff_rotate_refuses_archived`；webapp shell 擴充 `test_field_switch_has_epoch_guard`（斷言 8 個 async continuation 各自帶 `guardStale`）、`test_switch_logout_401_clear_cross_field_residue`（`clearSession`／`cloud-username`／`mg-fid`／`detail`／`map-mount`）、`test_web_has_no_staff_token_rotation`（無 `btn-staff-rotate`、js 不呼叫 `staff-token/rotate`、有 `mg-invite-status`）。**deterministic delayed-response 於真瀏覽器逐一驗證**（見二）。

### 二、驗證
- `python -X tracemalloc -W error::ResourceWarning -m unittest discover -s tests`：**248 OK（skipped=1＝bsim live-pipeline）**，較 E6-follow-up 243 +5（3 CLI＋2 webapp shell）；**0 ResourceWarning**。QR decoder gate 續 non-skipped PASS。
- DESIGN_LANGUAGE §6 gates 逐條：gradient 0／CDN 0／external-URL 0／index.html+app.js 色字面值 0／app.css 非 `var(--ig-*)` 色 0／true-emoji 0（三檔掃描）；`data-sample` 0；`TODO|PLACEHOLDER|TBD|FIXME`（大寫 scaffolding marker）0。
- **frozen diff 空**：`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`webapp/tokens.css`／`wire.py` 對 E5 base `2934d66` byte-identical。
- 檔數：**5 gateway-only**（`webapp/app.js`、`webapp/index.html`、`ignirelay_gateway/cli.py`、`tests/test_cloud_console.py`、`tests/test_cloud_cli.py`）；App `e4-app-cloud-integration`／`d0-hw-retarget`／lab／field-node 未碰。
- **真 uvicorn（loopback:8099，cloud form，2 場域 F1 active＋F2 active，TEST-ONLY 隨機 secret）＋ in-app 瀏覽器煙霧（cloud 模式、owner1 登入）**：
  - **openDetail 競態**：延遲 F1 `/events/RACEID` 800ms→呼叫 `openDetail` 後立即 `switchField(F2)`；F1 慢回應 resolve 後 `#detail` 仍 hidden、`detail-body` 空（`PASS:true`）。
  - **ackSos 競態**：延遲 F1 ack 800ms→切 F2；delayed 201 resolve 後全域 `acked` 未含該 id、按鈕文字/disabled 不變（`PASS:true`）。
  - **401 清 DOM**：管理頁載入後強制下一 field apiGet 401；事後 `cloud-username`→「—」、field 選單 0 項、`mg-fid`/`mg-name`/`mg-status`→「—」、`ecare-current`→「目前金鑰：—」、`sessionUser`=null／`sessionFields`=0／`curFid`/`curRole`=null、`#detail` hidden、cloud-login overlay 顯示（`PASS:true`）。
  - 水平溢出於 **1440/1024/390** 各 panel（manage/events/sos/nodes/presence）全 **0**；**網路請求全 127.0.0.1:8099（零外網主機）**；console 0 error。（截圖服務逾時＝既知 pane infra 問題，非 app；改以 JS `scrollWidth−clientWidth` 與 DOM 斷言為客觀證據。）

### 三、deviation
- 無新增 deviation。E6-follow-up 三點範圍/依賴說明（`segno` runtime／`pyzbar`+`Pillow` 移 dev、QR＝一次性 CLI issuance、E-CARE app-bundle 全值）續有效，本輪未再更動 requirements/依賴。
- **安全紅線自檢**：join secret 無 HTTP readback（§12.4）續守；web staff-rotate 已移除⇒不再有「發不出海報卻失效舊 QR」的破壞性操作；CLI 輪換改為 poster-before-commit，失敗保舊 token；secret/token/password/session 未進 URL/log/localStorage/明碼 DOM；角色仍於 API 層強制；未改任何 frozen/wire 契約。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終覆審 E6（含 follow-up-1/2）。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開、等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關）。
- commit：`[E6-follow-up-2] complete field isolation and safe invite rotation @ f5dcdfd` ＋ `docs: STATUS entry — E6-follow-up-2 READY-FOR-REVIEW @ f5dcdfd`

## E6-follow-up-3 — 關閉 session race + 消除 stale empty state — READY-FOR-REVIEW（2026-07-14）

分支 `e6-cloud-owner-console`（承 E6-follow-up-2 `f5dcdfd`）。Codex 覆審裁定「E6-follow-up-2 的後端、CLI 與主要 epoch 修正接受」（獨立重跑 **248 OK/skipped=1**＝C4 bsim live；QR decoder 確有執行；archived／E-CARE／PATCH 原子性／CLI 海報寫入失敗不輪換 token 皆修對；frozen diff 空），但點出 **2 個前端阻擋**，要求只做 follow-up-3、仍留本分支、**不改 frozen、不開 E7/EC、不 merge/push**。逐項確認為真並修（無反駁）。

### 一、兩必修（逐項）
1. **關閉 session resurrection race**（bug：①`logout` 等 logout HTTP 完成後才清畫面，網路卡住時資料一直可見；②`refreshSessionField` 無 generation guard，舊 `/auth/session` 回應可在登出後重填場域選單；③`cloudBootstrap()` 同型風險）。新增單調 `sessionEpoch`，由 `clearSession()` 遞增（同時遞增 `fieldEpoch`）；`onCloudUnauthorized`（401）與 logout 皆走 `clearSession()`。**logout 改為先 `clearSession()`＋顯示登入畫面（同步清 DOM），再 best-effort、不 await 的 logout POST**（`.catch(()=>{})`）——網路 stalled 不再把場域資料留在畫面。`cloudBootstrap()` 與 `refreshSessionField()` **在 await 前 capture `sessionEpoch`、回應後 `!== sessionEpoch` 即丟棄**，不重填 `sessionUser`/`sessionFields`/使用者名稱/switcher、不再呼叫 `onSession`/`applyRole`。所有寫 session identity 的 async 路徑（此二者為僅有入口）皆受同一 generation 保護。
2. **清掉所有 field-specific empty state**（bug：`clearAllPanels` 未隱藏 `sos-empty`/`events-empty`/`presence-empty`/`nodes-empty` 等；A 無 SOS 顯示 `sos-empty`，切到 B 後載入失敗仍顯示 B「沒有 SOS」＝救災看板不可接受的錯誤結論）。`clearAllPanels()` 現先隱藏 `sos-empty`／`sos-resolved-empty`／`events-empty`／`presence-empty`／`nodes-empty`／`roster-empty`；**新場域成功載入後才由各 render function 決定是否顯示 empty state**。⇒ 場域切換後若網路失敗，絕不顯示上一場域或失敗載入的「沒有 SOS／沒有節點」結論。
3. **邀請卡英文 `issuance` → 一般使用者看得懂的中文**：`一次性 issuance 管理` → `一次性核發管理`；`mg-invite-status`＝「邀請與輪換由伺服器端一次性核發管理。」。

### 二、驗證
- `python -X tracemalloc -W error::ResourceWarning -m unittest discover -s tests`：**252 OK（skipped=1＝bsim live-pipeline）**，較 follow-up-2 248 +4（`test_session_identity_writes_are_generation_guarded`／`test_logout_clears_ui_before_network`／`test_clear_panels_hides_field_empty_states`／`test_invite_card_is_plain_chinese`；並更新 `test_field_switch_has_epoch_guard` 以配合 logout/401 集中於 `clearSession()` 遞增的新架構）；**0 ResourceWarning**。QR decoder gate 續 non-skipped PASS。
- DESIGN_LANGUAGE §6 gates 逐條：gradient 0／CDN 0／external-URL 0（僅既有 E-CARE https 驗證 regex）／index.html+app.js 色字面值 0／true-emoji 0；`data-sample` 0。
- **frozen diff 空**：`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`webapp/tokens.css`／`wire.py` 對 E5 base `2934d66` byte-identical。
- 檔數：**3 gateway-only**（`webapp/app.js`、`webapp/index.html`、`tests/test_cloud_console.py`）；App `e4-app-cloud-integration`／`d0-hw-retarget`／lab／field-node 未碰。
- **真 uvicorn（loopback:8099，cloud form，2 場域 F1/F2 active，TEST-ONLY 隨機 secret）＋ in-app 瀏覽器 deterministic delayed-response 逐一驗證**：
  - **session resurrection**：login（switcher 2、`sessionFields` 2）→ 攔截延遲 `/auth/session` 800ms 且延遲 `/auth/logout` 2500ms（讓 server session 仍活）→ `refreshSessionField()` 後立即 logout → 該延遲 `/auth/session` 以**有效 200** resolve；事後 `cloud-username`→「—」、switcher 0、`sessionFields`=0、cloud-login 顯示（`PASS:true`）——即一個「本會重填」的合法 200 被 generation guard 正確丟棄。
  - **delayed logout HTTP**：延遲 logout POST 3000ms→按 logout；**即刻** `cloud-username`→「—」、switcher 0、cloud-login 顯示，且該 logout POST 仍 pending（`logoutStillPending:true`）——畫面清除不受網路 gate（`PASS:true`）。
  - **stale empty state**：F1（0 SOS，真 poll）`sos-empty` 顯示、`kpi-sos`＝「0」→ 攔截讓 F2 所有請求失敗→`switchField(F2)`；事後 `sos-empty` **隱藏**、`sos-active` 0 子節點、`kpi-sos`→「—」（非殘留「0」）、`nodes-empty` 亦隱藏（`PASS:true`）。
  - 水平溢出於 **1440/1024/390**（manage＋sos）全 **0**；**網路請求全 127.0.0.1:8099（零外網主機）**；console 0 error。（截圖服務逾時＝既知 pane infra 問題，非 app；改以 JS `scrollWidth−clientWidth` 與 DOM 斷言為客觀證據。）

### 三、deviation
- 無新增 deviation。follow-up-1/2 之範圍/依賴說明（`segno` runtime／`pyzbar`+`Pillow` 移 dev、QR＝一次性 CLI issuance、E-CARE app-bundle 全值、web 無 staff-rotate）續有效，本輪未更動 requirements/依賴/CLI。
- **安全紅線自檢**：join secret 無 HTTP readback（§12.4）續守；secret/token/password/session 未進 URL/log/localStorage/明碼 DOM；角色仍於 API 層強制；logout best-effort POST 仍帶 session cookie（伺服器端 session 照常銷毀），僅 UI 清除不再等待網路；未改任何 frozen/wire 契約。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終覆審 E6（含 follow-up-1/2/3）。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開、等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關）。
- commit：`[E6-follow-up-3] close session races and stale empty states @ 17dd481` ＋ `docs: STATUS entry — E6-follow-up-3 READY-FOR-REVIEW @ 17dd481`

## E6-follow-up-4 — durable logout teardown — READY-FOR-REVIEW（2026-07-14）

分支 `e6-cloud-owner-console`（承 E6-follow-up-3 `17dd481`）。Codex 覆審裁定「follow-up-3 其餘內容接受」（獨立重跑 **252 OK/skipped=1**＝C4 bsim；session generation／延遲回應／stale empty state 皆修對；frozen diff 空），但點出 **最後 1 個真正的登出安全問題**，要求只補 durable logout、仍留本分支、**不改 frozen、不開 E7/EC、不 merge/push**。確認為真並修（無反駁）。

### 一、阻擋（確認為真）
- follow-up-3 的 logout 是 **fire-and-forget 且無 `keepalive`**：立即 `clearSession()` 清畫面正確，但登出 HTTP 完全不等待、也不 keepalive。若使用者立刻關頁／跳轉／網路失敗，該請求可能被取消 ⇒ **伺服器 session 與 HttpOnly cookie 仍有效，重開頁可能自動登入回去** —— 與凍結契約「logout 立即銷毀 session 並清 cookie」不符。另 logout 回 `204`，原 `apiGet()` 會嘗試 `res.json()`（應 `raw:true`）。

### 二、修法（單一 fetch path，durable + keepalive）
1. **保留「點登出立即 clearSession()」**：click handler 仍先同步 `clearSession()`（清 DOM＋遞增 session generation）＋顯示登入畫面，**不 await**。
2. **`apiGet` 新增 additive `keepalive` option**：`if (options.keepalive) opts.keepalive = true;` 傳入 fetch opts —— **未新增第二條 fetch 路徑，`await fetch(` 仍僅 1 處**。
3. **新增 `durableLogout()`（click 與 retry 共用）**：先 `setCloudLoginBusy(true)`（停用登入表單），再 **`await apiGet("/api/v1/auth/logout", {method:"POST", raw:true, silent:true, keepalive:true})`**；`keepalive` 讓 POST 能存活於立即關頁／跳轉，`raw` 避免對 204 呼叫 `res.json()`。成功 204 → 隱藏警告＋重新啟用登入表單；**失敗不得靜默** → 顯示警告 banner `cl-logout-error`「伺服器登出未完成，請檢查連線後重試…您的登入階段可能仍然有效」＋ `cl-logout-retry` 重試按鈕，且**登入表單保持暫停**（不得讓使用者誤以為 server session 已失效）。`clearSession()` 會重置此 banner／表單，讓 fresh 401／login 從乾淨狀態開始。retry 按鈕置於 form 之外，故 busy-lock 不會停用它。

### 三、驗證
- `python -X tracemalloc -W error::ResourceWarning -m unittest discover -s tests`：**254 OK（skipped=1＝bsim live-pipeline）**，較 follow-up-3 252 +2（server `test_logout_destroys_session_and_cookie`＝204＋事後 `/auth/session` 401＋Set-Cookie 清除；shell `test_logout_is_durable_and_keepalive`＝keepalive+raw+await 走 apiGet、retry 已接線、`await fetch(` 仍 1）；並更新 follow-up-3 `test_logout_clears_ui_before_network` 配合新 handler（DOM 仍同步清、handler 本身不 await）。**0 ResourceWarning**、QR decoder 續 non-skipped PASS。
- DESIGN_LANGUAGE §6 gates 全空（gradient/CDN/external-URL 0，僅既有 E-CARE https regex；index.html+app.js 色字面值 0；true-emoji 0）；`data-sample` 0。
- **frozen diff 空**：`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`webapp/tokens.css`／`wire.py` 對 E5 base `2934d66` byte-identical。
- 檔數：**3 gateway-only**（`webapp/app.js`、`webapp/index.html`、`tests/test_cloud_console.py`）；App `e4-app-cloud-integration`／`d0-hw-retarget`／lab／field-node 未碰。
- **真 uvicorn（loopback，cloud form，owner1＋1 active 場域，TEST-ONLY 隨機 secret）＋ in-app 瀏覽器逐一驗證**：
  - **durable success**：登入後延遲 logout POST 1200ms→按 logout；**pending 期間** `cloud-username`→「—」、login 顯示、登入表單 disabled（含 `cl-user`）、warning banner 隱藏、POST 仍 pending；**204 落地後** 表單重新啟用、banner 隱藏、`logoutStatus:204`；事後 `/auth/session` 回 **401（server session 真銷毀）**（`PASS:true`）。
  - **failure not silent**：攔截讓 logout POST reject→按 logout；DOM 已清、warning banner **顯示**、登入表單**保持 disabled**、retry 按鈕在；還原網路後按 retry→banner 隱藏、表單啟用、事後 `/auth/session` 401（`PASS:true`）。
  - **keepalive 實走**：攔截捕捉真實 logout fetch opts＝`{keepalive:true, method:"POST", credentials:"include"}`（`PASS:true`）—— 證 keepalive/raw 自單一 apiGet 路徑送出。
  - 390 顯示 login overlay＋warning banner 時 **0 水平溢出**；網路全 loopback（零外網）；console 0 error。（截圖服務逾時＝既知 pane infra；改以 JS DOM 斷言＋fetch-opts 捕捉為客觀證據。app.js 靜態快取問題以換 port fresh origin 解。）

### 四、deviation
- 無新增 deviation。follow-up-1/2/3 之範圍/依賴說明續有效，本輪僅前端 durable-logout（未動 requirements/CLI/server 契約；logout 端點行為＝既有 E6 實作：驗 session→delete_session→204+delete_cookie）。
- **安全紅線自檢**：logout 現 durable（keepalive）確實銷毀 server session＋清 HttpOnly cookie，符凍結契約；失敗顯式告警＋retry，不讓使用者誤判已登出；session cookie 仍隨 POST 送出、僅 UI 不再靜默；secret/token/password/session 未進 URL/log/localStorage/明碼 DOM；未改任何 frozen/wire 契約；`await fetch(` 仍單一路徑。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終確認 E6（含 follow-up-1/2/3/4）。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開、等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關）。
- commit：`[E6-follow-up-4] make cloud logout teardown durable @ fc0fe9b` ＋ `docs: STATUS entry — E6-follow-up-4 READY-FOR-REVIEW @ fc0fe9b`

## E6-follow-up-5 — logout session-expiry deadlock fix — READY-FOR-REVIEW（2026-07-14）

分支 `e6-cloud-owner-console`（承 E6-follow-up-4 `fc0fe9b`）。Codex 覆審裁定「follow-up-4 主要修正正確」（獨立重跑 **254 OK/skipped=1**＝C4 bsim；session generation／延遲回應／stale empty state／durable-logout 皆修對；frozen diff 空、分支 clean），但點出 **最後 1 個 session-expiry deadlock**，要求只補 follow-up-5、仍留本分支、**不改 frozen、不開 E7/EC、不 merge/push**。確認為真並修（無反駁）。

### 一、阻擋（確認為真）
- `durableLogout()` 把**所有**錯誤都當「登出尚未完成」→ 永久停用登入表單＋顯示 retry。但 session 超過 24h 或被撤銷時，後端 `POST /api/v1/auth/logout` 會在 `_require_session()` 合法回 **401**（`cloud.py`）。此時：伺服器 session 實際上**已不存在**，前端卻保持登入表單 disabled，按「重試登出」只會永遠再收 401，使用者只能**重新整理**才能恢復。follow-up-4 的 active-session `204` 測試通過，但**未覆蓋 expired/revoked-session 401**。

### 二、修法（狀態碼分類；不全域吞 401）
1. **`apiGet` 拋出的 HTTP error 帶可機驗 `.status`**：新增 `httpError(status,msg)`（`e.status = status`），兩處 throw 改 `throw httpError(401, "unauthorized")`／`throw httpError(res.status, ...)`；transport 失敗仍 `throw err`（無 `.status`）。故呼叫端可**靠狀態碼**分類，不靠顯示文字。
2. **`durableLogout()` 依結果分類**：
   - `204` → 登出成功：隱藏警告＋恢復登入表單。
   - `401` → session 已不存在（過期／撤銷）：亦屬 **terminal success**——`if (!(e && e.status === 401))` 才顯示警告；401 落入 fall-through，隱藏警告＋恢復登入表單（**不再 dead-lock**）。
   - network error／其他非成功 HTTP → teardown 未確認：維持警告 banner＋停用表單＋retry（不吞）。
3. **保留既有保證**：click 當下先 `clearSession()` 立即清敏感 DOM；logout 仍走**單一** apiGet/fetch path（`await fetch(` 仍 1）；POST 帶 `keepalive:true`；204 用 `raw:true` 不解析 JSON。
4. **401-as-success 僅限 durable logout 路徑**（`silent:true` 使 apiGet 不跑全域 `onCloudUnauthorized`）——401 在別處仍具權威、不被全域吞掉；未改 frozen `cloud_api_v1` 契約。

### 三、驗證
- `python -W error::ResourceWarning -m unittest discover -s tests`：**256 OK（skipped=1＝bsim live-pipeline）**，較 follow-up-4 254 +2：
  - server `test_logout_of_revoked_session_answers_401`（login→`delete_session` 撤銷→logout 該 stale cookie 回 **401**；active-session `test_logout_destroys_session_and_cookie` 續驗 204+事後 401+cookie 清）。
  - shell `test_durable_logout_treats_401_as_terminal_success`（`e.status = status`／`throw httpError(401,`／`throw httpError(res.status,` 皆在；`durableLogout` body 內 `e.status === 401` 於 `show("cl-logout-error", true)` 之前——即 401 略過警告 fall-through 恢復表單；warning 僅 1 處；success 路徑 `setCloudLoginBusy(false)`）。
  - follow-up-3/4 既有 immediate DOM-clear／keepalive／raw／single-fetch-path 測試**無退化**。**0 ResourceWarning**、QR decoder 續 non-skipped PASS。
- DESIGN_LANGUAGE §6 gates 全空（gradient/CDN/external-URL 0，僅既有 E-CARE https regex；index.html+app.js 色字面值 0；true-emoji 0）；`data-sample` 0。
- **frozen diff 空**：`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`webapp/tokens.css`／`wire.py` 對 E5 base `2934d66` byte-identical。
- 檔數：**2 gateway-only**（`webapp/app.js`、`tests/test_cloud_console.py`；index.html 本輪未動——banner/retry markup 於 follow-up-4 已存在）；App `e4-app-cloud-integration`／`d0-hw-retarget`／lab／field-node 未碰。
- **真 uvicorn（loopback，cloud form，owner1＋1 active 場域，TEST-ONLY 隨機 secret）＋ in-app 瀏覽器逐一驗證**（對 logout URL 注入決定性結果，不觸真 session）：
  - **A 401（terminal success）**：`durableLogout` 回 `true`、登入表單**重新啟用**、warning 隱藏 → **deadlock 已修**。
  - **B network error／C 5xx**：回 `false`、表單**保持 disabled**、warning banner＋retry 顯示。
  - **D 失敗後 retry 遇 401**：回 `true`、表單恢復、warning 隱藏——**無永久 dead-lock**。
  - **真 204**：攔截捕捉真實 logout fetch opts＝`{keepalive:true, method:"POST", credentials:"include", hasBody:false}`（單一 apiGet 路徑）；點真 logout→表單恢復、warning 隱藏、`cloud-username`→「—」；事後 `/auth/session` 回 **401（server session 真銷毀）**。
  - console 0 error；網路全 loopback（零外網）。（截圖服務逾時＝既知 pane infra；改以 JS DOM 斷言＋fetch-opts 捕捉為客觀證據。keepalive POST 於 devtools 顯 `ERR_ABORTED` 係 renderer 交棒 browser process 的既知標註——伺服器 204＋事後 401 證請求確實完成。）

### 四、deviation
- 無新增 deviation。follow-up-1/2/3/4 之範圍/依賴說明續有效，本輪僅前端 logout 結果分類＋apiGet error status（未動 requirements/CLI/server 契約；logout 端點行為＝既有 E6 實作）。
- **安全紅線自檢**：401 視為「已無有效 session」僅限 durable-logout 路徑（`silent:true`）；別處 401 仍具權威、未全域吞；logout 仍 durable（keepalive）銷毀 server session＋清 HttpOnly cookie；失敗顯式告警＋retry；secret/token/password/session 未進 URL/log/localStorage/明碼 DOM；未改任何 frozen/wire 契約；`await fetch(` 仍單一路徑。
- **deviation / BLOCKED: none。**
- next: 回報 Codex 最終覆審 E6（含 follow-up-1/2/3/4/5）。通過才由 Owner/Codex 記 E6 sign-off；E7/EC 未開、等指令。E2 §10 真 VPS USER-GATE 仍待 Owner（與本地 E6 無關）。
- commit：`[E6-follow-up-5] recover login form after a 401 logout @ 921896d` ＋ `docs: STATUS entry — E6-follow-up-5 READY-FOR-REVIEW @ 921896d`

---

## [2026-07-14] E6 sign-off — accept cloud owner/staff console @ 921896d — 執行者：Owner 授權 / Codex 最終覆審 PASS（STATUS-only）

- **Codex 最終覆審 E6：PASS，Owner 授權正式簽核。本 entry 僅追加 STATUS，零 code/spec/契約變更。**
- **接受的 functional commits（分支 `e6-cloud-owner-console`，自 E5 sign-off tip `2934d66` 建立）**：
  - `ed5a278` `[E6] cloud owner and staff console`
  - `c1f4981` `[E6-follow-up] enforce archived isolation and console consistency`
  - `f5dcdfd` `[E6-follow-up-2] complete field isolation and safe invite rotation`
  - `17dd481` `[E6-follow-up-3] close session races and stale empty states`
  - `fc0fe9b` `[E6-follow-up-4] make cloud logout teardown durable`
  - `921896d` `[E6-follow-up-5] recover login form after a 401 logout`
- **最終 gate（於 `921896d`）**：
  - `python -W error::ResourceWarning -m unittest discover -s tests`：**256 tests OK（skipped=1＝C4 bsim live-pipeline）**；**ResourceWarning gate 通過（0 warning）**。
  - frozen contracts diff **空**：`docs/specs/cloud_api_v1.md`／`docs/API_V1.md`／`webapp/tokens.css`／`ignirelay_gateway/wire.py` 對 E5 base `2934d66` **byte-identical**。
  - gateway tree clean；分支未 merge、未 push。
- **Codex 獨立確認的收尾不變量（E6-follow-up-5）**：
  - `401` **只有** durable logout 路徑視為終態成功；其他 API 的 `401` 行為**未放寬**（仍走全域 `onCloudUnauthorized`／登入）。
  - `204`、`raw:true`、`keepalive:true`、click 當下立即清 DOM 全保留。
  - 網路錯誤與非 `401` HTTP 錯誤仍**鎖定登入表單並顯示重試**。
- **E6 sign-off 明列（接受的安全/單源不變量，跨全部 follow-up）**：
  - **單源、不 fork**：同一份 `webapp/` 依 server capabilities 切 LAN／cloud，`await fetch(` 仍**單一路徑**；同一份 server 無第二實作。
  - **role enforcement 於 API 層**：member 無 console（相關讀取 401）；staff 只讀、每個 management mutation 403；owner 可管理。
  - **archived 真唯讀**：mutation→403 `field_closed`（連 owner）；UI 隱藏 mutation 卡＋橫幅。
  - **field isolation**：`fieldEpoch` 守衛使慢回應不會畫錯場域；`clearSession()`＋`clearAllPanels()` 於 switch／logout／401 清 identity＋field DOM＋empty-state，切場域載入失敗不殘留上一場域結論。
  - **session 安全**：`sessionEpoch` 阻止 session resurrection（慢的合法 200 被丟棄）；logout durable（`keepalive` 真銷毀 server session＋清 HttpOnly cookie），失敗顯式告警＋retry，過期/撤銷 401 恢復登入而不 dead-lock。
  - **join secret 無 HTTP readback（§12.4）**：QR＝一次性 CLI issuance；web 無 staff-token rotate／readback。
  - **E-CARE 全值僅於 authenticated member app-bundle（§10.4）**，console 一律 masked、不入 log。
  - secret／token／password／session 未進 URL／log／localStorage／明碼 DOM；未改任何 frozen／wire 契約與 B4 驗證。
- **未宣稱 Stage E DONE**：E6＝雲端場域主後台 sign-off；**E7／EC 尚未開**（本 entry 後方可依 Owner 指令開 E7）；E2 §10 真 VPS USER-GATE 仍待 Owner 部署回填（與 E6 本地驗收無關）。
- **正式階段狀態**：E1 DONE、E3 DONE、E4 sign-off、E5 sign-off、**E6 sign-off DONE**（本 entry）；E2＝VPS USER-GATE pending。下一步＝Owner 授權開 **E7 自訂地圖校準**（gateway 新分支 `e7-custom-map` 自本 E6 sign-off tip 建立；App 新分支 `e7-custom-map` 自 `e4-app-cloud-integration` 建立；main／`d0-hw-retarget` 不碰、不 merge、不 push）。
- **deviation \ BLOCKED: none。**
- commit: `docs: E6 sign-off — accept cloud owner/staff console @ 921896d`

---

## [2026-07-15] E7 — 場域自訂地圖（georeferencing）READY-FOR-REVIEW — 執行者：Claude（施工 AI，Owner/Codex 授權，E6 sign-off 後開 E7）

分支 `e7-custom-map`（自 E6 sign-off tip `4beadfc` 建立）。前置 E1（`map_calibration_v1.md`＋vectors＋generator，E1 已 sign-off 凍結）、E6 sign-off、A10b 皆具備。**不改任何 frozen（`cloud_api_v1.md`/`API_V1.md`/`tokens.css`/`wire.py`/E1 三檔）、不開 EC、不宣稱 Stage E DONE、未 merge/push；App `d0`/main 未碰。**

### 一、範圍與交付（本輪 gateway 側）
- **伺服器變換（`ignirelay_gateway/map_calibration.py`，新）**：`map_calibration_v1.md` 的 cloud 消費者，逐句對照凍結 generator 參考實作（相同 sum 次序、binary64、§7 檢查順序、§6 鏡像）；純 stdlib（僅 `math`），無副作用、LAN 形態不 import。
- **`PUT/GET /map`（§10.1-10.2）**：owner 上傳→Pillow 重編碼（最長邊≤4096 縮放、EXIF/metadata 全剝除、sha256 定址、PNG/JPEG 依輸入類別）；8MB→413、非影像/錯型→415、空 body→400；下載雙認證（session owner/staff 或 member_token），`ETag`＋`Cache-Control: private, max-age=86400`＋`If-None-Match`→304、無圖→404。**認證先於 Pillow 重編碼**（未認證者不耗 CPU）。Pillow＝cloud 形態 runtime 依賴，僅於上傳路徑內 import。
- **`PUT/GET /map/calibration`（§10.3）**：owner-only；跑同一份 fit 驗證，任何 §8 拒絕原因→`400 {detail:<reason>}`；**單一來源＝只存 control points（JSON），無任何 a/b/tx/ty/scale/θ 欄位**；回應含重算的 display fit summary（rms_px/rms_m/scale）——never an input；無圖先於 fit→`409 no_map`；換圖尺寸不同→同一交易清除舊點（§10.1）。
- **field GET/PATCH＋member app-bundle**：`map`/`calibration` 由既有 `null` 佔位改為回填真值（calibration 僅 control points，§10.4）。
- **console（webapp）**：`panel-map` 加入自足 JS 校準消費者（`mcFit`/`mcForward`，同凍結常數 111320.0/110574.0，refit from points）——owner 上傳圖、2–10 個**可拖曳**對位點＋每點 lat/lng 輸入、**即時 RMS（公尺）**、儲存；人員/節點/SOS **疊加**（SOS 永遠最上層）＋不確定圈＋stale 淡化。顏色一律走 `tokens.css` class（app.js 零色字面值）；二進位上傳走**單一 fetch path**（`apiGet` 新增 additive `rawBody`/`contentType`，`await fetch(` 仍 1）；SVG 以 innerHTML 建（HTML parser 自動賦 SVG namespace，避開 §6 namespace-URL 字面值）。staff 唯讀（無對位點/儲存/上傳，仍見圖）；archived→mutation 403 field_closed。

### 二、DoD 對照
- **D2（Python vectors 綠）DONE**：`tests/test_map_calibration_vectors.py`＝以 sibling 相對路徑 `../IgniRelay/docs/specs/map_calibration_v1_vectors.json`（`IGNIRELAY_MAP_CAL_VECTORS` 可覆寫）就地讀取**同一份**（禁複製）；14 positive refit 內 §10 容差、7 negative 原因精確、反射觸發 mirror。
- **D3（校準冪等）DONE（伺服器側）**：`test_calibration_save_reload_refit_is_idempotent`＝PUT→GET control points byte-round-trip、伺服器重算 fit 穩定、再 PUT 同點無漂移。
- **D5 部分**：GATE-GW＝`python -W error::ResourceWarning -m unittest discover -s tests` **278 OK（skipped=1＝C4 bsim）**、0 ResourceWarning；DESIGN_LANGUAGE §6（app.js 零 `://`／色字面值／`createElementNS`；app.css/index.html 零 hex/rgb；`await fetch(` 仍 1）通過；frozen diff（四檔對 `2934d66`）byte-identical。
- **D4（console overlay smoke）DONE（後台側）**：真 uvicorn(loopback:8102,cloud,owner1+staff1+active 場域+已存地圖+2 點校準)+in-app 瀏覽器逐一驗證：owner 地圖頁載入圖（800×600 解碼）、2 對位點、RMS「0.00 m」、上傳器在；注入 person+SOS marker→**SOS 為最後繪製（最上層）**＋不確定圈；擾動 3 點→RMS「41.71 m」即時更新、class ok；鏡像/共線→中文原因＋儲存禁用；真 SAVE round-trip（伺服器存 3 點 rms_m 41.4、pins reload 3）；staff 唯讀（0 pins/無儲存/無上傳/仍見圖）；1280 與 390 水平溢出 0、console 0 error、全 loopback。

### 三、deviation / 尚未完成
- **deviation（依賴）**：新增 `Pillow==12.1.1` 為 **cloud 形態 runtime** 依賴（§10.1 地圖重編碼；LAN 不 import）。附錄 F 列 10.x line，本機 Python 3.14.1 無 10.x cp314 wheel，故 pin 12.1.1（同 cryptography/segno 的 environment-driven G13 慣例）——**flag 給 Owner 追認附錄 F 條目**。requirements.txt 已註記。
- **尚未完成（明列，供 Codex 覆審知情）**：**App 端「live field-screen 疊加掛載」未於本輪落地**——App 已交付 production 變換 lib＋overlay widget＋conformance＋smoke（見 App repo `fb53e9d`／D1 綠），但把 overlay 掛進真實 field 畫面尚需（a）由 app-bundle 解析 calibration control points 進 membership、（b）將 E4 快取圖解碼為 `ui.Image`、（c）field 畫面新增地圖區塊並餵入 member 的 SOS/presence marker。此整合會動到**已 sign-off 的 E4 雲端管線**與 511 行 live 畫面，風險較高，故留待本輪 Codex 覆審後的 follow-up 完成（並重跑 E4 迴歸）。**owner 校準工作流（E7 主體）已 100% 可用並經真瀏覽器驗證。**
- **安全紅線自檢**：join secret 無 readback；calibration 只存/傳 control points（無係數）；投影像素/距離為 display-only 未進 wire/DB；EXIF 上傳即剝除（避免洩露拍攝者 GPS）；未改 frozen/wire 契約與 B4 驗證。
- **deviation \ BLOCKED: none（除上列 Pillow 依賴追認 + App live-mount follow-up）。**
- next: 回報 Codex 覆審 E7。App live-mount follow-up 待覆審後補；不自行 sign-off、不開 EC、不宣稱 Stage E DONE。E2 §10 真 VPS USER-GATE 仍待 Owner（與 E7 無關）。
- commit：`[E7] cloud custom map upload, calibration store + console UI @ b4e75d1` ＋ `docs: STATUS entry — E7 READY-FOR-REVIEW @ b4e75d1`（App repo：`[E7] App map-calibration transform + overlay view @ fb53e9d` ＋ App STATUS entry）

---

## [2026-07-15] E7-follow-up — Codex 中期審查修正 READY-FOR-REVIEW — 執行者：Claude（施工 AI，Owner/Codex 授權）

分支 `e7-custom-map`（續同分支，未切 main、未 merge/push、未開 EC）。回應 Codex E7 中期審查六點；Owner 裁定：①接受 `Pillow==12.1.1`（Python 3.14 相容偏差，非 blocker）②不接受「節點圖層永久留空」③採部署座標設計（節點不裝 GPS/不經 LoRa 回報位置，安裝時手機取座標一次寫入 USB provisioning＋cloud registry，Stage D 負責真寫入/持久化/三方一致）④**明確授權依 G6 對 `cloud_api_v1.md` 做 additive rev bump**（不改任何 wire/GATT/provisioning 既有欄位語意）。**本 entry 為 gateway 側（二/三/四/五）；App 側（一）見 App repo；Stage D 驗收規劃（六）記於 App repo `docs/MASTER_EXECUTION_PLAN.md §8/§8.1`。**

### 二、JS 校準改為真 conformance（原僅 grep 字串→不算）
- **抽出共享生產模組 `webapp/map_calibration.js`**：mcFit/mcForward/**mcInverse**/mcClampToImage＋凍結常數；瀏覽器掛 `window.IgniMapCal`、Node 走 `module.exports`（單一來源，同一檔）。`index.html` 於 app.js **之前**載入；app.js 改以 `IgniMapCal` 解構消費（移除內嵌 mcFit/mcForward，`await fetch(` 仍 1）。
- **Node conformance harness `tests/js/map_calibration_conformance.js`**：`require` 生產模組，就地讀**同一份** `docs/specs/map_calibration_v1_vectors.json`（禁複製），對全 14 positive 驗 fit/forward/inverse＋§10 容差、全 7 negative 依宣告原因拒絕、反射觸發 mirror、clamp 驗到圖界；印 JSON summary，任何不符 exit≠0。
- **Python 包裝 `tests/test_map_calibration_js_vectors.py`**：spawn `node` 跑 harness、斷言 exit 0＋summary 計數（node 缺→skip，本機/CI 有 node 必綠）。⇒ **Dart／Python／JS 三消費者對同一 corpus 全過**（本機實跑 `{"ok":true,"positive":14,"negative":7,"probes":28,"inverse":28}`）。

### 三、地圖上傳安全（§10.1 加固）
- **認證先於讀 body**：`put_map` 先 Content-Type（415）→`_require_field_role(owner,mutation)`→**才**讀 body（未授權/大 body 由 403/401 先擋，證於測試回 403 而非 413）。
- **streaming 有界讀（硬上限 8 MiB）**：`_read_capped_body` 逐 chunk 累積、超限即 413，**不先整包載入**；無 Content-Length／chunked 亦守（httpx generator body 走 chunked 驗）。
- **格式對宣告 MIME 一致**：Pillow 解出 `format` 必須符宣告（JPEG 冒充 png／反之→415）。
- **decompression bomb**：`Image.MAX_IMAGE_PIXELS=64_000_000`＋`warnings.simplefilter("error", DecompressionBombWarning)`；超限（小檔巨像素，8200×8200 灰階 PNG）→413，不展開進記憶體。
- 補測 `tests/test_cloud_map_upload_security.py`（6）：未授權大 body（403/401）、無 CL 超限、chunked 超限、偽造格式×2、bomb、合法上傳。

### 四、console 校準 UX
- **拖曳 clamp 到實際圖寬高**（`mcClampToImage(...,mapState.w,mapState.h)`）而非固定 65535。
- **改 lat/lng 立即 redraw overlay**（原僅更 RMS）：輸入 handler 加 `redrawOverlay()`。真瀏覽器驗改 lat→marker cx 300→290.95 即時位移。

### 五、Cloud Node Registry（§15，`cloud_api_v1.md` rev `-1`→`-2`，Owner G6）
- **contract**：additive §15＋§10.4 `nodes` key＋changelog；明記 Owner G6 授權、僅新增 service-layer registry、wire/GATT/provisioning frozen 語意全不變。
- **schema `field_nodes`**：`(field_id_hex,node_id) PK`；`node_id` u16、canonical `api_id=node-{node_id}`（＝§8.7 heartbeat `source_node_id`，合併鍵）、`display_name`、`install_lat_e7/lng_e7/accuracy_m`（可 null＝不可上圖）、`updated_ms`。
- **API（field-scoped）**：`GET /nodes/registry`（owner/staff，**合併** registry 座標＋§8.7 health）、`PUT/DELETE /nodes/registry/{node_id}`（owner-only；node_id/座標範圍驗；archived→403）。跨 field 403、rows 不越 field。
- **合併語意**：已註冊未收心跳→`health:null,never_seen:true`（可上圖）；有心跳未註冊→列 health 但 `install_*:null,mappable:false`（**地圖不虛構座標**）。
- **app-bundle** additive `nodes`＝已註冊且有座標者（App overlay 只用權威安裝座標；health 不下發成員）。
- **console**「節點部署登記」卡：owner 新增/編輯名稱＋座標、**從地圖選點**（`mcInverse`，需已校準）、退役、health 徽章；staff/member 唯讀（成員 401）；地圖疊加 node marker（只取有座標者）。
- 補測 `tests/test_cloud_nodes_registry.py`（13）：CRUD/角色/跨 field 隔離/非法 node_id·座標/lone-coord/registered-never-seen/heartbeat 合併/unregistered-heartbeat 不產假 marker/app-bundle 只帶有座標/delete(204→404)/delete 後回退未註冊/archived 拒 mutation。

### DoD / gates（gateway 側）
- **GATE-GW**：`python -W error::ResourceWarning -m unittest discover -s tests` → **298 OK（skipped=1＝C4 bsim）**、0 ResourceWarning／tracemalloc clean（278→298＝+13 +6 +1）。
- **JS conformance**：`node tests/js/map_calibration_conformance.js …` → exit 0（14/7/28/28）。
- **DESIGN_LANGUAGE §6**：app.js/map_calibration.js/app.css/index.html 零 `://`／hex/rgb／`createElementNS`／emoji／gradient/CDN；`await fetch(` 仍 1；module 零 fetch。
- **frozen 未授權修改＝空**：`API_V1.md`／`tokens.css`／`wire.py` 對 `2934d66` byte-identical；`cloud_api_v1.md` 依 **Owner G6** 才動（`-1`→`-2` 純 additive）；E1 三檔＋wire/GATT/provisioning 契約未動。
- **真瀏覽器 D4（loopback:8112,cloud）**：map 頁 IgniMapCal 載入、0 console error；overlay 依共享變換畫 `mk node×1`（僅 node-7 有座標）＋`mk person×2`＋`mk sos×1`＋2 owner pins＋不確定圈；RMS「0.00 m」；node-7「電 82% · 在線」（health 合併）＋node-12「未上線」＋名稱「南口閘」UTF-8 正確；改 lat→marker 即時位移（redraw-on-edit 生效）。

### deviation / BLOCKED
- **deviation①**：`Pillow==12.1.1` cloud-form runtime（Owner 本輪接受；requirements.txt 已註記；附錄 F 追認）。
- **deviation②**：app-bundle additive `nodes` 對成員下發節點固定安裝座標——與 GATT HELLO 11/12/13 既已本地廣播一致、非 PII（§12.2）；設計決定。
- **BLOCKED: none。** 無需改任何 frozen wire/GATT/provisioning 欄位即完成。
- next：回報 Codex 覆審 E7-follow-up（六項）。**不自行 sign-off、不開 EC、不宣稱 Stage E DONE／Exit。** E2 §10 真 VPS USER-GATE 仍待 Owner（與 E7 無關）。
- commit：`[E7-follow-up] cloud node registry + real JS conformance + upload hardening + console UX @ 00bc55f` ＋ `docs: STATUS entry — E7-follow-up READY-FOR-REVIEW @ 00bc55f`。

## [2026-07-15] E7-follow-up-2 READY-FOR-REVIEW — 節點 registry partial-update + body 邊界 + auth-before-body（gateway `aafceca`；未 merge/push）

Codex E7-follow-up 覆審提 4 個阻擋，其中 3 個屬 gateway 側（另 1 個 App 側同輪修）。**保留 `00bc55f`/`a0ea7dd`，新增 follow-up-2 functional + STATUS 兩段式；不 merge/push、不開 EC、不宣稱 E7 sign-off／Stage E DONE。**

### 必修3 — Node Registry PUT 改為 presence-aware ＋ 原子（§15.3）
- **語意**：body 送任意 subset＝欄位「未出現」**保留**既有值、「明確 null」**清除**、全新節點缺省欄位才是 null。修正舊行為（未送欄位被覆寫為 null）。
- `_validate_node_body` 改回傳「只含 body 實際帶到的欄位」的 dict；`cloudstore.upsert_field_node(fields=…)` 動態組 **單一** `INSERT … ON CONFLICT DO UPDATE SET`，`SET` 只碰有帶到的欄位 → 無 read-modify-write 缺口，兩個各帶一欄的並行 PUT 不會互相遺失。
- **「從地圖選點」**只送 lat/lng → 不再清掉 `display_name`／`install_accuracy_m`（console JS 未動，行為改自後端）。lat/lng 仍須成對（單邊或一 null 一值→400）。
- **spec §15.3 文義**：補「absent=keep／null=clear／atomic」規範文字；**未再 bump rev**（`cloud-api-v1-2` 仍未 sign-off，Codex 允本輪修文義）。header/changelog 未動。

### 必修4 — request body 邊界 ＋ 認證先於讀 body
- `_read_capped_body`：在 `extend` **之前** 檢查 `len(chunk) > cap - len(buf)`，超限立即 413——單一超大 chunk 不會先被複製進 buffer（舊碼是 extend 後才檢查）。
- `_json_object`：改走 `_read_capped_body`（**64 KiB** 上限）；所有 control JSON（join/patch/ecare/roster/calibration/node）皆有界，無 Content-Length／chunked 亦守。
- **auth-before-body**：`put_calibration`、`put_node` 都改成先 `_require_field_role(owner_only,mutation)` 才讀/解析 body 與跑 fit（`put_map` 前輪已如此）。未登入/非 owner 不會讓我們讀 body 或花 CPU。

### 補測（gateway，+6；`304` OK）
- `test_cloud_nodes_registry.py`：`test_partial_update_keeps_unsent_fields`（name-only 保留座標/accuracy、coord-only 保留 name/accuracy）、`test_explicit_null_clears_field`、`test_sequential_single_field_updates_do_not_lose`；並把舊 `test_owner_upsert_edit_and_read` 斷言改為 accuracy **保留**（不再是 null）；`test_lone_coordinate_rejected` 加「一 null 一值」案例。
- `test_cloud_map_upload_security.py`：`test_single_oversized_chunk_is_413_without_buffering`（單 9 MiB chunk）、`test_unauth_large_json_body_is_auth_error_not_read`（未登入巨大 JSON→401，body 未讀）、`test_authed_oversized_json_body_is_413`（登入後 >64 KiB→413）。

### DoD / gates（gateway 側）
- **GATE-GW**：`python -W error::ResourceWarning -m unittest discover -s tests` → **304 OK（skipped=1＝C4 bsim）**、0 ResourceWarning／tracemalloc clean（298→304＝+6）。
- **JS conformance**：`node tests/js/map_calibration_conformance.js ../IgniRelay/docs/specs/map_calibration_v1_vectors.json` → exit 0（14/7/28/28，生產 module 未動）。
- **frozen 未授權修改＝空**：`API_V1.md`／`tokens.css`／`wire.py` 對 `2934d66` byte-identical；`cloud_api_v1.md` 只在 §15.3 補文義（無 rev bump／無新 endpoint／無 wire/GATT/provisioning 變動）；webapp（app.js/map_calibration.js/app.css/index.html）**本輪未動**（console 行為改自後端）。
- **DESIGN_LANGUAGE §6**：webapp 未動故續綠。

### deviation / BLOCKED
- 沿用 follow-up：**deviation①** `Pillow==12.1.1` cloud-runtime（Owner 接受）；**deviation②** app-bundle additive `nodes` 下發固定安裝座標（同 GATT HELLO 11/12/13，非 PII）。
- **BLOCKED: none。** 無需改任何 frozen wire/GATT/provisioning 欄位即完成。
- next：回報 Codex 最終覆審 E7-follow-up-2（雙 repo，四項）。**不自行 sign-off、不開 EC、不宣稱 Stage E DONE／Exit。** E2 §10 真 VPS USER-GATE 仍待 Owner（與 E7 無關）。
- commit：`[E7-follow-up-2] node registry partial-update + body caps + auth-before-body @ aafceca` ＋ `docs: STATUS entry — E7-follow-up-2 READY-FOR-REVIEW @ aafceca`。

## [2026-07-15] E7-follow-up-3 READY-FOR-REVIEW — per-endpoint JSON cap 修復 /ingest + /gateway-sync（gateway `a4f307b`；未 merge/push）

Codex E7-follow-up-2 覆審：前四 blocker 已確認修正，但 follow-up-2 的 64 KiB `_json_object` 全域 cap 帶出 1 個 gateway-side P1。**保留 `aafceca`/`0e19f70`，新增 follow-up-3 functional + STATUS 兩段式；不 merge/push、不開 EC、不宣稱 E7 sign-off／Stage E DONE。**（另 1 個 P1 屬 App side，同輪 App repo 修。）

### P1 — 64 KiB 全域 JSON cap 破壞 E3/E5 batch 契約
- **問題**：follow-up-2 把 `_json_object` 全部套 64 KiB,連 `/api/v1/ingest`（E3 §8.1）與 `/gateway-sync`（E5 §8.2）都被限；契約合法批次（100 個、每個 decoded 2048 bytes 的 envelope ≈ 273,615 bytes）現在被 JSON reader 誤回 413,無法進入逐筆驗證。
- **修法**：control JSON（node/calibration/login/patch/join/roster…）**維持** 64 KiB 緊 cap；`/ingest` 與 `/gateway-sync` 改走**獨立** batch cap（`_BATCH_MAX_BODY_BYTES`）—依契約推導：100 items × 每個 ≤4096-byte envelope（base64/JSON 包 ≤8 KiB）+ wrapper ＝約 816 KiB。契約內所有 100-item 合法批次皆能進逐筆 pipeline;只有超過 batch 界線的 body 才被拒,且由 **streaming reader**（append 前檢查、buffering/JSON parse 之前)回 413。
- **未改**：1–100 item 規則、逐筆 reason、results↔request 對齊、任何 frozen API 語意。batch cap 與 control cap **分離**,提高 batch cap 不會鬆動 node/calibration/login 等 control body。

### 補測（gateway,+5;`309` OK）
- `test_cloud_ingest.py`（+3）：`test_large_legal_batch_reaches_per_item`（100×2048→200＋100 逐筆 verdict）、`test_batch_near_envelope_limit_reaches_per_item`（100×4096 邊界→逐筆）、`test_body_over_batch_cap_is_reader_413`（body 超 batch 界線→reader 413）。既有 `test_over_100_is_413`（101 item→413 count）不受影響。
- `test_gateway_sync_endpoint.py`（+2）：`test_100_large_records_reach_per_item`（100 筆各帶 ~4 KiB payload→200＋100 accepted）、`test_body_over_batch_cap_is_reader_413`（認證後超界線→reader 413）。
- control JSON >64 KiB → 413 由既有 `test_authed_oversized_json_body_is_413`（node）續守。

### DoD / gates（gateway 側）
- **GATE-GW**：`python -W error::ResourceWarning -m unittest discover -s tests` → **309 OK（skipped=1＝C4 bsim）**、0 ResourceWarning（304→309＝+5）。
- **frozen 未授權修改＝空**：`API_V1.md`／`tokens.css`／`wire.py` 對 `2934d66` byte-identical；`cloud_api_v1.md` **本輪未動**（follow-up-2 的 §15.3 文義已 commit,無新變更）；webapp 本輪未動。JS conformance harness 沿用 exit0（生產 module 未動）。
- 本輪 gateway 僅動 `cloud.py`＋2 測試檔。

### deviation / BLOCKED
- 沿用：**deviation①** `Pillow==12.1.1`；**deviation②** app-bundle additive `nodes`。
- **BLOCKED: none。** 無需改任何 frozen wire/GATT/provisioning 欄位即完成。
- next：回報 Codex 最終覆審 E7-follow-up-3（雙 repo,2 個 P1）。**不自行 sign-off、不開 EC、不宣稱 Stage E DONE／Exit。** E2 §10 真 VPS USER-GATE 仍待 Owner（與 E7 無關）。
- commit：`[E7-follow-up-3] per-endpoint JSON cap — unbreak /ingest + /gateway-sync @ a4f307b` ＋ `docs: STATUS entry — E7-follow-up-3 READY-FOR-REVIEW @ a4f307b`。

## [2026-07-15] ★ E7 sign-off — 自訂地圖校準服務 ACCEPTED（Codex final review PASS + Owner；gateway STATUS-only；未 merge/push）★

Codex 最終覆審判定 **E7 PASS**。本 commit **僅記錄 sign-off,不改任何 code/spec/test**。

- **E7 sign-off: 2026-07-15**
- 接受 gateway functional commit chain：`b4e75d1`（E7）＋ `00bc55f`（follow-up）＋ `aafceca`（follow-up-2）＋ `a4f307b`（follow-up-3）。
- 涵蓋：georeferencing 跨端一致（Dart/Python/JS 三獨立實作過同一份凍結 vectors）、PUT/GET map（Pillow 重編碼+剝 EXIF+sha256+雙認證+ETag/304）、PUT/GET calibration（fit 驗證/單源 control points/409 no_map/換圖清點）、console 校準 UI、cloud node registry（§15 presence-aware 原子 upsert）、上傳加固 §10.1、per-endpoint JSON cap（/ingest·/gateway-sync 不被 control 64 KiB cap 誤限）、body 邊界+認證先於讀 body。
- **完整最終審查紀錄見 App repo `STATUS.md` 的 E7 sign-off 條目**（Codex 5 點確認＋獨立 gate：direct affected 44 passed / full flutter test 904 passed / frozen contract diff empty / 四 repo clean）。
- gateway 側 gate 沿最後一輪：**GATE-GW 309 OK（skipped=1）**、0 ResourceWarning；frozen `API_V1.md`／`tokens.css`／`wire.py` 對 `2934d66` byte-identical；JS conformance harness exit0。
- deviation 沿用：**①** `Pillow==12.1.1`（cloud runtime,附錄 F 追認）；**②** app-bundle additive `nodes`（對成員下發固定安裝座標,同 GATT HELLO 本地廣播、非 PII）。
- **範圍限制（重要）**：E2 真 VPS USER-GATE 仍 pending,故僅記 **E7 sign-off,不記 STAGE-E-EXIT**。Stage E 本地功能開發 E1、E3–E7 至此全部完成;正式結案仍待 E2 VPS 實際部署驗收。下一可施工項＝**EC-1**。
- commit：`docs: E7 sign-off — accept custom map services @ a4f307b`


## [2026-09-05] W1 review PASS @ 80b6d05

- F10 and F20 accepted after independent code review and regression execution. Four follow-up blockers fixed: all-occupant anon8 checks plus unique index, immutable request replay binding/expiry, post-lock clock reread, and App malformed challenge handling (App e8f0e71).
- Gateway suite: 359 total, 358 passed, 1 existing C4 live skipped. Additional signed request mutation, database uniqueness, and post-lock TTL probes passed. W1 suite contains 35 tests.
- W0 v1.2 fixtures/interpreter in App baseline 8f05f6b. Anonymous SOS ingest remains supported. N1/N2/C1 remain open; no hardware sign-off.

## [2026-09-06] W3 software review PASS @ a09cce0

- Accepted F11/F12 Gateway software changes with App e611e6e: author HLC and subject survive envelope ingest, API export and gateway-sync; duplicate records can recover missing metadata without rewriting canonical payloads. Compact-to-author correlation requires a unique proof-v1 roster binding in the same field; self-reported Presence anon and legacy proof-v0 are not proof.
- SOS current state keeps the known-HLC W0 winner and unresolved unknown-HLC SOS separately. A dated SOS/SAFE pair cannot discard an undated SOS. Once its HLC is recovered, state is recomputed using W0.
- Independent final validation: python -m unittest discover -s tests = 380 total, 379 passed, 1 existing C4 live skipped; exit 0. Full App Flutter = 992 passed, 3 skipped, 0 failed. App strict layers/targeted analysis and both repo diff checks passed.
- Independent HTTP matrix: 72 scenarios (6 event-id orders x 6 arrival orders x 2 HLC recoveries), 216 authenticated active-state checks. Includes SAFE sighting duplicate, unresolved SOS retention, recovery newer than SAFE and recovery older than SAFE. All passed.
- Local functional checkpoints: Gateway a09cce0 and App e611e6e; App acceptance STATUS 649a517. W4 construction released under the existing W0/native contract; it requires a separate review.
- N1/N2/C1, three-phone intermittent relay, RF, physical restart/power-loss and real-device GPS remain open. Software acceptance is not hardware sign-off. No remote push.

### Current State (2026-09-06)

W1 PASS; W2 App software PASS; W3 software PASS @ Gateway a09cce0 / App e611e6e. W4 construction released, not yet reviewed. Existing VPS/hardware gates and N1/N2/C1 remain open. Accepted changes have local functional and STATUS checkpoints; no remote push.
