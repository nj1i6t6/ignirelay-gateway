# SECURITY_BASELINE_C7 — 閘道 LAN 安全基線檢查（C7）

Stage C / C7 安全基線 checklist，逐項附證據。基準：API 契約凍結於
[`docs/API_V1.md`](API_V1.md)（rev `gateway-api-v1-1`）§4 認證、§5 錯誤模型；
部署面見 [`docs/DEPLOY_LAN.md`](DEPLOY_LAN.md)。

- 範圍：Mode B 閘道的 LAN HTTP API（`ignirelay_gateway/api.py`）+ 靜態管理台
  （`webapp/`）。**唯讀 B4 資料 + 一個 additive 寫入（`sos_acks`）**；不重算 B4
  安全欄位。
- 自動化證據可重跑：`python -m unittest discover -s tests`（讀 App 凍結向量，
  以 `IGNIRELAY_APP_DIR` 覆寫 App repo 位置）。
- 現況：**DONE** — 8 項全數達標。C7-1~6、C7-8 全自動證明；**C7-7 以裝置端網路證據
  （ADB + Chrome CDP 遠端偵錯，等同 DevTools Network）證明零外網，Owner 已裁定 PASS
  2026-07-01**（§9）。

> 本文件不改凍結契約、不改 webapp、不放任何真 token / field secret / TEST secret。

---

## 檢查項與證據

### C7-1 · token 必填（所有受保護端點）
- **控制**：除 `GET /api/health` 外，每個 `/api/*` 需 `Authorization: Bearer <admin_token>`；
  token 來自 gitignored `gateway_config.json`；常數時間比較（`hmac.compare_digest`）；
  未設 token 時 fail-closed。
- **證據**：
  - `tests/test_security_baseline.py::AuthMatrixTests::test_valid_token_lets_protected_get_through`
    —— 6 個受保護 GET 帶正確 Bearer 全 200。
  - `...::FailClosedTests::test_empty_config_token_rejects_all` —— `admin_token=""`
    時，受保護端點連帶 Bearer 一律 401（空 token 永不通過）。
  - 程式：`ignirelay_gateway/api.py::_token_valid`（`hmac.compare_digest`、
    fail-closed、大小寫精確 `Bearer `）。
- **狀態**：✅ DONE

### C7-2 · `/api/*`（除 health）無 token / malformed / 錯 token 全 401
- **控制**：pre-routing middleware `_api_auth_gate` gate 整個 `/api/*`（含裸 `/api`）；
  缺 token、錯 scheme、空 Bearer、錯 token、未知路徑、錯 method 一律先回
  `401 {"error":"unauthorized"}`，**不論端點是否存在或 method 是否正確**；只有 valid
  token 才進 routing（再回真 404 / 405）。
- **證據**（`tests/test_security_baseline.py`）：
  - `test_every_protected_get_rejects_bad_auth` —— 8 種壞 header shape ×
    6 端點全 401（無 header / 空 / `Bearer ` / 錯 token / near-miss / `Basic` /
    小寫 `bearer` / 缺空格）。
  - `test_unknown_api_path_gated_before_404` —— `/api/does-not-exist` 無 token→401，
    帶 valid token→404。
  - `test_bare_api_gated` —— `/api` 無 token→401。
  - `test_wrong_method_gated_before_405` —— `POST /api/events` 無 token→401，
    帶 token→405（含 `Allow` 標頭）。
  - 另有 `tests/test_api.py::ApiAuthEdgeTests`（C2-fix）覆蓋相同邊界。
- **狀態**：✅ DONE

### C7-3 · 靜態 web 與 API 認證行為符合 C1/C2/C3
- **控制**：`GET /` 與靜態資產免 token（管理台外殼）；`GET /api/health` 免 token；
  其餘 `/api/*` 需 token（§4）。靜態路由註冊在 `/api` 之後，`/api` 命名空間優先。
- **證據**：
  - `test_static_open_without_token`（`/` = 200）、`test_health_open_without_token`
    （`/api/health` = 200）。
  - webapp 認證流：`webapp/app.js` 單一 `apiGet()` 掛 Bearer、401→清 token 重登
    （C3 驗證，見 gateway STATUS C3 條目）。
- **狀態**：✅ DONE

### C7-4 · bind / 防火牆 / LAN 曝險說明
- **控制**：`uvicorn ... --host 0.0.0.0 --port 8088` 綁所有介面供 LAN 連入；
  對外曝險由 **Windows 防火牆單一入站規則（TCP 8088）** 控制；服務定位 **LAN-only**，
  不應暴露公網。
- **證據**：[`DEPLOY_LAN.md`](DEPLOY_LAN.md) §1（防火牆開/移除 + Private/子網限定）、
  §4（bind + 本機 curl 自測）、§5（查 LAN IP + 第二台裝置連入）。§1 明列若網路
  設定檔為「公用」需先評估風險。
- **狀態**：✅ DONE（文件說明齊備；實機防火牆步驟由 Owner 於部署/驗收時執行，見
  DEPLOY_LAN.md §9）

### C7-5 · secrets 不入版控
- **控制**：`admin_token` 與 field secret 只存 gitignored `gateway_config.json`；
  DB 與匯出檔亦 gitignored。
- **證據**（原樣輸出）：
  - `.gitignore` 覆蓋：
    ```
    data/
    exports/*.csv
    exports/*.json
    gateway_config.json
    *.config.local.json
    ```
  - `git log --all --oneline -- gateway_config.json '*.config.local.json'` → **空**
    （config 從未進版控）。
  - `git log -p --all -S admin_token -- '*.py' | grep -iE "admin_token\s*[:=]\s*['\"][A-Za-z0-9_-]{16,}"`
    → **無輸出**（歷史中無 token 字面值指派；程式僅有欄位名引用）。
  - `git status --short` → 工作區僅本 C7 交付檔，無 config/db。
- **狀態**：✅ DONE

### C7-6 · log 不含 secret
- **控制**：認證路徑不記錄 token / Authorization 標頭；`_token_valid` 常數時間比較、
  「never logged」。`api.py` 無 logging/print 敘述（`log` 僅出現在 docstring 與
  `packet_logs` 資料表名）。
- **證據**：
  - `tests/test_security_baseline.py::NoSecretInLogsTests::test_token_never_logged`
    —— 掛 root logger handler、跑成功/失敗/無-token 三種認證，斷言 token 不出現在
    任何 log record。
  - `grep -nE "log|print|logger|logging" ignirelay_gateway/api.py` → 僅 docstring/
    資料表名，無記錄 secret 之敘述。
- **狀態**：✅ DONE

### C7-7 · webapp 無外部網路依賴（含 DevTools USER-GATE）
- **控制**：管理台為純 vanilla HTML/CSS/JS，零 CDN / 外部字型 / 圖片 / analytics；
  唯一網路出口是同源相對路徑 `/api/*`（單一 `apiGet()`）。
- **自動化證據**（原樣）：
  - `grep -rniE "https?:" webapp/` → **NONE**（webapp 無任何 http(s) URL）。
  - `grep -rniE "src=[\"']http|href=[\"']http|cdn|googleapis|gstatic|analytics|gtag|unpkg|jsdelivr" webapp/`
    → 僅 `webapp/DESIGN_README.md` 一行為 gate 本身的**描述文字**（非實際依賴）。
  - `webapp/app.js` 唯一 `fetch(` 在 `apiGet()`（單一出口），呼叫端全為相對
    `/api/...`（`/api/sos/.../ack`、`/api/events?...`、`/api/events/<id>`、
    `/api/export.*`）。
- **裝置端證據（等同 DevTools Network，ADB + Chrome CDP 遠端偵錯）**：第二台裝置
  （小米 2311DRK48G / Android 15 / Chrome 149）經真 LAN 載入管理台並操作一輪，以
  `adb forward tcp:9222 localabstract:chrome_devtools_remote` + CDP
  `Runtime.evaluate(performance.getEntriesByType('resource'/'navigation'))` 列舉手機
  Chrome **實際發出的請求清單**：載入 **251** 個資源，**EXTERNAL_URLS = []（零外網）**、
  唯一主機只有 `192.168.1.104:8088`（`/`、`app.js`、`app.css`、`tokens.css`、
  `favicon.ico`、`/api/*`）。證據存 gitignored `data/evidence/c7_7_network_summary.txt`
  / `c7_7_network_full.txt`。此為裝置端實測請求（非源碼靜態 grep），較 DevTools 截圖更硬。
- **狀態**：✅ DONE（Owner 裁定 PASS 2026-07-01 · Owner-executed / Claude-witnessed · §9）

### C7-8 · API / 匯出回應不外洩 secret 欄位
- **控制**：事件物件與 CSV 欄位皆為固定白名單，無 token / field secret 欄位。
- **證據**：
  - `tests/test_api.py::ExportFilterMatrixTests::test_no_secret_fields_exported`
    （C6）—— 匯出 JSON 鍵＝白名單、無 `TOKEN`/`secret` 字樣；CSV 欄位＝白名單。
  - `tests/test_security_baseline.py::AuthMatrixTests::test_no_token_in_response_bodies`
    —— 所有受保護 GET + health 回應本文均不含 admin_token。
- **狀態**：✅ DONE

---

## 彙總

| 項 | 內容 | 狀態 |
|---|---|---|
| C7-1 | token 必填 + fail-closed | ✅ DONE |
| C7-2 | `/api/*`（除 health）壞 token 全 401 | ✅ DONE |
| C7-3 | 靜態/健康免 token、其餘需 token | ✅ DONE |
| C7-4 | bind/防火牆/LAN 曝險說明 | ✅ DONE |
| C7-5 | secrets 不入版控 | ✅ DONE |
| C7-6 | log 不含 secret | ✅ DONE |
| C7-7 | webapp 無外部網路依賴 | ✅ DONE（裝置端 CDP 證據：251 資源、零外網） |
| C7-8 | 回應不外洩 secret 欄位 | ✅ DONE |

**驗證指令**：`python -m unittest discover -s tests` → `Ran 101 tests ... OK (skipped=1)`
（含 `test_security_baseline.py` 12 案 + `ExportFilterMatrixTests` 11 案）。

---

## §9 C7-7 零外網請求 — 裝置端證據（USER-GATE：Owner-executed / Claude-witnessed）

> 本輪為 ADB-assisted：施工 AI 以 ADB + Chrome CDP 遠端偵錯採集手機 Chrome 實際請求，
> Owner 檢視證據後本人裁定 PASS（AGENT 未代宣稱）。裝置端 CDP 較 DevTools 手動截圖更硬
> （直接列舉頁面實際載入的每一筆資源 URL）。

| 欄位 | 值（實測） |
|---|---|
| 第二台裝置 / 瀏覽器 | 小米 2311DRK48G / Android 15 / Chrome 149.0.7827.115 |
| 載入 URL（同源） | `http://192.168.1.104:8088`（真 LAN，手機 Wi-Fi 192.168.1.109） |
| 網路觀察（CDP resource+navigation timing） | 載入 251 個資源；**EXTERNAL_URLS = []**；唯一主機 `192.168.1.104:8088`（`/`、`app.js`、`app.css`、`tokens.css`、`favicon.ico`、`/api/*`） |
| 證據路徑（gitignored） | `data/evidence/c7_7_network_summary.txt`、`c7_7_network_full.txt` |
| 驗收日期時間 | 2026-07-01 約 20:00 |

- [x] 裝置端請求清單僅見同源 `http://192.168.1.104:8088`、**零外網** → C7-7 **通過**
      （Owner 確認 2026-07-01 · Owner-executed / Claude-witnessed · ADB-assisted）
- [ ] 有外網請求 → 記錄並退回修正（不可記通過）。

> C7-7 通過後 C7 全項滿足。**C7 通過本身 ≠ Stage C Exit**——Stage C Exit 另需 C1–C5、
> C7 全 DONE（見 `MASTER_EXECUTION_PLAN.md` §7.8）；C1–C5（含 C5 Owner USER-GATE PASS
> 2026-07-01）+ C7 現皆 DONE，Stage C Exit 條件已滿足（記於 STATUS.md）。
