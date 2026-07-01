# DEPLOY_LAN — 閘道 LAN 部署 + 瀏覽器驗收（C5，USER-GATE）

本文件是 **Stage C / C5** 的部署與驗收指南：把 IgniRelay 閘道跑在一台 Windows
主機上，讓**第二台裝置（電腦或手機）用瀏覽器**經區域網路連進管理台，登入、看見
一筆**真 live SOS** 浮現、並匯出 CSV/JSON。

> **USER-GATE（G12）**：本步驟的「通過」只能由 **Owner 實機執行並回填 §7 證據表**。
> AGENT 產出本指南與檢查表，**不得代填 Owner 的實測結果，不得宣稱 USER-GATE PASS**。
> 本文件不改任何 C1 API 契約、C3 webapp、B1/B4/C4 wire 或 ingest 邏輯。

契約基準：API 凍結於 [`docs/API_V1.md`](API_V1.md)（rev `gateway-api-v1-1`）。所有時間戳
為 epoch ms、座標為 `lat_1e7`/`lng_1e7` 整數。

---

## 0. 前置條件

| 項目 | 說明 |
|---|---|
| 閘道主機 | Windows 11，已裝 Python 3.11+，本 repo 已 clone。 |
| 依賴 | `python -m pip install -r requirements.txt`（fastapi/uvicorn/httpx，附錄 F 白名單）。 |
| 第二台裝置 | 與閘道主機**在同一區網／同一子網**（例如都接同一台 Wi-Fi/router）。 |
| live SOS 來源 | **路徑 A**（推薦，完整真實 stack）需要 WSL2 + field-node bsim exe（同 C4）。<br>**路徑 B**（Windows-only 輕量煙霧測試）用一筆**真簽章的 TEST corpus frame**，免 WSL2。 |

閘道有兩個對外面：靜態管理台在 `/`、唯讀 API 在 `/api/*`。除 `GET /api/health`
外，每個 `/api/*` 都需要 `Authorization: Bearer <admin_token>`，否則
`401 {"error":"unauthorized"}`。

---

## 1. Windows 防火牆開放 8088

以**系統管理員** PowerShell 執行（只開 TCP 8088 的入站；規則具名以便日後移除）：

```powershell
New-NetFirewallRule -DisplayName "IgniRelay Gateway 8088" `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8088 `
  -Profile Private
```

- `-Profile Private`：只在「私人網路」設定檔生效。**請先確認你的 Wi-Fi/LAN 在
  Windows 中被歸類為「私人網路」**（`Get-NetConnectionProfile`）。若被歸為「公用」，
  改成 `-Profile Any` 之前請先評估風險——此服務為 **LAN-only**，不應暴露到公網。
- 驗收後移除規則：
  ```powershell
  Remove-NetFirewallRule -DisplayName "IgniRelay Gateway 8088"
  ```

---

## 2. 產生 admin token（`config-init`）

```powershell
python -m ignirelay_gateway.cli config-init
```

- 這會寫出 `gateway_config.json`，內含一組隨機 `admin_token`、**空的**
  `field_secrets_b64`、以及 `db_path`（預設 `data/gateway.sqlite`）。
- `config-init` **只印出 token 長度、不印 token 本身**（避免落進終端記錄）。
  要拿實際 token 登入，請**開啟 `gateway_config.json` 讀 `admin_token` 欄位**。
- `gateway_config.json` 已 **gitignored**（G14），持有 token 與 field secret，
  **永不進版控**。若檔案已存在，`config-init` 會拒絕覆寫（保護既有 token）。

> **登入用的就是這個 `admin_token`**（見 §5 步驟）。切勿把它貼進原始碼、issue、
> 或截圖中未遮蔽的位置。

---

## 3. 加入 field secret（`field_secrets_b64`）

閘道要能**驗證**某個場域的 LoRa frame，必須先把該場域的 `field_join_secret`
（base64）加進 `gateway_config.json` 的 `field_secrets_b64` 陣列。secret 由
節點佈建流程 out-of-band 安裝（見 App `node_provisioning_v1.md`）。

```jsonc
{
  "field_secrets_b64": ["<該場域的 base64 field_join_secret>"],
  "admin_token": "<config-init 產生的隨機 token>",
  "db_path": "data/gateway.sqlite"
}
```

- 沒有對應 field secret 的 frame 會以 `security_check_status = no_field` 記進
  `packet_logs`，**不會**成為 `events`（也不會出現在看板）。這是預期行為。
- **本驗收若走路徑 B**（§6-B），需要的是 **TEST-ONLY corpus** 的 field secret；
  見 §6-B 的明確警語——那顆 secret 與其座標**僅供測試**，**絕不可**放進正式部署的
  `gateway_config.json`。

---

## 4. 啟動閘道（API + Web）

```powershell
uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088
```

- `--host 0.0.0.0`：綁定所有介面，讓 LAN 上其他裝置連得到（僅綁 `127.0.0.1`
  則只有本機可連）。
- 啟動後本機自測（另開一個 PowerShell）：
  ```powershell
  # health 免 token → 200
  curl.exe -s http://127.0.0.1:8088/api/health
  # 無 token 打受保護端點 → 401
  curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:8088/api/sos/active
  # 帶 token → 200
  curl.exe -s -H "Authorization: Bearer <admin_token>" http://127.0.0.1:8088/api/sos/active
  ```

---

## 5. 查本機 LAN IP，並從第二台裝置連入

在**閘道主機**查區網 IP：

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "127.0.0.1" } |
  Select-Object IPAddress, InterfaceAlias
```

（或 `ipconfig`，找作用中網卡的 IPv4 位址，通常 `192.168.x.x` 或 `10.x.x.x`。）

在**第二台裝置**（同子網）瀏覽器輸入：

```
http://<gateway-ip>:8088
```

- 會先出現**登入遮罩**（尚未帶 token 時，`/api/*` 皆 401）。
- 在登入框貼上 §2 的 `admin_token` → 送出。token 存在瀏覽器 localStorage
  （鍵名 `ig_admin_token`）。往後每次 API 呼叫都帶 `Bearer` 這顆 token；一旦
  收到 401 會**自動清除 token 並重跳登入**。

---

## 6. 產生一筆 live SOS，確認在看板浮現

擇一路徑。**路徑 A** 是 C4 已證的完整真實 stack（推薦，用於正式驗收）；
**路徑 B** 是不需 WSL2 的 Windows-only LAN 煙霧測試，仍走**真 B4 驗證**。

### 路徑 A — lab live 情境（完整真實 stack，需 WSL2 + bsim）

在**閘道主機**上，另開一條 follow-ingest（tail 一個 live feed 檔，逐行走真 B4
驗證後寫入同一個 DB）：

```powershell
# 終端 1：閘道 API（§4 已在跑）
# 終端 2：follow-ingest 這個 live feed
python -m ignirelay_gateway.cli ingest --follow data\live_feed.jsonl
```

在 **WSL2**（同 C4 環境）跑 lab live producer，把兩顆**真 C node bsim** 的 on-air
frame **逐筆 append** 到同一個 feed 檔（producer 端 append-and-flush，非批次）：

```bash
# WSL2；IGNIRELAY_NODE_EXE 指向 field-node bsim zephyr.exe（同 C4）
export IGNIRELAY_NODE_EXE=/path/to/field-node/zephyr.exe
python -m ignirelay_lab.e2e_real_stack \
  --live-out /mnt/c/Users/<you>/Downloads/IDE/ignirelay-gateway/data/live_feed.jsonl
```

> feed 檔路徑要與 `ingest --follow` 指的是**同一個檔**。lab producer 只 append、
> 不 truncate，故可與 follow-ingest 併行。

**預期**：SOS frame 一被 append，follow-ingest 幾秒內完成 B4 驗證並寫入 events；
第二台裝置瀏覽器的 **SOS 看板**在 3 秒輪詢內浮現該筆（受困＝紅卡）。C4 實測
feed→API 延遲約 130 ms（門檻 5000 ms）。

### 路徑 B — Windows-only 輕量煙霧（真簽章 TEST corpus，免 WSL2）

> ⚠️ **TEST-ONLY 警語**：本路徑用 App 凍結測試向量的 **TEST corpus SOS frame**。
> 它是**真的簽章 frame**（走完整 B4 CRC/MAC/ttl/HLC 驗證，非直接塞 DB 的假資料列），
> 但其 field secret 與座標**僅供測試**。請用一個**獨立的 demo config + demo db**，
> **切勿**把此 TEST secret 或此 db 用於任何正式部署。這是唯一允許出現「測試座標」的
> 場合，因為它是被真實驗證過的 frame——不違反「正式路徑零假座標」紅線。

1. 另建一份 demo config（不覆蓋你的正式 `gateway_config.json`）：

   ```powershell
   # 注意：--config 是頂層參數，必須放在子命令 config-init 之前
   python -m ignirelay_gateway.cli --config gateway_config.demo.json config-init --db-path data\demo.sqlite
   ```

2. 把 **TEST field secret**（base64，取自 App 凍結向量
   `docs/specs/lora_wire_v1_vectors.json#test_field.field_join_secret_hex` 轉 base64）
   填入 `gateway_config.demo.json` 的 `field_secrets_b64`：

   ```
   CzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYY=
   ```

3. 用 demo config 啟動閘道（覆蓋 §4）。API server 以環境變數
   `IGNIRELAY_GATEWAY_CONFIG` 指定要載入哪份 config（config 內含 `db_path`），
   如此**完全不碰你的正式 `gateway_config.json`**：

   ```powershell
   $env:IGNIRELAY_GATEWAY_CONFIG = "gateway_config.demo.json"
   uvicorn ignirelay_gateway.api:app --host 0.0.0.0 --port 8088
   ```

   > follow-ingest（下一步）用 `--config gateway_config.demo.json` 指向同一份 demo
   > config／同一個 demo db，API 與 ingest 兩端一致。demo 的 `admin_token` 同樣在
   > `gateway_config.demo.json`，登入時改用它。

4. follow-ingest demo db，並 append 一筆 corpus SOS frame（真簽章）：

   ```powershell
   # 終端 2：follow demo feed（--config 放在子命令 ingest 之前）
   python -m ignirelay_gateway.cli --config gateway_config.demo.json ingest --follow data\live_feed.jsonl

   # 終端 3：append 一筆真 SOS corpus frame（取 fake_packets 內第一行 SOS，或以下範例）
   #
   # ⚠️ 不要用 `Add-Content -Encoding utf8`：Windows PowerShell 5.1 會寫出 UTF-8
   #    BOM，gateway 讀 JSONL 第一行時會 `JSONDecodeError: Unexpected UTF-8 BOM`。
   #    改用 .NET AppendAllText + UTF8Encoding($false)（no-BOM）：
   New-Item -ItemType Directory -Force data | Out-Null
   $feed = Join-Path (Get-Location) "data\live_feed.jsonl"
   $line = '{"frame_hex":"110083b7a8ed0800060001d063f6891caf42d568fb8e21b447da6d0101c0533cd6960100001622334455667788990401dde1eb0e216975480c001e00adca768cab91dd49d4b5","last_hop_node_id":"NodeB","observed_at_ms":100}'
   [System.IO.File]::AppendAllText(
     $feed,
     $line + [Environment]::NewLine,
     [System.Text.UTF8Encoding]::new($false)
   )
   ```

**預期**：follow-ingest 完成驗證（`security_check_status = ok`）寫入 events；
第二台裝置看板在下一次 3 秒輪詢浮現該 SOS。

---

## 7. 匯出 CSV/JSON

在第二台裝置的管理台（已登入）點 **匯出 CSV** / **匯出 JSON**（走
`/api/export.csv` / `/api/export.json`，帶 Bearer token，瀏覽器下載）。開啟下載檔
確認內容非空、欄位齊全（CSV 首列含 `event_id,event_type,priority,...`）。

亦可在閘道主機用 CLI 匯出對照：

```powershell
python -m ignirelay_gateway.cli export --json exports\events.json --csv exports\events.csv
```

### 匯出篩選範圍（C6，對齊凍結契約 API_V1.md §8.8/§8.9/§6）

- 支援的篩選參數：**`since_ms`（增量浮水印）／`type`（事件型別）／`priority`（優先級）**，語意與 `/api/events` 一致；可組合（AND）。範例：`/api/export.csv?type=SOS&priority=SOS_RED`。
- **`limit`/`offset` 對匯出無效**——匯出一律回傳「當前篩選的完整集合」（分頁只作用於 `/api/events`）。
- 排序：`first_seen_ms ASC, event_id ASC`（時序、便於歸檔），CSV 與 JSON 一致。
- CSV 首列為固定表頭（14 欄，epoch-ms 時間）；欄位為白名單，**不含任何 token／field secret**。
- **不在 v1 範圍**：`node_id` 非匯出篩選；`field_id` 為 **Stage E 雲端多場域保留參數**（§9），v1 對未知參數靜默忽略、不報錯、不當篩選。**PDF 匯出明確延後（future，不在 v1）**。

---

## 8. Troubleshooting

| 症狀 | 可能原因 / 處置 |
|---|---|
| 瀏覽器一直跳登入 / API 回 401 | token 錯或未帶。重讀 `gateway_config.json` 的 `admin_token` 貼一次；確認沒有多餘空白。401 會自動清 localStorage token。 |
| 第二台裝置連不到（逾時） | ① 防火牆規則沒開或 profile 不符（§1，`Get-NetFirewallRule -DisplayName "IgniRelay Gateway 8088"`）。② uvicorn 沒綁 `0.0.0.0`（只綁 127.0.0.1）。③ 兩台不在同子網（比對 §5 的 IP 前綴）。 |
| `curl 127.0.0.1:8088` 通、但 LAN IP 不通 | 幾乎都是防火牆或 `--host` 綁定問題（見上）。先在閘道主機用 `http://<gateway-ip>:8088` 自測。 |
| `[Errno 10048] address already in use` / port 被占用 | 8088 已被占。查占用：`Get-NetTCPConnection -LocalPort 8088`；換 port（如 `--port 8090`，記得防火牆與 URL 同步改）或關掉舊 uvicorn。 |
| SOS 沒浮現 | ① feed 檔路徑是否與 `--follow` 同一個檔。② frame 的 field secret 未加入 `field_secrets_b64`（`packet_logs` 會顯 `no_field`）。③ 路徑 A：`IGNIRELAY_NODE_EXE` 未設或非 WSL2。用 `python -m ignirelay_gateway.cli list` 看 events 是否落地。 |
| `JSONDecodeError: Unexpected UTF-8 BOM` | JSONL（或 config）被 PowerShell／編輯器寫成帶 BOM 的 UTF-8。`Add-Content -Encoding utf8`（PS 5.1）與部分編輯器「以 UTF-8 儲存」都會加 BOM。用 §6-B 的 no-BOM 寫法（`[System.IO.File]::AppendAllText(..., [System.Text.UTF8Encoding]::new($false))`）重建 feed；config 建議一律由 `config-init` 產生（不手改編碼）。 |
| health 200 但其他都 401 | 正常：`/api/health` 免 token，其餘 `/api/*` 需 Bearer。 |
| 看板顯示座標為「最後可信位置／推估」而非「目前位置」 | 這是**刻意**的文案鐵則（無真 fix 不宣稱目前位置）。非 bug。 |

---

## 9. Owner 證據表（USER-GATE — Owner-executed / Claude-witnessed）

> 本輪為 **ADB-assisted USER-GATE**（Owner 授權）：Owner 接上真手機、開 USB 偵錯、
> 連同一 Wi-Fi；施工 AI 以 ADB 代跑手機瀏覽器、採集證據；**Owner 檢視證據後本人裁定
> PASS**（AGENT 未代填判定、未代宣稱通過）。截圖存於 gitignored `data/evidence/`
> （本機留存、不進版控）；截圖中無 token（登入欄採集時為空、token 僅存 localStorage）。

**環境記錄（實測）**

| 欄位 | 值 |
|---|---|
| 閘道主機 IP（LAN） | 192.168.1.104 |
| 閘道 port | 8088（uvicorn `--host 0.0.0.0`；驗收後已停、防火牆規則已移除） |
| 第二台裝置（型號 / OS / 瀏覽器） | 小米 2311DRK48G / Android 15 / Chrome 149.0.7827.115（Wi-Fi 192.168.1.109，同子網） |
| live SOS 路徑 | **A — 完整真實 stack**（WSL2 兩顆真 field-node bsim → `--live-out` → gateway `ingest --follow` → 真 B4 驗證） |
| 驗收日期時間（本地） | 2026-07-01 約 20:00 |
| SOS append→看板浮現 觀察延遲 | 觸發後 ≤1 個 3 秒輪詢週期內浮現（C4 實測 append→API ≈130 ms） |

**四張必附截圖**

| # | 證據 | 截圖路徑（gitignored） | 通過？ |
|---|---|---|---|
| 1 | **登入遮罩**：手機經 LAN 載入管理台、未登入（KPI 全 `—`、「僅限區域網路使用」） | `data/evidence/c5_1_login.png` | ☑ |
| 2 | **登入後看板**：KPI（活躍SOS 1 / 24H 2 / 在場 1）+ 已連線 | `data/evidence/c5_2_dashboard.png` | ☑ |
| 3 | **SOS 卡浮現（真 live 0→1 轉場）**：先歸零 → 觸發 Path A → 3 秒內 RED 紅卡浮現（受困、18 秒前、事件 0cc2e839…） | `data/evidence/c5_3a_before.png` → `c5_3b_sos_appeared.png` | ☑ |
| 4 | **匯出檔非空**：下載 `ignirelay-events.csv`（C1 §8.9 14 欄、2 列）＝ API `/api/export.csv` 之 SHA256 byte 相同 | `data/evidence/c5_4a_export_tab.png` + `c5_4b_csv_tap.png` | ☑ |

**Owner 判定**

- [x] 以上四項全部通過 → C5 USER-GATE：**PASS**（Owner 確認 2026-07-01 · Owner-executed / Claude-witnessed · ADB-assisted）
- [ ] 有項目未過 → 記錄問題與處置，退回修正。

> **誠實註記**：正式 `gateway_config.json` 的 `field_secrets_b64` 為空（無真 field，屬
> Stage D），故 live 演示用凍結向量的 TEST field secret（被真 B4 驗證過的簽章 frame，
> 符 Stage B 純 bsim caveat）；本輪證的是 **LAN／登入／SOS 卡／匯出「管線」在真網路真手機
> 上運作**，SOS 座標係測試向量。demo config/db/feed 為隔離產物，驗收後已刪、從未進版控。

> 全部回填且四項皆通過後，C5 的 DoD（文件存在 + Owner 全項裁定）已滿足。
> C5 PASS **不等於** Stage C Exit——Stage C Exit 另需 C1–C5、C7 全 DONE（見
> `MASTER_EXECUTION_PLAN.md` §7.8）。
