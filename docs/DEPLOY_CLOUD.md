# DEPLOY_CLOUD — 雲端 VPS / 網域 / TLS 佈建（E2，USER-GATE）

本文件是 **Stage E / E2** 的佈建指南：把 IgniRelay 閘道跑在一台**公網 VPS** 上，
綁定**自有網域**、以**反向代理 + Let's Encrypt** 提供 HTTPS、用 **systemd 非 root
服務**常駐、每日**自動備份 SQLite** 並演練**還原**，並附**換鑰程序**。

> **USER-GATE（G12）**：本步驟的「通過」只能由 **Owner 實機執行並回填 §10 證據表**。
> 施工 AI 只產出本指南與 `deploy/` 腳本（可重複執行、idempotent）；**不代跑 VPS、不代
> 申請憑證、不代填 Owner 的實測結果、不得宣稱 E2 PASS**。
>
> **紅線（MASTER §E2）**：① 不得以自簽憑證交差（必須是真 Let's Encrypt 憑證鏈）；
> ② 服務不得以 root 執行（systemd `User=` 為非 root）；③ 任何真實密鑰／網域 API token
> **不得寫進 repo**（secret 在機器上以 `config-init` 生成、權限 600、位於 repo 之外；
> repo 只放 `.example` 樣板）。

契約基準：雲端 API 契約凍結於 [`docs/specs/cloud_api_v1.md`](specs/cloud_api_v1.md)
（rev `cloud-api-v1-1`，**E1 已簽核凍結**）。本文件**不改任何契約**，也**不含任何
Python 程式碼變更**——雲端伺服器本體是 **E3**（多場域 schema／登入／ingest 端點）。

---

## 0. 範圍：今日可行 vs. E3 之後

E2 佈建的是「**機器 + 網域 + TLS + 服務常駐 + 備份**」這層基礎設施。**同一支 systemd
服務**今天跑的是既有的 **LAN 形態** app（`ignirelay_gateway.api:app`，服務 `/api/*`），
**E3 落地後**同一份 codebase 依部署設定切成**雲端形態**（服務 `/api/v1/*` + 多場域）。
E2 不依賴 E3 的程式碼即可完成佈建與驗收。

| 事項 | 今日（E2，LAN 形態 app） | E3 之後（雲端形態） |
|---|---|---|
| health 端點 | `GET /api/health`（免 token） | `GET /api/v1/health`（免 token） |
| 反向代理 / TLS / systemd / 防火牆 / 備份 | ✅ 全部可佈建並驗收 | 沿用，不需重佈 |
| `field-add` / `owner-add` / `staff-token-rotate` CLI | ⛔ 尚未實作（E3） | ✅ 由 E3 提供；§8 換鑰程序屆時完整可跑 |
| 多場域 schema、登入、ingest 端點 | ⛔ E3 | ✅ |

> `deploy/verify.sh` 會**同時嘗試** `/api/v1/health` 與 `/api/health`，因此不論當前部署
> 的是哪個形態，健康探測都能取得 200 證據。

---

## 1. 前置條件

| 項目 | 說明 |
|---|---|
| VPS | 一台可公網存取的 **Ubuntu 22.04 / 24.04 LTS**（或相容 Debian 系）。具 root/sudo。 |
| 網域 | 一個你可管理 DNS 的網域，準備一個子網域（例：`cloud.example.org`）。 |
| 對外連接埠 | VPS 供應商的雲端防火牆（若有）需放行 **22 / 80 / 443**；主機端 ufw 由 §4 設定。 |
| 程式碼 | 於 VPS 上 `git clone` 本 `ignirelay-gateway` repo 到 `IGNI_SRC_DIR`（見 §3）。 |
| 依賴 | 由 `deploy/00_prereqs.sh` 安裝（python3-venv、sqlite3、ufw、caddy 等；Python 端 fastapi/uvicorn/httpx 屬 MASTER 附錄 F 白名單，`20_app.sh` 以 venv 安裝）。 |

TLS **不是** Python 依賴：它由系統層的反向代理（Caddy 或 nginx+certbot）承擔
（MASTER 附錄 F 註）。app 只綁 loopback，反向代理是唯一的公網 listener。

---

## 2. DNS A 記錄

在你的 DNS 供應商為子網域建立 **A 記錄**（IPv6 亦可加 **AAAA**）指向 VPS 公網 IP：

```
類型   名稱                 值（VPS 公網 IP）      TTL
A      cloud.example.org    203.0.113.10           300
AAAA   cloud.example.org    2001:db8::10           300   （可選）
```

驗證解析生效（在你自己的電腦）：

```bash
dig +short cloud.example.org        # 應回你的 VPS 公網 IP
```

> Let's Encrypt 以 HTTP-01 挑戰驗證網域擁有權，**必須**先讓 `A` 記錄生效且 **80 埠**
> 從公網可達（§4 會放行 80）。DNS 尚未生效就啟動代理會導致憑證申請失敗、稍後重試。

---

## 3. 取得程式碼並設定 `deploy.env`

```bash
sudo mkdir -p /opt/ignirelay
sudo git clone <你的 ignirelay-gateway 遠端> /opt/ignirelay/src
cd /opt/ignirelay/src/deploy

cp deploy.env.example deploy.env
# 編輯 deploy.env：至少改 IGNI_DOMAIN 與 IGNI_ACME_EMAIL；其餘有安全預設。
nano deploy.env
```

`deploy.env` 已 **gitignored**（不進版控）。它只放**網域／email／路徑**，**不放 secret**。
每支腳本都會 `source` 它。

---

## 4. 一鍵佈建順序

以 **root/sudo** 依序執行（每支都 idempotent，可安全重跑）：

```bash
cd /opt/ignirelay/src/deploy
sudo -E bash 00_prereqs.sh        # 套件 + 非 root 服務使用者 + 目錄
sudo -E bash 10_firewall.sh       # ufw：只放行 22/80/443（8088 永不對外）
sudo -E bash 20_app.sh            # venv + 依賴 + cloud_config.json（權限 600）
sudo -E bash 30_proxy.sh          # Caddy 反向代理 + 自動 Let's Encrypt（自動續期）
sudo -E bash 40_service.sh        # systemd 非 root 服務常駐（uvicorn 綁 loopback）
sudo -E bash 50_backup_install.sh # 每日備份 service + timer，並立即跑一次
```

> `-E` 讓 sudo 保留你 shell 的環境；腳本本身仍會 `source deploy.env`，`-E` 只是保險。

各腳本重點：

- **00_prereqs**：`apt` 安裝 `python3-venv / sqlite3 / ufw / curl / gettext-base /
  gnupg`；建立 `--system --shell nologin` 的服務使用者 `IGNI_SERVICE_USER`；建立
  `IGNI_STATE_DIR`（狀態）、`data/`（DB）、`backups/`。
- **10_firewall**：`ufw default deny incoming`、`allow outgoing`，放行 **22/80/443**，
  `--force enable`；並自我檢查 **8088 未對外**（app 埠只在 loopback）。
- **20_app**：建 venv、`pip install -r requirements.txt`（附錄 F 白名單）；若
  `cloud_config.json` 不存在則以 `config-init` 生成（隨機 `admin_token`、**空**
  `field_secrets_b64`），`chmod 600` 並 chown 服務使用者。**完整 config 鍵樣板**見
  `deploy/cloud_config.json.example`（含 cloud_api_v1 §11 rate-limit 鍵、§7 PBKDF2
  預設 `pbkdf2_iterations=600000`；今日 LAN 形態忽略未知鍵，E3 形態讀取，前向相容）。
- **30_proxy**：由官方 apt repo 安裝 **Caddy**；以 `envsubst` 把 `Caddyfile.example`
  渲染成 `/etc/caddy/Caddyfile`（帶你的網域）；`caddy validate` 後 reload。Caddy
  **自動申請並自動續期**真 LE 憑證、自動 **HTTP→HTTPS 轉址**，並轉送 `X-Forwarded-For`
  （雲端形態 §11 per-IP 限流所需）。
- **40_service**：以 `envsubst` 渲染 `ignirelay-cloud.service.tmpl` 成 systemd unit
  （`User=` 非 root、`ProtectSystem=strict`、`NoNewPrivileges`、`ReadWritePaths` 僅狀態
  目錄），`enable --now`，並在 loopback 自測 health。
- **50_backup_install**：安裝 `ignirelay-cloud-backup.{service,timer}`（每日 03:30、
  `Persistent=true` 開機補跑），並立即跑一次證明路徑可用。

新增場域的 field secret（讓閘道能驗證該場域 LoRa frame）：編輯
`$IGNI_CLOUD_CONFIG` 的 `field_secrets_b64` 陣列（base64 field_join_secret，由節點
佈建流程 out-of-band 安裝，見 App `node_provisioning_v1.md`），然後
`sudo systemctl restart ignirelay-cloud`。**secret 只存在這個 600 權限、repo 外的檔案**。

---

## 5. 驗證 TLS 憑證與自動續期

```bash
# 憑證鏈（issuer 應為 Let's Encrypt，非自簽）：
echo | openssl s_client -connect cloud.example.org:443 -servername cloud.example.org 2>/dev/null \
  | openssl x509 -noout -issuer -subject -dates

# HTTPS health（免 token → 200）：
curl -sSI https://cloud.example.org/api/v1/health   # 或 /api/health（LAN 形態）

# HTTP 應 301/308 轉址到 HTTPS：
curl -sSI http://cloud.example.org/api/v1/health
```

**自動續期**：Caddy 內建憑證管理，會在到期前自動續期，無需 cron。可查：

```bash
sudo systemctl status caddy
sudo journalctl -u caddy | grep -i 'certificate obtained\|renew'
```

> 一鍵驗證：`bash deploy/verify.sh` 會把上述所有證據（health、轉址、憑證鏈、服務狀態、
> 防火牆、備份清單、loopback 綁定）一次列出，**但不做任何判定**（Owner 看輸出自行裁定）。

---

## 6. 反向代理替代方案：nginx + certbot

若你偏好 nginx，改用 `deploy/nginx-ignirelay.conf.example`（不走 `30_proxy.sh`）：

```bash
sudo apt-get install -y nginx certbot python3-certbot-nginx
sudo cp deploy/nginx-ignirelay.conf.example /etc/nginx/sites-available/ignirelay
# 編輯檔內 @DOMAIN@ 換成你的網域、@BIND@ 換成 127.0.0.1:8088
sudo ln -sf /etc/nginx/sites-available/ignirelay /etc/nginx/sites-enabled/ignirelay
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d cloud.example.org --agree-tos -m admin@example.org --redirect
# certbot 會安裝自動續期 timer；驗證：
sudo systemctl list-timers | grep certbot
sudo certbot renew --dry-run
```

兩種代理都：終結 TLS、轉址 80→443、轉送 `X-Forwarded-For`/`X-Forwarded-Proto`、
只把流量代理到 loopback app。**都不得使用自簽憑證。**

---

## 7. 備份排程與還原演練

**排程**：`50_backup_install.sh` 已裝好每日 timer。備份腳本
`deploy/backup_now.sh` 使用 SQLite **線上備份 API**（`.backup`，即使服務正在寫入也一致），
做 `PRAGMA integrity_check`、gzip、`chmod 600`，並依 `IGNI_BACKUP_KEEP_DAYS` 保留天數
自動清舊檔。手動立即備份：

```bash
sudo -u ignirelay -E bash /opt/ignirelay/src/deploy/backup_now.sh
ls -lh /opt/ignirelay/backups
```

**還原演練（不動正式 DB）**——這是 §10 必附證據之一：

```bash
# 取最新備份，還原到暫存副本、做完整性檢查與事件計數，report 後即丟。正式 DB 不受影響。
bash /opt/ignirelay/src/deploy/restore.sh --drill
# 或指定某個備份檔：
bash /opt/ignirelay/src/deploy/restore.sh --drill /opt/ignirelay/backups/gateway-YYYYMMDD-HHMMSS.sqlite.gz
```

**真正還原到正式（災難復原時才用）**：

```bash
# 會先停服務、把當前 DB 另存一份、驗證候選備份、換上、重啟服務。
sudo -E bash /opt/ignirelay/src/deploy/restore.sh --to-prod /opt/ignirelay/backups/<某個>.sqlite.gz
bash /opt/ignirelay/src/deploy/verify.sh
```

---

## 8. 換鑰程序（key rotation）

> 誠實界線：**field secret 輪換**今天即可做（編輯 config + 重啟）。**staff token /
> owner 密碼**輪換需要 **E3 的 CLI**（`staff-token-rotate` / `owner-add`），尚未實作；
> 以下寫明程序，E3 落地後即可逐字執行。E2 提供的是「機器 + 程序」，不偽稱 E3 CLI 已存在。

**(a) 場域 secret（field_join_secret）**——今日可行：
1. 產生新場域（E3：`python -m ignirelay_gateway.cli field-add`；今日：由節點佈建流程
   產生新 secret，見 `node_provisioning_v1.md`）。
2. 把新 secret 的 base64 加入 `$IGNI_CLOUD_CONFIG` 的 `field_secrets_b64`（要輪替則
   移除舊值）。**切勿**把 secret 寫進 repo 或貼進 issue/截圖。
3. `sudo systemctl restart ignirelay-cloud`。
4. App 端重新 join（掃新 QR）。舊 secret 移除後，舊 frame 會以 `no_field` 記入
   `packet_logs`、不進 `events`（預期）。

**(b) staff invite token**——需 E3：
```
python -m ignirelay_gateway.cli staff-token-rotate --field <field_id_hex>   # E3
```
只印新明文一次；伺服器只存其 SHA-256 digest（cloud_api_v1 §12.3）。舊 token 立即失效
（後續 join → `403 staff_token_invalid`）。重印 staff QR 海報。

**(c) owner / staff 主控台密碼**——需 E3：
```
python -m ignirelay_gateway.cli owner-add --username <u> --field <fid> --role owner   # E3；互動輸入新密碼
```
以 PBKDF2-HMAC-SHA256（iterations ≥ 600000、per-account salt）重新雜湊
（cloud_api_v1 §7.1）。v1 無自助重設端點；重設 = Owner 重跑 `owner-add`。

**(d) gateway_sync_token**（現場閘道 ↔ 雲端上行，E5 用）——需 E3：
```
python -m ignirelay_gateway.cli gateway-token-rotate --field <field_id_hex>   # E3
```

**(e) admin_token（LAN 形態）**：停服務 → 刪 `cloud_config.json` → 重跑 `20_app.sh`
（產新 token）→ 起服務。（雲端形態改用 session cookie，不用 admin_token。）

---

## 9. Troubleshooting

| 症狀 | 可能原因 / 處置 |
|---|---|
| 憑證申請失敗 | ① DNS `A` 記錄未生效（`dig +short <域名>`）。② 供應商雲端防火牆或 ufw 未放行 **80**。③ 網域被 CAA 記錄限制。看 `journalctl -u caddy`。DNS 生效後 `systemctl restart caddy` 重試。 |
| `curl https://<域名>/api/v1/health` 非 200 | 若回 404，可能當前是 **LAN 形態**（試 `/api/health`）。若 502/連不到 → app 未起或未綁 loopback：`systemctl status ignirelay-cloud`、`journalctl -u ignirelay-cloud -e`。 |
| service 起不來 | venv 缺 uvicorn（先跑 `20_app.sh`）；`IGNIRELAY_GATEWAY_CONFIG` 指的 config 不存在或權限錯；`ReadWritePaths` 未含 DB 目錄。看 `journalctl -u ignirelay-cloud -e`。 |
| 外網連不到但 VPS 本機 `curl 127.0.0.1:8088` 通 | 反向代理未起 / Caddyfile 錯（`caddy validate`）；或供應商雲端防火牆未放行 443。 |
| 8088 對外可連 | **不該發生**。app 必須綁 `127.0.0.1`（`deploy.env` 的 `IGNI_BIND_HOST`），ufw 不放行 8088。用 `ss -ltnp | grep 8088` 確認只在 loopback。 |
| 備份沒產生 | timer 未 enable（`systemctl list-timers | grep backup`）；服務使用者無法寫 `backups/`（chown）；DB 路徑錯。看 `journalctl -u ignirelay-cloud-backup`。 |
| `JSONDecodeError: Unexpected UTF-8 BOM` | config 被編輯器存成帶 BOM 的 UTF-8。用 `config-init` 產生的檔為準，或以無 BOM UTF-8 重存。 |
| 續期沒發生 | Caddy 內建續期；確認 `systemctl status caddy` 為 active、80/443 持續可達。nginx 方案則查 `certbot renew --dry-run` 與 certbot timer。 |

---

## 10. Owner USER-GATE 證據表（Owner-executed）

> 本表由 **Owner 在真 VPS 上實跑並回填**。施工 AI **不代填**判定、**不代宣稱** PASS。
> 建議直接 `bash deploy/verify.sh` 取得多數證據後貼上。**截圖／輸出中不得含 token 或
> secret**（health 免 token；憑證與服務狀態不含 secret）。

**環境記錄（Owner 填）**

| 欄位 | 值 |
|---|---|
| VPS 供應商 / 規格 / OS | ＿＿＿ |
| 網域（FQDN） | ＿＿＿ |
| VPS 公網 IP（A 記錄指向） | ＿＿＿ |
| 部署形態 | ☐ LAN 形態（`/api/health`）　☐ 雲端形態 E3（`/api/v1/health`） |
| 佈建日期時間（本地） | ＿＿＿ |

**必附證據**

| # | 證據 | 指令 | 期望 | 通過？ |
|---|---|---|---|---|
| 1 | HTTPS health 200 | `curl -sSI https://<域名>/api/v1/health`（或 `/api/health`） | 首行 `HTTP/… 200` | ☐ |
| 2 | HTTP→HTTPS 轉址 | `curl -sSI http://<域名>/api/v1/health` | `301`/`308` + `Location: https://…` | ☐ |
| 3 | 真憑證鏈（非自簽） | `openssl s_client -connect <域名>:443 -servername <域名>` ⟶ `x509 -noout -issuer -subject -dates` | issuer=Let's Encrypt、subject=你的網域、日期有效 | ☐ |
| 4 | systemd 服務狀態 | `systemctl status ignirelay-cloud`（截圖） | `active (running)`、`User=` 非 root | ☐ |
| 5 | 防火牆 | `sudo ufw status verbose` | deny incoming；22/80/443 allow；**無 8088** | ☐ |
| 6 | app 只綁 loopback | `ss -ltnp \| grep 8088` | 只在 `127.0.0.1:8088`，非 `0.0.0.0` | ☐ |
| 7 | 備份檔存在清單 | `ls -lh /opt/ignirelay/backups` | 至少一個 `gateway-*.sqlite.gz` | ☐ |
| 8 | 還原演練通過 | `bash deploy/restore.sh --drill` | 輸出 `DRILL PASS`（integrity_check=ok） | ☐ |

**Owner 判定**

- ☐ 以上八項全部通過 → E2 USER-GATE：**PASS**（Owner 簽名 / 日期：＿＿＿）
- ☐ 有項目未過 → 記錄問題與處置，退回修正。

> 全部回填且八項皆通過後，E2 的 DoD（D1 文件＋腳本齊備、D2 Owner 全項回填）方才滿足。
> **E2 PASS 不等於 Stage E DONE**——Stage E Exit 另需 E1–E7 全數完成與總驗收。
> 雲端伺服器本體（多場域、登入、ingest）是 **E3**，尚未實作。

---

## 11. `deploy/` 檔案清單

| 檔案 | 作用 |
|---|---|
| `deploy.env.example` | 環境樣板（複製成 `deploy.env`，gitignored）。 |
| `_lib.sh` | 共用：載入 env、預設值、`log`/`require_root`/`render_tmpl`。 |
| `00_prereqs.sh` | 套件 + 非 root 服務使用者 + 目錄。 |
| `10_firewall.sh` | ufw：只放行 22/80/443。 |
| `20_app.sh` | venv + 依賴 + `cloud_config.json`（600）。 |
| `30_proxy.sh` + `Caddyfile.example` | Caddy 反向代理 + 自動 LE。 |
| `nginx-ignirelay.conf.example` | 替代方案：nginx + certbot（§6）。 |
| `40_service.sh` + `ignirelay-cloud.service.tmpl` | systemd 非 root 常駐。 |
| `50_backup_install.sh` + `ignirelay-backup.{service,timer}.tmpl` | 每日備份 timer。 |
| `backup_now.sh` | 單次一致性備份 + 完整性檢查 + 清舊。 |
| `restore.sh` | `--drill`（演練）/ `--to-prod`（真還原）。 |
| `verify.sh` | 唯讀證據收集（不做判定）。 |
| `cloud_config.json.example` | 完整 config 鍵樣板（含 §7/§11 鍵；repo 只放此樣板）。 |
