# webapp/ — 接手前必讀（C2/C3 施工 AGENT 第一頁）

**這個資料夾不是空白畫布。** 殼與設計系統已由 DL 任務交付並凍結：

1. 規範本體：`IgniRelay/docs/DESIGN_LANGUAGE.md`（G6 管制）。動 UI 前先讀完
   §3（Web 規則）與 §5（禁用清單）。
2. `tokens.css` = 唯一色彩來源。`index.html` / `app.js` / `app.css` 內不得出現
   hex / rgb 色字面值（app.css 只准 `var(--ig-*)`）。
3. `index.html` 的「SOS 看板」是**完成例**：其餘頁籤照它的密度、類名、文案風格鋪。
   殼（appbar / kpis / tabs / panel）不得重做。
4. 所有 `data-sample` 假資料節點在接上真 API 後**必須移除**。
   結案 gate：`grep -n "data-sample" webapp/index.html` 輸出 0 行。
5. 資料一律經 `app.js` 的 `apiGet()` 單一入口（token / 401 / 連線狀態集中處理）。
   它目前刻意 `throw`——不准改成假回傳。
6. 驗收會逐字執行 `DESIGN_LANGUAGE.md` §6 的 enforcement gates
   （漸層 / CDN / 外部 URL / emoji / 色字面值掃描）。違反 = 任務 FAIL 退回。

不確定的事 → 依 `MASTER_EXECUTION_PLAN.md` G8 寫 BLOCKED 問 Owner，不要自行發明。
