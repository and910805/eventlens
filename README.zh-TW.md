<p align="center">
  <img src="docs/project-mark.svg" width="72" height="72" alt="EventLens 標誌">
</p>

<!-- header:start -->
<h1 align="center">EventLens</h1>
<!-- header:end -->

<p align="center">
  在自己的 Windows 電腦上，從事件日誌找出可疑登入和日誌清除，<br>
  每條線索都附上背後的原始紀錄。
</p>

<p align="center">
  <strong>繁體中文</strong> · <a href="README.md">English</a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases"><img alt="最新版本" src="https://img.shields.io/github/v/release/and910805/eventlens?include_prereleases&amp;label=release"></a>
  <img alt="平台：Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0078d4">
  <a href="LICENSE"><img alt="授權：MIT" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><strong>下載預覽版</strong></a> ·
  <a href="#快速開始">快速開始</a> ·
  <a href="#使用限制">使用限制</a>
</p>

<p align="center">
  <a href="docs/screenshots/eventlens-windows-demo.png"><img src="docs/screenshots/eventlens-windows-demo.png" width="880" alt="EventLens 的內建範例：192.0.2.52 對主機 WS-DEMO-02 登入失敗四次後成功，下方列出五筆原始紀錄"></a>
</p>

<p align="center">
  <sub>畫面是內建範例，不是真實日誌。介面只有繁體中文。</sub>
</p>

## 快速開始

1. 從[發行頁面](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview)下載 `EventLens-Windows-x64.zip`。想核對檔案，可以拿它的 SHA-256 和同頁的 `SHA256SUMS.txt` 比對。
2. 解壓縮後雙擊 `EventLens.exe`。瀏覽器會開啟範例資料，這時還沒有讀取任何日誌。
3. 點「連續登入失敗後成功」，就會看到上圖的畫面。
4. 要讀這台電腦的日誌，選最近 1、6、24 小時或 3 天，再按「開始分析」。
5. 用完按右上角的「結束工具」。只關掉分頁，程式還會繼續執行。

不需要帳號、API 金鑰或網路。如果畫面說 Security 日誌讀不到，請看[使用限制](#使用限制)。

## 會找出什麼

單看一筆登入失敗，很難判斷有沒有問題，還得知道後來發生什麼事、在哪台主機、從哪個位址來。EventLens 會把這些紀錄排在一起。

會產生線索的規則有兩條：

| 線索 | 規則 |
| --- | --- |
| 連續登入失敗後成功 | 同一主機、來源 IP 和帳號，10 分鐘內至少三次失敗（Event ID 4625），接著成功（4624） |
| 安全性日誌遭清除 | Event ID 1102 |

每條線索都會列出相關紀錄（最多列最近 12 筆失敗，加上那筆成功），包含時間、主機、通道和紀錄編號，方便回事件檢視器查對，也會提醒可能的正常原因，例如使用者打錯密碼。

EventLens 也會讀共用存取檢查（5145）、服務安裝（7045）和 Sysmon 網路連線（3）。這些事件會列在事件總覽，但不會產生線索。「觀察到的拓樸」會畫出登入、共用和 Sysmon 事件裡記錄的來源與目的，點一條線可以看最近三筆以內的佐證。

如果這台電腦已經是 Windows 事件轉送（WEF）的收集機，可以勾選「含本機已接收的轉送事件」。EventLens 不會代為設定轉送。

每條線索該怎麼判斷，請看[判讀指南](docs/analysis.md)。

## 運作方式

```mermaid
flowchart LR
    subgraph device["你的 Windows 電腦"]
        logs["事件日誌<br/>Security、System、<br/>Sysmon、轉送事件"] -->|"唯讀查詢"| rules["兩條線索規則"]
        rules --> ui["瀏覽器畫面"]
        evtx["你選的 EVTX 檔"] --> haya["Hayabusa<br/>（選配，需自行建置）"]
        haya --> ui
        ui -->|"你按下才會產生"| json["去識別摘要<br/>（JSON 檔）"]
    end
    json -.->|"你自己接上才會讀"| ai["你的 AI 工具"]
```

EventLens 用 Windows 內建的 `wevtutil` 讀日誌，不會把資料送出這台電腦。畫面只開在 `127.0.0.1` 的隨機連接埠，網址每次執行都會隨機產生。網址不對的請求會被拒絕，從其他網站送來的操作也一樣。設計細節見[預覽版的範圍（英文）](BUILD-REVIEW.md)。

## 使用限制

- **沒有線索不代表電腦沒事。** 只表示讀到的紀錄裡沒有符合規則的。
- **有線索不等於遭到入侵。** 核准的維護作業也會留下相同的紀錄。
- **讀 Security 日誌需要權限。** Windows 通常只開放給系統管理員和 Event Log Readers 群組。EventLens 不會自行提升權限，讀不到的通道會列在畫面上。分析前也請遵守組織的日誌存取規範。
- **登入比對要完全相同。** 沒有來源 IP、從本機登入，或失敗與成功的網域寫法不同，都不會形成線索。
- **日誌太多時不會全部讀完。** 整次分析最長 30 秒，每個通道最多讀最新的 12,000 筆相關事件；資料超過 40 MB 的通道會略過。遇到這些情況，畫面會提示你縮短分析時間。事件總覽只顯示最新的 1,000 筆，線索只列最新的 100 條。
- **關係圖不是網路地圖。** 只畫出日誌裡有記錄的關係。
- **只支援 Windows。** 在 macOS 和 Linux 可以用 `go build .` 建置介面、看範例，但不能讀日誌。目前也沒有多主機管理和報告匯出。

## 預覽版與目前原始碼

這裡的原始碼比 v0.3.1 預覽版新。自行建置會多出[進階規則掃描](#進階規則掃描)、更清楚的分析進度提示，Sysmon 初始化後也會自動確認結果；預覽版則要自己看 Sysmon 終端機的訊息。

### 從原始碼建置

安裝 Go 1.25 或更新版本，在 Windows 的專案根目錄執行：

```powershell
go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .
```

### 進階規則掃描

EventLens 可以呼叫另一個偵測引擎 [Hayabusa](https://github.com/Yamato-Security/hayabusa)，掃描你選的 EVTX 檔。只支援 Windows x64。

1. 從 [Hayabusa 4.5.2 發行頁面](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2)下載 `hayabusa-4.5.2-win-x64.zip`。請用這個版本，也不要下載 live-response 套件。
2. 全部解壓縮到 `EventLens.exe` 旁邊的 `hayabusa` 資料夾，讓執行檔、`rules` 和 `config` 直接放在裡面。
3. 在 EventLens 選檔案，按「掃描 EVTX」。

<details>
<summary><strong>掃描上限與資料處理</strong></summary>

- 一次最多 32 個檔案，合計 512 MB，最長掃描兩分鐘。
- 畫面顯示前 400 筆命中，附等級、主機、通道、Event ID 和紀錄編號（原始資料有提供時）。等級篩選只套用到這 400 筆。
- 執行前會核對 Hayabusa 執行檔的 SHA-256，但不檢查規則和設定檔，也不會自動下載或更新。
- 檔案會先複製到暫存資料夾，掃描正常結束後刪除。命中結果不會放進 AI 摘要。

</details>

## 選用功能

**AI 判讀。**「下載 AI 摘要」會存成一份 JSON，內容有事件數量、通道讀取狀況、線索和關係。主機、位址和帳號會換成 `host-1` 這類代號，時間改成相對分鐘數，不含原始訊息和紀錄編號。隨附的 `EventLensMCP.exe` 可以讓 MCP 工具讀取這一份檔案。交出去前請先看過內容，雲端工具可能會把它傳給模型。做法見 [AI 判讀說明](docs/ai-review.md#繁體中文)。

**Sysmon。**「Sysmon 設定」可以開啟 Windows 功能，也能在你確認後初始化 Windows 內建的 Sysmon，不會動到既有的 Sysmon 服務。如果 Windows 功能裡沒有 Sysmon，請先確認 Windows 的版本和更新。Sysmon 只記錄設定完成之後的活動。EventLens 只讀其中的網路連線事件，這一項要[在 Sysmon 設定檔裡另外啟用](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)。

<details>
<summary><strong>Sysmon 初始化時會發生什麼事（目前原始碼）</strong></summary>

- EventLens 會開一個專用的系統管理員視窗，執行 System32 裡的 `Sysmon.exe -i`。Windows 的權限和授權提示由你自己決定。
- 安裝程式成功結束、服務正在執行，而且 Sysmon 日誌可以讀取，才會顯示完成。這時日誌裡可能還沒有事件。
- 等很久時，EventLens 會繼續等，不會中斷安裝程式，也不會再開一個視窗。
- 「檢查目前狀態」只讀取服務和日誌的狀態。

</details>

## 一起改

送出 Pull Request 前請先跑這些檢查，第三行需要 Node.js。

```powershell
go test ./...
go vet ./...
node --test tests/ui-feedback.test.cjs
```

- [回報問題或誤判](https://github.com/and910805/eventlens/issues/new/choose)時，請附上 EventLens 和 Windows 的版本，以及重現步驟。請用範例或去識別的資料，不要上傳原始日誌、憑證或組織資訊。
- 歡迎修程式、改文件或補翻譯，做法見[貢獻指南](CONTRIBUTING.md)。
- EventLens 本身的安全漏洞請[私下回報](https://github.com/and910805/eventlens/security/advisories/new)，並先看[安全問題通報](SECURITY.md)。

## 授權

[MIT](LICENSE)。Hayabusa（RPL-1.5）和它的規則（DRL-1.1）是獨立專案，不包含在 EventLens 的發行檔裡。
