<h1 align="center">EventLens｜Windows 日誌鑑識工作台</h1>

<p align="center">
  <strong>在自己的電腦上調查 Windows 登入事件。</strong><br>
  打開內建範例，選一則登入線索，再對照主機、事件時間與原始紀錄編號。
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>繁體中文</strong>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><img alt="發行版：v0.3.1 預覽" src="https://img.shields.io/badge/release-v0.3.1--preview-2dd4bf"></a>
  <img alt="平台：Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0078d4">
  <img alt="Go 1.25 或後續版本" src="https://img.shields.io/badge/Go-1.25%2B-00add8">
  <a href="LICENSE"><img alt="授權：MIT" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><strong>下載 Windows x64 預覽版</strong></a> ·
  <a href="#快速開始">快速開始</a> ·
  <a href="#運作方式">運作方式</a> ·
  <a href="#使用限制">使用限制</a> ·
  <a href="#一起改">一起改</a>
</p>

<p align="center">
  <sub>v0.3.1 預覽版採用繁體中文介面，附有選用的<a href="docs/ai-review.md">唯讀 MCP 工具</a>。<br>
  若要使用 Hayabusa 整合，請從<a href="#預覽下載與目前原始碼的差別">較新的原始碼</a>建置，並另行安裝 Hayabusa。</sub>
</p>

<p align="center">
  <a href="docs/screenshots/eventlens-windows-demo.png"><img src="docs/screenshots/eventlens-windows-demo.png" width="960" alt="EventLens 實際介面：登入異常、來源主機關係和五筆佐證事件"></a>
</p>

<p align="center">
  <em>內建範例用五筆模擬事件說明同一則登入線索，不含真實日誌。新版介面可能與圖中略有不同。</em>
</p>

## 為什麼做 EventLens

單看一筆登入失敗，很難判斷有沒有問題。還得知道後來有沒有登入成功、發生在哪台主機、從哪個位址來，以及哪幾筆紀錄可以佐證。用事件檢視器查，就要自己篩通道、逐筆對照。

EventLens 會讀取你所選時間內的特定事件，把相關紀錄整理成待查線索，並保留每條線索的原始出處，也會提醒這條線索*不能*證明什麼。

- **在本機執行：** 程式會開啟本機 GUI，不是在網路上代管的網站。這版不會將日誌送出本機。
- **打開就能試：** 一開始顯示合成示例，不需要網路、訂閱或金鑰。
- **免費開源：** 採用 [MIT 授權](LICENSE)，不設付費功能。

## 這個預覽可以做什麼？

| | 你會看到 |
| --- | --- |
| **登入線索** | 同主機、來源 IP 與帳號連續登入失敗後成功。 |
| **日誌清除線索** | Windows 安全性日誌清除。 |
| **可回查的證據** | 事件時間、原始視角的主機／通道／Record ID，以及選定組合的來源關係圖。沒有資料就不硬補關聯。 |
| **觀察到的拓樸** | 分開呈現登入、共用存取檢查、Sysmon 網路連線，可點線回查佐證，不會掃描網路或補猜連線。 |
| **讀取缺口** | 未啟用或不能讀取的通道會列提示。 |

**事件來源：** 讀 Windows Security、System 及已啟用的 Sysmon 的選定事件，也可讀既有 WEF 收集機上的轉送事件；不會代為設定轉送。

用哪些事件做判斷、哪些情況不能下結論，請看[判讀指南與開發順序](docs/analysis.md)。

## 預覽下載與目前原始碼的差別

這個儲存庫的原始碼比可下載的預覽版新。

| | v0.3.1 預覽下載 | 目前原始碼 |
| --- | :---: | :---: |
| 合成示例、本機通道分析、證據檢視 | 有 | 有 |
| 選用的[唯讀 MCP 工具](docs/ai-review.md) | 有 | 有 |
| 選配的 [Hayabusa](https://github.com/Yamato-Security/hayabusa) EVTX 規則掃描 | **不包含** | 有，限 Windows x64 |

> [!IMPORTANT]
> 既有 v0.3.1 預覽下載不包含 Hayabusa 整合。要使用[進階規則掃描](#進階規則掃描)，請[從原始碼建置](#開發與建置)，並自行放入官方 Hayabusa 套件。

## 快速開始

1. 從 [Release 頁面](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview)下載 `EventLens-Windows-x64.zip`，可用同頁的 `SHA256SUMS.txt` 核對 SHA-256。
2. 解開 ZIP，雙擊 `EventLens.exe`。瀏覽器會先顯示合成示例，不用讀取任何日誌就能試介面。
3. 選時間後按「開始分析」。不用開事件檢視器、下載日誌或手打 PowerShell。

按下後，按鈕立即顯示忙碌；完成結果會留在按鈕下方，也會短暫顯示不阻擋操作的提示。通道不完整、沒有符合條件的事件以及執行失敗會分開提示。

## 運作方式

下圖兩條路徑都在你的電腦上執行。虛線路徑只存在於目前原始碼。

```mermaid
flowchart LR
    subgraph device["你的 Windows 電腦"]
        direction LR
        logs["Windows 事件通道<br/>Security、System<br/>選用：Sysmon、轉送事件"]
        collect["唯讀查詢<br/>所選時間範圍"]
        correlate["關聯事件<br/>整理成線索"]
        ui["本機瀏覽器介面<br/>localhost"]
        analyst(["由你核對證據"])
        evtx["你選取的 EVTX 檔"]
        haya["Hayabusa 規則掃描<br/>選配，需另外安裝"]

        logs --> collect --> correlate --> ui --> analyst
        evtx -.->|"僅目前原始碼<br/>v0.3.1 預覽不包含"| haya
        haya -.-> ui
    end

    classDef sourceOnly stroke-dasharray: 5 5
    class evtx,haya sourceOnly
```

介面只在本機回送位址（loopback）的隨機連接埠上提供，每次執行使用不同的權杖。啟動時不會讀取事件，第一個畫面是合成示例。實作與安全說明見[預覽限制](BUILD-REVIEW.md)。

## 使用限制

- **沒有命中不表示沒有異常。** 結果只涵蓋成功讀取的資料。
- **線索不等於已遭入侵。** 打錯密碼或核准的維護作業，也可能留下相同的事件。
- **讀取範圍取決於帳號權限。** Security 通道可能需要已授權的帳號，程式不自動提升權限；介面會列出讀不到的通道。
- **Sysmon 不會補錄過去的事件。** Sysmon 通道必須已啟用，而且只記錄完成設定後發生的事件。

分析前請遵守組織的紀錄存取規範。

### 目前未提供

可下載的預覽版支援 Windows x64。macOS 與 Linux 原生採集、跨系統部署、正式的多主機採集管理和報告匯出仍待做。

v0.3.1-preview ZIP 已包含唯讀、選配的 `EventLensMCP.exe` 與 `ai-review.md`（已核對官方 SHA-256），設計上會遮蔽資訊，不會自動上傳日誌。詳見[選配：用 MCP 交給 AI 判讀](docs/ai-review.md)。較舊的 v0.1.0-preview 下載包則未包含此工具。

## 進階規則掃描

**限 Windows x64，且僅目前原始碼提供；v0.3.1 預覽下載不包含。** 目前原始碼可選用 [Hayabusa](https://github.com/Yamato-Security/hayabusa) 在本機掃描 EVTX 規則。

原本的「開始分析」照常讀取支援的本機頻道。「進階規則掃描」可選最多 32 個 EVTX，合計 512 MB，支援混合頻道檔案。

1. [從目前原始碼建置 EventLens](#開發與建置)。
2. 下載 [Hayabusa 4.5.2 Windows x64 一般版](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2)。
3. 完整解壓到 `EventLens.exe` 旁的 `hayabusa` 資料夾。不要搬散執行檔、`config` 和 `rules`。
4. 在 EventLens 選取 EVTX 檔，按「掃描 EVTX」。

**掃描結果：** 可按等級篩選，點一下就能看到主機、頻道、Event ID 和 Record ID（原始資料有提供時）。命中只是調查線索。掃描有時間上限；畫面最多顯示前 400 筆，篩選只套用到這些顯示中的結果。

**引擎驗證：** EventLens 啟動掃描前以 SHA-256 驗證執行檔，不會自動下載或更新引擎與規則。這項驗證不包含規則和設定檔的內容，請使用官方版本。

**資料處理：** EVTX 只交給本機的 EventLens 程序，掃描用的暫存副本會在正常清理時移除。EVTX 和規則命中都不會上傳，也不會放進 AI 摘要。

「掃描詳情」會列出偵測引擎 Hayabusa 和版本。

## Sysmon 設定

Sysmon 是選配。工具內有 Windows 設定入口和獨立的初始化按鈕，只有你確認後才會執行，也不會覆蓋既有 Sysmon。

<details>
<summary><strong>初始化時會發生什麼事</strong></summary>

<br>

- **開始：** 按「初始化 Sysmon」並確認後，系統會開啟這次專用的終端機；Windows 的管理員或授權提示仍要由你本人決定。
- **結束：** 程序結束時只關閉它自己的終端機，EventLens 不會關閉你其他終端機。
- **完成提示：** 只有程序成功結束、再確認 Sysmon 服務正在執行且 Operational 通道可讀取，才會跳出完成提示。能讀取通道不代表已經有符合條件的事件。
- **檢查狀態：** 「檢查目前狀態」只讀取服務與通道狀態。
- **等待較久時：** 不會強制中斷或另開一次初始化。

</details>

## 開發與建置

安裝 Go 1.25 或後續支援版本，在 Windows 的儲存庫根目錄執行：

```powershell
go test ./...
go vet ./...
go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .
```

Linux/macOS 本機預覽可用 `go build .`，不加 Windows 專用連結參數；這個預覽只有介面，不含原生日誌採集。

## 一起改

- [回報問題](https://github.com/and910805/eventlens/issues/new/choose)：附上 EventLens 版本、作業系統和重現步驟。請用合成示例或先去識別，不要上傳原始日誌、憑證或組織資訊；專案不收集原始日誌。
- 想修程式、文件或翻譯，請依[貢獻指南](CONTRIBUTING.md)送 Pull Request。
- EventLens 本身的安全漏洞，請走[私下回報](https://github.com/and910805/eventlens/security/advisories/new)，並先看[安全問題通報](SECURITY.md)。

## 授權

EventLens 採用 [MIT 授權](LICENSE)。[Hayabusa](https://github.com/Yamato-Security/hayabusa)（RPL-1.5）及其規則（DRL-1.1）是獨立元件，不包含在 EventLens 正式發行檔內。
