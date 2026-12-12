# EventLens｜Windows 日誌鑑識工作台

[English](README.md) · 繁體中文

免費開源、在本機分析。Windows 使用者開啟 EventLens，選時間後按「開始分析」，不用開事件檢視器、下載日誌或手打 PowerShell。程式會開啟本機 GUI，不是在網路上代管的網站。

**整合 Hayabusa（Windows x64）：** 目前原始碼可選用 [Hayabusa](https://github.com/Yamato-Security/hayabusa) 在本機掃描 EVTX 規則，支援混合頻道匯出檔。安裝方式見下方「進階規則掃描」；既有 v0.3.1 預覽下載不包含這項整合。

![EventLens 實際介面：登入異常、來源主機關係和五筆佐證事件](docs/screenshots/eventlens-windows-demo.png)

*使用 Windows x64 發行版實拍，畫面是內建合成示例，不含真實日誌。*

## 這個預覽可以做什麼？

- 讀 Windows Security、System 及已啟用的 Sysmon 的選定事件，也可讀既有 WEF 收集機上的轉送事件。
- 列出「同主機、來源 IP 與帳號連續登入失敗後成功」、「安全性日誌清除」兩類待查線索。
- 顯示事件時間、原始視角的主機／通道／Record ID，並畫出選定組合的來源關係。沒有資料就不硬補關聯。
- 使用合成示例直接試介面。日誌沒有命中不表示沒有異常；未啟用或不能讀取的通道會列提示。

**Sysmon 設定：** 工具內有 Windows 設定入口和獨立的初始化按鈕，只有你確認後才會執行，也不會覆蓋既有 Sysmon。完成啟用及初始化後，只記錄後續發生的事件。

- **觀察到的拓樸**分開呈現登入、共用存取檢查、Sysmon 網路連線，可點線回查佐證，不會掃描網路或補猜連線。

## 目前未提供

macOS 與 Linux 原生採集、跨系統部署、正式的多主機採集管理、AI/MCP 和報告匯出仍待做。程式不需要網路、訂閱或金鑰；這版也不會將日誌送出本機。Security 通道可能需要已授權的帳號，Sysmon 通道必須原本就已啟用。介面會列出讀不到的通道，結果只涵蓋成功讀取的資料；程式不自動提升權限。分析前請遵守組織的紀錄存取規範。

## 開發與建置

安裝 Go 1.25 或後續支援版本，執行 `go test ./...`，再執行 `go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .`。Linux/macOS 本機預覽可用 `go build .`，不加 Windows 專用連結參數。[預覽限制](BUILD-REVIEW.md)

## 下載與一起改

- [下載 Windows x64 預覽版](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview)：解開 ZIP 後雙擊 EventLens.exe。Release 裡也有 ZIP 的 SHA-256 可核對。
- [判讀指南與開發順序](docs/analysis.md)：用哪些事件做判斷、哪些情況不能下結論。
- [回報問題](https://github.com/and910805/eventlens/issues/new/choose) 或依 [貢獻指南](CONTRIBUTING.md) 送 Pull Request。不收集原始日誌，也不設付費功能。

[選配：用 MCP 交給 AI 判讀](docs/ai-review.md)（原始碼預覽；v0.1.0-preview 下載包未包含）。

### Sysmon 初始化完成提示

按「初始化 Sysmon」並確認後，系統會開啟這次專用的終端機；Windows 的管理員或授權提示仍要由你本人決定。程序結束時只關閉它自己的終端機，EventLens 不會關閉你其他終端機。只有程序成功結束、再確認 Sysmon 服務正在執行且 Operational 通道可讀取，才會跳出完成提示。能讀取通道不代表已經有符合條件的事件。「檢查目前狀態」只讀取服務與通道狀態；等待較久也不會強制中斷或另開一次初始化。

按「開始分析」後，按鈕立即顯示忙碌；完成結果會留在按鈕下方，也會短暫顯示不阻擋操作的提示。通道不完整、沒有符合條件的事件以及執行失敗會分開提示。

## 進階規則掃描（Windows x64）

原本的「開始分析」照常讀取支援的本機頻道。「進階規則掃描」可選最多 32 個 EVTX，合計 512 MB，支援混合頻道檔案。結果可按等級篩選，點一下就能看到主機、頻道、Event ID 和 Record ID（原始資料有提供時）。命中只是調查線索。畫面最多顯示前 400 筆，篩選只套用到這些顯示中的結果。

下載 [Hayabusa 4.5.2 Windows x64 一般版](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2)，完整解壓到 EventLens.exe 旁的 `hayabusa` 資料夾。不要搬散執行檔、config 和 rules。EventLens 啟動掃描前驗證執行檔，不會自動下載或更新，也不會把 EVTX 或規則命中上傳、放進 AI 摘要。

「掃描詳情」會列出偵測引擎 [Hayabusa](https://github.com/Yamato-Security/hayabusa) 和版本。Hayabusa（RPL-1.5）及其規則（DRL-1.1）是獨立元件，不包含在 EventLens 正式發行檔內。
