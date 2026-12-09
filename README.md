# EventLens｜Windows 日誌鑑識工作台

免費開源、在本機分析。Windows 使用者開啟 EventLens，選時間後按「開始分析」，不用開事件檢視器、下載日誌或手打 PowerShell。程式會開啟本機 GUI，不是在網路上代管的網站。

## 這個預覽可以做什麼？

- 讀 Windows Security、System 及已啟用的 Sysmon 的選定事件，也可讀既有 WEF 收集機上的轉送事件。
- 列出「同主機、來源 IP 與帳號連續登入失敗後成功」、「安全性日誌清除」兩類待查線索。
- 顯示事件時間、原始視角的主機／通道／Record ID，並畫出選定組合的來源關係。沒有資料就不硬補關聯。
- 使用合成示例直接試介面。日誌沒有命中不表示沒有異常；未啟用或不能讀取的通道會列提示。

## 目前未提供

macOS 與 Linux 原生採集、跨系統部署、正式的多主機採集管理、AI/MCP 和報告匯出仍待做。程式不需要網路、訂閱或金鑰；這版也不會將日誌送出本機。Security 通道可能需要已授權的帳號，Sysmon 通道必須原本就已啟用。介面會列出讀不到的通道，結果只涵蓋成功讀取的資料；程式不自動提升權限。分析前請遵守組織的紀錄存取規範。

## 開發與建置

安裝 Go 1.25 或後續支援版本，執行 `go test ./...`，再執行 `go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .`。Linux/macOS 本機預覽可用 `go build .`，不加 Windows 專用連結參數。[預覽限制](BUILD-REVIEW.md)
