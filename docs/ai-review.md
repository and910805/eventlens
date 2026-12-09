# Optional AI review with EventLens MCP

EventLens does not need AI to scan or apply detection rules. If you want help interpreting a case, use the optional **read-only** MCP server with a compatible local client that supports stdio servers. Your AI client and its plan determine model availability and any charges. EventLens does not call a model API, need an API key, or install a connector in your AI client.

## Quick start on Windows

1. In EventLens, run a scan or load the synthetic demo. Click **下載 AI 摘要** (Download AI summary). This creates `eventlens-redacted-case.json` locally and does not send it anywhere.
2. Review the JSON. It includes aggregate counts, channel coverage and rule findings. Evidence uses case-local aliases, event IDs and relative minutes. It does not include raw messages, real hostnames, real source addresses, real account names, record numbers or exact timestamps. Aliases, relative timing and counts can still be sensitive.
3. The Windows preview ZIP includes **EventLensMCP.exe**. If you prefer to build the console executable yourself, run this from the repository root with Go 1.25 or later:

   ```powershell
   go build -trimpath -o EventLensMCP.exe .
   ```

   Do not use the Windows GUI linker option for this executable. Keep it and the case file in a location you control.
4. In a compatible client, add a local stdio server. The command is the absolute path to `EventLensMCP.exe`; the arguments are `--mcp` and the absolute path to the specific case file. This is an example for clients that use `mcpServers` JSON; check your client's configuration format.

   ```json
   {
     "mcpServers": {
       "eventlens": {
         "command": "C:\\Tools\\EventLensMCP.exe",
         "args": ["--mcp", "C:\\Cases\\eventlens-redacted-case.json"]
       }
     }
   }
   ```

   Run the MCP client without administrator privileges. Restart the MCP server to load a different file. Do not enable auto-approval for a client or model you don't trust.
5. Ask for a defensive triage summary. For example: “Use the EventLens case, separate evidence from inferences, point out collection gaps, and suggest which records an analyst should verify next. Do not conclude that there was no incident just because no rules matched.”

### What the client can read

| Tool | Result |
| --- | --- |
| `get_case_summary` | Counts, channel coverage, missing-source count and current limitations, even when no rules matched. |
| `get_case_topology` | Up to 100 anonymized observed links and their event counts. Older exports have no topology. |
| `list_findings` | Rule identifiers and case-local finding IDs, newest first. |
| `get_finding_evidence` | Aliases, event IDs and relative minutes for a numeric finding ID already in the case. |

Topology uses aliases already used in the findings. Auth/share edges lead from a logged source address to the host that observed the event; Sysmon network edges link a logged source address to its logged destination address. This is not a complete network map or evidence that a sign-in or file transfer succeeded. Missing events or channels limit what the graph can show.

The server reads one operator-chosen, schema-validated file at startup. It does not listen on a network port, scan the computer, accept file paths in tool arguments, execute commands, or invoke any provider. A cloud-backed client can still send tool output to its model; keep the case entirely local if you cannot share it. The hosted ChatGPT web app is not itself a local stdio MCP client.

Protocol references: [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle), and [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools).

## 繁體中文

1. 跑完分析或開啟合成範例，按 **下載 AI 摘要**。檔案只會下載到本機，不會自動傳送。
2. 先檢視摘要，再決定要不要交給支援本機 stdio MCP 的 AI 客戶端。摘要保留事件種類、通道涵蓋率、事件關聯代號和相對時間，不帶原始日誌、真正的主機名／IP／帳號、事件記錄編號或精確時間。即使去識別，內容仍可能敏感。
3. 使用 Windows 預覽版 ZIP 附的 `EventLensMCP.exe`，或照上面的方式自行建置，以一般權限在客戶端設定 `--mcp` 和這一份 JSON 的絕對路徑。要改分析別的檔案，調整路徑後重啟 MCP。雲端客戶端可能會把摘要交給模型，先確認你允許使用的資料和帳號；本版本不內建雲端模型 API 呼叫。
4. 可以問：「幫我把證據、推測和還要驗證的資料分開。也告訴我這次哪些通道沒讀到，不要把沒命中判成沒有異常。」

拓樸也能透過 `get_case_topology` 讀取，最多傳回 100 組已觀察的連線關聯和事件筆數，不會傳真實位址或主機名稱。圖上有一條線，不代表登入成功、檔案已外傳，或能排除沒有被收集到的其他活動。
