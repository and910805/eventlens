<p align="center">
  <img src="docs/project-mark.svg" width="72" height="72" alt="EventLens logo">
</p>

<!-- header:start -->
<h1 align="center">EventLens</h1>
<!-- header:end -->

<p align="center">
  A local Windows tool that finds suspicious sign-ins and log clearing in the event logs,<br>
  and shows the exact records behind each lead.
</p>

<p align="center">
  <a href="README.zh-TW.md">繁體中文</a> · <strong>English</strong>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/and910805/eventlens?include_prereleases&amp;label=release"></a>
  <img alt="Platform: Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0078d4">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><strong>Download preview</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#limitations">Limits</a>
</p>

<p align="center">
  <a href="docs/screenshots/eventlens-windows-demo.png"><img src="docs/screenshots/eventlens-windows-demo.png" width="880" alt="EventLens showing its built-in example: four failed sign-ins and one success from 192.0.2.52 to host WS-DEMO-02, with the five source records listed"></a>
</p>

<p align="center">
  <sub>The built-in example, not real logs. The interface is in Traditional Chinese only.</sub>
</p>

## Quick start

1. Download `EventLens-Windows-x64.zip` from the [release page](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview). To check it, compare its SHA-256 with `SHA256SUMS.txt` on the same page.
2. Extract it and double-click `EventLens.exe`. Your browser opens with example data; no logs have been read yet.
3. Click **連續登入失敗後成功** (failed sign-ins, then a success) to see the view pictured above.
4. To read this computer's logs, choose the last 1, 6, 24 or 72 hours and click **開始分析** (Start analysis).
5. To quit, click **結束工具** (Exit) at the top right. Closing the tab leaves the program running.

It needs no account, API key or internet connection. If the page says the Security log could not be read, see [Limitations](#limitations).

## What it finds

A failed sign-in means little by itself. You need to know what happened next, on which host and from which address. EventLens lines those records up for you.

Two rules produce leads:

| Lead | Rule |
| --- | --- |
| Failed sign-ins, then a success | At least three failures (Event ID 4625) and then a success (4624) within 10 minutes, for the same host, source IP and account |
| Security log cleared | Event ID 1102 |

Each lead lists its records (up to the 12 latest failures, plus the success) with time, host, channel and record ID, so you can look them up in Event Viewer. It also names an innocent explanation to rule out, such as a mistyped password.

EventLens also reads share access checks (5145), service installations (7045) and Sysmon network connections (3). These appear in the event table but never create a lead. A second diagram draws the source-to-target links recorded in sign-in, share and Sysmon events; select a link to see up to three recent records.

If this computer is already a Windows Event Forwarding collector, tick **含本機已接收的轉送事件** to include forwarded events. EventLens does not set up forwarding.

The [investigation guide (Traditional Chinese)](docs/analysis.md) explains how to judge each lead.

## How it works

```mermaid
flowchart LR
    subgraph device["Your Windows computer"]
        logs["Event logs<br/>Security, System,<br/>Sysmon, forwarded"] -->|"read-only query"| rules["Two lead rules"]
        rules --> ui["Page in your browser"]
        evtx["EVTX files you pick"] --> haya["Hayabusa<br/>(optional, source build only)"]
        haya --> ui
        ui -->|"only if you click"| json["Redacted summary<br/>(JSON file)"]
    end
    json -.->|"only if you connect it"| ai["Your AI client"]
```

EventLens reads logs with Windows' own `wevtutil` and sends nothing off the computer. The page is served on `127.0.0.1` at a random port, under a random address created for each run. Requests without that address are refused, and so are actions sent from another website. [Preview boundaries](BUILD-REVIEW.md) has more on the design.

## Limitations

- **No leads does not mean the computer is safe.** It means nothing matched in the records that were read.
- **A lead is not proof of compromise.** Approved maintenance can leave the same records.
- **The Security log needs permission.** Windows normally limits it to administrators and members of Event Log Readers. EventLens does not elevate itself; the page lists every channel it could not read. Follow your organization's rules on log access.
- **Sign-in matching is exact.** Events without a source IP, from the computer itself, or with the domain written differently in the failure and the success do not form a lead.
- **Large logs are not read in full.** A scan stops after 30 seconds and reads at most the newest 12,000 matching events per channel. A channel that returns more than 40 MB is skipped. The page tells you when this happens; choose a shorter time range. The event table shows the newest 1,000 events, and the lead list the newest 100 leads.
- **The diagrams are not a network map.** They show only what the logs recorded.
- **Windows only.** On macOS and Linux you can build the interface with `go build .` and see the example, but not read logs. There is no multi-host management or report export.

## Preview and current source

The code here is newer than the v0.3.1 preview. Building from source adds [advanced rule scanning](#advanced-rule-scanning), clearer scan progress messages, and a Sysmon setup that checks its own result. In the preview, you read the result in the Sysmon terminal window.

### Build from source

With Go 1.25 or later, on Windows, in the repository root:

```powershell
go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .
```

### Advanced rule scanning

EventLens can run [Hayabusa](https://github.com/Yamato-Security/hayabusa), a separate detection engine, on EVTX files you select. Windows x64 only.

1. Download `hayabusa-4.5.2-win-x64.zip` from the [Hayabusa 4.5.2 release](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2). Use this exact version, and not the live-response package.
2. Extract everything into a folder named `hayabusa` next to `EventLens.exe`, so that the program, `rules` and `config` sit directly inside it.
3. In EventLens, pick the files and click **掃描 EVTX** (Scan EVTX).

<details>
<summary><strong>Limits and data handling</strong></summary>

- One scan takes up to 32 files, 512 MB in total, and stops after two minutes.
- The page shows the first 400 hits with severity, host, channel, event ID and record ID where available. The severity filter covers only those hits.
- EventLens checks the SHA-256 of the Hayabusa program before running it, but not its rules or settings. It never downloads or updates them.
- Files are copied to a temporary folder that is removed when the scan ends normally. Hits are not included in the AI summary.

</details>

## Optional extras

**AI review.** **下載 AI 摘要** saves a JSON file with event counts, channel coverage, leads and links. Hosts, addresses and accounts become aliases such as `host-1`, and times become relative minutes. Raw messages and record IDs are left out. The bundled `EventLensMCP.exe` lets an MCP client read that one file. Check the file first: a cloud-based client may send it to its model. See the [AI review guide](docs/ai-review.md).

**Sysmon.** **Sysmon 設定** opens Windows Features and, after you confirm, can initialize the Sysmon built into Windows. If Windows Features does not list Sysmon, check your Windows version and updates. An existing Sysmon service is left alone. Sysmon records only what happens after setup, and network connections, the only Sysmon event EventLens reads, must be [enabled in its configuration](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon).

<details>
<summary><strong>What happens during Sysmon initialization (current source)</strong></summary>

- EventLens starts `Sysmon.exe -i` from System32 in its own administrator window. You answer the Windows elevation and license prompts yourself.
- It reports success only if the installer succeeded, the service is running and the Sysmon log can be read. That log may still be empty.
- If this takes long, EventLens keeps waiting. It does not stop the installer or open a second window.
- **檢查目前狀態** (Check current status) only reads the service and log status.

</details>

## Contribute

Run the checks before you open a pull request. The last one needs Node.js.

```powershell
go test ./...
go vet ./...
node --test tests/ui-feedback.test.cjs
```

- [Report a bug or a wrong detection](https://github.com/and910805/eventlens/issues/new/choose) with your EventLens and Windows versions and the steps to reproduce it. Use the example or redacted data. Never upload raw logs, credentials or organization details.
- Fixes, docs and translations are welcome. See the [contribution guide (Traditional Chinese)](CONTRIBUTING.md).
- Report vulnerabilities in EventLens [privately](https://github.com/and910805/eventlens/security/advisories/new). See the [security policy (Traditional Chinese)](SECURITY.md).

## License

[MIT](LICENSE). Hayabusa (RPL-1.5) and its rules (DRL-1.1) are separate projects and are not included in EventLens releases.
