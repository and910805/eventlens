# EventLens

**A local Windows event-log investigation tool.** EventLens runs analysis on your device and opens a browser interface on localhost. It is free and open source under the [MIT license](LICENSE). No account or API key is required, and this preview does not send logs off the device.

[繁體中文](README.zh-TW.md) · [Download the Windows x64 preview](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview)

**Hayabusa integration (Windows x64):** The current source integrates [Hayabusa](https://github.com/Yamato-Security/hayabusa) as an optional local detection engine for EVTX rule scanning, including mixed-channel exports. See [advanced rule scanning](#advanced-rule-scanning-windows-x64) for setup. The existing v0.3.1 preview download predates this integration.

![EventLens on Windows showing a synthetic sign-in finding, its source-to-host diagram, and five supporting events](docs/screenshots/eventlens-windows-demo.png)

*Captured from the released Windows x64 app. The screenshot uses the built-in synthetic example.*

## Quick start

1. Download `EventLens-Windows-x64.zip` from the release page. You can verify the ZIP against the published `SHA256SUMS.txt`.
2. Extract the ZIP and double-click `EventLens.exe`. The browser opens with a synthetic example, so you can try the interface without reading any logs.
3. Select a time range and click **開始分析** (Start analysis). You do not need to open Event Viewer, export logs, or run PowerShell. The preview UI is in Traditional Chinese.

## What the preview shows

- Selected events from Windows Security and System, plus Sysmon if it is already enabled. EventLens can also read events already delivered to a local Windows Event Forwarding collector; it does not configure forwarding.
- Two leads to investigate: repeated failed sign-ins followed by a successful sign-in for the same host, source IP, and account; and a Windows Security log clear event.
- The timestamp, host, channel, and record ID for each piece of evidence, plus a small source-to-host diagram for the selected finding. The diagram shows observed relationships, not a full network map.

- The **Observed Topology** view shows relationships recorded in sign-in, share-check, and Sysmon network events. Select an edge to see supporting records. It is not a network inventory.

Security log access depends on your account permissions. EventLens does not elevate privileges automatically. If a channel is unavailable, the interface reports it. No findings means no matches in the data that was read, not that the host is safe. See the [investigation guide (Traditional Chinese)](docs/analysis.md) for interpretation examples.

**Sysmon setup:** The in-app guide can open Windows Features. A separate, confirmed button can run the built-in Sysmon initializer in an administrator terminal. It does not overwrite an existing service. Collection starts only after setup and new activity.

## Platform support

The downloadable preview supports Windows x64. Native log collection on macOS and Linux, managed multi-host collection, report export, and AI/MCP integration are not included in this preview.

## Build from source

Install Go 1.25 or later. From the repository root on Windows:

```powershell
go test ./...
go vet ./...
go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .
```

On macOS or Linux, `go build .` builds a UI preview without native log collection. See [preview boundaries](BUILD-REVIEW.md) for implementation and security notes.

## Contribute

- [Report a bug or an incorrect detection](https://github.com/and910805/eventlens/issues/new/choose). Include the EventLens version, OS, and steps to reproduce. Use synthetic examples or redact the data before posting. Do not upload raw event logs, credentials, or organization details.
- Fork the repository and open a pull request for fixes, docs, or translations. See the [contribution guide (Traditional Chinese)](CONTRIBUTING.md).
- Report vulnerabilities in EventLens itself through [private vulnerability reporting](https://github.com/and910805/eventlens/security/advisories/new).

See [Optional AI review with EventLens MCP](docs/ai-review.md) for the separate read-only MCP source preview; it is not included in the v0.1.0-preview release.

### Sysmon completion

Initialize only after confirming you want future Sysmon telemetry, then handle Windows elevation or license prompts yourself. EventLens launches the fixed built-in System32 Sysmon executable; the installer owns its console, and the console normally closes when the process ends. The browser shows completion only after the installer exits successfully and a read-only check sees the service running and its Operational channel queryable. A queryable channel may contain no matching events yet. **Check current status** reports service and channel separately without installing or changing anything. After a prolonged wait, EventLens leaves the original request running rather than forcing it closed or opening a second console.

When you start a scan, the button shows that it is busy. Completion appears next to it and in a brief nonblocking toast; missing channels, no matching events, and errors are distinguished.

## Advanced rule scanning (Windows x64)

Existing **Analyze** still reads supported local Windows channels. **Advanced rule scan** takes up to 32 EVTX files (512 MB total), including mixed-channel exports, and runs locally with no uploads. Results show severity and evidence identifiers (host, channel, Event ID and Record ID where available); matches are investigation leads, not proof of compromise. Analysis is time-bounded. The first 400 hits are displayed, and filtering applies to those displayed hits.

1. Get the official [Hayabusa v4.5.2 Windows x64 standard package](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2).
2. Extract the entire package into a folder named `hayabusa` next to `EventLens.exe`. Keep the executable, `config` and `rules` together. EventLens checks the executable SHA-256 before running it and does not fetch or update the engine or rules. Use the official rules and configs; the executable check does not verify their contents.
3. In EventLens, select EVTX files and click the scan button. Uploaded form data goes only to the EventLens loopback process; it creates temporary working copies and removes them on normal cleanup. The results do not flow into AI exports.

The scan details name [Hayabusa](https://github.com/Yamato-Security/hayabusa) as the detection engine and show its version. Hayabusa (RPL-1.5) and its detection rules (DRL-1.1) are separate components and are not distributed as part of the EventLens release.
