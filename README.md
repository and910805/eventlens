# EventLens

**A local Windows event-log investigation tool.** EventLens runs analysis on your device and opens a browser interface on localhost. It is free and open source under the [MIT license](LICENSE). No account or API key is required, and this preview does not send logs off the device.

[繁體中文](README.zh-TW.md) · [Download the Windows x64 preview](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview)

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
