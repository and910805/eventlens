<h1 align="center">EventLens</h1>

<p align="center">
  <strong>Investigate Windows sign-ins on your own computer.</strong><br>
  Open the built-in example, select a finding and trace it back to the host, timestamps and record IDs.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><img alt="Release: v0.3.1 preview" src="https://img.shields.io/badge/release-v0.3.1--preview-2dd4bf"></a>
  <img alt="Platform: Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0078d4">
  <img alt="Go 1.25 or later" src="https://img.shields.io/badge/Go-1.25%2B-00add8">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

<p align="center">
  <a href="https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview"><strong>Download the Windows x64 preview</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#contribute">Contribute</a>
</p>

<p align="center">
  <sub>The v0.3.1 preview has a Traditional Chinese interface and includes an optional <a href="docs/ai-review.md">read-only MCP companion</a>.<br>
  Hayabusa integration requires a <a href="#preview-download-and-current-source">newer source build</a> and a separate Hayabusa installation.</sub>
</p>

<p align="center">
  <a href="docs/screenshots/eventlens-windows-demo.png"><img src="docs/screenshots/eventlens-windows-demo.png" width="960" alt="EventLens on Windows showing a synthetic sign-in finding, its source-to-host diagram, and five supporting events"></a>
</p>

<p align="center">
  <em>The built-in example shows five synthetic events behind a single finding. Newer features may look different.</em>
</p>

## Why EventLens

A failed sign-in means little by itself. To judge it, you need to know what happened next, on which host, from which address, and which records prove it. In Event Viewer, that means filtering channels and matching records by hand.

EventLens reads selected events for a time range you choose, groups related ones into leads, and keeps every lead tied to its source records. Each lead also comes with a reminder of what it does *not* prove.

- **Local:** analysis runs on your device, with a browser interface on localhost. This preview does not send logs off the device.
- **No setup to try it:** it opens with a synthetic example. No account or API key is required.
- **Free and open source:** released under the [MIT license](LICENSE).

## What the preview shows

| | What you get |
| --- | --- |
| **Sign-in lead** | Repeated failed sign-ins followed by a successful one for the same host, source IP, and account. |
| **Log-clear lead** | A Windows Security log clear event. |
| **Traceable evidence** | The timestamp, host, channel, and record ID for each piece of evidence, plus a small source-to-host diagram for the selected finding. |
| **Observed Topology** | Relationships recorded in sign-in, share-check, and Sysmon network events. Select an edge to see supporting records. |
| **Visible gaps** | Channels that could not be read are reported in the interface. |

**Event sources:** selected events from Windows Security and System, plus Sysmon if it is already enabled. EventLens can also read events already delivered to a local Windows Event Forwarding collector; it does not configure forwarding.

The diagrams show observed relationships. They are not a full network map or a network inventory. See the [investigation guide (Traditional Chinese)](docs/analysis.md) for interpretation examples.

## Preview download and current source

This repository is ahead of the downloadable preview.

| | v0.3.1 preview download | Current source |
| --- | :---: | :---: |
| Synthetic example, local channel analysis, evidence view | Yes | Yes |
| Optional [read-only MCP companion](docs/ai-review.md) | Yes | Yes |
| Optional [Hayabusa](https://github.com/Yamato-Security/hayabusa) EVTX rule scanning | **Not included** | Yes, Windows x64 |

> [!IMPORTANT]
> The existing v0.3.1 preview download predates the Hayabusa integration. To use [advanced rule scanning](#advanced-rule-scanning-windows-x64), [build from source](#build-from-source) and add the official Hayabusa package yourself.

## Quick start

1. Download `EventLens-Windows-x64.zip` from the [release page](https://github.com/and910805/eventlens/releases/tag/v0.3.1-preview). You can verify the ZIP against the published `SHA256SUMS.txt`.
2. Extract the ZIP and double-click `EventLens.exe`. The browser opens with a synthetic example, so you can try the interface without reading any logs.
3. Select a time range and click **開始分析** (Start analysis). You do not need to open Event Viewer, export logs, or run PowerShell. The preview UI is in Traditional Chinese.

When you start a scan, the button shows that it is busy. Completion appears next to it and in a brief nonblocking toast; missing channels, no matching events, and errors are distinguished.

## How it works

Both paths below run on your device. The dashed path exists only in the current source.

```mermaid
flowchart LR
    subgraph device["Your Windows device"]
        direction LR
        logs["Windows event channels<br/>Security, System<br/>Optional: Sysmon, forwarded events"]
        collect["Read-only query<br/>for the selected time range"]
        correlate["Correlate events<br/>into leads"]
        ui["Browser interface<br/>on localhost"]
        analyst(["You check the evidence"])
        evtx["EVTX files you select"]
        haya["Hayabusa rule scan<br/>optional, installed separately"]

        logs --> collect --> correlate --> ui --> analyst
        evtx -.->|"current source only,<br/>not in v0.3.1 preview"| haya
        haya -.-> ui
    end

    classDef sourceOnly stroke-dasharray: 5 5
    class evtx,haya sourceOnly
```

The interface listens on a random loopback port with a per-run token. No event reads start on launch; the first view is synthetic. See [preview boundaries](BUILD-REVIEW.md) for implementation and security notes.

## Limitations

- **No findings does not mean the host is safe.** It means no matches in the data that was read.
- **A lead is not proof of compromise.** A mistyped password or approved maintenance can produce the same events.
- **Access depends on your account permissions.** EventLens does not elevate privileges automatically. If a channel is unavailable, the interface reports it.
- **Sysmon is not retroactive.** Collection starts only after setup and new activity.

### Platform support

The downloadable preview supports Windows x64. Native log collection on macOS and Linux, managed multi-host collection and report export are not included in this preview.

The v0.3.1-preview ZIP includes `EventLensMCP.exe` and `ai-review.md` (verified against its published SHA-256). The read-only MCP is optional and redacts data by design; no logs are automatically uploaded. See [Optional AI review with EventLens MCP](docs/ai-review.md). The older v0.1.0-preview did not include this companion executable.

## Advanced rule scanning (Windows x64)

**Current source only; not in the v0.3.1 preview download.** The current source integrates [Hayabusa](https://github.com/Yamato-Security/hayabusa) as an optional local detection engine for EVTX rule scanning.

Existing **Analyze** still reads supported local Windows channels. **Advanced rule scan** takes up to 32 EVTX files (512 MB total), including mixed-channel exports, and runs locally with no uploads.

1. [Build EventLens from the current source](#build-from-source).
2. Get the official [Hayabusa v4.5.2 Windows x64 standard package](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2).
3. Extract the entire package into a folder named `hayabusa` next to `EventLens.exe`. Keep the executable, `config` and `rules` together.
4. In EventLens, select EVTX files and click the scan button.

**Results:** severity and evidence identifiers (host, channel, Event ID and Record ID where available). Matches are investigation leads, not proof of compromise. Analysis is time-bounded. The first 400 hits are displayed, and filtering applies to those displayed hits.

**Engine check:** EventLens checks the executable SHA-256 before running it and does not fetch or update the engine or rules. Use the official rules and configs; the executable check does not verify their contents.

**Data handling:** uploaded form data goes only to the EventLens loopback process; it creates temporary working copies and removes them on normal cleanup. The results do not flow into AI exports.

The scan details name Hayabusa as the detection engine and show its version.

## Sysmon setup

Sysmon is optional. The in-app guide can open Windows Features. A separate, confirmed button can run the built-in Sysmon initializer in an administrator terminal. It does not overwrite an existing service.

<details>
<summary><strong>What happens during initialization</strong></summary>

<br>

- **Before:** initialize only after confirming you want future Sysmon telemetry, then handle Windows elevation or license prompts yourself.
- **During:** EventLens launches the fixed built-in System32 Sysmon executable; the installer owns its console, and the console normally closes when the process ends.
- **Completion:** the browser shows completion only after the installer exits successfully and a read-only check sees the service running and its Operational channel queryable. A queryable channel may contain no matching events yet.
- **Checking status:** **Check current status** reports service and channel separately without installing or changing anything.
- **Long waits:** after a prolonged wait, EventLens leaves the original request running rather than forcing it closed or opening a second console.

</details>

## Build from source

Install Go 1.25 or later. From the repository root on Windows:

```powershell
go test ./...
go vet ./...
go build -trimpath -ldflags="-H=windowsgui" -o EventLens.exe .
```

On macOS or Linux, `go build .` builds a UI preview without native log collection.

## Contribute

- [Report a bug or an incorrect detection](https://github.com/and910805/eventlens/issues/new/choose). Include the EventLens version, OS, and steps to reproduce. Use synthetic examples or redact the data before posting. Do not upload raw event logs, credentials, or organization details.
- Fork the repository and open a pull request for fixes, docs, or translations. See the [contribution guide (Traditional Chinese)](CONTRIBUTING.md).
- Report vulnerabilities in EventLens itself through [private vulnerability reporting](https://github.com/and910805/eventlens/security/advisories/new). See the [security policy (Traditional Chinese)](SECURITY.md).

## License

EventLens is released under the [MIT license](LICENSE). [Hayabusa](https://github.com/Yamato-Security/hayabusa) (RPL-1.5) and its detection rules (DRL-1.1) are separate components and are not distributed as part of the EventLens release.
