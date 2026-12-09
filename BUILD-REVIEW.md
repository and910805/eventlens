# Preview boundaries

The Windows collector runs fixed read-only native commands with no shell. The local web interface binds to a random IPv4 loopback port and a per-run token. It has no cloud connection, remote listener, update hook or arbitrary shell tool. No event reads are started on launch; the first view is synthetic. For production use review exact event collection permissions, retention and case handling; no cross-system iOS/mobile support is assumed.

Roadmap: macOS Unified Log and Linux journal adapters with explicit provenance and separate provider semantics; managed multi-host enrollment and Windows Event Forwarding; opt-in redacted read-only MCP; optional separately configured model API. The current Windows forwarded checkbox reads an already configured local WEF collector; it does not deploy forwarding or guarantee host coverage. macOS/Linux GUI is preview-only until their native collectors and platform tests exist.
