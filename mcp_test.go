package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactedExportAndStrictCase(t *testing.T) {
	r := demo()
	r.Notes = append(r.Notes, "do-not-export-note")
	r.Findings[0].Title = "do-not-export-title"
	safe := exportCase(r)
	if !safe.valid() || safe.SampleRows != 7 || len(safe.Findings) != 2 {
		t.Fatalf("unexpected redacted sample %+v", safe)
	}
	b, err := json.Marshal(safe)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"192.0.2.52", "WS-DEMO-02", "demo.operator", "2026-01-12", "1031", "do-not-export"} {
		if bytes.Contains(b, []byte(forbidden)) {
			t.Fatal("sensitive value in redacted export", forbidden)
		}
	}
	for _, want := range []string{"source-1", "account-1", "relativeMinute", "security_log_cleared", "failures_then_success"} {
		if !bytes.Contains(b, []byte(want)) {
			t.Fatal("expected evidence missing", want)
		}
	}
	path := filepath.Join(t.TempDir(), "sanitized.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCase(path); err != nil {
		t.Fatal(err)
	}
	host := safe.Findings[0].Evidence[0].Host
	invalid := bytes.Replace(b, []byte(host), []byte("raw-hostname"), 1)
	for _, bad := range [][]byte{
		invalid,
		append([]byte("{\"rawLog\":\"do-not-forward\","), b[1:]...),
		append(append([]byte{}, b...), []byte("\n{}")...),
		bytes.Repeat([]byte(" "), maxCaseBytes+1),
	} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCase(path); err == nil {
			t.Fatal("accepted invalid case")
		}
	}
}

func TestMCPStdioReadOnlyAndZeroFindings(t *testing.T) {
	r := Report{Mode: "local", Coverage: []ChannelCoverage{{Channel: "Security", State: "partial", Count: 1}},
		Events: []Event{{At: time.Now(), Host: "private-host", Account: "private-account", Code: 4624, Kind: "success"}}}
	summarize(&r)
	safe := exportCase(r)
	if !safe.valid() || safe.SampleAuthEventsWithoutSource != 1 || safe.FindingTotal != 0 {
		t.Fatalf("unexpected safe summary %+v", safe)
	}
	const base = "{\"jsonrpc\":\"2.0\","
	wire := strings.Join([]string{
		base + "\"id\":0,\"method\":\"tools/list\"}",
		base + "\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}",
		base + "\"method\":\"notifications/initialized\"}",
		base + "\"id\":\"list\",\"method\":\"tools/list\"}",
		base + "\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_case_summary\",\"arguments\":{}}}",
		base + "\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"get_case_summary\",\"arguments\":{\"path\":\"C:/Windows/win.ini\"}}}",
		base + "\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"list_findings\",\"arguments\":{}}}",
		base + "\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"run_shell\",\"arguments\":{}}}",
		base + "\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"get_finding_evidence\",\"arguments\":{\"id\":1}}}",
		base + "\"id\":8,\"method\":\"ping\"}",
	}, "\n")
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(wire), &out, safe); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 9 {
		t.Fatalf("unexpected response count %d", len(lines))
	}
	want := []string{
		"-32002", "2025-11-25", "get_finding_evidence", "sampleAuthEventsWithoutSource", "-32602",
		"findingTotal", "-32602", "-32602", "\"result\":{}",
	}
	for i, expected := range want {
		if !json.Valid([]byte(lines[i])) || !strings.Contains(lines[i], expected) {
			t.Fatalf("response %d missing %s", i, expected)
		}
	}
	for _, forbidden := range []string{"private-host", "private-account", "win.ini", "run_shell"} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatal("arbitrary or private value in response", forbidden)
		}
	}
	if out, err := mcpCall(json.RawMessage(fmt.Sprintf("{\"name\":\"get_finding_evidence\",\"arguments\":{\"id\":%d}}", 2)), exportCase(demo())); err != nil || out == nil {
		t.Fatal("read-only finding evidence failed")
	}
}
