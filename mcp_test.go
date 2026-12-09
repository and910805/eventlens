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

func TestRedactedTopology(t *testing.T) {
	r := demo()
	r.TopologyTotal = 3
	r.Topology = []TopologyEdge{
		{Kind: "auth", From: "192.0.2.52", To: "WS-DEMO-02", Count: 5, Recent: []Event{{At: time.Now(), Host: "private-topology-host", Record: "private-record"}}},
		{Kind: "share", From: "192.0.2.52", To: "FS-DEMO-01", Count: 1},
		{Kind: "network", From: "192.0.2.52", To: "198.51.100.77", Count: 1},
	}
	s := exportCase(r)
	if !s.valid() || len(s.Topology.Edges) != 3 || s.Topology.ObservedEdges != 3 {
		t.Fatalf("unexpected topology %+v", s.Topology)
	}
	auth, network := s.Topology.Edges[0], s.Topology.Edges[2]
	ev := s.Findings[1].Evidence[0]
	if auth.FromAddress != ev.Source || auth.ToHost != ev.Host || auth.Count != 5 ||
		network.FromAddress != auth.FromAddress || network.ToAddress == "" ||
		network.ToAddress == network.FromAddress || network.ToHost != "" {
		t.Fatal("topology did not preserve aliases and endpoint types")
	}

	frames := []map[string]any{
		{"id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": mcpProtocolVersion}},
		{"method": "notifications/initialized"},
		{"id": 2, "method": "tools/list"},
		{"id": 3, "method": "tools/call", "params": map[string]any{"name": "get_case_topology", "arguments": map[string]any{}}},
		{"id": 4, "method": "tools/call", "params": map[string]any{"name": "get_case_topology", "arguments": map[string]any{"path": "C:/Windows/win.ini"}}},
	}
	var in, out bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, f := range frames {
		f["jsonrpc"] = "2.0"
		if err := enc.Encode(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := serveMCP(&in, &out, s); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 || !strings.Contains(lines[1], "get_case_topology") ||
		!strings.Contains(lines[2], "observedEdges") || !strings.Contains(lines[2], "complete network map") ||
		!strings.Contains(lines[3], "-32602") {
		t.Fatalf("unexpected MCP topology responses: %s", out.String())
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{b, out.Bytes()} {
		for _, forbidden := range []string{"192.0.2.52", "198.51.100.77", "WS-DEMO-02", "private-topology-host", "private-record", "2026-01-12", "win.ini"} {
			if bytes.Contains(data, []byte(forbidden)) {
				t.Fatalf("sensitive value in topology data: %s", forbidden)
			}
		}
	}
	s.Topology = nil
	legacy, failure := mcpCall(json.RawMessage("{\"name\":\"get_case_topology\"}"), s)
	result, err := json.Marshal(legacy)
	if err != nil || failure != nil || !strings.Contains(string(result), "predates topology") {
		t.Fatal("older case should report unavailable, not zero observations")
	}
}

func TestRejectInvalidTopology(t *testing.T) {
	makeCase := func() caseSummary {
		s := exportCase(demo())
		s.Topology = &caseTopology{ObservedEdges: 1, Edges: []caseEdge{
			{Kind: "auth", FromAddress: "source-1", ToHost: "host-1", Count: 1},
		}}
		return s
	}
	changes := []func(*caseTopology){
		func(g *caseTopology) { g.ObservedEdges = 0 },
		func(g *caseTopology) { g.ObservedEdges = 8 },
		func(g *caseTopology) { g.ObservedEdges = 2; g.Edges[0].Count = 7 },
		func(g *caseTopology) { g.Edges[0].Kind = "inferred" },
		func(g *caseTopology) { g.Edges[0].FromAddress = "192.0.2.52" },
		func(g *caseTopology) { g.Edges[0].ToHost = "source-1" },
		func(g *caseTopology) { g.Edges[0].ToAddress = "source-2" },
		func(g *caseTopology) { g.Edges[0].Kind = "network" },
		func(g *caseTopology) { g.ObservedEdges = 2; g.Edges = append(g.Edges, g.Edges[0]) },
		func(g *caseTopology) { g.Edges[0].Count = 0 },
	}
	for i, modify := range changes {
		s := makeCase()
		modify(s.Topology)
		if s.valid() {
			t.Fatalf("accepted malformed topology variant %d", i)
		}
	}
	s := makeCase()
	s.EventsAnalyzed = 101
	s.Topology.ObservedEdges = 101
	s.Topology.Edges = nil
	for i := 1; i <= 100; i++ {
		s.Topology.Edges = append(s.Topology.Edges, caseEdge{Kind: "auth", FromAddress: fmt.Sprint("source-", i), ToHost: "host-1", Count: 1})
	}
	if !s.valid() {
		t.Fatal("capped topology should be valid")
	}
	s.Topology.Edges = append(s.Topology.Edges, caseEdge{Kind: "auth", FromAddress: "source-101", ToHost: "host-1", Count: 1})
	if s.valid() {
		t.Fatal("accepted more than 100 topology edges")
	}
}
