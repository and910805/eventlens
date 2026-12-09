package main

import (
	"strings"
	"testing"
	"time"
)

func TestDemo(t *testing.T) {
	r := demo()
	if len(r.Findings) != 2 || r.Scanned != 7 {
		t.Fatal(r.Scanned, len(r.Findings))
	}
}
func TestCorrelateByHostAndAccount(t *testing.T) {
	at := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	sample := []Event{{At: at, Host: "A", Account: "first", Source: "192.0.2.1", Kind: "failure"}, {At: at, Host: "A", Account: "first", Source: "192.0.2.1", Kind: "failure"}, {At: at, Host: "A", Account: "first", Source: "192.0.2.1", Kind: "failure"}}
	for _, s := range []Event{
		{At: at.Add(time.Minute), Host: "B", Account: "first", Source: "192.0.2.1", Kind: "success"},
		{At: at.Add(time.Minute), Host: "A", Account: "different", Source: "192.0.2.1", Kind: "success"},
		{At: at.Add(11 * time.Minute), Host: "A", Account: "first", Source: "192.0.2.1", Kind: "success"},
	} {
		v := append(append([]Event{}, sample...), s)
		if len(analyze(v)) != 0 {
			t.Fatal("correlated unrelated events", s)
		}
	}
	s := Event{At: at.Add(time.Minute), Host: "A", Account: "first", Source: "192.0.2.1", Kind: "success"}
	if len(analyze(append(sample, s))) != 1 {
		t.Fatal("expected one match")
	}
}
func TestWindowsXML(t *testing.T) {
	raw := `<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><TimeCreated SystemTime="2026-01-01T00:01:02.1234567Z"/><EventRecordID>40</EventRecordID><Channel>Security</Channel><Computer>DemoHost</Computer></System><EventData><Data Name="TargetUserName">Alice</Data><Data Name="TargetDomainName">Demo</Data><Data Name="IpAddress">::ffff:192.0.2.40</Data></EventData></Event></Events>`
	e, err := parseWindows([]byte(raw), nil)
	if err != nil || len(e) != 1 {
		t.Fatalf("%v %v", e, err)
	}
	if e[0].Record != "40" || e[0].Source != "192.0.2.40" || e[0].Account != "demo\\alice" || e[0].Kind != "success" {
		t.Fatal(e[0])
	}
}

func TestFindingCapKeepsNewest(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := Report{}
	for i := 0; i < 151; i++ {
		r.Events = append(r.Events, Event{At: at.Add(time.Duration(i) * time.Minute), Host: "demo", Kind: "auditclear"})
	}
	summarize(&r)
	if r.Scanned != 151 || r.FindingTotal != 151 || r.Hosts != 1 || r.EventCounts["auditclear"] != 151 || len(r.Findings) != 100 {
		t.Fatal("unexpected report counts")
	}
	if !r.Findings[0].Events[0].At.Equal(at.Add(150*time.Minute)) || !r.Findings[99].Events[0].At.Equal(at.Add(51*time.Minute)) {
		t.Fatal("newest alerts not retained")
	}
}

func TestChannelExitMessages(t *testing.T) {
	for code, want := range map[int]string{5: "權限不足", 15007: "沒有此事件通道", 1: "沒有成功讀取"} {
		if got := channelExitMessage(code); !strings.Contains(got, want) {
			t.Fatalf("code %d: %s", code, got)
		}
	}
}
