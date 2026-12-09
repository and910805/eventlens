package main

import (
	"fmt"
	"testing"
	"time"
)

func TestObservedTopologyRetainsKindsAndEvidence(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := []Event{
		{At: at, Host: "Workstation", Source: "::ffff:192.0.2.7", Kind: "failure", Record: "4"},
		{At: at.Add(time.Minute), Host: "Workstation", Source: "192.0.2.7", Kind: "success", Record: "5"},
		{At: at, Host: "Workstation", Source: "192.0.2.7", Kind: "share"},
		{At: at, Host: "NotTheDestination", Source: "192.0.2.7", Destination: "198.51.100.15", Kind: "network"},
		{At: at, Host: "NotTheDestination", Source: "192.0.2.7", Kind: "network"},
		{At: at, Host: "Workstation", Source: "127.0.0.1", Kind: "failure"},
		{At: at, Host: "Workstation", Kind: "failure"},
	}
	edges, total := observedTopology(events)
	if total != 3 || edges[0].Kind != "auth" || edges[0].Count != 2 || edges[0].Recent[0].Record != "5" {
		t.Fatal(edges, total)
	}
	got := map[string]string{}
	for _, edge := range edges {
		got[edge.Kind] = edge.To
	}
	if got["network"] != "198.51.100.15" || got["share"] != "Workstation" {
		t.Fatal(got)
	}
}

func TestObservedTopologyCapsEdges(t *testing.T) {
	events := []Event{}
	for i := 0; i < 105; i++ {
		events = append(events, Event{Host: fmt.Sprint(i), Source: "192.0.2.8", Kind: "share"})
	}
	edges, total := observedTopology(events)
	if total != 105 || len(edges) != 100 {
		t.Fatal(len(edges), total)
	}
}
