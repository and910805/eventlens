package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const caseFormat = "eventlens-redacted/v1"
const maxCaseBytes = 512 * 1024
const maxCaseTopologyEdges = 100

type caseSummary struct {
	Format                        string         `json:"format"`
	Mode                          string         `json:"mode"`
	EventsAnalyzed                int            `json:"eventsAnalyzed"`
	HostsObserved                 int            `json:"hostsObserved"`
	FindingTotal                  int            `json:"findingTotal"`
	SampleRows                    int            `json:"sampleRows"`
	SampleAuthEventsWithoutSource int            `json:"sampleAuthEventsWithoutSource"`
	EventCounts                   []caseCount    `json:"normalizedEventCounts"`
	SampleCounts                  []caseCount    `json:"sampleEventCounts"`
	Channels                      []caseCoverage `json:"channels"`
	Findings                      []caseFinding  `json:"findings"`
	Topology                      *caseTopology  `json:"topology,omitempty"`
}

type caseTopology struct {
	ObservedEdges int        `json:"observedEdges"`
	Edges         []caseEdge `json:"edges"`
}

type caseEdge struct {
	Kind        string `json:"kind"`
	FromAddress string `json:"fromAddress"`
	ToAddress   string `json:"toAddress,omitempty"`
	ToHost      string `json:"toHost,omitempty"`
	Count       int    `json:"count"`
}

type caseCount struct {
	EventID int `json:"eventId"`
	Count   int `json:"count"`
}

type caseCoverage struct {
	Channel string `json:"channel"`
	State   string `json:"state"`
	Count   int    `json:"count"`
}

type caseFinding struct {
	ID       int            `json:"id"`
	Rule     string         `json:"rule"`
	Evidence []caseEvidence `json:"evidence"`
}

type caseEvidence struct {
	EventID int    `json:"eventId"`
	Minute  int    `json:"relativeMinute"`
	Host    string `json:"host,omitempty"`
	Source  string `json:"source,omitempty"`
	Account string `json:"account,omitempty"`
}

var caseEventIDs = []int{3, 1102, 4624, 4625, 5145, 7045}
var caseAlias = regexp.MustCompile("^(host|source|account)-[1-9][0-9]{0,4}$")

func knownEventID(id int) bool {
	for _, known := range caseEventIDs {
		if id == known {
			return true
		}
	}
	return false
}

func knownCaseChannel(ch string) bool {
	switch ch {
	case "Security", "System", "Microsoft-Windows-Sysmon/Operational", "ForwardedEvents":
		return true
	}
	return false
}

func exportCase(r Report) caseSummary {
	out := caseSummary{
		Format: caseFormat, Mode: r.Mode, EventsAnalyzed: r.Scanned, HostsObserved: r.Hosts, FindingTotal: r.FindingTotal,
		EventCounts: []caseCount{}, SampleCounts: []caseCount{}, Channels: []caseCoverage{}, Findings: []caseFinding{},
	}
	for _, c := range r.Coverage {
		if knownCaseChannel(c.Channel) && (c.State == "read" || c.State == "unread" || c.State == "partial") {
			out.Channels = append(out.Channels, caseCoverage{Channel: c.Channel, State: c.State, Count: c.Count})
		}
	}
	for _, kind := range []struct {
		name string
		id   int
	}{{"network", 3}, {"auditclear", 1102}, {"success", 4624}, {"failure", 4625}, {"share", 5145}, {"service", 7045}} {
		if n := r.EventCounts[kind.name]; n > 0 {
			out.EventCounts = append(out.EventCounts, caseCount{EventID: kind.id, Count: n})
		}
	}
	counts := make(map[int]int)
	for _, e := range r.Events {
		if knownEventID(e.Code) {
			counts[e.Code]++
			out.SampleRows++
			if (e.Code == 4624 || e.Code == 4625) && e.Source == "" {
				out.SampleAuthEventsWithoutSource++
			}
		}
	}
	for _, id := range caseEventIDs {
		if n := counts[id]; n > 0 {
			out.SampleCounts = append(out.SampleCounts, caseCount{EventID: id, Count: n})
		}
	}
	host, src, acct := map[string]string{}, map[string]string{}, map[string]string{}
	alias := func(m map[string]string, prefix, value string) string {
		if value == "" {
			return ""
		}
		if id := m[value]; id != "" {
			return id
		}
		id := fmt.Sprintf("%s-%d", prefix, len(m)+1)
		m[value] = id
		return id
	}
	// Use one case-relative time base. Neither actual timestamps nor event record IDs leave the UI.
	var base time.Time
	for _, f := range r.Findings {
		for _, e := range f.Events {
			if knownEventID(e.Code) && !e.At.IsZero() && (base.IsZero() || e.At.Before(base)) {
				base = e.At
			}
		}
	}
	for _, f := range r.Findings {
		if len(out.Findings) == maxFindings {
			break
		}
		if len(f.Events) == 0 {
			continue
		}
		row := caseFinding{ID: len(out.Findings) + 1}
		switch f.Events[len(f.Events)-1].Kind {
		case "success":
			row.Rule = "failures_then_success"
		case "auditclear":
			row.Rule = "security_log_cleared"
		default:
			continue
		}
		for _, e := range f.Events {
			if !knownEventID(e.Code) || e.At.IsZero() {
				continue
			}
			minute := e.At.Sub(base) / time.Minute
			if minute < 0 || minute > 10080 {
				continue
			}
			row.Evidence = append(row.Evidence, caseEvidence{
				EventID: e.Code, Minute: int(minute), Host: alias(host, "host", e.Host),
				Source: alias(src, "source", e.Source), Account: alias(acct, "account", e.Account),
			})
		}
		if len(row.Evidence) != 0 {
			out.Findings = append(out.Findings, row)
		}
	}
	// Topology and findings reuse case-local aliases. Never copy Recent events or their fields.
	out.Topology = &caseTopology{ObservedEdges: r.TopologyTotal, Edges: []caseEdge{}}
	for _, e := range r.Topology {
		if len(out.Topology.Edges) == maxCaseTopologyEdges {
			break
		}
		if e.From == "" || e.To == "" || e.Count < 1 {
			continue
		}
		link := caseEdge{Kind: e.Kind, Count: e.Count}
		switch e.Kind {
		case "auth", "share":
			link.ToHost = alias(host, "host", e.To)
		case "network":
			link.ToAddress = alias(src, "source", e.To)
		default:
			continue
		}
		link.FromAddress = alias(src, "source", e.From)
		out.Topology.Edges = append(out.Topology.Edges, link)
	}
	return out
}

func readCase(path string) (caseSummary, error) {
	var out caseSummary
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxCaseBytes {
		return out, errors.New("expected a regular redacted case JSON file of at most 512 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return out, errors.New("unable to open case")
	}
	defer f.Close()
	if err := decodeStrict(io.LimitReader(f, maxCaseBytes+1), &out); err != nil {
		return out, errors.New("invalid redacted case JSON")
	}
	if !out.valid() {
		return out, errors.New("case does not match EventLens redacted schema")
	}
	return out, nil
}

func decodeStrict(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("extra data after JSON object")
	}
	return nil
}

func (c caseSummary) valid() bool {
	if c.Format != caseFormat || (c.Mode != "local" && c.Mode != "demo") ||
		c.EventsAnalyzed < 0 || c.EventsAnalyzed > maxRecords*4 ||
		c.HostsObserved < 0 || c.HostsObserved > c.EventsAnalyzed ||
		c.FindingTotal < len(c.Findings) || c.FindingTotal > c.EventsAnalyzed ||
		len(c.Findings) > maxFindings || c.SampleRows < 0 || c.SampleRows > 1000 ||
		c.SampleRows > c.EventsAnalyzed || len(c.Channels) > 4 || len(c.SampleCounts) > len(caseEventIDs) || len(c.EventCounts) > len(caseEventIDs) {
		return false
	}
	fullCount, normalized := 0, map[int]int{}
	for _, v := range c.EventCounts {
		if !knownEventID(v.EventID) || v.Count < 1 || v.Count > c.EventsAnalyzed || normalized[v.EventID] != 0 {
			return false
		}
		fullCount += v.Count
		normalized[v.EventID] = v.Count
	}
	if fullCount > c.EventsAnalyzed {
		return false
	}
	counted, authSampled, eventIDs := 0, 0, map[int]bool{}
	for _, e := range c.SampleCounts {
		if !knownEventID(e.EventID) || e.Count < 1 || e.Count > c.SampleRows || e.Count > normalized[e.EventID] || eventIDs[e.EventID] {
			return false
		}
		counted += e.Count
		if e.EventID == 4624 || e.EventID == 4625 {
			authSampled += e.Count
		}
		eventIDs[e.EventID] = true
	}
	if counted != c.SampleRows || c.SampleAuthEventsWithoutSource < 0 || c.SampleAuthEventsWithoutSource > authSampled {
		return false
	}
	channels := map[string]bool{}
	for _, ch := range c.Channels {
		if !knownCaseChannel(ch.Channel) || channels[ch.Channel] ||
			(ch.State != "read" && ch.State != "unread" && ch.State != "partial") ||
			ch.Count < 0 || ch.Count > maxRecords || (ch.State == "unread" && ch.Count != 0) {
			return false
		}
		channels[ch.Channel] = true
	}
	validAlias := func(v, prefix string) bool {
		return v == "" || (strings.HasPrefix(v, prefix+"-") && caseAlias.MatchString(v))
	}
	for i, f := range c.Findings {
		if f.ID != i+1 || (f.Rule != "failures_then_success" && f.Rule != "security_log_cleared") ||
			len(f.Evidence) == 0 || len(f.Evidence) > 13 {
			return false
		}
		for _, e := range f.Evidence {
			if !knownEventID(e.EventID) || e.Minute < 0 || e.Minute > 10080 || !validAlias(e.Host, "host") ||
				!validAlias(e.Source, "source") || !validAlias(e.Account, "account") {
				return false
			}
		}
	}
	if c.Topology == nil { // Cases created before topology was added remain readable.
		return true
	}
	topo := c.Topology
	if topo.ObservedEdges < len(topo.Edges) || topo.ObservedEdges > c.EventsAnalyzed ||
		len(topo.Edges) > maxCaseTopologyEdges {
		return false
	}
	total := 0
	seen := make(map[[3]string]bool)
	for _, e := range topo.Edges {
		if e.Count < 1 || e.Count > c.EventsAnalyzed || e.FromAddress == "" || !validAlias(e.FromAddress, "source") {
			return false
		}
		target := ""
		switch e.Kind {
		case "auth", "share":
			if e.ToHost == "" || !validAlias(e.ToHost, "host") || e.ToAddress != "" {
				return false
			}
			target = e.ToHost
		case "network":
			if e.ToAddress == "" || !validAlias(e.ToAddress, "source") || e.ToHost != "" {
				return false
			}
			target = e.ToAddress
		default:
			return false
		}
		key := [3]string{e.Kind, e.FromAddress, target}
		if seen[key] {
			return false
		}
		seen[key] = true
		total += e.Count
	}
	// Edges beyond the display cap represent at least one event each.
	return total+topo.ObservedEdges-len(topo.Edges) <= c.EventsAnalyzed
}
