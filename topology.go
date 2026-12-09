package main

import "sort"

const maxTopologyEdges = 100

type TopologyEdge struct {
	Kind, From, To string
	Count          int
	Recent         []Event
}

// Edges represent logged observations, never inferred reachability.
func observedTopology(events []Event) ([]TopologyEdge, int) {
	type edgeKey struct{ kind, from, to string }
	m := make(map[edgeKey]*TopologyEdge)
	for _, e := range events {
		from := sourceIP(e.Source)
		if from == "" {
			continue
		}
		var kind, to string
		switch e.Kind {
		case "success", "failure":
			kind, to = "auth", e.Host
		case "share":
			kind, to = "share", e.Host
		case "network":
			kind, to = "network", sourceIP(e.Destination)
		}
		if to == "" {
			continue
		}
		key := edgeKey{kind, from, to}
		edge := m[key]
		if edge == nil {
			edge = &TopologyEdge{Kind: kind, From: from, To: to}
			m[key] = edge
		}
		edge.Count++
		if len(edge.Recent) < 3 || e.At.After(edge.Recent[len(edge.Recent)-1].At) {
			edge.Recent = append(edge.Recent, e)
			sort.SliceStable(edge.Recent, func(i, j int) bool { return edge.Recent[i].At.After(edge.Recent[j].At) })
			if len(edge.Recent) > 3 {
				edge.Recent = edge.Recent[:3]
			}
		}
	}
	out := make([]TopologyEdge, 0, len(m))
	for _, edge := range m {
		out = append(out, *edge)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if !a.Recent[0].At.Equal(b.Recent[0].At) {
			return a.Recent[0].At.After(b.Recent[0].At)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.To < b.To
	})
	total := len(out)
	if total > maxTopologyEdges {
		out = append([]TopologyEdge(nil), out[:maxTopologyEdges]...)
	}
	return out, total
}
