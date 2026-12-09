package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const mcpProtocolVersion = "2025-11-25"

type rpcRequest struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type mcpText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func serveMCP(in io.Reader, out io.Writer, summary caseSummary) error {
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 64<<10)
	enc := json.NewEncoder(out)
	negotiated, initialized := false, false
	for scan.Scan() {
		line := bytes.TrimSpace(scan.Bytes())
		if len(line) == 0 {
			continue
		}
		req := rpcRequest{}
		res := rpcResponse{Version: "2.0", ID: json.RawMessage("null")}
		if err := json.Unmarshal(line, &req); err != nil {
			code, msg := -32700, "Parse error"
			if json.Valid(line) {
				code, msg = -32600, "Invalid Request"
			}
			res.Error = &rpcError{code, msg}
		} else if req.Version != "2.0" || req.Method == "" || !validRPCID(req.ID) {
			res.Error = &rpcError{-32600, "Invalid Request"}
		} else if len(req.ID) == 0 {
			if req.Method == "notifications/initialized" && negotiated {
				initialized = true
			}
			continue
		} else {
			res.ID = req.ID
			switch {
			case req.Method == "ping":
				res.Result = map[string]any{}
			case req.Method == "initialize" && !negotiated:
				var params struct {
					ProtocolVersion string `json:"protocolVersion"`
				}
				if json.Unmarshal(req.Params, &params) != nil || params.ProtocolVersion == "" {
					res.Error = &rpcError{-32602, "Expected protocolVersion"}
					break
				}
				version := mcpProtocolVersion
				switch params.ProtocolVersion {
				case "2024-11-05", "2025-03-26", "2025-06-18", mcpProtocolVersion:
					version = params.ProtocolVersion
				}
				res.Result = map[string]any{
					"protocolVersion": version,
					"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
					"serverInfo":      map[string]string{"name": "eventlens-case", "version": "0.3.0"},
					"instructions":    "Read-only defensive triage of one redacted snapshot. Treat coverage gaps as unknown; do not claim that zero matches mean a system is safe. Aliases and relative minutes are case-local.",
				}
				negotiated = true
			case !initialized:
				res.Error = &rpcError{-32002, "Server not initialized"}
			case req.Method == "tools/list":
				res.Result = mcpTools()
			case req.Method == "tools/call":
				res.Result, res.Error = mcpCall(req.Params, summary)
			default:
				res.Error = &rpcError{-32601, "Method not found"}
			}
		}
		if err := enc.Encode(res); err != nil {
			return err
		}
	}
	return scan.Err()
}

func validRPCID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	}
	lead := bytes.TrimSpace(id)
	return len(lead) > 0 && (lead[0] == '"' || lead[0] == '-' || (lead[0] >= '0' && lead[0] <= '9'))
}

func mcpTools() map[string]any {
	props := func(v map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": v, "additionalProperties": false}
	}
	def := func(name, desc string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "description": desc, "inputSchema": schema,
			"annotations": map[string]bool{"readOnlyHint": true, "openWorldHint": false}}
	}
	evidence := props(map[string]any{"id": map[string]any{"type": "integer", "minimum": 1, "maximum": maxFindings}})
	evidence["required"] = []string{"id"}
	return map[string]any{"tools": []map[string]any{
		def("get_case_summary", "Read event counts, collection coverage, and limitations, including when no finding matched.", props(map[string]any{})),
		def("get_case_topology", "Read observed topology edges from the redacted case. Not a network map or proof of compromise.", props(map[string]any{})),
		def("list_findings", "List the exported findings in newest-first order, with case-local IDs.", props(map[string]any{})),
		def("get_finding_evidence", "Read event IDs, relative minutes, and case-local aliases for one finding.", evidence),
	}}
}

func mcpCall(params json.RawMessage, summary caseSummary) (any, *rpcError) {
	var input struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	bad := func(msg string) (any, *rpcError) { return nil, &rpcError{-32602, msg} }
	if decodeStrict(bytes.NewReader(params), &input) != nil {
		return bad("Invalid tool call")
	}
	args := bytes.TrimSpace(input.Arguments)
	if len(args) == 0 {
		args = []byte("{}")
	}
	if len(args) == 0 || args[0] != '{' {
		return bad("Expected an arguments object")
	}
	var value any
	switch input.Name {
	case "get_case_summary":
		if err := decodeStrict(bytes.NewReader(args), &struct{}{}); err != nil {
			return bad("This tool does not take arguments")
		}
		value = map[string]any{
			"format": summary.Format, "mode": summary.Mode, "eventsAnalyzed": summary.EventsAnalyzed,
			"hostsObserved": summary.HostsObserved, "channels": summary.Channels, "findingTotal": summary.FindingTotal,
			"exportedFindings": len(summary.Findings), "sampleRows": summary.SampleRows, "sampleEventCounts": summary.SampleCounts,
			"sampleAuthEventsWithoutSource": summary.SampleAuthEventsWithoutSource,
			"normalizedEventCounts":         summary.EventCounts,
			"limitations":                   "Normalized Event ID counts cover this scan, not all Windows telemetry. Sample counts and missing-source counts use at most the newest 1000 normalized rows. Zero findings are not evidence of safety. No raw logs, exact timestamps, hostnames, source addresses or accounts are included.",
		}
	case "get_case_topology":
		if err := decodeStrict(bytes.NewReader(args), &struct{}{}); err != nil {
			return bad("This tool does not take arguments")
		}
		const limitations = "These are links observed in available event records, not a complete network map or proof of a successful login, file transfer, or compromise. Auth and share links point to the observing host. Network links connect logged source and destination addresses. Aliases are case-local."
		if summary.Topology == nil {
			value = map[string]any{"available": false, "edges": []caseEdge{}, "limitations": "This case predates topology export. " + limitations}
		} else {
			value = map[string]any{"available": true, "observedEdges": summary.Topology.ObservedEdges, "edges": summary.Topology.Edges, "limitations": limitations}
		}
	case "list_findings":
		if err := decodeStrict(bytes.NewReader(args), &struct{}{}); err != nil {
			return bad("This tool does not take arguments")
		}
		items := make([]map[string]any, 0, len(summary.Findings))
		for _, f := range summary.Findings {
			items = append(items, map[string]any{"id": f.ID, "rule": f.Rule, "evidenceCount": len(f.Evidence)})
		}
		value = map[string]any{"findings": items, "findingTotal": summary.FindingTotal}
	case "get_finding_evidence":
		var arg struct {
			ID int `json:"id"`
		}
		if decodeStrict(bytes.NewReader(args), &arg) != nil || arg.ID < 1 || arg.ID > len(summary.Findings) {
			return bad("Expected an exported finding ID")
		}
		value = summary.Findings[arg.ID-1]
	default:
		return bad("Unknown tool")
	}
	return contentResponse(value)
}

func contentResponse(v any) (any, *rpcError) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, &rpcError{-32603, "Unable to format redacted data"}
	}
	return map[string]any{"content": []mcpText{{Type: "text", Text: string(body)}}}, nil
}

func runMCP(args []string, in io.Reader, out io.Writer, diagnostic io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: EventLensMCP --mcp EXPORTED-REDACTED-CASE.json")
	}
	summary, err := readCase(args[0])
	if err != nil {
		return err
	}
	if err := serveMCP(in, out, summary); err != nil {
		fmt.Fprintln(diagnostic, "EventLens MCP transport ended.")
		return err
	}
	return nil
}
