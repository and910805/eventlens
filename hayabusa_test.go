package main

import (
	"strings"
	"testing"
)

func TestReadRuleHits(t *testing.T) {
	data := "{\"RuleTitle\":\"Test mark\",\"Level\":\"high\",\"RecordID\":93332,\"EventID\":\"4624\",\"Channel\":\"Security\",\"EvtxFile\":\"1.evtx\"}\n"
	got, err := readRuleHits(strings.NewReader(strings.Repeat(data, hayabusaDisplayMax+1)), map[string]string{"1.evtx": "example.evtx"})
	if err != nil || got.Total != hayabusaDisplayMax+1 || len(got.Hits) != hayabusaDisplayMax {
		t.Fatalf("unexpected result: total=%d visible=%d %v", got.Total, len(got.Hits), err)
	}
	first := got.Hits[0]
	if first.File != "example.evtx" || first.RecordID != "93332" || first.EventID != "4624" || first.Channel != "Security" {
		t.Fatalf("wrong evidence: %#v", first)
	}
}

func TestRuleOutputDistinguishesEmptyFromMalformed(t *testing.T) {
	got, err := readRuleHits(strings.NewReader(""), nil)
	if err != nil || got.Total != 0 || got.Hits == nil {
		t.Fatalf("unexpected empty report: %#v %v", got, err)
	}
	for _, s := range []string{"{", "null", "{}", "{\"RecordID\":1}"} {
		if _, err := readRuleHits(strings.NewReader(s), nil); err == nil {
			t.Fatalf("should reject %q", s)
		}
	}
}
