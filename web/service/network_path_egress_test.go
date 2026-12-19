package service

import (
	"testing"
)

func TestNetworkStringList(t *testing.T) {
	got:=networkStringList([]any{"edge","direct"})
	if len(got)!=2 || got[0]!="edge" || got[1]!="direct" { t.Fatalf("unexpected list: %#v",got) }
	if got:=networkStringList("single"); len(got)!=1 || got[0]!="single" { t.Fatalf("unexpected scalar list: %#v",got) }
}
func TestNetworkRuleConditionsAvoidValuesForLists(t *testing.T) {
	got:=networkRuleConditions(map[string]any{"domain":[]any{"one.example","two.example"},"port":"443","inboundTag":[]any{"in-a"}})
	if got!="domain (2 values), port=443, inboundTag (1 values)" { t.Fatalf("unexpected condition summary: %q",got) }
}
